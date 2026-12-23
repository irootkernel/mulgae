package providercli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const currentProbeTimeout = 3 * time.Minute

// QualificationNamespace is the retained provider namespace authority. Workspace
// authority belongs exclusively to the ProbeFixtureLease used for each spawn.
type QualificationNamespace = ports.ProviderQualificationNamespace

// SafeProbeInvocation supplies family-closed capability argv.
type SafeProbeInvocation interface {
	VersionArgv(RuntimeDefinition) ([]string, error)
	CapabilityArgv(RuntimeDefinition, ProbeFixture) ([]string, error)
	Validate(RuntimeDefinition, ProbeFixture, []string) error
}

// CurrentProbe performs current version and capability qualification.
type CurrentProbe struct {
	runner         ports.ProcessRunner
	terminalRunner ports.TerminalSessionRunner
	verifier       SpawnVerifier
}

func NewCurrentProbe(runner ports.ProcessRunner, verifier SpawnVerifier) (*CurrentProbe, error) {
	return NewCurrentProbeWithTerminalRunner(runner, verifier, nil)
}

// NewCurrentProbeWithTerminalRunner binds a borrowed graph-owned
// TerminalSessionRunner for managed terminal capability probes (such as Grok).
// Version probes continue to run on the plain ProcessRunner with zero
// herdr-core starts.
func NewCurrentProbeWithTerminalRunner(runner ports.ProcessRunner, verifier SpawnVerifier, terminalRunner ports.TerminalSessionRunner) (*CurrentProbe, error) {
	if runner == nil || nilSpawnVerifier(verifier) {
		return nil, fmt.Errorf("provider current probe: runner and spawn verifier are required")
	}
	return &CurrentProbe{runner: runner, terminalRunner: terminalRunner, verifier: verifier}, nil
}

type CurrentProbeRequest struct {
	Definition   RuntimeDefinition
	Namespace    QualificationNamespace
	Fixture      ProbeFixtureLease
	RoleFixtures []ProbeFixtureLease
	Invocation   SafeProbeInvocation
	Now          time.Time
	TTL          time.Duration
}

// CurrentProbeDirectExecutionAuthorityReceipt is descriptor-bound execution
// authority for the complete current-probe role set. It is minted only after
// every role has succeeded and its post-execution fixture, transport, and
// lifecycle evidence has been revalidated.
type CurrentProbeDirectExecutionAuthorityReceipt struct {
	authorityID               string
	runtimeDefinitionIdentity string
	proofs                    []currentProbeDirectExecutionRoleProof
	expiresAt                 time.Time
}

func (receipt CurrentProbeDirectExecutionAuthorityReceipt) AuthorityID() string {
	return receipt.authorityID
}
func (receipt CurrentProbeDirectExecutionAuthorityReceipt) ExpiresAt() time.Time {
	return receipt.expiresAt
}
func (receipt CurrentProbeDirectExecutionAuthorityReceipt) Valid() bool {
	if validateCurrentProbeDirectExecutionProofSnapshots(receipt.proofs) != nil {
		return false
	}
	proofAuthorityID, err := currentProbeDirectExecutionAuthorityID(receipt.proofs, receipt.expiresAt)
	if err != nil || receipt.authorityID == "" {
		return false
	}
	if receipt.runtimeDefinitionIdentity == "" {
		return receipt.authorityID == proofAuthorityID
	}
	return receipt.authorityID == currentProbeAuthorityID(proofAuthorityID, receipt.runtimeDefinitionIdentity)
}

// Matches reports whether this receipt is valid for one exact runtime definition,
// observed version, namespace generation, and unique role set.
func (receipt CurrentProbeDirectExecutionAuthorityReceipt) Matches(candidate ports.ProviderRuntimeDefinition, observedVersion, namespaceGeneration string, roles []domain.Role) bool {
	definition, ok := candidate.(RuntimeDefinition)
	if !ok {
		return false
	}
	runtimeDefinitionIdentity, identityErr := currentProbeRuntimeDefinitionIdentity(definition)
	if !receipt.Valid() || identityErr != nil || receipt.runtimeDefinitionIdentity != runtimeDefinitionIdentity ||
		!acceptedObservedVersion(observedVersion) || namespaceGeneration == "" || len(roles) != len(receipt.proofs) {
		return false
	}
	wantRoles := make(map[domain.Role]struct{}, len(roles))
	for _, role := range roles {
		if !role.Valid() {
			return false
		}
		if _, exists := wantRoles[role]; exists {
			return false
		}
		wantRoles[role] = struct{}{}
	}
	for _, proof := range receipt.proofs {
		if proof.Family != definition.Family() || proof.ProviderInstance != definition.Instance() || proof.ProviderVersion != definition.Version() ||
			proof.Executable != definition.Executable() || proof.ExecutableSHA256 != definition.ExecutableSHA256() ||
			proof.Launcher != definition.Launcher() || proof.LauncherSHA256 != definition.LauncherSHA256() ||
			proof.ApplicationVersion != definition.ApplicationVersion() || proof.ApplicationMetadata != definition.ApplicationMetadata() || proof.ApplicationMetadataSHA256 != definition.ApplicationMetadataSHA256() ||
			proof.ZCodeProviderConfig != definition.ZCodeProviderConfig() || proof.ZCodeProviderConfigSHA256 != definition.ZCodeProviderConfigSHA256() ||
			proof.ProfileID != definition.ProfileID() || proof.ProfileGeneration != definition.ProfileGeneration() ||
			proof.ObservedVersion != observedVersion || proof.NamespaceGeneration != namespaceGeneration {
			return false
		}
		role := domain.Role(proof.Role)
		if _, exists := wantRoles[role]; !exists {
			return false
		}
		delete(wantRoles, role)
	}
	return len(wantRoles) == 0
}

func newCurrentProbeDirectExecutionAuthorityReceiptForDefinition(
	proofs []currentProbeDirectExecutionRoleProof,
	expiresAt time.Time,
	definition RuntimeDefinition,
) (CurrentProbeDirectExecutionAuthorityReceipt, error) {
	receipt, err := newCurrentProbeDirectExecutionAuthorityReceipt(proofs, expiresAt)
	if err != nil {
		return CurrentProbeDirectExecutionAuthorityReceipt{}, err
	}
	identity, err := currentProbeRuntimeDefinitionIdentity(definition)
	if err != nil {
		return CurrentProbeDirectExecutionAuthorityReceipt{}, err
	}
	receipt.runtimeDefinitionIdentity = identity
	receipt.authorityID = currentProbeAuthorityID(receipt.authorityID, identity)
	if !receipt.Valid() {
		return CurrentProbeDirectExecutionAuthorityReceipt{}, fmt.Errorf("runtime-bound direct-execution authority receipt is invalid")
	}
	return receipt, nil
}

func currentProbeDirectExecutionAuthorityReceiptFrom(
	source ports.ProviderDirectExecutionAuthority,
) (CurrentProbeDirectExecutionAuthorityReceipt, bool) {
	if source == nil {
		return CurrentProbeDirectExecutionAuthorityReceipt{}, false
	}
	if receipt, ok := source.(CurrentProbeDirectExecutionAuthorityReceipt); ok {
		return receipt, true
	}
	if receipt, ok := source.(*CurrentProbeDirectExecutionAuthorityReceipt); ok && receipt != nil {
		return *receipt, true
	}
	return CurrentProbeDirectExecutionAuthorityReceipt{}, false
}

// DeriveEquivalentRouteDirectExecutionAuthority mints a new exact-runtime
// authority for one sibling definition after proving shareable family-profile
// equivalence with the live source authority. It never reuses the source
// authority ID. Destination proofs are rewritten to the destination role set so
// Matches binds those roles, not the source-proved roles alone.
func DeriveEquivalentRouteDirectExecutionAuthority(
	source ports.ProviderDirectExecutionAuthority,
	sourceDefinition ports.ProviderRuntimeDefinition,
	destinationDefinition ports.ProviderRuntimeDefinition,
	observedVersion string,
	sourceNamespaceGeneration string,
	destinationNamespaceGeneration string,
	sourceProvedRoles []domain.Role,
	destinationRoles []domain.Role,
) (ports.ProviderDirectExecutionAuthority, error) {
	sourceReceipt, ok := currentProbeDirectExecutionAuthorityReceiptFrom(source)
	if !ok || !sourceReceipt.Valid() {
		return nil, fmt.Errorf("equivalent route authority: source authority unavailable")
	}
	sourceRuntime, ok := sourceDefinition.(RuntimeDefinition)
	if !ok {
		return nil, fmt.Errorf("equivalent route authority: source runtime unavailable")
	}
	destinationRuntime, ok := destinationDefinition.(RuntimeDefinition)
	if !ok {
		return nil, fmt.Errorf("equivalent route authority: destination runtime unavailable")
	}
	if len(sourceProvedRoles) == 0 || len(destinationRoles) == 0 {
		return nil, fmt.Errorf("equivalent route authority: source and destination roles are required")
	}
	if !sourceReceipt.Matches(sourceRuntime, observedVersion, sourceNamespaceGeneration, sourceProvedRoles) {
		return nil, fmt.Errorf("equivalent route authority: source authority does not match source runtime")
	}
	if !equivalentFamilyRuntimeProfiles(sourceRuntime, destinationRuntime) {
		return nil, fmt.Errorf("equivalent route authority: family runtime profiles are not shareable")
	}
	if destinationNamespaceGeneration == "" {
		return nil, fmt.Errorf("equivalent route authority: destination namespace generation required")
	}
	baseProof := sourceReceipt.proofs[0]
	rewritten := make([]currentProbeDirectExecutionRoleProof, 0, len(destinationRoles))
	seen := make(map[domain.Role]struct{}, len(destinationRoles))
	for _, role := range destinationRoles {
		if !role.Valid() {
			return nil, fmt.Errorf("equivalent route authority: invalid destination role")
		}
		if _, exists := seen[role]; exists {
			return nil, fmt.Errorf("equivalent route authority: duplicate destination role")
		}
		seen[role] = struct{}{}
		proof := baseProof
		proof.ProviderInstance = destinationRuntime.Instance()
		proof.ProviderVersion = destinationRuntime.Version()
		proof.ProfileID = destinationRuntime.ProfileID()
		proof.NamespaceGeneration = destinationNamespaceGeneration
		proof.Role = string(role)
		rewritten = append(rewritten, proof)
	}
	derived, err := newCurrentProbeDirectExecutionAuthorityReceiptForDefinition(rewritten, sourceReceipt.ExpiresAt(), destinationRuntime)
	if err != nil {
		return nil, fmt.Errorf("equivalent route authority: %w", err)
	}
	if derived.AuthorityID() == sourceReceipt.AuthorityID() {
		return nil, fmt.Errorf("equivalent route authority: destination authority must not reuse source authority id")
	}
	if !derived.Matches(destinationRuntime, observedVersion, destinationNamespaceGeneration, destinationRoles) {
		return nil, fmt.Errorf("equivalent route authority: derived authority does not match destination runtime")
	}
	if !sameRoleSet(sourceProvedRoles, destinationRoles) &&
		derived.Matches(destinationRuntime, observedVersion, destinationNamespaceGeneration, sourceProvedRoles) {
		return nil, fmt.Errorf("equivalent route authority: derived authority still matches source-only roles")
	}
	return derived, nil
}

func sameRoleSet(left, right []domain.Role) bool {
	if len(left) != len(right) {
		return false
	}
	counts := make(map[domain.Role]int, len(left))
	for _, role := range left {
		counts[role]++
	}
	for _, role := range right {
		counts[role]--
		if counts[role] < 0 {
			return false
		}
	}
	for _, count := range counts {
		if count != 0 {
			return false
		}
	}
	return true
}

// FamilyQualificationKey identifies profiles eligible to share a current
// family probe. Exact route authority is checked separately at derivation.
func (definition RuntimeDefinition) FamilyQualificationKey() string {
	environment := definition.environment
	environmentValues := make([]string, len(environment))
	for index, variable := range environment {
		environmentValues[index] = variable.Name() + "=" + variable.Value()
	}
	sort.Strings(environmentValues)
	lifecycle, hasLifecycle := definition.PostOutputLifecycle()
	lifecycleFraming := ""
	var lifecycleStability, lifecycleTermination int64
	if hasLifecycle {
		lifecycleFraming = string(lifecycle.Framing())
		lifecycleStability = lifecycle.StabilityGrace().Nanoseconds()
		lifecycleTermination = lifecycle.TerminationGrace().Nanoseconds()
	}
	parts := []string{
		definition.Family(),
		definition.Executable(),
		definition.ExecutableSHA256(),
		definition.Launcher(),
		definition.LauncherSHA256(),
		definition.ZCodeProviderConfig(),
		definition.ZCodeProviderConfigSHA256(),
		definition.ApplicationVersion(),
		definition.ApplicationMetadata(),
		definition.ApplicationMetadataSHA256(),
		definition.ProfileGeneration(),
		definition.RuntimeSafetyPolicyIdentity(),
		definition.ZCodeModel(),
		definition.ZCodeReasoningEffort(),
		definition.GrokSettingsIdentity(),
		strings.Join(definition.baseArgv, "\x1e"),
		string(definition.TransportChannel()),
		definition.TransportReference(),
		strconv.Itoa(definition.TransportArgvIndex()),
		strings.Join(environmentValues, "\x1e"),
		definition.WorkingDirectory(),
		strconv.FormatBool(hasLifecycle),
		lifecycleFraming,
		strconv.FormatInt(lifecycleStability, 10),
		strconv.FormatInt(lifecycleTermination, 10),
	}
	if definition.family == FamilyZcode {
		companion := definition.zcodeCompanion
		parts = append(parts, companion.Executable, companion.ExecutableSHA256, companion.PackageSHA256,
			companion.Version, companion.AppVersion, companion.AppBundle, companion.BundleOverride, companion.MinimumAppVersion, strconv.FormatBool(companion.DesktopBelowMinimum))
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func equivalentFamilyRuntimeProfiles(left, right RuntimeDefinition) bool {
	if left.Family() != right.Family() ||
		left.Executable() != right.Executable() ||
		left.ExecutableSHA256() != right.ExecutableSHA256() ||
		left.Launcher() != right.Launcher() ||
		left.LauncherSHA256() != right.LauncherSHA256() ||
		left.ZCodeProviderConfig() != right.ZCodeProviderConfig() ||
		left.ZCodeProviderConfigSHA256() != right.ZCodeProviderConfigSHA256() ||
		left.ApplicationVersion() != right.ApplicationVersion() ||
		left.ApplicationMetadata() != right.ApplicationMetadata() ||
		left.ApplicationMetadataSHA256() != right.ApplicationMetadataSHA256() ||
		left.zcodeCompanion != right.zcodeCompanion ||
		left.ZCodeModel() != right.ZCodeModel() ||
		left.ZCodeReasoningEffort() != right.ZCodeReasoningEffort() ||
		left.ProfileGeneration() != right.ProfileGeneration() ||
		left.RuntimeSafetyPolicyIdentity() != right.RuntimeSafetyPolicyIdentity() ||
		left.WorkingDirectory() != right.WorkingDirectory() ||
		left.TransportChannel() != right.TransportChannel() ||
		left.TransportArgvIndex() != right.TransportArgvIndex() ||
		left.TransportReference() != right.TransportReference() {
		return false
	}
	if left.grokModel != right.grokModel || left.grokReasoningEffort != right.grokReasoningEffort || left.grokSettingsIdentity != right.grokSettingsIdentity {
		return false
	}
	if !reflect.DeepEqual(left.baseArgv, right.baseArgv) {
		return false
	}
	leftEnv := environmentIdentityValues(left.environment)
	rightEnv := environmentIdentityValues(right.environment)
	if leftEnv == nil || rightEnv == nil || !reflect.DeepEqual(leftEnv, rightEnv) {
		return false
	}
	leftLifecycle, leftHas := left.PostOutputLifecycle()
	rightLifecycle, rightHas := right.PostOutputLifecycle()
	if leftHas != rightHas {
		return false
	}
	if leftHas && (leftLifecycle.Framing() != rightLifecycle.Framing() ||
		leftLifecycle.StabilityGrace() != rightLifecycle.StabilityGrace() ||
		leftLifecycle.TerminationGrace() != rightLifecycle.TerminationGrace()) {
		return false
	}
	return true
}

func environmentIdentityValues(environment []ports.EnvironmentVariable) []string {
	values := make([]string, len(environment))
	for index, variable := range environment {
		if !variable.Valid() {
			return nil
		}
		values[index] = variable.Name() + "=" + variable.Value()
	}
	sort.Strings(values)
	return values
}

type CurrentProbeReceipt struct {
	Kind                     string
	EvidenceID               string
	ExpiresAt                time.Time
	DirectExecutionAuthority *CurrentProbeDirectExecutionAuthorityReceipt
}

type currentProbeEnvironmentReceiptEvidence struct {
	NamespaceGeneration string   `json:"namespace_generation"`
	Values              []string `json:"values"`
}

type CurrentProbeResult struct {
	VersionArgv []string
	Version     string
	Receipts    []CurrentProbeReceipt
}

func (probe *CurrentProbe) QualifyCurrent(ctx context.Context, request CurrentProbeRequest) (result CurrentProbeResult, retErr error) {
	if probe == nil || probe.runner == nil || nilSpawnVerifier(probe.verifier) || ctx == nil || request.Now.IsZero() || request.TTL <= 0 || request.Namespace == nil || request.Fixture == nil || request.Invocation == nil {
		return CurrentProbeResult{}, probeFailure("authority", domain.FailureInternal, "missing isolated qualification authority", nil)
	}
	if err := ctx.Err(); err != nil {
		return CurrentProbeResult{}, err
	}
	definition, namespace, fixture := request.Definition, request.Namespace, request.Fixture
	if err := safeProbeDefinition(definition); err != nil {
		return CurrentProbeResult{}, securityProbeFailure("definition", "unsafe provider definition", err)
	}
	if namespace.ProviderInstance() != definition.Instance() || namespace.Generation() == "" || namespace.RuntimeSafetyPolicyIdentity() != definition.RuntimeSafetyPolicyIdentity() {
		return CurrentProbeResult{}, securityProbeFailure("namespace", "namespace binding drift", nil)
	}
	if _, err := validateCurrentProbeFixtures(fixture, request.RoleFixtures); err != nil {
		return CurrentProbeResult{}, securityProbeFailure("fixture", "role fixtures are not independently bound", err)
	}
	var versionObservation, capabilityObservation ports.ProcessObservation
	var versionError, capabilityError error
	defer func() {
		if err := ports.ObserveQualificationProbe(context.WithoutCancel(ctx), ports.QualificationProbeObservation{
			Provider: definition.Instance(), Role: fixture.Role(), Packet: fixture.Packet(),
			Version: versionObservation, Capability: capabilityObservation, VersionError: versionError, CapabilityError: capabilityError, Err: retErr,
		}); err != nil {
			result = CurrentProbeResult{}
			retErr = errors.Join(probeFailure("diagnostics", domain.FailureArtifact, "qualification diagnostics persistence failed", err), retErr)
		}
	}()
	namespaceEnvironment := namespace.Environment()
	environment, err := isolatedProcessEnvironment(definition.Family(), definition.environment, namespaceEnvironment)
	if err != nil {
		return CurrentProbeResult{}, securityProbeFailure("environment", "isolated environment rejected", err)
	}
	timeout := boundedProbeTimeout(definition.Timeout())
	versionArgv, err := request.Invocation.VersionArgv(definition)
	if err != nil {
		return CurrentProbeResult{}, securityProbeFailure("invocation", "safe version invocation unavailable", err)
	}
	version := definition.zcodeCompanion.Version
	if definition.Family() == FamilyZcode {
		if !definition.zcodeCompanion.Valid() || !acceptedObservedVersion(version) {
			return CurrentProbeResult{}, securityProbeFailure("version", "companion version identity unavailable", nil)
		}
		if definition.Version() != "" && version != definition.Version() {
			return CurrentProbeResult{}, securityProbeFailure("version", "pinned companion version identity drift", nil)
		}
		if !VersionAtLeast(version, 0, 2, 0) {
			return CurrentProbeResult{}, localProbeFailure(domain.FailureProviderUnavailable, "version_incompatible", errors.New("companion version below supported minimum"))
		}
	} else {
		versionObservation, _, _, _, _, versionError = probe.runBound(ctx, definition, namespace, fixture, versionArgv, environment, timeout, nil, "")
		if versionError != nil {
			return CurrentProbeResult{}, versionError
		}
		version, err = plainSemver(definition.Family(), versionObservation)
		if version != "" && definition.Version() != "" && version != definition.Version() {
			return CurrentProbeResult{}, securityProbeFailure("version", "pinned provider version identity drift", err)
		}
		if err != nil {
			return CurrentProbeResult{}, classifyProbeFailure(ctx, definition.Family(), err, versionObservation.Stderr(), versionObservation.Stdout())
		}
	}
	expires := request.Now.Add(request.TTL)
	// Family/runtime readiness uses one capability probe on the base fixture.
	// Additional requested roles are admitted by derivation from that proof.
	roleFixture := fixture
	packet, packetErr := ports.NewProviderPacketFromBytes(roleFixture.Packet())
	if packetErr != nil {
		return CurrentProbeResult{}, securityProbeFailure("fixture", "invalid immutable fixture packet", packetErr)
	}
	argv, invokeErr := request.Invocation.CapabilityArgv(definition, roleFixture)
	if invokeErr != nil {
		return CurrentProbeResult{}, securityProbeFailure("invocation", "safe invocation unavailable", invokeErr)
	}
	if invokeErr := request.Invocation.Validate(definition, roleFixture, argv); invokeErr != nil {
		return CurrentProbeResult{}, securityProbeFailure("invocation", "safe invocation rejected", invokeErr)
	}
	var capabilityEvidence []byte
	var capabilityEnv []ports.EnvironmentVariable
	var terminalIdentity ports.TerminalRuntimeIdentity
	capabilityObservation, capabilityEvidence, argv, capabilityEnv, terminalIdentity, capabilityError = probe.runBound(ctx, definition, namespace, roleFixture, argv, environment, timeout, &packet, version)
	if capabilityError != nil {
		return CurrentProbeResult{}, capabilityError
	}
	if len(capabilityEnv) == 0 {
		capabilityEnv = environment
	}
	if evidenceErr := validateProbeTransportAndLifecycle(definition, packet, capabilityObservation); evidenceErr != nil {
		return CurrentProbeResult{}, securityProbeFailure("capability", "provider transport or lifecycle evidence mismatch", evidenceErr)
	}
	// Protocol conversations and managed terminal sessions succeed through
	// their drivers: bounded teardown classifies as signaled, so the one-shot
	// Succeeded() frame contract does not apply to them.
	protocolConversation := definition.Transport().Channel() == ports.ProviderPacketChannelProtocol
	terminalSession := definition.Transport().Channel() == ports.ProviderPacketChannelTerminal
	if !protocolConversation && !terminalSession && !capabilityObservation.Succeeded() {
		processErr := qualificationProcessFailure(definition.Family(), capabilityObservation, fmt.Errorf("capability probe failed"))
		return CurrentProbeResult{}, classifyProbeFailure(ctx, definition.Family(), processErr, capabilityObservation.Stderr(), capabilityObservation.Stdout())
	}
	if terminalSession && !capabilityObservation.TerminalSessionCompleted() {
		processErr := qualificationProcessFailure(definition.Family(), capabilityObservation, fmt.Errorf("terminal capability probe did not complete"))
		return CurrentProbeResult{}, classifyProbeFailure(ctx, definition.Family(), processErr, capabilityObservation.Stderr(), capabilityObservation.Stdout())
	}
	output := capabilityObservation.Stdout()
	if protocolConversation || terminalSession {
		// Protocol capability evidence is captured assistant text; terminal
		// capability evidence is the accepted staged probe.json bytes. Raw
		// transcripts or post-kill screen captures are never evidence.
		output = capabilityEvidence
	}
	if evidenceErr := acceptCapabilityResponse(ctx, definition.Family(), output, capabilityObservation.Stderr(), roleFixture); evidenceErr != nil {
		for _, candidate := range bytes.Split(output, []byte{'\n'}) {
			if proof, err := parseProbeEvidenceJSON(bytes.TrimSpace(candidate)); err == nil &&
				(proof.Root != roleFixture.Nonce() || proof.Link != roleFixture.Link() || proof.Role != string(roleFixture.Role())) {
				return CurrentProbeResult{}, securityProbeFailure("capability", "capability challenge identity mismatch", evidenceErr)
			}
		}
		var invalid *domain.Failure
		if errors.As(evidenceErr, &invalid) && invalid.Class() == domain.FailureInvalidOutput {
			return CurrentProbeResult{}, &ports.ProviderQualificationRejection{Class: domain.FailureInvalidOutput, Reason: "qualification_output_rejected", Cause: evidenceErr}
		}
		return CurrentProbeResult{}, evidenceErr
	}
	transport, _ := capabilityObservation.ProviderPacketTransportReceipt()
	transportIdentity := transport.PacketIdentity()
	preStart := transport.PreStartIdentity()
	postEnd := transport.PostTerminationIdentity()
	transportEvidence := []string{fmt.Sprintf("%s|%s|%s|%s|%d|%s|%d|%s|%d",
		transport.Channel(), transport.PromptFileReference(), transport.SnapshotCWD(),
		transportIdentity.CompleteSHA256(), transportIdentity.ByteLength(),
		preStart.CompleteSHA256(), preStart.ByteLength(), postEnd.CompleteSHA256(), postEnd.ByteLength())}
	proof, proofErr := newCurrentProbeDirectExecutionRoleProofWithEvidence(definition, version, namespace.Generation(), namespace, namespaceEnvironment, capabilityEnv, roleFixture, argv, capabilityObservation, output, terminalIdentity)
	if proofErr != nil {
		return CurrentProbeResult{}, securityProbeFailure("direct-execution-authority", "direct role execution proof invalid", proofErr)
	}
	directExecutionProofs := []currentProbeDirectExecutionRoleProof{proof}
	capabilityFixtures := []ProbeFixtureLease{roleFixture}
	receipt, receiptErr := newCurrentProbeDirectExecutionAuthorityReceiptForDefinition(directExecutionProofs, expires, definition)
	if receiptErr != nil {
		return CurrentProbeResult{}, securityProbeFailure("direct-execution-authority", "direct-execution authority receipt invalid", receiptErr)
	}
	receipts, receiptErr := currentProbeValidatedReceipts(definition, capabilityFixtures, version, directExecutionProofs, transportEvidence, capabilityEnv, namespace.Generation(), expires)
	if receiptErr != nil {
		return CurrentProbeResult{}, securityProbeFailure("receipt", "qualification receipt evidence unavailable", receiptErr)
	}
	receipts = append(receipts, CurrentProbeReceipt{
		Kind:                     "direct-execution-authority",
		EvidenceID:               receipt.AuthorityID(),
		ExpiresAt:                expires,
		DirectExecutionAuthority: &receipt,
	})

	return CurrentProbeResult{VersionArgv: versionArgv, Version: version, Receipts: receipts}, nil
}

func qualificationFamilyOutputCause(family string, err error) domain.RuntimeDiagnosticCause {
	switch family {
	case FamilyZcode:
		return domain.DiagnosticCauseOutputEnvelopeInvalid
	default:
		return domain.DiagnosticCauseObservationInvalid
	}
}

// runBound makes exactly one descriptor-bound launch. Every return path validates
// the namespace and fixture before launch and the fixture guard after launch.
// Protocol capability probes converse the packet through their bound driver and
// terminal capability probes execute through executeTerminalInvocation; both
// return verified evidence alongside the process observation.
func (probe *CurrentProbe) runBound(ctx context.Context, definition RuntimeDefinition, namespace QualificationNamespace, fixture ProbeFixtureLease, argv []string, environment []ports.EnvironmentVariable, timeout time.Duration, packet *ports.ProviderPacket, observedVersion string) (observation ports.ProcessObservation, protocolEvidence []byte, effectiveArgv []string, effectiveEnv []ports.EnvironmentVariable, terminalIdentity ports.TerminalRuntimeIdentity, err error) {
	if err := namespace.ValidateForSpawn(); err != nil {
		return ports.ProcessObservation{}, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("namespace", "namespace validation failed", err)
	}
	guard, guardErr := fixture.RevalidateForExecution()
	if guardErr != nil || nilWorkspaceExecutionGuard(guard) {
		return ports.ProcessObservation{}, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("fixture", "fixture execution guard unavailable", guardErr)
	}
	defer func() {
		if closeErr := guard.Close(); closeErr != nil {
			err = errors.Join(err, securityProbeFailure("fixture", "fixture guard close failed", closeErr))
		}
	}()
	root := guard.WorkspaceRoot()
	if !root.Valid() || guard.WorkspaceSnapshotIdentity() != fixture.WorkspaceSnapshotIdentity() || root.SnapshotIdentity() != fixture.WorkspaceSnapshotIdentity() {
		return ports.ProcessObservation{}, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("fixture", "fixture descriptor binding drift", nil)
	}
	var request ports.ProcessRequest
	var requestErr error
	authority, authorityErr := adapterAuthorityForFamily(definition.Family())
	if authorityErr != nil {
		return ports.ProcessObservation{}, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("process", "protocol authority unavailable", authorityErr)
	}
	workingDirectory := root.Path()
	var readOnlyBoundary ports.LiveReadOnlyBoundary
	var neutralRoot ports.AnchoredRoot
	var preopenedLaunchDir *os.File
	closePreopenedLaunchDir := func() {
		if preopenedLaunchDir != nil {
			_ = preopenedLaunchDir.Close()
			preopenedLaunchDir = nil
		}
	}
	defer closePreopenedLaunchDir()

	if definition.Family() == FamilyGrok || definition.Family() == FamilyZcode {
		grokAuthority, ok := namespace.(interface {
			grokQualificationBinding(ports.AnchoredRoot) (ports.LiveReadOnlyBoundary, ports.AnchoredRoot, ports.AnchoredRoot, string, *os.File, error)
		})
		if !ok {
			return observation, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("namespace", "Grok namespace authority unavailable", nil)
		}
		source, rootErr := ports.NewAnchoredRoot(root.Path())
		if rootErr != nil {
			return observation, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("fixture", "Grok fixture root rejected", rootErr)
		}
		grokBoundary, grokNeutral, grokNativeHome, grokNamespaceRoot, grokLaunchDir, bindErr := grokAuthority.grokQualificationBinding(source)
		if bindErr != nil {
			return observation, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("process", "Grok qualification boundary rejected", bindErr)
		}
		preopenedLaunchDir = grokLaunchDir
		readOnlyBoundary = grokBoundary
		neutralRoot = grokNeutral
		workingDirectory = grokNeutral.String()

		if packet != nil && authority.qualificationChannel == ports.ProviderPacketChannelTerminal && authority.terminalProfile != nil {
			if nilTerminalSessionRunner(probe.terminalRunner) {
				return observation, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("process", "terminal session runner unavailable", nil)
			}
			if err := probe.verifier.VerifyProviderSpawn(ctx, definition); err != nil {
				return observation, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("spawn", "spawn verification failed", err)
			}
			extraEnv := make([]ports.EnvironmentVariable, 0, len(definition.environment))
			for _, variable := range definition.environment {
				if unsafeNamespaceEnvironmentName(variable.Name()) || variable.Name() == ports.TerminalPaneIDEnvName || variable.Name() == "PWD" {
					continue
				}
				extraEnv = append(extraEnv, variable)
			}
			var regLabel string
			if registryTagged, ok := namespace.(interface {
				qualificationTerminalRegistryLabel() (string, error)
				markQualificationTerminalUsed()
			}); ok {
				label, labelErr := registryTagged.qualificationTerminalRegistryLabel()
				if labelErr != nil {
					return observation, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("namespace", "invalid registry terminal label", labelErr)
				}
				regLabel = label
				registryTagged.markQualificationTerminalUsed()
			} else {
				regLabel = namespace.Generation()
				if !ports.ValidTerminalLabel(terminalRegistryLabelKey, regLabel) {
					regLabel = "qual"
				}
			}
			var lease *namespaceLease
			if concrete, ok := namespace.(interface{ concreteNamespace() *namespaceLease }); ok {
				lease = concrete.concreteNamespace()
			}
			profile := authority.terminalProfile
			if definition.Family() == FamilyZcode {
				if lease == nil || !lease.managedParent.Valid() {
					return observation, nil, nil, nil, terminalIdentity, securityProbeFailure("namespace", "ZCode namespace authority missing", nil)
				}
				zcodeProfile, err := zcodeProfileForDefinition(definition)
				if err != nil {
					return observation, nil, nil, nil, terminalIdentity, securityProbeFailure("capability", "ZCode companion authority changed", err)
				}
				profile = zcodeProfile
			}
			launchDir := preopenedLaunchDir
			preopenedLaunchDir = nil
			termRes, termErr := executeTerminalInvocation(ctx, probe.terminalRunner, profile, terminalDriverRequest{
				Definition:           definition,
				Purpose:              terminalPurposeQualification,
				Packet:               *packet,
				Namespace:            lease,
				NamespaceRoot:        grokNamespaceRoot,
				NamespaceEnvironment: namespace.Environment(),
				ExtraEnvironment:     extraEnv,
				NeutralCWD:           grokNeutral,
				LaunchDirectory:      launchDir,
				NativeHome:           grokNativeHome,
				SourceRoot:           source,
				CredentialRoots:      grokBoundary.CredentialRoots(),
				ControlPlaneRoots:    grokBoundary.ControlPlaneRoots(),
				ControlPlaneLiterals: grokBoundary.ControlPlaneLiterals(),
				Timeout:              timeout,
				RegistryGeneration:   regLabel,
			})
			observation = termRes.Process
			terminalIdentity = termRes.RuntimeIdentity
			termErr = classifyQualificationProcessError(ctx, definition.Family(), observation, termErr)
			if postErr := guard.RevalidateAfterExecution(); postErr != nil {
				return observation, nil, nil, nil, terminalIdentity, errors.Join(termErr, securityProbeFailure("fixture", "post-execution fixture drift", postErr))
			}
			if terminalIdentity.Valid() && definition.Family() == FamilyGrok {
				if binder, ok := namespace.(interface {
					bindGrokTerminalRuntimeIdentity(ports.TerminalRuntimeIdentity) error
				}); ok {
					if bindErr := binder.bindGrokTerminalRuntimeIdentity(terminalIdentity); bindErr != nil {
						return observation, nil, nil, nil, terminalIdentity, errors.Join(termErr, securityProbeFailure("namespace", "terminal runtime identity drift", bindErr))
					}
				}
			}
			if termErr != nil {
				return observation, nil, nil, nil, terminalIdentity, termErr
			}
			if definition.Family() == FamilyZcode {
				if !termRes.ZCodePreparation.valid() || !terminalIdentity.Valid() {
					return observation, nil, nil, nil, terminalIdentity, securityProbeFailure("namespace", "ZCode preparation evidence missing", nil)
				}
				lease.policyMu.Lock()
				prior := lease.zcodePrepared
				drift := prior.valid() && (prior != termRes.ZCodePreparation || lease.zcodeTerminal != terminalIdentity)
				if !drift {
					lease.zcodePrepared, lease.zcodeTerminal = termRes.ZCodePreparation, terminalIdentity
				}
				lease.policyMu.Unlock()
				if drift {
					return observation, nil, nil, nil, terminalIdentity, securityProbeFailure("namespace", "ZCode preparation identity drift", nil)
				}
			}
			receiptEnv, envErr := ports.TerminalEnvironmentWithPassthroughMarker(termRes.EffectiveEnvironment)
			if envErr != nil {
				return observation, nil, nil, nil, terminalIdentity, securityProbeFailure("environment", "terminal passthrough environment invalid", envErr)
			}
			return observation, termRes.OutputBytes, termRes.EffectiveArgv, receiptEnv, terminalIdentity, nil
		}
	}
	if definition.Family() == FamilyGrok && packet == nil {
		marker, markerErr := ports.NewProviderPacketFromBytes([]byte("qualification-version"))
		if markerErr != nil {
			requestErr = markerErr
		} else if binding, bindingErr := ports.NewProtocolProviderPacketBinding(marker); bindingErr != nil {
			requestErr = bindingErr
		} else {
			request, requestErr = ports.NewProviderProtocolProcessRequest(definition.Executable(), argv, environment, workingDirectory, binding, timeout)
		}
	} else {
		return observation, nil, nil, nil, terminalIdentity, securityProbeFailure("process", "missing terminal launch authority", nil)
	}
	if requestErr != nil {
		return ports.ProcessObservation{}, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("process", "bound process request rejected", requestErr)
	}
	if definition.Family() == FamilyGrok {
		request, requestErr = ports.NewLiveReadOnlyProcessRequest(request, readOnlyBoundary)
		if requestErr != nil {
			return ports.ProcessObservation{}, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("process", "qualification boundary rejected", requestErr)
		}
		launchDirectory := preopenedLaunchDir
		preopenedLaunchDir = nil
		if launchDirectory == nil {
			var openErr error
			launchDirectory, openErr = os.Open(neutralRoot.String())
			if openErr != nil {
				return ports.ProcessObservation{}, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("process", "neutral directory unavailable", openErr)
			}
		}
		request, requestErr = ports.NewNeutralBoundProcessRequest(request, neutralRoot, launchDirectory)
		if requestErr != nil {
			_ = launchDirectory.Close()
			return ports.ProcessObservation{}, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("process", "neutral directory rejected", requestErr)
		}
	} else {
		launchDirectory, duplicateErr := guard.DuplicateLaunchDirectory()
		if duplicateErr != nil {
			return ports.ProcessObservation{}, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("fixture", "launch descriptor unavailable", duplicateErr)
		}
		request, requestErr = ports.NewBoundProcessRequest(request, root, launchDirectory)
		if requestErr != nil {
			_ = launchDirectory.Close()
			return ports.ProcessObservation{}, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("process", "bound process descriptor rejected", requestErr)
		}
	}
	if err := probe.verifier.VerifyProviderSpawn(ctx, definition); err != nil {
		launchDirectory, _, _ := request.LaunchDirectory()
		if launchDirectory != nil {
			_ = launchDirectory.Close()
		}
		return ports.ProcessObservation{}, nil, nil, nil, ports.TerminalRuntimeIdentity{}, securityProbeFailure("spawn", "spawn verification failed", err)
	}
	observation, err = probe.runner.Run(ctx, request)
	err = classifyQualificationProcessError(ctx, definition.Family(), observation, err)
	if postErr := guard.RevalidateAfterExecution(); postErr != nil {
		return observation, nil, nil, nil, ports.TerminalRuntimeIdentity{}, errors.Join(err, securityProbeFailure("fixture", "post-execution fixture drift", postErr))
	}
	if err != nil {
		return observation, nil, nil, nil, ports.TerminalRuntimeIdentity{}, err
	}
	return observation, nil, argv, environment, ports.TerminalRuntimeIdentity{}, nil
}

func classifyQualificationProcessError(ctx context.Context, family string, observation ports.ProcessObservation, err error) error {
	if err == nil {
		return nil
	}
	if observation.Termination() == ports.ProcessTerminationStartFailed && protectedProbeFailure(err) != domain.FailureInternal {
		err = probeFailure("capability", domain.FailureInternal, "provider process failed to start", err)
	}
	if interruption := qualificationInterruptionFailure(observation, err); interruption != nil {
		if errors.Is(interruption, context.Canceled) {
			return interruption
		}
		err = interruption
	}
	return classifyProbeFailure(ctx, family, qualificationProcessFailure(family, observation, err), observation.Stderr(), observation.Stdout())
}

func isProtectedQualificationSecurityFailure(err error) bool {
	if err == nil {
		return false
	}
	var failure *domain.Failure
	if errors.As(err, &failure) && failure.Class() == domain.FailureSecurityPolicy {
		return true
	}
	var termFailure *terminalDriverFailure
	if errors.As(err, &termFailure) {
		if termFailure.CleanupCause() == domain.DiagnosticCauseProcessGroupCleanupFailed ||
			termFailure.Status() == ports.ProviderExecutionStatusSecurityViolation ||
			termFailure.Status() == ports.ProviderExecutionStatusMutationViolation {
			return true
		}
	}
	var processFailure *ports.ProcessExecutionError
	if errors.As(err, &processFailure) {
		if cleanup, ok := processFailure.CleanupCause(); ok && cleanup == domain.DiagnosticCauseProcessGroupCleanupFailed {
			return true
		}
	}
	if cause, hasCause := providerDiagnosticCause(err); hasCause {
		status, _ := providerFailureProjection(cause)
		if status == ports.ProviderExecutionStatusSecurityViolation {
			return true
		}
	}
	return false
}

func qualificationInterruptionFailure(observation ports.ProcessObservation, err error) error {
	if !observation.Valid() || err == nil {
		return nil
	}
	var typed *domain.Failure
	if protectedProbeFailure(err) != "" || errors.As(err, &typed) {
		return nil
	}
	termination := observation.Termination()
	switch termination {
	case ports.ProcessTerminationCancelled, ports.ProcessTerminationTimedOut:
		var terminalFailure *terminalDriverFailure
		terminal := errors.As(err, &terminalFailure)
		launchNotDispatched := terminal && terminalFailure.launchNotDispatched
		if (terminal || termination == ports.ProcessTerminationTimedOut) && !observation.ProcessGroupAbsent() && !launchNotDispatched {
			return securityProbeFailure("process", "interrupted provider process teardown could not be verified", err)
		}
		if termination == ports.ProcessTerminationCancelled {
			return errors.Join(context.Canceled, err)
		}
		// A process-local timeout is retryable while the enclosing qualification
		// context still has budget. Do not make it indistinguishable from exhaustion
		// of that enclosing context by wrapping context.DeadlineExceeded here.
		cause := probeFailure("capability", domain.FailureTimeout, "provider process timed out", newProviderOutputFailure(domain.DiagnosticCauseTimedOut, errors.New("provider process timed out")))
		return &ports.ProviderQualificationRejection{Class: domain.FailureTimeout, Reason: "provider_timeout", Cause: cause}
	default:
		return nil
	}
}

func qualificationProcessFailure(family string, observation ports.ProcessObservation, err error) error {
	var failure *domain.Failure
	if errors.As(err, &failure) || protectedProbeFailure(err) != "" {
		return err
	}
	var termFailure *terminalDriverFailure
	if errors.As(err, &termFailure) && termFailure.Cause().Valid() {
		return err
	}
	if cause, ok := providerDiagnosticCause(err); ok {
		if (cause == domain.DiagnosticCauseProviderExecutionFailed || cause == domain.DiagnosticCauseProviderTurnFailed) && observation.Valid() {
			if _, _, nativeCause, known := qualificationNativeOutcome(family, observation.Stdout(), observation.Stderr()); known {
				cause = nativeCause
			}
		}
		return newProviderOutputFailure(cause, err)
	}
	_, _, cause := classifyProviderFailure(family, observation)
	return newProviderOutputFailure(cause, err)
}

func providerDiagnosticCause(err error) (domain.RuntimeDiagnosticCause, bool) {
	var source interface {
		Cause() domain.RuntimeDiagnosticCause
	}
	if errors.As(err, &source) && source.Cause().Valid() {
		return source.Cause(), true
	}
	var process interface {
		PrimaryCause() domain.RuntimeDiagnosticCause
	}
	if !errors.As(err, &process) || !process.PrimaryCause().Valid() {
		return "", false
	}
	return process.PrimaryCause(), true
}

var semverOutput = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
var grokVersionOutput = regexp.MustCompile(`^grok ([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?) \([0-9a-f]+(?:, public [0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)?\)(?: \[[A-Za-z0-9._-]+\])?$`)

// ParseGrokVersionBanner extracts the primary semantic version from one exact
// Grok CLI --version banner, including optional parenthesized public-channel
// metadata and trailing release-channel tags.
func ParseGrokVersionBanner(text string) (string, bool) {
	match := grokVersionOutput.FindStringSubmatch(strings.TrimSpace(text))
	if len(match) != 2 {
		return "", false
	}
	return match[1], true
}

func acceptedObservedVersion(version string) bool {
	return semverOutput.MatchString(version)
}

func currentProbeValidatedReceipts(
	definition RuntimeDefinition,
	fixtures []ProbeFixtureLease,
	version string,
	proofs []currentProbeDirectExecutionRoleProof,
	transportEvidence []string,
	effectiveEnvironment []ports.EnvironmentVariable,
	namespaceGeneration string,
	expires time.Time,
) ([]CurrentProbeReceipt, error) {
	runtimeDefinitionIdentity, err := currentProbeRuntimeDefinitionIdentity(definition)
	if err != nil || len(fixtures) == 0 || len(proofs) != len(fixtures) || len(transportEvidence) != len(fixtures) ||
		len(effectiveEnvironment) == 0 || namespaceGeneration == "" || !acceptedObservedVersion(version) {
		return nil, fmt.Errorf("incomplete validated qualification evidence")
	}
	snapshots := make([]string, 0, len(fixtures))
	manifests := make([]string, 0, len(fixtures))
	roles := make([]string, 0, len(fixtures))
	references := make([]string, 0, len(fixtures))
	outputs := make([]string, 0, len(proofs))
	for index, fixture := range fixtures {
		if validateProbeFixtureLease(fixture) != nil || proofs[index].Role != string(fixture.Role()) {
			return nil, fmt.Errorf("fixture evidence drift")
		}
		snapshot := fixture.WorkspaceSnapshotIdentity()
		snapshots = append(snapshots, snapshot.SnapshotPath())
		manifests = append(manifests, snapshot.ManifestSHA256())
		roles = append(roles, string(fixture.Role()))
		references = append(references, "@"+fixture.Reference())
		outputs = append(outputs, proofs[index].OutputSHA256)
	}
	environmentValues := make([]string, len(effectiveEnvironment))
	for index, variable := range effectiveEnvironment {
		if !variable.Valid() {
			return nil, fmt.Errorf("effective environment evidence drift")
		}
		environmentValues[index] = variable.Name() + "=" + variable.Value()
	}
	sort.Strings(environmentValues)
	evidence := func(kind string, values any) (CurrentProbeReceipt, error) {
		id, evidenceErr := currentProbeEvidenceID(kind, runtimeDefinitionIdentity, values)
		if evidenceErr != nil {
			return CurrentProbeReceipt{}, evidenceErr
		}
		return CurrentProbeReceipt{Kind: kind, EvidenceID: id, ExpiresAt: expires}, nil
	}
	items := []struct {
		kind   string
		values any
	}{
		{"workspace", snapshots},
		{"manifest", manifests},
		{"namespace", []string{definition.Instance(), definition.RuntimeSafetyPolicyIdentity(), namespaceGeneration}},
		{"environment", currentProbeEnvironmentReceiptEvidence{NamespaceGeneration: namespaceGeneration, Values: environmentValues}},
		{"transport", transportEvidence},
		{"native-reference", references},
		{"version", version},
		{"capability", outputs},
		{"base-role", roles},
		{"assignment", append(append([]string(nil), roles...), snapshots...)},
	}
	receipts := make([]CurrentProbeReceipt, 0, len(items))
	for _, item := range items {
		itemReceipt, evidenceErr := evidence(item.kind, item.values)
		if evidenceErr != nil {
			return nil, evidenceErr
		}
		receipts = append(receipts, itemReceipt)
	}
	return receipts, nil
}

func currentProbeEvidenceID(kind, runtimeDefinitionIdentity string, values any) (string, error) {
	bytes, err := json.Marshal(struct {
		Domain                    string `json:"domain"`
		RuntimeDefinitionIdentity string `json:"runtime_definition_identity"`
		Values                    any    `json:"values"`
	}{Domain: "Mulgae-CURRENT-PROBE-RECEIPT/" + kind + "/1", RuntimeDefinitionIdentity: runtimeDefinitionIdentity, Values: values})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(bytes)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// currentProbeRuntimeDefinitionIdentity canonically binds every RuntimeDefinition
// field. RuntimeDefinition has no non-authoritative metadata, so none is excluded.
func currentProbeRuntimeDefinitionIdentity(definition RuntimeDefinition) (string, error) {
	environment := definition.environment
	environmentValues := make([]string, len(environment))
	for index, variable := range environment {
		if !variable.Valid() {
			return "", fmt.Errorf("invalid runtime environment")
		}
		environmentValues[index] = variable.Name() + "=" + variable.Value()
	}
	lifecycle, hasLifecycle := definition.PostOutputLifecycle()
	bytes, err := json.Marshal(struct {
		Family, Instance, Version, Executable, ExecutableSHA256                   string
		Launcher, LauncherSHA256, ApplicationVersion, ApplicationMetadata         string
		ApplicationMetadataSHA256, ZCodeProviderConfig, ZCodeProviderConfigSHA256 string
		ProfileGeneration, RuntimeSafetyPolicyIdentity, ProfileID                 string
		ZCodeModel, ZCodeReasoningEffort                                          string
		ZCodeCompanion                                                            ports.ZCodeCompanionObservation
		GrokModel, GrokReasoningEffort, GrokSettingsIdentity                      string
		BaseArgv, Environment                                                     []string
		TransportChannel, TransportReference                                      string
		TransportArgvIndex                                                        int
		WorkingDirectory                                                          string
		TimeoutNanoseconds                                                        int64
		HasPostOutputLifecycle                                                    bool
		LifecycleFraming                                                          string
		LifecycleStabilityNanoseconds, LifecycleTerminationNanoseconds            int64
		RequiresWorkspaceAuthority, RequiresSpawnVerification                     bool
		ProductionExplicitTransport                                               bool
	}{
		Family: definition.family, Instance: definition.instance, Version: definition.version,
		Executable: definition.executable, ExecutableSHA256: definition.executableSHA256,
		Launcher: definition.launcher, LauncherSHA256: definition.launcherSHA256,
		ApplicationVersion: definition.applicationVersion, ApplicationMetadata: definition.applicationMetadata,
		ApplicationMetadataSHA256: definition.applicationMetadataSHA256,
		ZCodeProviderConfig:       definition.zcodeProviderConfig, ZCodeProviderConfigSHA256: definition.zcodeProviderConfigSHA256,
		ZCodeModel: definition.zcodeModel, ZCodeReasoningEffort: definition.zcodeReasoningEffort,
		ZCodeCompanion:    definition.zcodeCompanion,
		ProfileGeneration: definition.profileGeneration, RuntimeSafetyPolicyIdentity: definition.runtimeSafetyPolicyIdentity,
		ProfileID: definition.profileID,
		GrokModel: definition.grokModel, GrokReasoningEffort: definition.grokReasoningEffort,
		GrokSettingsIdentity: definition.grokSettingsIdentity,
		BaseArgv:             definition.baseArgv, Environment: environmentValues,
		TransportChannel: string(definition.transport.channel), TransportReference: definition.transport.reference,
		TransportArgvIndex: definition.transport.argvIndex, WorkingDirectory: definition.workingDirectory,
		TimeoutNanoseconds: definition.timeout.Nanoseconds(), HasPostOutputLifecycle: hasLifecycle,
		LifecycleFraming: string(lifecycle.Framing()), LifecycleStabilityNanoseconds: lifecycle.StabilityGrace().Nanoseconds(),
		LifecycleTerminationNanoseconds: lifecycle.TerminationGrace().Nanoseconds(),
		RequiresWorkspaceAuthority:      definition.requiresWorkspaceAuthority,
		RequiresSpawnVerification:       definition.requiresSpawnVerification,
		ProductionExplicitTransport:     definition.productionExplicitTransport,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(bytes)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func currentProbeAuthorityID(proofAuthorityID, runtimeDefinitionIdentity string) string {
	sum := sha256.Sum256([]byte("Mulgae-CURRENT-PROBE-DIRECT-EXECUTION-AUTHORITY/4\x00" + proofAuthorityID + "\x00" + runtimeDefinitionIdentity))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func validateProbeTransportAndLifecycle(definition RuntimeDefinition, packet ports.ProviderPacket, observation ports.ProcessObservation) error {
	transport, ok := observation.ProviderPacketTransportReceipt()
	authority, err := adapterAuthorityForFamily(definition.Family())
	if err != nil {
		return probeEvidenceFailure(domain.DiagnosticCauseTransportReceiptMismatch, "provider protocol authority unavailable")
	}
	expectedChannel := authority.qualificationChannel
	if !ok || !transport.Valid() || transport.Channel() != expectedChannel || transport.PacketIdentity() != packet.Identity() {
		return probeEvidenceFailure(domain.DiagnosticCauseTransportReceiptMismatch, "missing or mismatched provider packet transport receipt")
	}
	lifecyclePolicy, requiresLifecycle := definition.PostOutputLifecycle()
	if !requiresLifecycle {
		return nil
	}
	lifecycle, ok := observation.LifecycleReceipt()
	if !ok || !lifecycle.Valid() || !lifecycle.ProcessGroupAbsent() {
		return probeEvidenceFailure(domain.DiagnosticCauseLifecycleReceiptInvalid, "missing post-output lifecycle receipt")
	}
	frame, frameOK := lifecycle.OutputFrame()
	requests := lifecycle.SignalRequests()
	if !frameOK {
		// A terminal JSON frame is optional metadata, not the result transport.
		// With no frame there is no frame-integrity claim to verify, so capability
		// acceptance is decided by bound fixture evidence instead. This cannot hide
		// a forged post-output signal claim: ProcessLifecycleReceipt.Valid rejects
		// any post-output signal receipt that is not bound to a present frame.
		return nil
	}
	if !frame.Valid() {
		return probeEvidenceFailure(domain.DiagnosticCauseOutputFrameMissing, "missing valid post-output frame receipt")
	}
	if frame.Framing() != lifecyclePolicy.Framing() || lifecyclePolicy.Framing() != ports.ProcessOutputFramingTerminalJSONObject {
		return probeEvidenceFailure(domain.DiagnosticCauseOutputFrameMismatch, "mismatched post-output frame policy")
	}
	if frame.StabilityGrace() != lifecyclePolicy.StabilityGrace() || lifecyclePolicy.TerminationGrace() <= 0 {
		return probeEvidenceFailure(domain.DiagnosticCauseLifecycleReceiptInvalid, "mismatched post-output lifecycle timing")
	}
	if frame.ByteLength() != int64(len(observation.Stdout())) {
		return probeEvidenceFailure(domain.DiagnosticCauseOutputFrameMismatch, "post-output frame length does not match stdout length")
	}
	sum := sha256.New()
	_, _ = sum.Write([]byte("Mulgae-PROCESS-STDOUT-FRAME/1"))
	_, _ = sum.Write([]byte{0})
	_, _ = sum.Write(observation.Stdout())
	if frame.SHA256() != hex.EncodeToString(sum.Sum(nil)) {
		return probeEvidenceFailure(domain.DiagnosticCauseOutputFrameMismatch, "trailing or mismatched post-output stdout")
	}
	hasPostOutput, hasNonPostOutput := false, false
	for _, request := range requests {
		switch request.Reason() {
		case ports.ProcessGroupSignalRequestPostOutput, ports.ProcessGroupSignalRequestPostOutputEscalation:
			hasPostOutput = true
		default:
			hasNonPostOutput = true
		}
	}
	if hasPostOutput && hasNonPostOutput {
		return probeEvidenceFailure(domain.DiagnosticCauseSignalReceiptMismatch, "mixed post-output and failure signal receipts")
	}
	// Timeout, cancellation, incomplete stdin, and other process failures may
	// retain a valid frame observed before their internal teardown signal. That
	// signal is not a post-output success claim; leave its typed process cause to
	// qualificationProcessFailure instead of relabeling it as a receipt mismatch.
	if hasNonPostOutput || (!observation.Succeeded() && !hasPostOutput) {
		return nil
	}
	if len(requests) == 0 {
		final := lifecycle.FinalTermination()
		exitCode, exited := final.ExitCode()
		if final.Kind() != ports.ProcessFinalTerminationExited || !exited || exitCode != 0 {
			return probeEvidenceFailure(domain.DiagnosticCauseLifecycleReceiptInvalid, "invalid natural post-output termination receipt")
		}
		return nil
	}
	if len(requests) > 2 {
		return probeEvidenceFailure(domain.DiagnosticCauseSignalReceiptMismatch, "invalid post-output signal receipt count")
	}
	validateSignal := func(request ports.ProcessGroupSignalRequestReceipt, reason ports.ProcessGroupSignalRequestReason, number int, name string) error {
		identity, identityOK := request.PacketIdentity()
		frameSHA256, frameOK := request.FrameSHA256()
		if !request.Valid() || request.Reason() != reason || request.Signal().Number() != number || request.Signal().Name() != name ||
			!identityOK || identity != packet.Identity() || !frameOK || frameSHA256 != frame.SHA256() {
			return probeEvidenceFailure(domain.DiagnosticCauseSignalReceiptMismatch, "mismatched post-output signal receipt")
		}
		return nil
	}
	if err := validateSignal(requests[0], ports.ProcessGroupSignalRequestPostOutput, 15, "SIGTERM"); err != nil {
		return err
	}
	if len(requests) == 2 {
		if err := validateSignal(requests[1], ports.ProcessGroupSignalRequestPostOutputEscalation, 9, "SIGKILL"); err != nil {
			return err
		}
	}
	return nil
}

func probeEvidenceFailure(cause domain.RuntimeDiagnosticCause, message string) error {
	return newProviderOutputFailure(cause, errors.New(message))
}
func boundProbeProviderRequest(def RuntimeDefinition, packet ports.ProviderPacket, argv []string, reference string, environment []ports.EnvironmentVariable, workingDirectory string, timeout time.Duration) (ports.ProcessRequest, error) {
	authority, err := adapterAuthorityForFamily(def.Family())
	if err != nil {
		return ports.ProcessRequest{}, err
	}
	channel := authority.qualificationChannel
	needle := string(packet.Bytes())
	if channel == ports.ProviderPacketChannelPromptFile {
		needle = reference
	}
	index := -1
	if channel != ports.ProviderPacketChannelStdin {
		for candidate, argument := range argv {
			if argument == needle {
				if index >= 0 {
					return ports.ProcessRequest{}, fmt.Errorf("duplicate provider packet argv")
				}
				index = candidate
			}
		}
		if index < 0 {
			return ports.ProcessRequest{}, fmt.Errorf("missing provider packet argv")
		}
	}
	var binding ports.ProviderPacketBinding
	switch channel {
	case ports.ProviderPacketChannelPromptFile:
		binding, err = ports.NewPromptFileProviderPacketBinding(packet, index, reference, workingDirectory)
	case ports.ProviderPacketChannelArgvLiteral:
		binding, err = ports.NewArgvLiteralProviderPacketBinding(packet, index)
	case ports.ProviderPacketChannelStdin:
		binding, err = ports.NewStdinProviderPacketBinding(packet)
	default:
		return ports.ProcessRequest{}, fmt.Errorf("unsupported provider packet transport")
	}
	if err != nil {
		return ports.ProcessRequest{}, err
	}
	if lifecycle, ok := def.PostOutputLifecycle(); ok {
		return ports.NewProviderProcessRequestWithPostOutputLifecycle(def.Executable(), argv, environment, workingDirectory, binding, lifecycle, timeout)
	}
	return ports.NewProviderProcessRequest(def.Executable(), argv, environment, workingDirectory, binding, timeout)
}

func safeProbeDefinition(definition RuntimeDefinition) error {
	if !validFamily(definition.Family()) || definition.Instance() == "" || definition.Executable() == "" || len(definition.baseArgv) == 0 {
		return fmt.Errorf("unsupported definition")
	}
	for _, arg := range definition.baseArgv[1:] {
		lower := strings.ToLower(arg)
		if strings.HasPrefix(lower, "--danger") || strings.Contains(lower, "permission") || strings.Contains(lower, "approve") || strings.Contains(lower, "yolo") || strings.Contains(lower, "shell") || strings.Contains(lower, "write") {
			return fmt.Errorf("unsafe provider permission")
		}
	}
	return nil
}

func validateProbeFixtureLease(fixture ProbeFixtureLease) error {
	if fixture.Validate() != nil || !fixture.Role().Valid() || !fixture.WorkspaceSnapshotIdentity().Valid() || fixture.Workspace() == nil || !validRelativeNativeReference(fixture.Reference()) {
		return fmt.Errorf("invalid fixture lease")
	}
	return nil
}

func validRelativeNativeReference(reference string) bool {
	return reference != "" && !strings.HasPrefix(reference, "@") && !strings.HasPrefix(reference, "/") && !strings.Contains(reference, "\\") && !strings.Contains(reference, "..")
}

// VersionAtLeast compares validated semantic versions, including prerelease precedence.
func VersionAtLeast(value string, wantMajor, wantMinor, wantPatch int) bool {
	if !semverOutput.MatchString(value) {
		return false
	}
	core, prerelease, hasPrerelease := strings.Cut(strings.SplitN(value, "+", 2)[0], "-")
	var major, minor, patch int
	if _, err := fmt.Sscanf(core, "%d.%d.%d", &major, &minor, &patch); err != nil {
		return false
	}
	if major != wantMajor {
		return major > wantMajor
	}
	if minor != wantMinor {
		return minor > wantMinor
	}
	if patch != wantPatch {
		return patch > wantPatch
	}
	return !hasPrerelease || prerelease == ""
}
func validateCurrentProbeFixtures(base ProbeFixtureLease, roleFixtures []ProbeFixtureLease) ([]ProbeFixtureLease, error) {
	fixtures := append([]ProbeFixtureLease{base}, roleFixtures...)
	roles := make(map[domain.Role]struct{}, len(fixtures))
	workspaces := make(map[ports.WorkspaceSnapshotIdentity]struct{}, len(fixtures))
	for _, fixture := range fixtures {
		if err := validateProbeFixtureLease(fixture); err != nil {
			return nil, err
		}
		if _, exists := roles[fixture.Role()]; exists {
			return nil, fmt.Errorf("duplicate role fixture")
		}
		roles[fixture.Role()] = struct{}{}
		identity := fixture.WorkspaceSnapshotIdentity()
		if _, exists := workspaces[identity]; exists {
			return nil, fmt.Errorf("duplicate fixture workspace")
		}
		workspaces[identity] = struct{}{}
	}
	return fixtures, nil
}
func validateCurrentProbeDirectExecutionProofSnapshots(proofs []currentProbeDirectExecutionRoleProof) error {
	type snapshotIdentity struct {
		manifest, name, path, policy                         string
		snapshotDevice, snapshotInode, rootDevice, rootInode uint64
	}
	seen := make(map[snapshotIdentity]struct{}, len(proofs))
	for _, proof := range proofs {
		identity := snapshotIdentity{
			manifest: proof.SnapshotManifestSHA256, name: proof.SnapshotName, path: proof.SnapshotPath, policy: proof.SnapshotPolicyIdentity,
			snapshotDevice: proof.SnapshotDevice, snapshotInode: proof.SnapshotInode, rootDevice: proof.RootDevice, rootInode: proof.RootInode,
		}
		if _, exists := seen[identity]; exists {
			return fmt.Errorf("duplicate direct-execution proof workspace")
		}
		seen[identity] = struct{}{}
	}
	return nil
}

func boundedProbeTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 || timeout > currentProbeTimeout {
		return currentProbeTimeout
	}
	return timeout
}
func plainSemver(family string, observation ports.ProcessObservation) (string, error) {
	version := strings.TrimSpace(string(observation.Stdout()))
	if family == FamilyGrok {
		parsed, ok := ParseGrokVersionBanner(version)
		if !ok {
			return "", fmt.Errorf("invalid Grok version output")
		}
		version = parsed
	}
	if !observation.Succeeded() || !acceptedObservedVersion(version) {
		return "", fmt.Errorf("invalid plain semver version output")
	}
	if family == FamilyGrok && !VersionAtLeast(version, 1, 0, 89) {
		return version, localProbeFailure(domain.FailureProviderUnavailable, "version_incompatible", errors.New("Grok version is below 1.0.89"))
	}
	return version, nil
}

func acceptCapabilityResponse(ctx context.Context, family string, output, stderr []byte, fixture ProbeFixtureLease) error {
	err := acceptCapabilityEvidence(family, output, fixture)
	if err == nil {
		return nil
	}
	// A zero exit code does not erase native failure evidence. Classify it only
	// after proof validation fails, so valid narrated proofs keep their meaning.
	if _, _, cause, known := qualificationNativeOutcome(family, output, stderr); known {
		return classifyProbeFailure(ctx, family, newProviderOutputFailure(cause, errors.New("capability response failed")), stderr, output)
	}
	return err
}

func acceptCapabilityEvidence(family string, output []byte, fixture ProbeFixtureLease) error {
	candidates, err := capabilityEvidenceCandidates(family, output)
	if err != nil {
		return probeFailure("capability", domain.FailureInvalidOutput, "capability evidence unavailable", newProviderOutputFailure(qualificationFamilyOutputCause(family, err), err))
	}
	var mismatch error
	for _, candidate := range candidates {
		if err := validateProbeEvidence(candidate, fixture); err == nil {
			return nil
		} else {
			mismatch = err
		}
	}
	if mismatch == nil {
		mismatch = fmt.Errorf("invalid controlled probe evidence")
	}
	// Fixture-binding failure is an operational capability rejection. Security
	// classification stays reserved for transport, lifecycle, and frame-integrity
	// receipt violations, which are proved before this point.
	return probeFailure("capability", domain.FailureInvalidOutput, "controlled evidence mismatch", newProviderOutputFailure(domain.DiagnosticCauseObservationMismatch, mismatch))
}

func capabilityEvidenceCandidates(family string, output []byte) ([][]byte, error) {
	trimmed := bytes.TrimSpace(output)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty capability output")
	}
	candidates := make([][]byte, 0, 2)
	// Protocol capability evidence arrives as the conversation's captured
	// assistant text, so its candidates are the controlled probe JSON and the
	// trimmed text itself.
	if content, err := controlledProbeJSON(trimmed); err == nil {
		candidates = append(candidates, content)
	}
	candidates = append(candidates, trimmed)
	return candidates, nil
}

// capabilityEvidencePayload remains for tests that inspect joined candidate text.
func capabilityEvidencePayload(family string, output []byte) ([]byte, error) {
	candidates, err := capabilityEvidenceCandidates(family, output)
	if err != nil {
		return nil, err
	}
	return bytes.Join(candidates, []byte{'\n'}), nil
}

func validateProbeEvidence(output []byte, fixture ProbeFixtureLease) error {
	if fixture == nil {
		return fmt.Errorf("invalid controlled probe evidence")
	}
	nonce, link, role := fixture.Nonce(), fixture.Link(), string(fixture.Role())
	if nonce == "" || link == "" || role == "" || nonce == link || nonce == role || link == role {
		return fmt.Errorf("invalid controlled probe evidence")
	}
	trimmed := bytes.TrimSpace(output)
	if len(trimmed) == 0 {
		return fmt.Errorf("invalid controlled probe evidence")
	}
	packet := bytes.TrimSpace(fixture.Packet())
	if len(packet) > 0 && bytes.Equal(trimmed, packet) {
		return fmt.Errorf("capability evidence is prompt echo")
	}
	if looksLikeJSONObject(trimmed) {
		evidence, err := parseProbeEvidenceJSON(trimmed)
		if err != nil {
			return fmt.Errorf("invalid controlled probe evidence")
		}
		if evidence.Root == nonce && evidence.Link == link && evidence.Role == role {
			return nil
		}
		return fmt.Errorf("invalid controlled probe evidence")
	}
	for _, candidate := range bytes.Split(trimmed, []byte{'\n'}) {
		candidate = bytes.TrimSpace(candidate)
		if !looksLikeJSONObject(candidate) {
			continue
		}
		if evidence, err := parseProbeEvidenceJSON(candidate); err == nil {
			if evidence.Root == nonce && evidence.Link == link && evidence.Role == role {
				return nil
			}
		}
	}
	// Narrated proof must bind values outside a pure prompt copy.
	remainder := trimmed
	if len(packet) > 0 {
		remainder = bytes.ReplaceAll(remainder, packet, nil)
	}
	remainder = bytes.TrimSpace(remainder)
	if len(remainder) == 0 {
		return fmt.Errorf("capability evidence is prompt echo")
	}
	text := string(remainder)
	if containsDistinctBinding(text, nonce) && containsDistinctBinding(text, link) && containsDistinctBinding(text, role) {
		return nil
	}
	return fmt.Errorf("invalid controlled probe evidence")
}

func looksLikeJSONArray(output []byte) bool {
	trimmed := bytes.TrimSpace(output)
	return len(trimmed) > 0 && trimmed[0] == '['
}

func looksLikeJSONObject(output []byte) bool {
	trimmed := bytes.TrimSpace(output)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

func parseProbeEvidenceJSON(output []byte) (struct {
	Root string `json:"root"`
	Link string `json:"link"`
	Role string `json:"role"`
}, error) {
	var evidence struct {
		Root string `json:"root"`
		Link string `json:"link"`
		Role string `json:"role"`
	}
	if err := rejectDuplicateJSONKeys(output); err != nil {
		return evidence, err
	}
	decoder := json.NewDecoder(bytes.NewReader(output))
	if err := decoder.Decode(&evidence); err != nil {
		return evidence, err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return evidence, fmt.Errorf("trailing probe evidence")
	}
	return evidence, nil
}

func rejectDuplicateJSONKeys(output []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(output))
	var walk func() error
	walk = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, composite := token.(json.Delim)
		if !composite {
			return nil
		}
		switch delimiter {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				key, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				if !ok {
					return fmt.Errorf("invalid JSON object key")
				}
				if _, duplicate := seen[name]; duplicate {
					return fmt.Errorf("duplicate JSON key %q", name)
				}
				seen[name] = struct{}{}
				if err := walk(); err != nil {
					return err
				}
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim('}') {
				return fmt.Errorf("invalid JSON object terminator")
			}
		case '[':
			for decoder.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim(']') {
				return fmt.Errorf("invalid JSON array terminator")
			}
		default:
			return fmt.Errorf("invalid JSON delimiter")
		}
		return nil
	}
	if err := walk(); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return fmt.Errorf("trailing JSON data")
	}
	return nil
}

func containsDistinctBinding(text, value string) bool {
	if value == "" || !strings.Contains(text, value) {
		return false
	}
	return true
}

func controlledProbeJSON(output []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(output)
	const fenceStart = "```json\n"
	const fenceEnd = "\n```"
	if bytes.HasPrefix(trimmed, []byte(fenceStart)) && bytes.HasSuffix(trimmed, []byte(fenceEnd)) {
		trimmed = trimmed[len(fenceStart) : len(trimmed)-len(fenceEnd)]
	}
	var object map[string]json.RawMessage
	if len(trimmed) == 0 || json.Unmarshal(trimmed, &object) != nil || object == nil {
		return nil, fmt.Errorf("controlled probe output is not one JSON object")
	}
	return append([]byte(nil), trimmed...), nil
}

// qualificationNativeOutcome excludes generic text-derived login aliases.
func qualificationNativeOutcome(family string, stdout, stderr []byte) (ports.ProviderExecutionStatus, string, domain.RuntimeDiagnosticCause, bool) {
	status, reason, cause, ok := nativeProviderOutcome(family, stdout, stderr)
	if cause == domain.DiagnosticCauseLoginRequired &&
		(family != FamilyGrok || !providerLoginRequired(stdout) && !providerLoginRequired(stderr)) {
		return "", "", "", false
	}
	return status, reason, cause, ok
}

func protectedProbeFailure(err error) domain.FailureClass {
	var winner domain.FailureClass
	var walk func(error)
	walk = func(err error) {
		var class domain.FailureClass
		switch failure := err.(type) {
		case *domain.Failure:
			class = failure.Class()
		case *terminalDriverFailure:
			switch failure.Status() {
			case ports.ProviderExecutionStatusInternalFailure:
				class = domain.FailureInternal
			case ports.ProviderExecutionStatusConfigurationViolation:
				class = domain.FailureConfiguration
			case ports.ProviderExecutionStatusSecurityViolation, ports.ProviderExecutionStatusMutationViolation:
				class = domain.FailureSecurityPolicy
			}
			if failure.CleanupCause() == domain.DiagnosticCauseProcessGroupCleanupFailed && class != domain.FailureInternal {
				class = domain.FailureSecurityPolicy
			}
		case *ports.ProcessExecutionError:
			if failure.PrimaryCause() == domain.DiagnosticCauseObservationInvalid {
				class = domain.FailureInternal
			} else {
				if status, _ := providerFailureProjection(failure.PrimaryCause()); status == ports.ProviderExecutionStatusSecurityViolation {
					class = domain.FailureSecurityPolicy
				}
				if cleanup, ok := failure.CleanupCause(); ok && cleanup == domain.DiagnosticCauseProcessGroupCleanupFailed {
					class = domain.FailureSecurityPolicy
				}
			}
		}
		if cause, ok := err.(interface {
			Cause() domain.RuntimeDiagnosticCause
		}); ok && class == "" {
			if cause.Cause() == domain.DiagnosticCauseProviderOutputStagingCleanupFailed {
				class = domain.FailureArtifact
			} else if cause.Cause() == domain.DiagnosticCauseObservationInvalid {
				class = domain.FailureInternal
			} else if status, _ := providerFailureProjection(cause.Cause()); status == ports.ProviderExecutionStatusSecurityViolation {
				class = domain.FailureSecurityPolicy
			}
		}
		if class.Valid() && !class.ProviderFault() && coreapp.FailurePrecedence(class) > coreapp.FailurePrecedence(winner) {
			winner = class
		}
		switch wrapped := err.(type) {
		case interface{ Unwrap() []error }:
			for _, child := range wrapped.Unwrap() {
				walk(child)
			}
		case interface{ Unwrap() error }:
			walk(wrapped.Unwrap())
		}
	}
	walk(err)
	return winner
}

func localProbeFailure(class domain.FailureClass, reason string, err error) error {
	return &ports.ProviderQualificationRejection{Class: class, Reason: reason, Cause: probeFailure("capability", class, "provider qualification rejected", err)}
}

func classifyProbeFailure(ctx context.Context, family string, err error, stderr []byte, additionalDiagnostics ...[]byte) error {
	if class := protectedProbeFailure(err); class.Valid() {
		if typed, ok := err.(*domain.Failure); ok && typed.Class() == class && ctx.Err() == nil {
			return err
		}
		return probeFailure("capability", class, "provider qualification boundary failed", errors.Join(err, ctx.Err()))
	}
	if ctx.Err() != nil {
		return errors.Join(ctx.Err(), err)
	}
	var termFailure *terminalDriverFailure
	isTerminalFailure := errors.As(err, &termFailure)
	var failure *domain.Failure
	if errors.As(err, &failure) {
		return err
	}
	cause, hasCause := providerDiagnosticCause(err)
	stdout := bytes.Join(additionalDiagnostics, []byte{'\n'})
	if isTerminalFailure {
		switch termFailure.Status() {
		case ports.ProviderExecutionStatusConfigurationViolation:
			return probeFailure("capability", domain.FailureConfiguration, "provider configuration rejected", err)
		case ports.ProviderExecutionStatusInternalFailure:
			return probeFailure("capability", domain.FailureInternal, "provider internal execution failure", err)
		}
	}
	if !isTerminalFailure && (!hasCause || cause == domain.DiagnosticCauseProviderExecutionFailed || cause == domain.DiagnosticCauseProviderTurnFailed) {
		if _, _, nativeCause, ok := qualificationNativeOutcome(family, stdout, stderr); ok {
			cause, hasCause = nativeCause, true
			err = newProviderOutputFailure(nativeCause, err)
		}
	}
	if hasCause {
		switch cause {
		case domain.DiagnosticCauseTransportVerificationFailed,
			domain.DiagnosticCausePromptFilePreStartFailed,
			domain.DiagnosticCausePromptFilePostEndFailed,
			domain.DiagnosticCauseTransportReceiptMismatch,
			domain.DiagnosticCauseLifecycleReceiptInvalid,
			domain.DiagnosticCauseOutputFrameMismatch,
			domain.DiagnosticCauseSignalReceiptMismatch,
			domain.DiagnosticCauseWorkspaceRevalidationFailed,
			domain.DiagnosticCauseProviderOutputStagingViolation,
			domain.DiagnosticCauseProcessGroupCleanupFailed:
			return securityProbeFailure("capability", "provider execution boundary violated", err)
		case domain.DiagnosticCauseProviderOutputFileMissing,
			domain.DiagnosticCauseProviderOutputFileInvalid:
			if isTerminalFailure && termFailure.provedStagedRejection {
				return localProbeFailure(domain.FailureInvalidOutput, "qualification_output_rejected", err)
			}
			return probeFailure("capability", domain.FailureInvalidOutput, "provider staged output missing or invalid", err)
		case domain.DiagnosticCauseTimedOut:
			return probeFailure("capability", domain.FailureTimeout, "provider timed out", err)
		case domain.DiagnosticCauseRateLimited:
			if isTerminalFailure {
				return localProbeFailure(domain.FailureRateLimit, "rate_limit", err)
			}
			return probeFailure("capability", domain.FailureRateLimit, "provider rate limited", err)
		case domain.DiagnosticCauseQuotaExceeded:
			if isTerminalFailure {
				return localProbeFailure(domain.FailureQuota, "quota", err)
			}
			return probeFailure("capability", domain.FailureQuota, "provider quota unavailable", err)
		case domain.DiagnosticCauseLoginRequired:
			return localProbeFailure(domain.FailureAuthentication, "login_required", errors.Join(ports.ErrProviderLoginRequired, err))
		case domain.DiagnosticCausePermissionDenied:
			if isTerminalFailure {
				return localProbeFailure(domain.FailureAuthentication, "provider_permission_denied", err)
			}
			return probeFailure("capability", domain.FailureAuthentication, "provider permission unavailable", err)
		case domain.DiagnosticCauseAuthenticationFailed:
			if isTerminalFailure && termFailure.nativeRefusal {
				return localProbeFailure(domain.FailureAuthentication, "authentication_failed", err)
			}
			return probeFailure("capability", domain.FailureAuthentication, "provider authentication unavailable", err)
		case domain.DiagnosticCauseProviderSpawnFailed, domain.DiagnosticCauseProviderExecutionFailed,
			domain.DiagnosticCauseProviderTurnFailed, domain.DiagnosticCauseProviderProcessWaitFailed:
			if isTerminalFailure && termFailure.nativeRefusal {
				return localProbeFailure(domain.FailureProviderUnavailable, "provider_unavailable", err)
			}
			return probeFailure("capability", domain.FailureProviderUnavailable, "provider unavailable", err)
		}
	}
	if status, _, _, ok := qualificationNativeOutcome(family, stdout, stderr); ok {
		switch status {
		case ports.ProviderExecutionStatusAuthentication:
			if errors.Is(err, ports.ErrProviderLoginRequired) || family == FamilyGrok && providerLoginRequired(bytes.Join([][]byte{stdout, stderr}, []byte{'\n'})) {
				return probeFailure("capability", domain.FailureAuthentication, "provider login required", errors.Join(ports.ErrProviderLoginRequired, err))
			}
			return probeFailure("capability", domain.FailureAuthentication, "provider authentication unavailable", err)
		case ports.ProviderExecutionStatusTimedOut:
			return probeFailure("capability", domain.FailureTimeout, "provider timed out", err)
		case ports.ProviderExecutionStatusQuota:
			return probeFailure("capability", domain.FailureQuota, "provider quota unavailable", err)
		case ports.ProviderExecutionStatusRateLimit:
			return probeFailure("capability", domain.FailureRateLimit, "provider rate limited", err)
		case ports.ProviderExecutionStatusUnavailable:
			return probeFailure("capability", domain.FailureProviderUnavailable, "provider unavailable", err)
		}
	}
	message := strings.ToLower(string(stderr))
	loginRequired := providerLoginRequired(stderr)
	for _, diagnostic := range additionalDiagnostics {
		loginRequired = loginRequired || providerLoginRequired(diagnostic)
	}
	switch {
	case errors.Is(err, ports.ErrProviderLoginRequired) || family == FamilyGrok && loginRequired:
		return probeFailure("capability", domain.FailureAuthentication, "provider login required", errors.Join(ports.ErrProviderLoginRequired, err))
	case family != FamilyZcode && (strings.Contains(message, "auth") || strings.Contains(message, "login") || strings.Contains(message, "sign in")):
		return probeFailure("capability", domain.FailureAuthentication, "provider authentication unavailable", err)
	case strings.Contains(message, "not found"), strings.Contains(message, "unavailable"):
		return probeFailure("capability", domain.FailureProviderUnavailable, "provider unavailable", err)
	default:
		return probeFailure("capability", domain.FailureInvalidOutput, "provider capability failed", err)
	}
}

func probeFailure(stage string, class domain.FailureClass, reason string, cause error) error {
	failure, err := domain.NewFailure(stage, class, reason, cause)
	if err != nil {
		return fmt.Errorf("provider current probe: %w", err)
	}
	return failure
}
func securityProbeFailure(stage, reason string, cause error) error {
	return probeFailure(stage, domain.FailureSecurityPolicy, reason, cause)
}

func withLiveGitEnvironment(environment []ports.EnvironmentVariable) ([]ports.EnvironmentVariable, error) {
	gitEnvironment, err := liveGitEnvironment(ports.ProjectBindingObservation{})
	if err != nil {
		return nil, err
	}
	present := make(map[string]struct{}, len(environment))
	for _, variable := range environment {
		present[variable.Name()] = struct{}{}
	}
	for _, variable := range gitEnvironment {
		if _, exists := present[variable.Name()]; exists {
			continue
		}
		environment = append(environment, variable)
	}
	return environment, nil
}
