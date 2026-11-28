// Package providercli implements opt-in direct CLI review providers.
package providercli

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const (
	FamilyZcode = "zcode"
	FamilyGrok  = "grok"
)

var errProviderOutputFrameMissing = errors.New("provider output frame missing")

type providerOutputFailure struct {
	cause           domain.RuntimeDiagnosticCause
	stagedRejection ports.StagedOutputRejection
	err             error
}

func (failure *providerOutputFailure) Error() string {
	return "provider output failed: " + string(failure.cause)
}
func (failure *providerOutputFailure) Unwrap() error { return failure.err }
func (failure *providerOutputFailure) Cause() domain.RuntimeDiagnosticCause {
	return failure.cause
}

func newProviderOutputFailure(cause domain.RuntimeDiagnosticCause, err error) error {
	return &providerOutputFailure{cause: cause, err: err}
}

// RuntimeTransport is an immutable provider packet transport profile.
type RuntimeTransport struct {
	channel   ports.ProviderPacketChannel
	argvIndex int
	reference string
}

// NewRuntimeTransport constructs one explicit packet transport profile.
func NewRuntimeTransport(channel ports.ProviderPacketChannel, argvIndex int, reference string) (RuntimeTransport, error) {
	transport := RuntimeTransport{channel: channel, argvIndex: argvIndex, reference: reference}
	if err := transport.validate(); err != nil {
		return RuntimeTransport{}, fmt.Errorf("provider runtime transport: %w", err)
	}
	return transport, nil
}

func (t RuntimeTransport) Channel() ports.ProviderPacketChannel { return t.channel }
func (t RuntimeTransport) ArgvIndex() int                       { return t.argvIndex }
func (t RuntimeTransport) Reference() string                    { return t.reference }

func (t RuntimeTransport) validate() error {
	switch t.channel {
	case ports.ProviderPacketChannelArgvLiteral:
		if t.argvIndex < 0 || t.reference != "" {
			return fmt.Errorf("argv-literal transport requires an argv index and no reference")
		}
	case ports.ProviderPacketChannelStdin:
		if t.argvIndex != -1 || t.reference != "" {
			return fmt.Errorf("stdin transport must not have an argv index or reference")
		}
	case ports.ProviderPacketChannelPromptFile:
		if t.argvIndex < 0 || !validPromptFileReference(t.reference) {
			return fmt.Errorf("prompt-file transport requires an argv index and valid reference")
		}
	case ports.ProviderPacketChannelProtocol:
		if t.argvIndex != -1 || t.reference != "" {
			return fmt.Errorf("protocol transport must not have an argv index or reference")
		}
	case ports.ProviderPacketChannelTerminal:
		if t.argvIndex != -1 || t.reference != "" {
			return fmt.Errorf("terminal transport must not have an argv index or reference")
		}
	default:
		return fmt.Errorf("unsupported packet channel")
	}
	return nil
}

// RuntimeDefinition is an immutable provider process profile.
type RuntimeDefinition struct {
	family, instance, version, executable, executableSHA256 string
	launcher, launcherSHA256, profileGeneration             string
	zcodeProviderConfig, zcodeProviderConfigSHA256          string
	applicationVersion, applicationMetadata                 string
	applicationMetadataSHA256                               string
	runtimeSafetyPolicyIdentity                             string
	zcodeCompanion                                          ports.ZCodeCompanionObservation
	zcodeModel                                              string
	zcodeReasoningEffort                                    string
	grokModel                                               string
	grokReasoningEffort                                     string
	grokSettingsIdentity                                    string
	profileID                                               string
	baseArgv                                                []string
	transport                                               RuntimeTransport
	environment                                             []ports.EnvironmentVariable
	workingDirectory                                        string
	timeout                                                 time.Duration
	postOutputLifecycle                                     ports.BoundedPostOutputLifecycle
	hasPostOutputLifecycle                                  bool
	requiresWorkspaceAuthority                              bool
	requiresSpawnVerification                               bool
	productionExplicitTransport                             bool
}

// NewRuntimeDefinition constructs a supported family runtime profile using the
// default transport of the current provider family.
func NewRuntimeDefinition(
	family, instance, version, executable, executableSHA256 string,
	profileID string,
	baseArgv []string,
	environment []ports.EnvironmentVariable,
	workingDirectory string,
	timeout time.Duration,
) (RuntimeDefinition, error) {
	transport, err := defaultRuntimeTransport(family)
	if err != nil {
		return RuntimeDefinition{}, err
	}
	return NewRuntimeDefinitionWithTransport(
		family, instance, version, executable, executableSHA256, profileID,
		baseArgv, transport, environment, workingDirectory, timeout,
	)
}

// NewRuntimeDefinitionWithTransport constructs a supported family runtime
// profile with one explicit, immutable provider packet transport.
func NewRuntimeDefinitionWithTransport(
	family, instance, version, executable, executableSHA256 string,
	profileID string,
	baseArgv []string,
	transport RuntimeTransport,
	environment []ports.EnvironmentVariable,
	workingDirectory string,
	timeout time.Duration,
) (RuntimeDefinition, error) {
	if _, err := adapterAuthorityForFamily(family); err != nil {
		return RuntimeDefinition{}, fmt.Errorf("provider runtime definition: %w", err)
	}
	definition := RuntimeDefinition{
		family: family, instance: instance, version: version, executable: executable,
		executableSHA256: executableSHA256, profileID: profileID,
		baseArgv:         append([]string(nil), baseArgv...),
		transport:        transport,
		environment:      append([]ports.EnvironmentVariable(nil), environment...),
		workingDirectory: workingDirectory, timeout: timeout,
	}
	if family == FamilyGrok {
		definition.grokSettingsIdentity = grokSettingsIdentity("", "")
	}
	if err := definition.validate(); err != nil {
		return RuntimeDefinition{}, fmt.Errorf("provider runtime definition: %w", err)
	}
	return definition, nil
}

// NewProductionRuntimeDefinition constructs a profile that requires an
// invocation-bound workspace authority at execution time.
func NewProductionRuntimeDefinition(
	family, instance, version, executable, executableSHA256 string,
	profileID string,
	baseArgv []string,
	environment []ports.EnvironmentVariable,
	workingDirectory string,
	timeout time.Duration,
) (RuntimeDefinition, error) {
	definition, err := NewRuntimeDefinition(
		family, instance, version, executable, executableSHA256, profileID,
		baseArgv, environment, workingDirectory, timeout,
	)
	if err != nil {
		return RuntimeDefinition{}, err
	}
	definition.requiresWorkspaceAuthority = true
	return definition, nil
}

// NewProductionRuntimeDefinitionWithTransport constructs a production-only
// profile. It requires explicit packet transport, descriptor identities for both
// executable and launcher, and a profile generation.
func NewProductionRuntimeDefinitionWithTransport(
	family, instance, version, executable, executableSHA256, launcher, launcherSHA256 string,
	zcodeProviderConfig, zcodeProviderConfigSHA256 string,
	profileID, profileGeneration string, baseArgv []string,
	transport RuntimeTransport, environment []ports.EnvironmentVariable, workingDirectory string,
	timeout time.Duration,
) (RuntimeDefinition, error) {
	definition, err := NewRuntimeDefinitionWithTransport(
		family, instance, version, executable, executableSHA256, profileID,
		baseArgv, transport, environment, workingDirectory, timeout,
	)
	if err != nil {
		return RuntimeDefinition{}, err
	}
	definition.launcher = launcher
	definition.launcherSHA256 = launcherSHA256
	definition.zcodeProviderConfig = zcodeProviderConfig
	definition.zcodeProviderConfigSHA256 = zcodeProviderConfigSHA256
	definition.profileGeneration = profileGeneration
	definition.requiresWorkspaceAuthority = true
	definition.requiresSpawnVerification = true
	definition.productionExplicitTransport = true
	if err := definition.validate(); err != nil {
		return RuntimeDefinition{}, fmt.Errorf("provider runtime definition: %w", err)
	}
	return definition, nil
}

// NewProductionRuntimeDefinitionWithTransportAndSafetyPolicy constructs a
// production profile bound to one immutable runtime safety policy identity.
func NewProductionRuntimeDefinitionWithTransportAndSafetyPolicy(
	family, instance, version, executable, executableSHA256, launcher, launcherSHA256 string,
	zcodeProviderConfig, zcodeProviderConfigSHA256 string,
	profileID, profileGeneration, runtimeSafetyPolicyIdentity string,
	baseArgv []string, transport RuntimeTransport, environment []ports.EnvironmentVariable,
	workingDirectory string, timeout time.Duration,
) (RuntimeDefinition, error) {
	if runtimeSafetyPolicyIdentity == "" {
		return RuntimeDefinition{}, fmt.Errorf("provider runtime definition: runtime safety policy identity is required")
	}
	definition, err := NewProductionRuntimeDefinitionWithTransport(
		family, instance, version, executable, executableSHA256, launcher, launcherSHA256,
		zcodeProviderConfig, zcodeProviderConfigSHA256,
		profileID, profileGeneration, baseArgv, transport, environment,
		workingDirectory, timeout,
	)
	if err != nil {
		return RuntimeDefinition{}, err
	}
	definition.runtimeSafetyPolicyIdentity = runtimeSafetyPolicyIdentity
	return definition, nil
}

func (d RuntimeDefinition) Family() string                    { return d.family }
func (d RuntimeDefinition) Instance() string                  { return d.instance }
func (d RuntimeDefinition) Version() string                   { return d.version }
func (d RuntimeDefinition) Executable() string                { return d.executable }
func (d RuntimeDefinition) ExecutableSHA256() string          { return d.executableSHA256 }
func (d RuntimeDefinition) ProfileID() string                 { return d.profileID }
func (d RuntimeDefinition) Launcher() string                  { return d.launcher }
func (d RuntimeDefinition) LauncherSHA256() string            { return d.launcherSHA256 }
func (d RuntimeDefinition) ZCodeProviderConfig() string       { return d.zcodeProviderConfig }
func (d RuntimeDefinition) ZCodeProviderConfigSHA256() string { return d.zcodeProviderConfigSHA256 }
func (d RuntimeDefinition) ApplicationVersion() string        { return d.applicationVersion }
func (d RuntimeDefinition) ApplicationMetadata() string       { return d.applicationMetadata }
func (d RuntimeDefinition) ApplicationMetadataSHA256() string { return d.applicationMetadataSHA256 }
func (d RuntimeDefinition) ProfileGeneration() string         { return d.profileGeneration }
func (d RuntimeDefinition) RuntimeSafetyPolicyIdentity() string {
	return d.runtimeSafetyPolicyIdentity
}
func (d RuntimeDefinition) ZCodeModel() string           { return d.zcodeModel }
func (d RuntimeDefinition) ZCodeReasoningEffort() string { return d.zcodeReasoningEffort }
func (d RuntimeDefinition) GrokModel() string            { return d.grokModel }
func (d RuntimeDefinition) GrokReasoningEffort() string  { return d.grokReasoningEffort }
func (d RuntimeDefinition) GrokSettingsIdentity() string { return d.grokSettingsIdentity }
func (d RuntimeDefinition) Transport() RuntimeTransport  { return d.transport }
func (d RuntimeDefinition) BaseArgv() []string           { return append([]string(nil), d.baseArgv...) }
func (d RuntimeDefinition) Environment() []ports.EnvironmentVariable {
	return append([]ports.EnvironmentVariable(nil), d.environment...)
}
func (d RuntimeDefinition) WorkingDirectory() string { return d.workingDirectory }
func (d RuntimeDefinition) ZCodeCompanion() ports.ZCodeCompanionObservation {
	return d.zcodeCompanion
}

func (d RuntimeDefinition) Timeout() time.Duration { return d.timeout }
func (d RuntimeDefinition) PostOutputLifecycle() (ports.BoundedPostOutputLifecycle, bool) {
	if !d.hasPostOutputLifecycle {
		return ports.BoundedPostOutputLifecycle{}, false
	}
	return d.postOutputLifecycle, true
}
func (d RuntimeDefinition) TransportChannel() ports.ProviderPacketChannel {
	return d.transport.Channel()
}
func (d RuntimeDefinition) TransportArgvIndex() int    { return d.transport.ArgvIndex() }
func (d RuntimeDefinition) TransportReference() string { return d.transport.Reference() }

func (d RuntimeDefinition) validate() error {
	if !validFamily(d.family) {
		return fmt.Errorf("unsupported family")
	}
	if !validProviderInstanceID(d.instance) {
		return fmt.Errorf("invalid identity")
	}
	if !validCanonicalAbsolute(d.executable) {
		return fmt.Errorf("invalid executable")
	}
	if !validCanonicalAbsolute(d.workingDirectory) {
		return fmt.Errorf("invalid process location")
	}
	if d.timeout <= 0 {
		return fmt.Errorf("invalid process limits")
	}
	if len(d.baseArgv) == 0 || d.baseArgv[0] != d.executable {
		return fmt.Errorf("base argv must begin with executable")
	}
	for _, argument := range d.baseArgv {
		if argument == "" || strings.IndexByte(argument, 0) >= 0 {
			return fmt.Errorf("invalid base argv")
		}
	}
	if err := d.transport.validate(); err != nil {
		return fmt.Errorf("invalid runtime transport: %w", err)
	}
	if err := validateRuntimeTransportShape(d.family, d.transport); err != nil {
		return err
	}
	for _, variable := range d.environment {
		if !variable.Valid() {
			return fmt.Errorf("invalid environment")
		}
	}
	if _, err := ports.NewProcessRequest(d.executable, d.baseArgv, d.environment, d.workingDirectory, nil, d.timeout); err != nil {
		return fmt.Errorf("invalid process profile: %w", err)
	}
	if d.requiresSpawnVerification {
		if d.executableSHA256 == "" || !validCanonicalAbsolute(d.launcher) || d.launcherSHA256 == "" || d.profileGeneration == "" {
			return fmt.Errorf("production identity is incomplete")
		}
		if d.launcher != d.executable || d.launcherSHA256 != d.executableSHA256 {
			return fmt.Errorf("direct launcher identity must equal executable identity")
		}
		if d.zcodeProviderConfig != "" || d.zcodeProviderConfigSHA256 != "" ||
			hasZCodeProviderConfigEnvironment(d.environment) || hasEnvironmentVariable(d.environment, "ELECTRON_RUN_AS_NODE") {
			return fmt.Errorf("retired ZCode launch environment")
		}
	}
	if d.hasPostOutputLifecycle || d.postOutputLifecycle.Valid() {
		return fmt.Errorf("post-output lifecycle is unsupported")
	}
	if d.family != FamilyZcode && (d.zcodeModel != "" || d.zcodeReasoningEffort != "") {
		return fmt.Errorf("ZCode settings are bound to another family")
	}
	if d.family == FamilyZcode && !validZCodeSettings(d.zcodeModel, d.zcodeReasoningEffort) {
		return fmt.Errorf("invalid ZCode settings")
	}
	if d.family != FamilyGrok && (d.grokModel != "" || d.grokReasoningEffort != "" || d.grokSettingsIdentity != "") {
		return fmt.Errorf("Grok settings are bound to another family")
	}
	if d.family == FamilyGrok {
		if !validGrokSettings(d.grokModel, d.grokReasoningEffort) || d.grokSettingsIdentity != grokSettingsIdentity(d.grokModel, d.grokReasoningEffort) {
			return fmt.Errorf("invalid Grok settings")
		}
	}
	authority, authorityErr := adapterAuthorityForFamily(d.family)
	if authorityErr != nil {
		return authorityErr
	}
	if d.transport.channel == ports.ProviderPacketChannelTerminal && authority.terminalProfile == nil {
		return fmt.Errorf("terminal transport profile is missing")
	}
	return nil
}

func validSHA256Identity(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+64 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil && value == strings.ToLower(value)
}

func hasExactEnvironmentVariable(environment []ports.EnvironmentVariable, name, value string) bool {
	count := 0
	for _, variable := range environment {
		if variable.Name() == name {
			count++
			if variable.Value() != value {
				return false
			}
		}
	}
	return count == 1
}

func hasEnvironmentVariable(environment []ports.EnvironmentVariable, name string) bool {
	for _, variable := range environment {
		if variable.Name() == name {
			return true
		}
	}
	return false
}

func hasZCodeProviderConfigEnvironment(environment []ports.EnvironmentVariable) bool {
	for _, variable := range environment {
		switch variable.Name() {
		case "ZCODE_BUILTIN_PROVIDER_CONFIG_FILE", "ZCODE_BUILTIN_PROVIDER_BUNDLED_CONFIG_FILE", "ZCODE_PERSONAL_PROVIDER_CONFIG_FILE":
			return true
		}
	}
	return false
}

type definition RuntimeDefinition

func (d definition) validate() error {
	return RuntimeDefinition(d).validate()
}

func (d definition) postOutputPolicy() (ports.BoundedPostOutputLifecycle, bool) {
	return RuntimeDefinition(d).PostOutputLifecycle()
}

// SpawnVerifier revalidates current executable and launcher descriptor identities
// immediately before a provider process is spawned.
type SpawnVerifier interface {
	VerifyProviderSpawn(context.Context, RuntimeDefinition) error
}

// QualificationNamespace is the non-draining, non-credential authority for the
// exact namespace lease retained by a Registry.
type retainedQualificationNamespace struct {
	lease              ports.ProviderNamespaceLease
	terminalGeneration string
	markTerminalUsed   func()
}

func (namespace retainedQualificationNamespace) qualificationTerminalRegistryLabel() (string, error) {
	if !ports.ValidTerminalLabel(terminalRegistryLabelKey, namespace.terminalGeneration) {
		return "", fmt.Errorf("grok qualification: missing registry terminal label")
	}
	return namespace.terminalGeneration, nil
}

func (namespace retainedQualificationNamespace) markQualificationTerminalUsed() {
	if namespace.markTerminalUsed != nil {
		namespace.markTerminalUsed()
	}
}

type namespaceRuntimeSafetyPolicyIdentity interface {
	RuntimeSafetyPolicyIdentity() string
}

type nativeHomeLaunchAuthorityLease interface {
	NativeHomeLaunchAuthority() (ports.NativeHomeLaunchAuthority, bool)
}

func (namespace retainedQualificationNamespace) ProviderInstance() string {
	return namespace.lease.ProviderInstance()
}

func (namespace retainedQualificationNamespace) Generation() string {
	return namespace.lease.Generation()
}

func (namespace retainedQualificationNamespace) Environment() []ports.EnvironmentVariable {
	return namespace.lease.Environment()
}

func (namespace retainedQualificationNamespace) RuntimeSafetyPolicyIdentity() string {
	lease, ok := namespace.lease.(namespaceRuntimeSafetyPolicyIdentity)
	if !ok {
		return ""
	}
	return lease.RuntimeSafetyPolicyIdentity()
}

func (namespace retainedQualificationNamespace) NativeHomeLaunchAuthority() (ports.NativeHomeLaunchAuthority, bool) {
	lease, ok := namespace.lease.(nativeHomeLaunchAuthorityLease)
	if !ok {
		return ports.NativeHomeLaunchAuthority{}, false
	}
	return lease.NativeHomeLaunchAuthority()
}

func (namespace retainedQualificationNamespace) ValidateForSpawn() error {
	return namespace.lease.ValidateForSpawn()
}

// qualificationCredentialExtras derives the fixed original operator credential
// directories that must stay denied during qualification. Only directory
// metadata of these well-known names is checked; no alternative credential is
// scanned, imported, or selected.
func qualificationCredentialExtras(operatorHome, source string) ([]string, error) {
	if !validCanonicalAbsolute(operatorHome) || operatorHome == string(filepath.Separator) {
		return nil, fmt.Errorf("qualification: missing operator home")
	}
	if err := rejectRuntimeHomeExposure(operatorHome, source); err != nil {
		return nil, fmt.Errorf("qualification: %w", err)
	}
	if pathContains(source, operatorHome) {
		return nil, fmt.Errorf("qualification: source contains the operator home")
	}
	extras := []string{filepath.Join(operatorHome, ".gemini")}
	for _, relative := range []string{".codex", ".grok", ".zcode", ".cursor", filepath.Join(".config", "cursor")} {
		extras = append(extras, filepath.Join(operatorHome, relative))
	}
	return extras, nil
}

// grokQualificationBinding opens the neutral ~/.mulgae/home launch directory
// (without creating or mutating AGENTS.md) and returns the read-only boundary
// with the fixture snapshot in ReadOnlyRoots, ~/.grok and sibling credential
// roots denied, shared ControlPlaneRoots denied, and the disposable namespace
// as WritableRoot.
func (namespace retainedQualificationNamespace) grokQualificationBinding(source ports.AnchoredRoot) (ports.LiveReadOnlyBoundary, ports.AnchoredRoot, ports.AnchoredRoot, string, *os.File, error) {
	lease, ok := namespace.lease.(*namespaceLease)
	if !ok || lease == nil || !source.Valid() {
		return ports.LiveReadOnlyBoundary{}, ports.AnchoredRoot{}, ports.AnchoredRoot{}, "", nil, fmt.Errorf("grok qualification: missing namespace")
	}
	homePath := lease.grokRuntimeHome
	if lease.zcodeNativeHome != "" {
		homePath = lease.zcodeNativeHome
	}
	if !validCanonicalAbsolute(homePath) {
		return ports.LiveReadOnlyBoundary{}, ports.AnchoredRoot{}, ports.AnchoredRoot{}, "", nil, fmt.Errorf("grok qualification: missing runtime home")
	}
	nativeHome, err := ports.NewAnchoredRoot(homePath)
	if err != nil {
		return ports.LiveReadOnlyBoundary{}, ports.AnchoredRoot{}, ports.AnchoredRoot{}, "", nil, err
	}
	launchDir, neutral, err := openNeutralQualificationDirectory(homePath)
	if err != nil {
		return ports.LiveReadOnlyBoundary{}, ports.AnchoredRoot{}, ports.AnchoredRoot{}, "", nil, err
	}
	fail := func(cause error) (ports.LiveReadOnlyBoundary, ports.AnchoredRoot, ports.AnchoredRoot, string, *os.File, error) {
		_ = launchDir.Close()
		return ports.LiveReadOnlyBoundary{}, ports.AnchoredRoot{}, ports.AnchoredRoot{}, "", nil, cause
	}
	writable, err := ports.NewAnchoredRoot(lease.root)
	if err != nil {
		return fail(err)
	}
	synthetic, err := ports.NewAnchoredRoot(filepath.Join(lease.root, "auth"))
	if err != nil {
		return fail(err)
	}
	if err := rejectContainedLaunch(source.String(), neutral.String(), writable.String()); err != nil {
		return fail(fmt.Errorf("grok qualification: %w", err))
	}
	extras, err := qualificationCredentialExtras(homePath, source.String())
	if err != nil {
		return fail(fmt.Errorf("grok qualification: %w", err))
	}
	extras = append(extras, lease.grokConfiguredRoots...)
	if lease.zcodeNativeHome != "" {
		synthetic, err = ports.NewAnchoredRoot(filepath.Join(homePath, ".zcode"))
		if err != nil {
			return fail(err)
		}
		extras = append(extras, filepath.Join(homePath, "Library", "Keychains"))
	}
	credentials, err := boundaryCredentials(nil, synthetic.String(), extras)
	if err != nil {
		return fail(err)
	}
	boundary, err := ports.NewLiveReadOnlyBoundary([]ports.AnchoredRoot{source, neutral}, credentials, writable)
	if err != nil {
		return fail(err)
	}
	cpRoots, cpLiterals, err := defaultControlPlanePathsForHome(nativeHome)
	if err != nil {
		return fail(err)
	}
	boundary, err = ports.NewLiveReadOnlyBoundaryWithControlPlane(boundary, cpRoots, cpLiterals)
	if err != nil {
		return fail(err)
	}
	return boundary, neutral, nativeHome, lease.root, launchDir, nil
}

func (namespace retainedQualificationNamespace) bindGrokTerminalRuntimeIdentity(identity ports.TerminalRuntimeIdentity) error {
	lease, ok := namespace.lease.(*namespaceLease)
	if !ok || lease == nil {
		return nil
	}
	return lease.bindGrokTerminalRuntimeIdentity(identity)
}

func (namespace retainedQualificationNamespace) concreteNamespace() *namespaceLease {
	lease, _ := namespace.lease.(*namespaceLease)
	return lease
}

func (r *Registry) BindProviderQualification(candidate ports.ProviderRuntimeDefinition, authority ports.ProviderDirectExecutionAuthority, version string, roles []domain.Role) error {
	definition, ok := candidate.(RuntimeDefinition)
	if !ok {
		return securityProbeFailure("namespace", "foreign qualification definition", nil)
	}
	if definition.Family() != FamilyZcode {
		return nil
	}
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	lease, ok := r.namespaces[definition.Instance()].(*namespaceLease)
	receipt, trusted := currentProbeDirectExecutionAuthorityReceiptFrom(authority)
	fail := func(reason string) error {
		return securityProbeFailure("namespace", reason,
			providerRuntimeFailure(domain.DiagnosticCauseWorkspaceRevalidationFailed, errors.New(reason)))
	}
	if r.closed || !ok || !trusted || !receipt.Matches(definition, version, lease.Generation(), roles) {
		return fail("ZCode qualification does not match retained namespace")
	}
	proof := receipt.proofs[0]
	if proof.ZCodePreparation == nil {
		return fail("ZCode preparation is missing")
	}
	terminal, err := ports.NewTerminalRuntimeIdentity(proof.TerminalRuntimeExecutable, proof.TerminalRuntimeExecutableSHA256, proof.TerminalRuntimeVersion, proof.TerminalRuntimeGeneration)
	if err != nil {
		return fail("ZCode terminal identity is invalid")
	}
	profile, err := zcodeProfileForDefinition(definition)
	if err != nil {
		return securityProbeFailure("namespace", "ZCode companion authority changed", err)
	}
	policy, err := RuntimeSafetyPolicyForZCodeTerminal(terminal, profile.pkg, profile.appBundle, *proof.ZCodePreparation, definition.ZCodeModel(), definition.ZCodeReasoningEffort())
	if err != nil || policy.Identity() != proof.TerminalRuntimePolicyIdentity {
		return fail("qualified ZCode terminal policy changed")
	}
	for _, related := range receipt.proofs[1:] {
		if related.ZCodePreparation == nil || *related.ZCodePreparation != *proof.ZCodePreparation ||
			related.TerminalRuntimePolicyIdentity != proof.TerminalRuntimePolicyIdentity ||
			related.TerminalRuntimeGeneration != terminal.Generation() ||
			related.TerminalRuntimeExecutable != terminal.Executable() ||
			related.TerminalRuntimeExecutableSHA256 != terminal.ExecutableSHA256() ||
			related.TerminalRuntimeVersion != terminal.Version() {
			return fail("conflicting ZCode role proofs")
		}
	}
	lease.policyMu.Lock()
	defer lease.policyMu.Unlock()
	if lease.zcodeQualified ||
		(lease.zcodePrepared.valid() && (lease.zcodePrepared != *proof.ZCodePreparation || lease.zcodeTerminal != terminal)) {
		return fail("ZCode qualification identity changed")
	}
	lease.zcodePrepared, lease.zcodeTerminal, lease.zcodeQualified = *proof.ZCodePreparation, terminal, true
	return nil
}

type namespaceDrainKey struct {
	instance   string
	generation string
}

// Registry is an immutable, concurrent-safe opt-in set of provider capability profiles.
type Registry struct {
	acquisitionCleanup   []*ports.QualificationAcquisitionError
	runner               ports.ProcessRunner
	terminalRunner       ports.TerminalSessionRunner
	terminalGeneration   string
	terminalUsed         atomic.Bool
	terminalDrained      bool
	definitions          map[string]definition
	namespaces           map[string]ports.ProviderNamespaceLease
	namespaceGenerations map[string]string
	namespaceOwners      map[namespaceDrainKey]ports.ProviderNamespaceLease
	namespaceReceipts    map[namespaceDrainKey]ports.ProviderNamespaceTerminalReceipt
	activeInstances      map[string]struct{}
	spawnVerifier        SpawnVerifier

	stateMu    sync.Mutex
	closed     bool
	active     int
	activeZero chan struct{}
	closeMu    chan struct{}
	receipt    ports.ProviderRunTerminalReceipt
}

var _ ports.ObservedReviewProvider = (*Registry)(nil)
var _ ports.ProviderOutputStagingLocator = (*Registry)(nil)

// RegistryConstructionError retains namespace cleanup ownership or aggregate
// receipts from a failed construction. Close retrieves the verified receipts
// and retries any unfinished drain.
type RegistryConstructionError struct {
	cause    error
	registry *Registry
}

func (err *RegistryConstructionError) Error() string { return err.cause.Error() }
func (err *RegistryConstructionError) Unwrap() error { return err.cause }

func registryConstructionError(cause, cleanupErr error, registry *Registry) error {
	if cleanupErr == nil {
		return cause
	}
	return &RegistryConstructionError{cause: errors.Join(cause, cleanupErr), registry: registry}
}

// RegistryFromConstructionError returns the retryable cleanup owner retained by
// a failed registry construction.
func RegistryFromConstructionError(err error) (*Registry, bool) {
	var construction *RegistryConstructionError
	if !errors.As(err, &construction) || construction.registry == nil {
		return nil, false
	}
	return construction.registry, true
}

func newRegistry(ctx context.Context, runner ports.ProcessRunner, definitions ...definition) (*Registry, error) {
	factory, err := newEphemeralNamespaceFactory()
	if err != nil {
		return nil, err
	}
	return newRegistryWithNamespaces(ctx, runner, factory, definitions...)
}

func newRegistryWithNamespaces(
	ctx context.Context, runner ports.ProcessRunner, factory ports.ProviderNamespaceFactory, definitions ...definition,
) (*Registry, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, fmt.Errorf("provider registry: invalid construction context")
	}
	if nilRunner(runner) {
		return nil, fmt.Errorf("provider registry: nil process runner")
	}
	if nilProviderNamespaceFactory(factory) {
		return nil, fmt.Errorf("provider registry: nil namespace factory")
	}
	if len(definitions) == 0 || len(definitions) > 32 {
		return nil, fmt.Errorf("provider registry: one through 32 definitions are required")
	}
	activeZero := make(chan struct{})
	close(activeZero)
	termGen, err := namespaceGeneration()
	if err != nil {
		return nil, fmt.Errorf("provider registry: generate terminal label: %w", err)
	}
	registry := &Registry{
		runner:               runner,
		terminalGeneration:   termGen,
		definitions:          make(map[string]definition, len(definitions)),
		namespaces:           make(map[string]ports.ProviderNamespaceLease, len(definitions)),
		namespaceGenerations: make(map[string]string, len(definitions)),
		namespaceOwners:      make(map[namespaceDrainKey]ports.ProviderNamespaceLease, len(definitions)),
		namespaceReceipts:    make(map[namespaceDrainKey]ports.ProviderNamespaceTerminalReceipt, len(definitions)),
		activeInstances:      make(map[string]struct{}, len(definitions)),
		activeZero:           activeZero,
		closeMu:              make(chan struct{}, 1),
	}
	for _, definition := range definitions {
		if err := definition.validate(); err != nil {
			cause := fmt.Errorf("provider registry: %w", err)
			return nil, registryConstructionError(cause, registry.drainNamespacesError(ctx), registry)
		}
		if _, ok := registry.definitions[definition.instance]; ok {
			cause := fmt.Errorf("provider registry: duplicate instance %q", definition.instance)
			return nil, registryConstructionError(cause, registry.drainNamespacesError(ctx), registry)
		}
		namespace, err := factory.AcquireProviderNamespace(ctx, definition.instance, definition.family)
		var ownerKey namespaceDrainKey
		if !nilProviderNamespaceLease(namespace) {
			ownerKey = namespaceDrainKey{namespace.ProviderInstance(), namespace.Generation()}
			registry.namespaceOwners[ownerKey] = namespace
		}
		if err != nil || nilProviderNamespaceLease(namespace) ||
			ownerKey.instance != definition.instance || ownerKey.generation == "" ||
			namespace.ValidateForSpawn() != nil {
			acquireErr := fmt.Errorf("provider registry: acquire namespace for %q", definition.instance)
			if err != nil {
				acquireErr = errors.Join(acquireErr, err)
			}
			registry.acquisitionCleanup = ports.RetainedQualificationAcquisitions(err)
			hadRetainedRollback := len(registry.acquisitionCleanup) != 0
			drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
			receipt, rollbackErr := registry.drainNamespacesWithContext(drainCtx)
			cancel()
			if rollbackErr == nil {
				switch receipts := receipt.NamespaceReceipts(); len(receipts) {
				case 1:
					return nil, ports.NewQualificationAcquisitionRollback(acquireErr, receipts[0])
				case 0:
					if !hadRetainedRollback {
						return nil, acquireErr
					}
				}
				registry.receipt = receipt
				return nil, &RegistryConstructionError{cause: acquireErr, registry: registry}
			}
			return nil, registryConstructionError(acquireErr, rollbackErr, registry)
		}
		registry.definitions[definition.instance] = cloneDefinition(definition)
		registry.namespaces[definition.instance] = namespace
		registry.namespaceGenerations[definition.instance] = ownerKey.generation
	}
	return registry, nil
}

// NewRegistry constructs a runnable registry from supported family runtime
// profiles. It never executes a provider while constructing the registry.
func NewRegistry(runner ports.ProcessRunner, profiles ...RuntimeDefinition) (*Registry, error) {
	return NewRegistryWithContext(context.TODO(), runner, profiles...)
}

// NewRegistryWithContext constructs a runnable registry using the caller's
// bounded construction context.
func NewRegistryWithContext(ctx context.Context, runner ports.ProcessRunner, profiles ...RuntimeDefinition) (*Registry, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, fmt.Errorf("provider registry: invalid construction context")
	}
	if nilRunner(runner) {
		return nil, fmt.Errorf("provider registry: nil process runner")
	}
	if len(profiles) == 0 || len(profiles) > 32 {
		return nil, fmt.Errorf("provider registry: one through 32 profiles are required")
	}

	lastFamily := -1
	lastInstance := ""
	instances := make(map[string]struct{}, len(profiles))
	definitions := make([]definition, 0, len(profiles))
	for _, profile := range profiles {
		if err := profile.validate(); err != nil {
			return nil, fmt.Errorf("provider registry: invalid profile: %w", err)
		}
		if profile.requiresWorkspaceAuthority {
			return nil, fmt.Errorf("provider registry: production definitions require an explicit namespace factory")
		}
		if _, ok := instances[profile.instance]; ok {
			return nil, fmt.Errorf("provider registry: duplicate instance %q", profile.instance)
		}
		instances[profile.instance] = struct{}{}
		familyOrder := supportedFamilyOrder(profile.family)
		if familyOrder < lastFamily || (familyOrder == lastFamily && profile.instance <= lastInstance) {
			return nil, fmt.Errorf("provider registry: profiles must be in canonical family and instance order")
		}
		lastFamily = familyOrder
		lastInstance = profile.instance
		definitions = append(definitions, definition(profile))
	}
	return newRegistry(ctx, runner, definitions...)
}

// NewRegistryWithNamespaceFactory constructs a registry whose production
// namespace authority is supplied by the composition root.
func NewRegistryWithNamespaceFactory(
	runner ports.ProcessRunner, factory ports.ProviderNamespaceFactory, profiles ...RuntimeDefinition,
) (*Registry, error) {
	return NewRegistryWithNamespaceFactoryContext(context.TODO(), runner, factory, profiles...)
}

// NewRegistryWithNamespaceFactoryContext constructs a registry using the
// caller's bounded context for namespace acquisition and cleanup.
func NewRegistryWithNamespaceFactoryContext(
	ctx context.Context, runner ports.ProcessRunner, factory ports.ProviderNamespaceFactory, profiles ...RuntimeDefinition,
) (*Registry, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, fmt.Errorf("provider registry: invalid construction context")
	}
	if nilRunner(runner) {
		return nil, fmt.Errorf("provider registry: nil process runner")
	}
	if nilProviderNamespaceFactory(factory) {
		return nil, fmt.Errorf("provider registry: nil namespace factory")
	}
	if len(profiles) == 0 || len(profiles) > 32 {
		return nil, fmt.Errorf("provider registry: one through 32 profiles are required")
	}
	lastFamily := -1
	lastInstance := ""
	instances := make(map[string]struct{}, len(profiles))
	definitions := make([]definition, 0, len(profiles))
	for _, profile := range profiles {
		if err := profile.validate(); err != nil {
			return nil, fmt.Errorf("provider registry: invalid profile: %w", err)
		}
		if _, ok := instances[profile.instance]; ok {
			return nil, fmt.Errorf("provider registry: duplicate instance %q", profile.instance)
		}
		instances[profile.instance] = struct{}{}
		familyOrder := supportedFamilyOrder(profile.family)
		if familyOrder < lastFamily || (familyOrder == lastFamily && profile.instance <= lastInstance) {
			return nil, fmt.Errorf("provider registry: profiles must be in canonical family and instance order")
		}
		lastFamily = familyOrder
		lastInstance = profile.instance
		definitions = append(definitions, definition(profile))
	}
	return newRegistryWithNamespaces(ctx, runner, factory, definitions...)
}

// NewProductionRegistry constructs a registry that cannot run without
// workspace authority and descriptor-bound spawn verification.
func NewProductionRegistry(
	runner ports.ProcessRunner, factory ports.ProviderNamespaceFactory, verifier SpawnVerifier,
	profiles ...RuntimeDefinition,
) (*Registry, error) {
	return NewProductionRegistryWithContext(context.TODO(), runner, factory, verifier, profiles...)
}

// NewProductionRegistryWithContext constructs a production registry using the
// caller's bounded context for namespace acquisition and cleanup.
func NewProductionRegistryWithContext(
	ctx context.Context, runner ports.ProcessRunner, factory ports.ProviderNamespaceFactory, verifier SpawnVerifier,
	profiles ...RuntimeDefinition,
) (*Registry, error) {
	return NewProductionRegistryWithTerminalRunner(ctx, runner, nil, factory, verifier, profiles...)
}

// NewProductionRegistryWithTerminalRunner constructs a production registry that
// borrows a graph-owned TerminalSessionRunner for managed terminal providers.
// The registry drains only its own labeled panes in Close and never stops the
// shared session runner.
func NewProductionRegistryWithTerminalRunner(
	ctx context.Context, runner ports.ProcessRunner, terminalRunner ports.TerminalSessionRunner,
	factory ports.ProviderNamespaceFactory, verifier SpawnVerifier,
	profiles ...RuntimeDefinition,
) (*Registry, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, fmt.Errorf("provider registry: invalid construction context")
	}
	if nilSpawnVerifier(verifier) {
		return nil, fmt.Errorf("provider registry: nil spawn verifier")
	}
	for _, profile := range profiles {
		if !profile.requiresWorkspaceAuthority || !profile.requiresSpawnVerification || !profile.productionExplicitTransport {
			return nil, fmt.Errorf("provider registry: profile is not production-qualified")
		}
	}
	registry, err := NewRegistryWithNamespaceFactoryContext(ctx, runner, factory, profiles...)
	if err != nil {
		return nil, err
	}
	for _, profile := range profiles {
		namespace, ok := registry.namespaces[profile.instance]
		lease, hasRuntimeSafetyPolicyIdentity := namespace.(namespaceRuntimeSafetyPolicyIdentity)
		if !ok || !hasRuntimeSafetyPolicyIdentity || profile.runtimeSafetyPolicyIdentity == "" ||
			lease.RuntimeSafetyPolicyIdentity() == "" ||
			lease.RuntimeSafetyPolicyIdentity() != profile.runtimeSafetyPolicyIdentity {
			cause := fmt.Errorf("provider registry: namespace runtime safety policy identity for %q", profile.instance)
			return nil, registryConstructionError(cause, registry.drainNamespacesError(ctx), registry)
		}
	}
	registry.spawnVerifier = verifier
	registry.terminalRunner = terminalRunner
	return registry, nil
}

// QualificationNamespace returns a narrowed view of the exact namespace lease
// retained for instance. It never exposes credential projection or drain
// authority.
func (r *Registry) QualificationNamespace(instance string) (QualificationNamespace, bool) {
	if r == nil {
		return nil, false
	}
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	if r.closed {
		return nil, false
	}
	lease, ok := r.namespaces[instance]
	if !ok || nilProviderNamespaceLease(lease) {
		return nil, false
	}
	_, ok = r.definitions[instance]
	if !ok {
		return nil, false
	}
	return retainedQualificationNamespace{
		lease:              lease,
		terminalGeneration: r.terminalGeneration,
		markTerminalUsed: func() {
			r.terminalUsed.Store(true)
		},
	}, true
}

// stagedOutputParentDirectoryName is the fixed scratch subdirectory that holds
// every per-invocation staging directory of one provider instance.
const stagedOutputParentDirectoryName = "output"

// Terminal profiles stage internally. Accepted bytes use the existing
// isolated stdout result envelope.
func familyReviewOutputTransport(string) ports.ProviderOutputTransport {
	return ports.ProviderOutputTransportStdout
}

// ProviderOutputStagingDestination resolves the staged-output destination and
// declared transport of one review invocation. It is pure computation: nothing
// is created, and no filesystem state is inspected.
//
// ok reports whether the returned pair is an authoritative decision for this
// invocation. It is false for an unregistered instance, a terminally drained
// registry, a namespace that drifted or cannot name a scratch area, and any
// purpose this adapter will not stage; every refusal returns the stdout
// transport, so a caller that ignores ok still stages nothing.
//
// The destination lives inside the instance's own disposable namespace scratch
// area (MULGAE_PROVIDER_SCRATCH). The registry acquires that namespace lease at
// construction and retains it until Close, so the path is computable before any
// spawn and is removed with the namespace it belongs to.
func (r *Registry) ProviderOutputStagingDestination(
	providerInstance string, attemptID domain.AttemptID, purpose ports.ProviderInvocationPurpose,
) (ports.StagedOutputDestination, ports.ProviderOutputTransport, bool) {
	if r == nil {
		return ports.StagedOutputDestination{}, ports.ProviderOutputTransportStdout, false
	}
	r.stateMu.Lock()
	closed := r.closed
	definition, registered := r.definitions[providerInstance]
	namespace := r.namespaces[providerInstance]
	generation := r.namespaceGenerations[providerInstance]
	r.stateMu.Unlock()
	if closed || !registered || nilProviderNamespaceLease(namespace) || namespace.Generation() != generation {
		return ports.StagedOutputDestination{}, ports.ProviderOutputTransportStdout, false
	}
	ordinal, staged := stagedOutputPurposeOrdinal(purpose)
	if !staged {
		return ports.StagedOutputDestination{}, ports.ProviderOutputTransportStdout, false
	}
	transport := familyReviewOutputTransport(definition.family)
	if transport != ports.ProviderOutputTransportStagedFile {
		return ports.StagedOutputDestination{}, transport, true
	}
	directory, located := stagedOutputDirectory(namespace.Environment(), attemptID, ordinal)
	if !located {
		return ports.StagedOutputDestination{}, ports.ProviderOutputTransportStdout, false
	}
	destination, err := ports.NewStagedOutputDestination(directory, stagedOutputFilename)
	if err != nil {
		return ports.StagedOutputDestination{}, ports.ProviderOutputTransportStdout, false
	}
	return destination, transport, true
}

// stagedOutputPurposeOrdinal maps the closed review purposes this adapter may
// stage to their stable per-attempt ordinal, which keeps the initial and second
// invocation of one attempt in distinct staging directories. Every other
// purpose is refused. Exact replay enters through the original initial or retry
// purpose and therefore receives a fresh grant for its new child attempt.
func stagedOutputPurposeOrdinal(purpose ports.ProviderInvocationPurpose) (int, bool) {
	switch purpose {
	case ports.ProviderInvocationInitial:
		return 0, true
	case ports.ProviderInvocationRetry:
		return 1, true
	case ports.ProviderInvocationRepair:
		return 1, true
	case ports.ProviderInvocationExtract:
		// The structured extraction trailer returns exact JSON on stdout and is
		// never granted a staged file, so it has no staging ordinal.
		return 0, false
	default:
		return 0, false
	}
}

// stagedOutputDirectory computes the per-invocation staging directory beneath
// the namespace scratch area. The split it produces is exactly the one
// createStagedOutputDirectory consumes: parent <scratch>/output, per-invocation
// directory <attempt>-<ordinal>.
func stagedOutputDirectory(
	environment []ports.EnvironmentVariable, attemptID domain.AttemptID, ordinal int,
) (string, bool) {
	scratch := ""
	for _, variable := range environment {
		if variable.Name() == "MULGAE_PROVIDER_SCRATCH" {
			scratch = variable.Value()
			break
		}
	}
	if !validCanonicalAbsolute(scratch) || scratch == string(filepath.Separator) {
		return "", false
	}
	name := fmt.Sprintf("%s-%d", attemptID.String(), ordinal)
	if !validStagedOutputDirectoryName(name) {
		return "", false
	}
	return filepath.Join(scratch, stagedOutputParentDirectoryName, name), true
}

func (r *Registry) Observe(ctx context.Context, invocation ports.ProviderInvocation) (observation ports.ProviderExecutionObservation, err error) {
	if r == nil || nilRunner(r.runner) {
		return ports.ProviderExecutionObservation{}, providerRuntimeFailure(domain.DiagnosticCauseProviderSpawnFailed, fmt.Errorf("provider registry: nil process runner"))
	}
	if ctx == nil {
		return ports.ProviderExecutionObservation{}, fmt.Errorf("provider registry: nil context")
	}
	definition, ok := r.definitions[invocation.ProviderInstance()]
	if !ok {
		return ports.ProviderExecutionObservation{}, providerRuntimeFailure(domain.DiagnosticCauseProviderSpawnFailed, fmt.Errorf("provider registry: unregistered provider instance %q", invocation.ProviderInstance()))
	}
	r.stateMu.Lock()
	if r.closed {
		r.stateMu.Unlock()
		return ports.ProviderExecutionObservation{}, providerRuntimeFailure(domain.DiagnosticCauseProviderSpawnFailed, fmt.Errorf("provider registry: terminally drained"))
	}
	if _, active := r.activeInstances[definition.instance]; active {
		r.stateMu.Unlock()
		return ports.ProviderExecutionObservation{}, fmt.Errorf("provider registry: provider instance %q: %w", definition.instance, ports.ErrProviderInstanceAlreadyActive)
	}
	if r.active == 0 {
		r.activeZero = make(chan struct{})
	}
	r.active++
	r.activeInstances[definition.instance] = struct{}{}
	r.stateMu.Unlock()
	defer r.observeDone(definition.instance)
	if err := definition.validate(); err != nil {
		return ports.ProviderExecutionObservation{}, providerRuntimeFailure(domain.DiagnosticCauseProviderSpawnFailed, fmt.Errorf("provider registry: invalid registered definition: %w", err))
	}
	packet := invocation.Packet()
	namespace := r.namespaces[definition.instance]
	if nilProviderNamespaceLease(namespace) || namespace.Generation() != r.namespaceGenerations[definition.instance] {
		return ports.ProviderExecutionObservation{}, providerRuntimeFailure(domain.DiagnosticCauseWorkspaceRevalidationFailed, fmt.Errorf("provider registry: namespace generation drift"))
	}
	if err := namespace.ValidateForSpawn(); err != nil {
		return ports.ProviderExecutionObservation{}, providerRuntimeFailure(domain.DiagnosticCauseWorkspaceRevalidationFailed, fmt.Errorf("provider registry: namespace lease validation: %w", err))
	}
	live, present := invocation.LiveExecution()
	if !present {
		return ports.ProviderExecutionObservation{}, providerRuntimeFailure(domain.DiagnosticCauseProviderSpawnFailed,
			fmt.Errorf("provider registry: terminal definition requires live execution authority"))
	}
	if _, staged := invocation.StagedOutputDestination(); staged {
		return ports.ProviderExecutionObservation{}, providerRuntimeFailure(domain.DiagnosticCauseProviderOutputStagingViolation,
			fmt.Errorf("provider registry: terminal output staging belongs to the driver"))
	}
	processObservation, stagedOutput, runErr := r.runInLiveSource(ctx, definition, invocation, live, packet, namespace)
	if runErr != nil {
		// Terminal driver failures already hold an exact closed classification
		// that never lets post-kill screen text override security, launch, or
		// staging failures.
		protectedClass := protectedProbeFailure(runErr)
		var termFailure *terminalDriverFailure
		if errors.As(runErr, &termFailure) && protectedProbeFailure(termFailure) == protectedClass && (processObservation.Valid() ||
			termFailure.Cause() == domain.DiagnosticCauseProviderOutputStagingCleanupFailed) {
			status, diagnostic := termFailure.Status(), termFailure.Diagnostic()
			if !processObservation.Valid() {
				return ports.NewPartialFailedProviderExecutionObservation(status, invocation, nil, nil,
					diagnostic, termFailure.Cause(), termFailure.CleanupCause())
			}
			if termFailure.CleanupCause() == domain.DiagnosticCauseProcessGroupCleanupFailed {
				status, diagnostic = ports.ProviderExecutionStatusSecurityViolation, "process_security"
			}
			failedObs, failedErr := ports.NewFailedProviderExecutionObservationWithCause(
				status, invocation, processObservation,
				diagnostic, termFailure.Cause(), termFailure.CleanupCause(),
			)
			if failedErr != nil {
				return ports.ProviderExecutionObservation{}, providerRuntimeFailure(termFailure.Cause(), errors.Join(termFailure, failedErr))
			}
			return retainStagedOutputRejection(failedObs, termFailure)
		}
		// Boundary and cleanup failures describe a compromised observation and
		// outrank the process's concurrent cancellation or timeout termination.
		// Ordinary protocol/exchange failures still yield to the coherent process
		// interruption below so session evidence is retained.
		cause, cleanupCause := providerRunCauses(runErr)
		failureStatus, _ := providerFailureProjection(cause)
		protectedFailure := failureStatus == ports.ProviderExecutionStatusSecurityViolation || cleanupCause != ""
		if processObservation.Valid() && !protectedFailure && !protectedClass.Valid() {
			switch processObservation.Termination() {
			case ports.ProcessTerminationCancelled:
				return failedProviderObservationWithRetainedSession(
					ports.ProviderExecutionStatusCancelled, invocation, processObservation, runErr,
					"process_cancelled", domain.DiagnosticCauseProviderExecutionFailed,
				)
			case ports.ProcessTerminationTimedOut:
				return failedProviderObservationWithRetainedSession(
					ports.ProviderExecutionStatusTimedOut, invocation, processObservation, runErr,
					"process_timeout", domain.DiagnosticCauseTimedOut,
				)
			}
		}
		if definition.family == FamilyZcode && !protectedFailure && !processObservation.Valid() && cause == domain.DiagnosticCauseLoginRequired {
			return ports.NewPartialFailedProviderExecutionObservation(
				ports.ProviderExecutionStatusAuthentication, invocation, nil, nil,
				"login_required", domain.DiagnosticCauseLoginRequired, "",
			)
		}
		var configurationFailure *domain.Failure
		if !protectedFailure && errors.As(runErr, &configurationFailure) && configurationFailure.Class() == domain.FailureConfiguration &&
			configurationFailure.Stage() == "zcode_model_selection" {
			if !processObservation.Valid() {
				return ports.NewPartialFailedProviderExecutionObservation(
					ports.ProviderExecutionStatusConfigurationViolation, invocation, nil, nil,
					configurationFailure.Stage(), domain.DiagnosticCauseObservationInvalid, "",
				)
			}
			var conversationFailure interface {
				SessionObservation() ports.ProviderSessionObservation
			}
			if errors.As(runErr, &conversationFailure) && conversationFailure.SessionObservation().Valid() {
				observation, observationErr := ports.NewFailedProtocolProviderExecutionObservationWithCause(
					ports.ProviderExecutionStatusConfigurationViolation, invocation, processObservation,
					conversationFailure.SessionObservation(), configurationFailure.Stage(),
					domain.DiagnosticCauseObservationInvalid, "",
				)
				if observationErr != nil {
					invariant, invariantErr := ports.NewProviderObservationInvariantError(
						ports.ProviderExecutionStatusConfigurationViolation,
						domain.DiagnosticCauseObservationInvalid,
						processObservation,
						conversationFailure.SessionObservation(),
						observationErr,
					)
					if invariantErr != nil {
						return ports.ProviderExecutionObservation{}, invariantErr
					}
					return ports.ProviderExecutionObservation{}, invariant
				}
				return observation, nil
			}
			return ports.NewFailedProviderExecutionObservationWithCause(
				ports.ProviderExecutionStatusConfigurationViolation, invocation, processObservation,
				configurationFailure.Stage(), domain.DiagnosticCauseObservationInvalid, "",
			)
		}
		var protocolFailure protocolDiagnosticFailure
		if !protectedFailure && errors.As(runErr, &protocolFailure) && processObservation.Valid() {
			status, diagnostic := providerFailureProjection(protocolFailure.ProtocolFailureCause())
			cause := protocolFailure.ProtocolFailureCause()
			// Stderr token classification remains the fallback for native
			// conditions the protocol does not represent on the wire, notably
			// login-required and capacity states.
			if nativeStatus, nativeDiagnostic, nativeCause, known := nativeProviderOutcome(definition.family, nil, processObservation.Stderr()); known {
				status, diagnostic, cause = nativeStatus, nativeDiagnostic, nativeCause
			}
			var conversationFailure interface {
				SessionObservation() ports.ProviderSessionObservation
			}
			if errors.As(runErr, &conversationFailure) && conversationFailure.SessionObservation().Valid() {
				observation, observationErr := ports.NewFailedProtocolProviderExecutionObservationWithCause(
					status, invocation, processObservation, conversationFailure.SessionObservation(), diagnostic, cause, "",
				)
				if observationErr != nil {
					invariant, invariantErr := ports.NewProviderObservationInvariantError(status, cause, processObservation, conversationFailure.SessionObservation(), observationErr)
					if invariantErr != nil {
						return ports.ProviderExecutionObservation{}, invariantErr
					}
					return ports.ProviderExecutionObservation{}, invariant
				}
				return observation, nil
			}
			return ports.NewFailedProviderExecutionObservationWithCause(status, invocation, processObservation, diagnostic, cause, "")
		}
		cause, cleanupCause = providerRunCauses(runErr)
		status, diagnostic := providerFailureProjection(cause)
		if cleanupCause == domain.DiagnosticCauseProcessGroupCleanupFailed {
			status, diagnostic = ports.ProviderExecutionStatusSecurityViolation, "process_security"
		}
		var processFailure *ports.ProcessExecutionError
		if !errors.As(runErr, &processFailure) {
			typedErr, typedConstructErr := ports.NewProviderRuntimeError(cause, runErr)
			if typedConstructErr != nil {
				return ports.ProviderExecutionObservation{}, typedConstructErr
			}
			if !processObservation.Valid() {
				return ports.ProviderExecutionObservation{}, typedErr
			}
			observation, observationErr := ports.NewFailedProviderExecutionObservationWithCause(
				status, invocation, processObservation, diagnostic, cause, cleanupCause,
			)
			if observationErr != nil {
				return ports.ProviderExecutionObservation{}, observationErr
			}
			return observation, typedErr
		}
		if processObservation.Valid() {
			return ports.NewFailedProviderExecutionObservationWithCause(
				status, invocation, processObservation, diagnostic, cause, cleanupCause,
			)
		}
		return ports.NewPartialFailedProviderExecutionObservation(
			status, invocation, processFailure.Stdout(), processFailure.Stderr(), diagnostic,
			cause, cleanupCause,
		)
	}
	if !processObservation.Valid() {
		return ports.ProviderExecutionObservation{}, providerRuntimeFailure(domain.DiagnosticCauseObservationInvalid, fmt.Errorf("provider registry: process runner returned invalid observation"))
	}
	if processObservation.TerminalSessionCompleted() {
		if len(stagedOutput) == 0 {
			return ports.NewFailedProviderExecutionObservationWithCause(
				ports.ProviderExecutionStatusArtifactFailure, invocation, processObservation,
				"provider_output_missing", domain.DiagnosticCauseOutputMissing, "",
			)
		}
		result, err := ports.NewProviderResultForInput(stagedOutput, invocation.InputIdentity())
		if err != nil {
			return ports.NewFailedProviderExecutionObservationWithCause(
				ports.ProviderExecutionStatusArtifactFailure, invocation, processObservation,
				"invalid_provider_output", domain.DiagnosticCauseResultBindingFailed, "",
			)
		}
		return ports.NewIsolatedSuccessfulProviderExecutionObservation(invocation, result, processObservation)
	}
	status, diagnostic, cause := classifyReviewProviderFailure(definition.family, processObservation)
	return ports.NewFailedProviderExecutionObservationWithCause(
		status, invocation, processObservation, diagnostic, cause, "",
	)
}

func failedProviderObservationWithRetainedSession(
	status ports.ProviderExecutionStatus,
	invocation ports.ProviderInvocation,
	process ports.ProcessObservation,
	runErr error,
	diagnostic string,
	cause domain.RuntimeDiagnosticCause,
) (ports.ProviderExecutionObservation, error) {
	var conversationFailure interface {
		SessionObservation() ports.ProviderSessionObservation
	}
	if errors.As(runErr, &conversationFailure) && conversationFailure.SessionObservation().Valid() {
		session := conversationFailure.SessionObservation()
		observation, observationErr := ports.NewFailedProtocolProviderExecutionObservationWithCause(
			status, invocation, process, session, diagnostic, cause, "",
		)
		if observationErr == nil {
			return observation, nil
		}
		invariant, invariantErr := ports.NewProviderObservationInvariantError(status, cause, process, session, observationErr)
		if invariantErr != nil {
			return ports.ProviderExecutionObservation{}, invariantErr
		}
		return ports.ProviderExecutionObservation{}, invariant
	}
	return ports.NewFailedProviderExecutionObservationWithCause(status, invocation, process, diagnostic, cause, "")
}

func completeProcessStdout(ctx context.Context, observation ports.ProcessObservation) ([]byte, error) {
	artifact, ok := observation.StdoutArtifact()
	if !ok {
		return observation.Stdout(), nil
	}
	reader, err := artifact.Open(ctx)
	if err != nil {
		closeProviderContentArtifact(artifact)
		return nil, err
	}
	content, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	closeProviderContentArtifact(artifact)
	if readErr != nil || closeErr != nil {
		return nil, errors.Join(readErr, closeErr)
	}
	return content, nil
}

func closeProviderContentArtifact(artifact ports.ContentArtifact) {
	if lease, ok := artifact.(ports.ContentLease); ok && lease != nil {
		_ = lease.Close()
	}
}

// acquireStagedOutputLease creates the single per-invocation staging directory
// an invocation that declares the staged_file transport is allowed to use. The
// requested destination must be exactly the destination this registry computes
// for that invocation: a directory Mulgae did not choose is a staging
// violation, never a location this adapter creates on request. An invocation
// without a staged destination keeps the stdout transport and no lease.
func (r *Registry) acquireStagedOutputLease(invocation ports.ProviderInvocation) (*stagedOutputLease, error) {
	destination, declared := invocation.StagedOutputDestination()
	if !declared {
		return nil, nil
	}
	expected, transport, resolved := r.ProviderOutputStagingDestination(
		invocation.ProviderInstance(), invocation.AttemptID(), invocation.Purpose(),
	)
	if !resolved || transport != ports.ProviderOutputTransportStagedFile || expected != destination {
		return nil, providerRuntimeFailure(
			domain.DiagnosticCauseProviderOutputStagingViolation,
			fmt.Errorf("provider registry: staged output destination was not chosen by this registry"),
		)
	}
	lease, err := createStagedOutputDirectory(
		filepath.Dir(destination.Directory()), filepath.Base(destination.Directory()),
	)
	if err != nil {
		return nil, providerRuntimeFailure(
			stagedOutputCause(err), fmt.Errorf("provider registry: create staged output: %w", err),
		)
	}
	leased, leasedErr := lease.Destination()
	if leasedErr == nil && leased == destination {
		return lease, nil
	}
	failure := fmt.Errorf("provider registry: staged output lease does not name the registry destination")
	if leasedErr != nil {
		failure = errors.Join(failure, leasedErr)
	}
	if cleanupErr := lease.Cleanup(); cleanupErr != nil {
		failure = errors.Join(failure, cleanupErr)
	}
	return nil, providerRuntimeFailure(domain.DiagnosticCauseProviderOutputStagingViolation, failure)
}

// releaseStagedOutputLease removes the staging directory on every exit path. A
// cleanup that cannot prove the directory is gone overrides a provider success
// with a typed artifact failure, exactly as post-execution workspace drift
// overrides one: staging Mulgae cannot prove it removed is not a reviewable
// result. An outcome that already failed keeps its own classification, so a
// provider process failure still wins over the staging it left behind.
func releaseStagedOutputLease(
	lease *stagedOutputLease, definition definition, invocation ports.ProviderInvocation,
	observation ports.ProviderExecutionObservation, err error,
) (ports.ProviderExecutionObservation, error) {
	cleanupErr := lease.Cleanup()
	if cleanupErr == nil || err != nil || !observation.Succeeded() {
		return observation, err
	}
	cause := stagedOutputCause(cleanupErr)
	status, diagnostic := providerFailureProjection(cause)
	processObservation, ok := observation.AvailableProcessObservation()
	if !ok {
		return ports.ProviderExecutionObservation{}, providerRuntimeFailure(cause, cleanupErr)
	}
	failed, failedErr := ports.NewFailedProviderExecutionObservationWithCause(
		status, invocation, processObservation, diagnostic, cause, "",
	)
	if failedErr != nil {
		return ports.ProviderExecutionObservation{}, failedErr
	}
	return failed, nil
}

// stagedFileObservation reads back the single file the provider was allowed to
// stage and binds those exact bytes as the provider result. Process stdout and
// stderr stay private diagnostic evidence only: a staged invocation never parses
// stdout, so empty or non-envelope stdout cannot fail it.
func stagedFileObservation(
	definition definition, invocation ports.ProviderInvocation,
	processObservation ports.ProcessObservation, lease *stagedOutputLease,
) (ports.ProviderExecutionObservation, error) {
	staged, receipt, validateErr := lease.Validate()
	if validateErr != nil {
		cause := stagedOutputCause(validateErr)
		status, diagnostic := providerFailureProjection(cause)
		failed, err := ports.NewFailedProviderExecutionObservationWithCause(
			status, invocation, processObservation, diagnostic, cause, "",
		)
		if err != nil {
			return ports.ProviderExecutionObservation{}, err
		}
		return retainStagedOutputRejection(failed, validateErr)
	}
	result, resultErr := ports.NewProviderResultForInput(staged, invocation.InputIdentity())
	if resultErr != nil {
		return ports.NewFailedProviderExecutionObservationWithCause(
			ports.ProviderExecutionStatusArtifactFailure, invocation, processObservation,
			"invalid_provider_output", domain.DiagnosticCauseResultBindingFailed, "",
		)
	}
	return ports.NewStagedFileSuccessfulProviderExecutionObservation(
		invocation, result, processObservation, receipt,
	)
}

// stagedOutputCause returns the typed staging cause carried by a staged output
// failure. Anything untyped fails closed as a staging violation.
func stagedOutputCause(err error) domain.RuntimeDiagnosticCause {
	var failure *providerOutputFailure
	if errors.As(err, &failure) && failure.Cause().Valid() {
		switch failure.stagedRejection {
		case ports.StagedOutputCompletionMarkerMismatch, ports.StagedOutputCompletionMarkerUnbound:
			return domain.DiagnosticCauseProviderOutputStagingViolation
		default:
			return failure.Cause()
		}
	}
	return domain.DiagnosticCauseProviderOutputStagingViolation
}

func retainStagedOutputRejection(observation ports.ProviderExecutionObservation, err error) (ports.ProviderExecutionObservation, error) {
	var failure *providerOutputFailure
	if observation.Status() == ports.ProviderExecutionStatusArtifactFailure &&
		errors.As(err, &failure) && failure.stagedRejection != "" {
		return observation.WithStagedOutputRejection(failure.stagedRejection)
	}
	return observation, nil
}

func providerRuntimeFailure(cause domain.RuntimeDiagnosticCause, err error) error {
	failure, constructionErr := ports.NewProviderRuntimeError(cause, err)
	if constructionErr != nil {
		return constructionErr
	}
	return failure
}

// spawnRevalidationFailure classifies a spawn-time revalidation refusal. A
// proven environment change keeps the deterministic provider-unusable
// spawn-failed classification; an inability to establish the environment
// right now is a transient provider-execution failure that the sole
// same-route retry may clear. Neither is an internal invariant: the
// bookkeeping itself stayed sound.
func spawnRevalidationFailure(operation string, err error) error {
	cause := domain.DiagnosticCauseProviderExecutionFailed
	if errors.Is(err, ports.ErrProviderSpawnEnvironmentDrift) {
		cause = domain.DiagnosticCauseProviderSpawnFailed
	}
	return providerRuntimeFailure(cause, fmt.Errorf("provider registry: %s: %w", operation, err))
}

func (r *Registry) Close(ctx context.Context) (ports.ProviderRunTerminalReceipt, error) {
	if r == nil || ctx == nil {
		return ports.ProviderRunTerminalReceipt{}, fmt.Errorf("provider registry: invalid terminal drain")
	}
	r.stateMu.Lock()
	r.closed = true
	activeZero := r.activeZero
	r.stateMu.Unlock()
	if err := ctx.Err(); err != nil {
		return ports.ProviderRunTerminalReceipt{}, err
	}

	select {
	case <-activeZero:
	case <-ctx.Done():
		return ports.ProviderRunTerminalReceipt{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return ports.ProviderRunTerminalReceipt{}, err
	}
	select {
	case r.closeMu <- struct{}{}:
		defer func() { <-r.closeMu }()
	case <-ctx.Done():
		return ports.ProviderRunTerminalReceipt{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return ports.ProviderRunTerminalReceipt{}, err
	}
	if r.receipt.Valid() {
		return r.receipt, nil
	}
	if !nilTerminalSessionRunner(r.terminalRunner) && r.terminalUsed.Load() && !r.terminalDrained {
		if err := r.terminalRunner.DrainLabeledPanes(ctx, terminalRegistryLabelKey, r.terminalGeneration); err != nil {
			return ports.ProviderRunTerminalReceipt{}, fmt.Errorf("provider registry: drain terminal panes: %w", err)
		}
		r.terminalDrained = true
	}
	receipt, err := r.drainNamespacesWithContext(ctx)
	if err != nil {
		return ports.ProviderRunTerminalReceipt{}, err
	}
	r.receipt = receipt
	return receipt, nil
}

func (r *Registry) observeDone(instance string) {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	delete(r.activeInstances, instance)
	r.active--
	if r.active == 0 {
		close(r.activeZero)
	}
}

func (r *Registry) drainNamespacesError(ctx context.Context) error {
	_, err := r.drainNamespacesWithContext(ctx)
	return err
}
func (r *Registry) drainNamespacesWithContext(ctx context.Context) (ports.ProviderRunTerminalReceipt, error) {
	if ctx == nil {
		return ports.ProviderRunTerminalReceipt{}, fmt.Errorf("provider registry: invalid terminal drain context")
	}
	var result error
	pending := r.acquisitionCleanup[:0]
	for _, owner := range r.acquisitionCleanup {
		settled, err := owner.DrainNamespaceRollback(ctx)
		if err != nil {
			result = errors.Join(result, err)
			pending = append(pending, owner)
			continue
		}
		for _, receipt := range settled.NamespaceReceipts() {
			r.namespaceReceipts[namespaceDrainKey{receipt.ProviderInstance(), receipt.Generation()}] = receipt
		}
	}
	r.acquisitionCleanup = pending
	for key, namespace := range r.namespaceOwners {
		if _, drained := r.namespaceReceipts[key]; drained {
			continue
		}
		receipt, err := ports.VerifyProviderNamespaceDrain(ctx, namespace, key.instance, key.generation)
		if err != nil {
			result = errors.Join(result, fmt.Errorf("provider registry: terminal drain namespace %q: %w", key.instance, err))
			continue
		}
		r.namespaceReceipts[key] = receipt
	}
	if result != nil {
		return ports.ProviderRunTerminalReceipt{}, result
	}
	receipts := make([]ports.ProviderNamespaceTerminalReceipt, 0, len(r.namespaceReceipts))
	for _, receipt := range r.namespaceReceipts {
		receipts = append(receipts, receipt)
	}
	if len(receipts) == 0 {
		return ports.NewEmptyProviderRunTerminalReceipt(), nil
	}
	aggregate, err := ports.NewProviderRunTerminalReceipt(receipts)
	if err != nil {
		return ports.ProviderRunTerminalReceipt{}, fmt.Errorf("provider registry: aggregate terminal receipt: %w", err)
	}
	return aggregate, nil
}

func newEphemeralNamespaceFactory() (*NamespaceFactory, error) {
	root, err := os.MkdirTemp("", "mulgae-provider-namespaces-")
	if err != nil {
		return nil, fmt.Errorf("provider registry: create namespace root: %w", err)
	}
	factory, err := NewNamespaceFactory(root)
	if err != nil {
		if cleanupErr := os.RemoveAll(root); cleanupErr != nil {
			return nil, errors.Join(err, fmt.Errorf("provider registry: remove namespace root: %w", cleanupErr))
		}
		return nil, err
	}
	return factory, nil
}

func nilProviderNamespaceFactory(factory ports.ProviderNamespaceFactory) bool {
	if factory == nil {
		return true
	}
	value := reflect.ValueOf(factory)
	return value.Kind() == reflect.Pointer && value.IsNil()
}

func nilProviderNamespaceLease(lease ports.ProviderNamespaceLease) bool {
	if lease == nil {
		return true
	}
	value := reflect.ValueOf(lease)
	return value.Kind() == reflect.Pointer && value.IsNil()
}

func isolatedProcessEnvironment(
	family string, configured, namespace []ports.EnvironmentVariable,
) ([]ports.EnvironmentVariable, error) {
	if len(namespace) == 0 {
		return nil, fmt.Errorf("provider registry: empty namespace environment")
	}
	environment := make([]ports.EnvironmentVariable, 0, len(configured)+len(namespace))
	owned := make(map[string]struct{}, len(namespace))
	for _, variable := range namespace {
		if !variable.Valid() || !namespaceEnvironmentName(variable.Name()) {
			return nil, fmt.Errorf("provider registry: invalid namespace environment")
		}
		if _, exists := owned[variable.Name()]; exists {
			return nil, fmt.Errorf("provider registry: duplicate namespace environment")
		}
		owned[variable.Name()] = struct{}{}
		environment = append(environment, variable)
	}
	required := [...]string{"HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "TMPDIR", "TMP", "TEMP", "MULGAE_PROVIDER_SCRATCH"}
	for _, name := range required {
		if _, exists := owned[name]; !exists {
			return nil, fmt.Errorf("provider registry: incomplete namespace environment")
		}
	}
	for _, variable := range configured {
		if !variable.Valid() {
			return nil, fmt.Errorf("provider registry: invalid configured environment")
		}
		if _, reserved := owned[variable.Name()]; reserved || unsafeNamespaceEnvironmentName(variable.Name()) {
			continue
		}
		environment = append(environment, variable)
	}
	if family == FamilyGrok {
		home := ""
		for _, variable := range namespace {
			if variable.Name() == "HOME" {
				home = variable.Value()
				break
			}
		}
		grokHome, err := ports.NewEnvironmentVariable("GROK_HOME", filepath.Join(home, ".grok"))
		if err != nil {
			return nil, fmt.Errorf("provider registry: invalid Grok home")
		}
		environment = append(environment, grokHome)
	}
	return environment, nil
}

func namespaceEnvironmentName(name string) bool {
	switch name {
	case "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME",
		"TMPDIR", "TMP", "TEMP", "MULGAE_PROVIDER_SCRATCH":
		return true
	default:
		return false
	}
}

func unsafeNamespaceEnvironmentName(name string) bool {
	return name == "HOME" || name == "TMPDIR" || name == "TMP" || name == "TEMP" ||
		strings.HasPrefix(name, "XDG_") || name == "MULGAE_PROVIDER_SCRATCH" || name == "CODEX_HOME" || name == "GROK_HOME"
}

func workspaceGuardError(operation string, cause error) error {
	if cause == nil {
		return fmt.Errorf("provider registry: workspace guard %s: %w", operation, ports.ErrWorkspaceSnapshotDrift)
	}
	return fmt.Errorf("provider registry: workspace guard %s: %w: %w", operation, ports.ErrWorkspaceSnapshotDrift, cause)
}

func providerRunCauses(err error) (domain.RuntimeDiagnosticCause, domain.RuntimeDiagnosticCause) {
	var runtimeFailure *ports.ProviderRuntimeError
	if errors.As(err, &runtimeFailure) && runtimeFailure.Cause().Valid() {
		// A spawn-path failure that already chose its typed cause keeps it, so
		// the transient-versus-drift distinction survives re-classification.
		return runtimeFailure.Cause(), ""
	}
	var failure *ports.ProcessExecutionError
	if errors.As(err, &failure) {
		cleanup, _ := failure.CleanupCause()
		return failure.PrimaryCause(), cleanup
	}
	if errors.Is(err, ports.ErrWorkspaceSnapshotDrift) {
		return domain.DiagnosticCauseWorkspaceRevalidationFailed, ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return domain.DiagnosticCauseTimedOut, ""
	}
	// Every error reaching this point occurred before a valid process
	// observation existed. Preserve that boundary as a spawn failure instead of
	// allowing an ordinary preparation failure to collapse into an invariant.
	return domain.DiagnosticCauseProviderSpawnFailed, ""
}

func providerFailureProjection(cause domain.RuntimeDiagnosticCause) (ports.ProviderExecutionStatus, string) {
	switch cause {
	case domain.DiagnosticCauseTimedOut:
		return ports.ProviderExecutionStatusTimedOut, "provider_timeout"
	case domain.DiagnosticCauseLoginRequired:
		return ports.ProviderExecutionStatusAuthentication, "login_required"
	case domain.DiagnosticCauseAuthenticationFailed:
		return ports.ProviderExecutionStatusAuthentication, "provider_auth"
	case domain.DiagnosticCausePermissionDenied:
		return ports.ProviderExecutionStatusAuthentication, "provider_permission_denied"
	case domain.DiagnosticCauseQuotaExceeded:
		return ports.ProviderExecutionStatusQuota, "provider_quota"
	case domain.DiagnosticCauseRateLimited:
		return ports.ProviderExecutionStatusRateLimit, "provider_rate_limit"
	case domain.DiagnosticCauseProviderSpawnFailed:
		return ports.ProviderExecutionStatusUnavailable, "provider_spawn_failed"
	case domain.DiagnosticCauseProviderTurnFailed:
		return ports.ProviderExecutionStatusUnavailable, "provider_turn_failed"
	case domain.DiagnosticCauseProviderExecutionFailed:
		return ports.ProviderExecutionStatusUnavailable, "provider_execution_failed"
	case domain.DiagnosticCauseTransportVerificationFailed,
		domain.DiagnosticCausePromptFilePreStartFailed,
		domain.DiagnosticCausePromptFilePostEndFailed,
		domain.DiagnosticCauseTransportReceiptMismatch,
		domain.DiagnosticCauseLifecycleReceiptInvalid,
		domain.DiagnosticCauseOutputFrameMismatch,
		domain.DiagnosticCauseSignalReceiptMismatch,
		domain.DiagnosticCauseWorkspaceRevalidationFailed,
		domain.DiagnosticCauseProcessGroupCleanupFailed,
		domain.DiagnosticCauseProviderOwnershipViolation,
		// A provider that wrote outside the single file it was granted, or
		// staging whose identity moved underneath the retained descriptor,
		// breached a boundary rather than produced poor output.
		domain.DiagnosticCauseProviderOutputStagingViolation:
		return ports.ProviderExecutionStatusSecurityViolation, "process_security"
	case domain.DiagnosticCauseOutputFrameMissing, domain.DiagnosticCauseOutputEnvelopeInvalid,
		domain.DiagnosticCauseOutputDecodeFailed, domain.DiagnosticCauseProtocolEventDecodeFailed,
		domain.DiagnosticCauseResultBindingFailed,
		domain.DiagnosticCauseOutputMissing,
		// A missing or unusable staged file is an ordinary operational output
		// outcome, so repair stays available to the application.
		domain.DiagnosticCauseProviderOutputFileMissing,
		domain.DiagnosticCauseProviderOutputFileInvalid:
		return ports.ProviderExecutionStatusArtifactFailure, providerOutputDiagnostic(cause)
	case domain.DiagnosticCauseProviderOutputStagingCleanupFailed:
		return ports.ProviderExecutionStatusArtifactFailure, "provider_output_staging_cleanup_failed"
	default:
		return ports.ProviderExecutionStatusInternalFailure, "process_internal"
	}
}

// providerOutputDiagnostic deliberately projects every closed output cause to
// one safe external code. Consumers that need the distinction use PrimaryCause.
func providerOutputDiagnostic(cause domain.RuntimeDiagnosticCause) string {
	if cause == domain.DiagnosticCauseOutputMissing {
		return "provider_output_missing"
	}
	return "invalid_provider_output"
}

func nilWorkspaceExecutionGuard(guard ports.WorkspaceExecutionGuard) bool {
	if guard == nil {
		return true
	}
	value := reflect.ValueOf(guard)
	return value.Kind() == reflect.Pointer && value.IsNil()
}

func classifyProviderFailure(
	family string,
	observation ports.ProcessObservation,
) (ports.ProviderExecutionStatus, string, domain.RuntimeDiagnosticCause) {
	return classifyProviderFailureWithNativeStdout(family, observation.Stdout(), observation)
}

func classifyReviewProviderFailure(
	family string,
	observation ports.ProcessObservation,
) (ports.ProviderExecutionStatus, string, domain.RuntimeDiagnosticCause) {
	return classifyProviderFailureWithNativeStdout(family, nil, observation)
}

func classifyProviderFailureWithNativeStdout(
	family string,
	nativeStdout []byte,
	observation ports.ProcessObservation,
) (ports.ProviderExecutionStatus, string, domain.RuntimeDiagnosticCause) {
	if hasPostOutputTrailingBytes(observation) {
		return ports.ProviderExecutionStatusArtifactFailure, "post_output_trailing_bytes", domain.DiagnosticCauseOutputEnvelopeInvalid
	}
	if observation.Termination() == ports.ProcessTerminationExited {
		if status, diagnostic, cause, ok := nativeProviderOutcome(family, nativeStdout, observation.Stderr()); ok {
			return status, diagnostic, cause
		}
	}
	status := classify(nativeStdout, observation)
	diagnostic := diagnosticCode(nativeStdout, observation)
	switch observation.Termination() {
	case ports.ProcessTerminationTimedOut:
		return status, diagnostic, domain.DiagnosticCauseTimedOut
	case ports.ProcessTerminationStartFailed, ports.ProcessTerminationStartUnavailable,
		ports.ProcessTerminationStartConfiguration, ports.ProcessTerminationStartSecurity:
		return status, diagnostic, domain.DiagnosticCauseProviderSpawnFailed
	case ports.ProcessTerminationResidualProcessGroup:
		return status, diagnostic, domain.DiagnosticCauseProcessGroupCleanupFailed
	case ports.ProcessTerminationStdinIncomplete:
		return status, diagnostic, domain.DiagnosticCauseObservationInvalid
	default:
		return status, diagnostic, domain.DiagnosticCauseProviderExecutionFailed
	}
}

// nativeProviderOutcome maps a native provider diagnostic to a typed execution
// outcome. Three constraints bound the token tables and must be preserved:
//
//   - No branch may ever match a bare "timeout" token. Timeout evidence is the
//     exact native phrase or a transport-level phrase such as "timed out".
//   - Short/numeric tokens (429, 503) and prose tokens (overloaded, try again
//     later) are matched on stderr only.
//   - Review execution callers withhold stdout because it is model-authored
//     content. Qualification callers retain both streams for failed processes
//     and after native proof validation fails. A review discussing capacity
//     planning or HTTP 503 handling must never classify as a transient provider
//     condition.
func nativeProviderOutcome(
	family string,
	stdout, stderr []byte,
) (ports.ProviderExecutionStatus, string, domain.RuntimeDiagnosticCause, bool) {
	output := bytes.ToLower(bytes.Join([][]byte{stdout, stderr}, []byte{'\n'}))
	errorOutput := bytes.ToLower(stderr)
	containsAny := func(values ...string) bool {
		for _, value := range values {
			if bytes.Contains(output, []byte(value)) {
				return true
			}
		}
		return false
	}
	errorContainsAny := func(values ...string) bool {
		for _, value := range values {
			if bytes.Contains(errorOutput, []byte(value)) {
				return true
			}
		}
		return false
	}
	errorContainsStatus := func(values ...string) bool {
		for _, value := range values {
			if containsStandaloneASCIIValue(errorOutput, value) {
				return true
			}
		}
		return false
	}
	errorContainsIdentifier := func(value string) bool {
		return containsStandaloneASCIIIdentifier(errorOutput, value)
	}
	var loginRequired bool
	switch family {
	case FamilyZcode:
	case FamilyGrok:
		loginRequired = providerLoginRequired(output) || containsAny("zcode.login_required", "zcode login required")
	default:
		return "", "", "", false
	}
	rateLimitMarkers := []string{"rate_limit", "rate limit", "too many requests", "rate-limited", "ratelimit"}
	quotaExceeded := containsAny("quota_exceeded", "insufficient_quota", "quota exceeded",
		"insufficient_credits", "insufficient credits", "usage limit", "usage_limit_reached",
		"usage balance exhausted", "balance exhausted") ||
		errorContainsAny("402 payment required")
	rateLimited := containsAny(rateLimitMarkers...) ||
		errorContainsAny("slow down", "try again later", "please try again", "retry after", "retry-after") ||
		errorContainsStatus("429")
	zcodeExplicitRateLimit := errorContainsIdentifier("rate_limit_error") ||
		errorContainsAny("providerbusinesserror [1302][rate limit reached for requests]")
	zcodeTurnFailed := errorContainsAny("turn execution failed")
	switch {
	case loginRequired:
		return ports.ProviderExecutionStatusAuthentication, "login_required", domain.DiagnosticCauseLoginRequired, true
	case family == FamilyZcode && quotaExceeded && zcodeTurnFailed:
		return ports.ProviderExecutionStatusQuota, "provider_quota", domain.DiagnosticCauseQuotaExceeded, true
	case family == FamilyZcode && zcodeExplicitRateLimit && zcodeTurnFailed:
		return ports.ProviderExecutionStatusRateLimit, "provider_rate_limit", domain.DiagnosticCauseRateLimited, true
	case family == FamilyZcode && zcodeTurnFailed:
		return ports.ProviderExecutionStatusUnavailable, "provider_turn_failed", domain.DiagnosticCauseProviderTurnFailed, true
	case providerNativeTimeout(output) ||
		errorContainsAny("timed out", "deadline exceeded", "etimedout", "request timeout", "read timeout", "connection timed out"):
		return ports.ProviderExecutionStatusTimedOut, "provider_timeout", domain.DiagnosticCauseTimedOut, true
	case quotaExceeded:
		return ports.ProviderExecutionStatusQuota, "provider_quota", domain.DiagnosticCauseQuotaExceeded, true
	case rateLimited:
		return ports.ProviderExecutionStatusRateLimit, "provider_rate_limit", domain.DiagnosticCauseRateLimited, true
	case containsAny("service unavailable", "bad gateway", "gateway timeout", "internal server error") ||
		errorContainsAny("overloaded", "over capacity", "at capacity", "server is busy", "temporarily unavailable") ||
		errorContainsStatus("502", "503", "504"):
		return ports.ProviderExecutionStatusUnavailable, "provider_overloaded", domain.DiagnosticCauseProviderExecutionFailed, true
	case containsAny("authentication_failed", "invalid api key", "invalid_api_key"):
		return ports.ProviderExecutionStatusAuthentication, "provider_auth", domain.DiagnosticCauseAuthenticationFailed, true
	default:
		return "", "", "", false
	}
}

func containsStandaloneASCIIValue(output []byte, value string) bool {
	for offset := 0; offset+len(value) <= len(output); offset++ {
		if string(output[offset:offset+len(value)]) != value {
			continue
		}
		if offset > 0 && isASCIIStatusTokenContinuation(output[offset-1]) {
			continue
		}
		end := offset + len(value)
		if end < len(output) && isASCIIStatusTokenContinuation(output[end]) {
			continue
		}
		return true
	}
	return false
}

func isASCIIStatusTokenContinuation(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' ||
		value == '.' || value == ':' || value == '/' || value == '-' || value == '_'
}

func containsStandaloneASCIIIdentifier(output []byte, value string) bool {
	for offset := 0; offset+len(value) <= len(output); offset++ {
		if string(output[offset:offset+len(value)]) != value {
			continue
		}
		if offset > 0 && isASCIIIdentifierContinuation(output[offset-1]) {
			continue
		}
		end := offset + len(value)
		if end < len(output) && isASCIIIdentifierContinuation(output[end]) {
			continue
		}
		return true
	}
	return false
}

func isASCIIIdentifierContinuation(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value == '_'
}

func classify(nativeStdout []byte, observation ports.ProcessObservation) ports.ProviderExecutionStatus {
	if hasPostOutputTrailingBytes(observation) {
		return ports.ProviderExecutionStatusArtifactFailure
	}
	if observation.Termination() == ports.ProcessTerminationExited &&
		(providerLoginRequired(observation.Stderr()) || providerLoginRequired(nativeStdout)) {
		return ports.ProviderExecutionStatusAuthentication
	}
	if observation.Termination() == ports.ProcessTerminationExited &&
		(providerNativeTimeout(observation.Stderr()) || providerNativeTimeout(nativeStdout)) {
		return ports.ProviderExecutionStatusTimedOut
	}
	switch observation.Termination() {
	case ports.ProcessTerminationExited:
		return ports.ProviderExecutionStatusUnavailable
	case ports.ProcessTerminationTimedOut:
		return ports.ProviderExecutionStatusTimedOut
	case ports.ProcessTerminationCancelled:
		return ports.ProviderExecutionStatusCancelled
	case ports.ProcessTerminationStdinIncomplete:
		return ports.ProviderExecutionStatusArtifactFailure
	case ports.ProcessTerminationStartUnavailable:
		return ports.ProviderExecutionStatusUnavailable
	case ports.ProcessTerminationStartConfiguration:
		return ports.ProviderExecutionStatusConfigurationViolation
	case ports.ProcessTerminationStartSecurity, ports.ProcessTerminationResidualProcessGroup:
		return ports.ProviderExecutionStatusSecurityViolation
	default:
		return ports.ProviderExecutionStatusInternalFailure
	}
}
func hasPostOutputTrailingBytes(observation ports.ProcessObservation) bool {
	lifecycle, ok := observation.LifecycleReceipt()
	if !ok {
		return false
	}
	frame, ok := lifecycle.OutputFrame()
	return ok && (int64(len(observation.Stdout())) != frame.ByteLength() ||
		ports.ValidateProcessOutputFrame(frame.Framing(), observation.Stdout()) != nil)
}

func diagnosticCode(nativeStdout []byte, observation ports.ProcessObservation) string {
	if hasPostOutputTrailingBytes(observation) {
		return "post_output_trailing_bytes"
	}
	if observation.Termination() == ports.ProcessTerminationExited &&
		(providerLoginRequired(observation.Stderr()) || providerLoginRequired(nativeStdout)) {
		return "login_required"
	}
	if observation.Termination() == ports.ProcessTerminationExited &&
		(providerNativeTimeout(observation.Stderr()) || providerNativeTimeout(nativeStdout)) {
		return "provider_timeout"
	}
	for _, request := range observation.SignalRequests() {
		if request.Reason() == ports.ProcessGroupSignalRequestPostOutputEscalation {
			return "post_output_termination_grace"
		}
	}
	switch observation.Termination() {
	case ports.ProcessTerminationExited:
		return "provider_execution_failed"
	case ports.ProcessTerminationTimedOut:
		return "process_timeout"
	case ports.ProcessTerminationCancelled:
		return "process_cancelled"
	case ports.ProcessTerminationStdinIncomplete:
		return "stdin_incomplete"
	case ports.ProcessTerminationStartUnavailable:
		return "process_unavailable"
	case ports.ProcessTerminationStartConfiguration:
		return "process_configuration"
	case ports.ProcessTerminationStartSecurity, ports.ProcessTerminationResidualProcessGroup:
		return "process_security"
	default:
		return "process_internal"
	}
}

func providerLoginRequired(stderr []byte) bool {
	return bytes.Contains(bytes.ToLower(stderr), []byte("auth.login_required"))
}

func providerNativeTimeout(output []byte) bool {
	return bytes.Contains(bytes.ToLower(output), []byte("timeout waiting for response"))
}

func cloneDefinition(definition definition) definition {
	definition.baseArgv = append([]string(nil), definition.baseArgv...)
	definition.environment = append([]ports.EnvironmentVariable(nil), definition.environment...)
	return definition
}
func defaultRuntimeTransport(family string) (RuntimeTransport, error) {
	authority, err := adapterAuthorityForFamily(family)
	if err != nil {
		return RuntimeTransport{}, err
	}
	return NewRuntimeTransport(authority.defaultChannel, -1, "")
}

func validateRuntimeTransportShape(family string, transport RuntimeTransport) error {
	if transport.channel == ports.ProviderPacketChannelTerminal {
		return nil
	}
	return fmt.Errorf("%s requires the terminal transport", family)
}

func validPromptFileReference(value string) bool {
	if len(value) < 2 || value[0] != '@' || strings.IndexByte(value, 0) >= 0 {
		return false
	}
	reference := value[1:]
	return !filepath.IsAbs(reference) && filepath.Clean(reference) == reference && reference != "." && reference != ".." &&
		!strings.HasPrefix(reference, "../") && !strings.Contains(reference, "/../")
}

func validFamily(value string) bool {
	return value == FamilyZcode || value == FamilyGrok
}

func nilSpawnVerifier(verifier SpawnVerifier) bool {
	if verifier == nil {
		return true
	}
	value := reflect.ValueOf(verifier)
	return value.Kind() == reflect.Pointer && value.IsNil()
}
func validCanonicalAbsolute(value string) bool {
	return value != "" && filepath.IsAbs(value) && filepath.Clean(value) == value && strings.IndexByte(value, 0) < 0
}

func validSafeID(value string) bool {
	if value == "" || len(value) > 64 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, character := range value[1:] {
		if (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') ||
			character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}

func validProviderInstanceID(value string) bool {
	if value == "" || len(value) > 64 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, character := range value[1:] {
		if (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') ||
			character == '.' || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}

func nilRunner(runner ports.ProcessRunner) bool {
	if runner == nil {
		return true
	}
	value := reflect.ValueOf(runner)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
func supportedFamilyOrder(family string) int {
	switch family {
	case FamilyZcode:
		return 0
	case FamilyGrok:
		return 1
	default:
		return -1
	}
}
