package reviewrun

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const (
	currentQualificationTTL       = time.Minute
	currentQualificationDrainWait = 5 * time.Second
)

// ProviderOfflineQualifier performs fast offline route admission for review
// execution without live synthetic LLM probe turns.
type ProviderOfflineQualifier struct {
	probe ports.ProviderOfflineProbe
}

var _ CurrentQualifier = (*ProviderOfflineQualifier)(nil)

// NewProviderOfflineQualifier constructs the offline review route qualifier.
func NewProviderOfflineQualifier(probe ports.ProviderOfflineProbe) (*ProviderOfflineQualifier, error) {
	if nilInterface(probe) {
		return nil, fmt.Errorf("review run: offline qualifier probe unavailable")
	}
	return &ProviderOfflineQualifier{probe: probe}, nil
}

func (qualifier *ProviderOfflineQualifier) QualifyCurrent(ctx context.Context, request CurrentQualificationRequest) (CurrentQualificationResult, error) {
	if qualifier == nil || nilInterface(qualifier.probe) || ctx == nil || request.Now.IsZero() {
		return CurrentQualificationResult{}, fmt.Errorf("review run: invalid offline qualification authority")
	}
	roles, err := validateQualificationRequestRoles(request)
	if err != nil {
		return CurrentQualificationResult{}, err
	}
	provider := request.Definition.Instance()
	probeResult, probeErr := qualifier.probe.AdmitProviderOffline(ctx, ports.ProviderOfflineProbeRequest{
		Definition: request.Definition,
		Namespace:  request.Namespace,
		Now:        request.Now,
	})
	if probeErr != nil {
		observations := []ProviderQualificationObservation{rejectedQualificationObservation(provider, probeErr, false)}
		if errors.Is(probeErr, ports.ErrProviderLoginRequired) && runtimeDiagnosticFailureClass(probeErr) == domain.FailureAuthentication {
			probeErr = newProviderLoginRequiredError([]string{provider}, probeErr)
		}
		return CurrentQualificationResult{}, withQualificationObservations(probeErr, observations)
	}
	observed := request.Identity
	observed.Version = probeResult.Version
	expiresAt := request.Now.Add(currentQualificationTTL)
	kinds := ReceiptKinds()
	receipts := make([]Receipt, 0, len(kinds))
	for _, kind := range kinds {
		receipts = append(receipts, Receipt{
			Kind:      kind,
			State:     ReceiptPass,
			ExpiresAt: expiresAt,
			Identity:  observed,
		})
	}
	roleReceipts := make([]CurrentRoleReceipt, 0, len(roles))
	for _, role := range roles {
		roleReceipts = append(roleReceipts, CurrentRoleReceipt{Role: role, State: ReceiptPass, Identity: observed})
	}
	return CurrentQualificationResult{
		VersionArgv:    append([]string(nil), probeResult.VersionArgv...),
		Version:        probeResult.Version,
		Receipts:       receipts,
		SupportedRoles: append([]domain.Role(nil), roles...),
		RoleReceipts:   roleReceipts,
		BaseRole:       request.BaseRole,
		Observations:   []ProviderQualificationObservation{qualifiedQualificationObservation(provider)},
	}, nil
}

// ProviderCurrentQualifier adapts live synthetic provider probes for heartbeat.
type ProviderCurrentQualifier struct {
	probe    ports.ProviderCurrentProbe
	fixtures ports.ProviderQualificationFixtureFactory
}

var _ CurrentQualifier = (*ProviderCurrentQualifier)(nil)

// NewProviderCurrentQualifier constructs the live synthetic probe qualifier.
func NewProviderCurrentQualifier(probe ports.ProviderCurrentProbe, fixtures ports.ProviderQualificationFixtureFactory) (*ProviderCurrentQualifier, error) {
	if nilInterface(probe) || nilInterface(fixtures) {
		return nil, fmt.Errorf("review run: current qualifier dependencies unavailable")
	}
	return &ProviderCurrentQualifier{probe: probe, fixtures: fixtures}, nil
}

// QualifyCurrent acquires one base-role fixture, performs one descriptor-bound
// family/runtime probe, and derives role admission from that evidence. Invalid
// capability formatting, capability evidence mismatches, security failures, and
// login-required responses are never retried; one transient operational probe
// failure admits at most one additional probe on a freshly materialized fixture
// under the same expiry basis. Every acquired fixture is drained exactly once
// before it returns, and the attempt-1 rejection stays in the observations.
func (qualifier *ProviderCurrentQualifier) QualifyCurrent(ctx context.Context, request CurrentQualificationRequest) (result CurrentQualificationResult, err error) {
	if qualifier == nil || nilInterface(qualifier.probe) || nilInterface(qualifier.fixtures) || ctx == nil || request.Now.IsZero() {
		return CurrentQualificationResult{}, fmt.Errorf("review run: invalid current qualification authority")
	}
	roles, err := qualifier.rolesFor(request)
	if err != nil {
		return CurrentQualificationResult{}, err
	}

	fixtures := make([]ports.ProviderQualificationFixtureLease, 0, 2)
	defer func() {
		pending, cleanupErr := drainProbeFixtures(fixtures)
		if cleanupErr == nil {
			return
		}
		if len(pending) == 0 {
			err = errors.Join(protectedQualificationError(cleanupErr), err)
		} else {
			retry := func(ctx context.Context) (ports.ProviderNamespaceTerminalReceipt, error) {
				pending, _ = drainProbeFixturesWithContext(ctx, pending)
				if len(pending) > 0 {
					return ports.ProviderNamespaceTerminalReceipt{}, errors.New("review run: unresolved qualification fixture cleanup")
				}
				return ports.ProviderNamespaceTerminalReceipt{}, nil
			}
			if err == nil {
				err = errors.New("qualification fixture cleanup failed")
			}
			err = ports.NewRetainedQualificationAcquisition(err, cleanupErr, retry)
		}
		result = CurrentQualificationResult{}
	}()

	base, acquireErr := qualifier.acquire(ctx, request.BaseRole, &fixtures)
	if acquireErr != nil {
		return CurrentQualificationResult{}, protectedQualificationError(acquireErr)
	}

	provider := request.Definition.Instance()
	probeRequest := ports.ProviderCurrentProbeRequest{
		Definition: request.Definition, Namespace: request.Namespace, Fixture: base, RoleFixtures: nil,
		Now: request.Now, TTL: currentQualificationTTL,
	}
	probeResult, probeErr := qualifier.probe.QualifyProviderCurrent(ctx, probeRequest)
	observations := make([]ProviderQualificationObservation, 0, 2)
	if probeErr != nil && ctx.Err() == nil && retryableOperationalProbeFailure(probeErr) {
		// One bounded retry on a fresh fixture: a transient provider execution
		// failure must never reuse the consumed workspace, and a fixture
		// acquisition failure must never mask the original provider failure.
		retryFixture, retryAcquireErr := qualifier.acquire(ctx, request.BaseRole, &fixtures)
		if retryAcquireErr != nil {
			probeErr = errors.Join(probeErr, protectedQualificationError(retryAcquireErr))
		} else {
			observations = append(observations, rejectedQualificationObservation(provider, probeErr, true))
			probeRequest.Fixture = retryFixture
			probeResult, probeErr = qualifier.probe.QualifyProviderCurrent(ctx, probeRequest)
		}
	}
	if probeErr != nil {
		observations = append(observations, rejectedQualificationObservation(provider, probeErr, false))
		if errors.Is(probeErr, ports.ErrProviderLoginRequired) && runtimeDiagnosticFailureClass(probeErr) == domain.FailureAuthentication {
			probeErr = newProviderLoginRequiredError([]string{provider}, probeErr)
		}
		return CurrentQualificationResult{}, withQualificationObservations(probeErr, observations)
	}
	observations = append(observations, qualifiedQualificationObservation(provider))
	observed := request.Identity
	observed.Version = probeResult.Version
	receipts, receiptErr := currentProbeAppReceipts(probeResult.Receipts, observed)
	if receiptErr != nil {
		return CurrentQualificationResult{}, receiptErr
	}
	roleReceipts := make([]CurrentRoleReceipt, 0, len(roles))
	for _, role := range roles {
		roleReceipts = append(roleReceipts, CurrentRoleReceipt{Role: role, State: ReceiptPass, Identity: observed})
	}
	result = CurrentQualificationResult{
		VersionArgv: append([]string(nil), probeResult.VersionArgv...), Version: probeResult.Version,
		Receipts: receipts, SupportedRoles: append([]domain.Role(nil), roles...),
		RoleReceipts: roleReceipts, BaseRole: request.BaseRole, Observations: observations,
	}
	return result, nil
}

func (qualifier *ProviderCurrentQualifier) rolesFor(request CurrentQualificationRequest) ([]domain.Role, error) {
	return validateQualificationRequestRoles(request)
}

func validateQualificationRequestRoles(request CurrentQualificationRequest) ([]domain.Role, error) {
	definition := request.Definition
	identity := request.Identity
	if request.Namespace == nil || nilInterface(definition) || !request.Profile.matchesCompanion(definition) || definition.Instance() == "" || request.Profile.Family() != Family(definition.Family()) ||
		request.Profile.Executable() != definition.Executable() || request.Profile.SHA256() != definition.ExecutableSHA256() ||
		request.Profile.Launcher() != definition.Launcher() || request.Profile.LauncherSHA256() != definition.LauncherSHA256() ||
		request.Profile.ApplicationVersion() != definition.ApplicationVersion() || request.Profile.ApplicationMetadata() != definition.ApplicationMetadata() || request.Profile.ApplicationMetadataSHA256() != definition.ApplicationMetadataSHA256() ||
		request.Namespace.ProviderInstance() != definition.Instance() || request.Namespace.Generation() == "" ||
		request.Namespace.RuntimeSafetyPolicyIdentity() != definition.RuntimeSafetyPolicyIdentity() ||
		identity.Family != Family(definition.Family()) || identity.Instance != definition.Instance() ||
		identity.ProfileGeneration != definition.ProfileGeneration() || identity.AdapterProfile != definition.ProfileID() ||
		identity.Version != definition.Version() || identity.Executable != definition.Executable() ||
		identity.ExecutableSHA256 != definition.ExecutableSHA256() || identity.Launcher != definition.Launcher() ||
		identity.LauncherSHA256 != definition.LauncherSHA256() ||
		identity.ApplicationVersion != definition.ApplicationVersion() || identity.ApplicationMetadata != definition.ApplicationMetadata() || identity.ApplicationMetadataSHA256 != definition.ApplicationMetadataSHA256() ||
		identity.NamespaceLease != definition.Instance()+":"+request.Namespace.Generation() ||
		identity.NamespaceGeneration != request.Namespace.Generation() {
		return nil, fmt.Errorf("review run: current qualification request binding drift")
	}
	roles, err := canonicalQualificationRoles(request.BaseRole, request.RequestedRoles)
	if err != nil {
		return nil, fmt.Errorf("review run: invalid current qualification roles: %w", err)
	}
	return roles, nil
}

func (qualifier *ProviderCurrentQualifier) acquire(ctx context.Context, role domain.Role, acquired *[]ports.ProviderQualificationFixtureLease) (ports.ProviderQualificationFixtureLease, error) {
	fixture, err := qualifier.fixtures.Acquire(ctx, role)
	if !nilInterface(fixture) {
		*acquired = append(*acquired, fixture)
	}
	if err != nil {
		return nil, err
	}
	if fixture == nil || fixture.Validate() != nil || fixture.Role() != role || !fixture.WorkspaceSnapshotIdentity().Valid() {
		return nil, fmt.Errorf("review run: invalid acquired fixture for %q", role)
	}
	for _, prior := range (*acquired)[:len(*acquired)-1] {
		if prior == nil || fixture.WorkspaceSnapshotIdentity() == prior.WorkspaceSnapshotIdentity() {
			return nil, fmt.Errorf("review run: qualification fixture workspace reused for %q", role)
		}
	}
	return fixture, nil
}

func canonicalQualificationRoles(baseRole domain.Role, requestedRoles []domain.Role) ([]domain.Role, error) {
	if !baseRole.Valid() || len(requestedRoles) == 0 {
		return nil, fmt.Errorf("invalid base role or requested roles")
	}
	requested := make(map[domain.Role]struct{}, len(requestedRoles))
	for _, role := range requestedRoles {
		if !role.Valid() {
			return nil, fmt.Errorf("invalid requested role %q", role)
		}
		if _, duplicate := requested[role]; duplicate {
			return nil, fmt.Errorf("duplicate requested role %q", role)
		}
		requested[role] = struct{}{}
	}
	if _, ok := requested[baseRole]; !ok {
		return nil, fmt.Errorf("base role is not requested")
	}
	roles := make([]domain.Role, 0, len(requested))
	for _, role := range domain.FixedRoleOrder() {
		if _, ok := requested[role]; ok {
			roles = append(roles, role)
		}
	}
	return roles, nil
}

func drainProbeFixtures(fixtures []ports.ProviderQualificationFixtureLease) ([]ports.ProviderQualificationFixtureLease, error) {
	return drainProbeFixturesWithContext(context.Background(), fixtures)
}

func drainProbeFixturesWithContext(parent context.Context, fixtures []ports.ProviderQualificationFixtureLease) ([]ports.ProviderQualificationFixtureLease, error) {
	var result error
	var pending []ports.ProviderQualificationFixtureLease
	for _, fixture := range fixtures {
		if fixture == nil {
			result = errors.Join(result, errors.New("review run: nil acquired qualification fixture"))
			continue
		}
		drained := false
		for attempt := 0; attempt < 2; attempt++ {
			ctx, cancel := context.WithTimeout(parent, currentQualificationDrainWait)
			receipt, err := fixture.DrainTerminal(ctx)
			cancel()
			if err == nil && receipt.Valid() && receipt.WorkspaceSnapshotIdentity() == fixture.WorkspaceSnapshotIdentity() {
				drained = true
				break
			}
			if err == nil {
				err = errors.New("invalid terminal receipt")
			}
			result = errors.Join(result, fmt.Errorf("review run: drain qualification fixture for %q: %w", fixture.Role(), err))
		}
		if !drained {
			pending = append(pending, fixture)
		}
	}
	return pending, result
}

// retryableOperationalProbeFailure admits exactly one bounded retry for a
// transient provider execution failure. Format, evidence, transport, lifecycle,
// security, login, configuration, and cancellation failures are never retried.
func retryableOperationalProbeFailure(err error) bool {
	if err == nil || errors.Is(err, ports.ErrProviderLoginRequired) {
		return false
	}
	var failure *domain.Failure
	if !errors.As(err, &failure) {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	// A typed provider-local timeout may use context.DeadlineExceeded as its
	// underlying cause while the enclosing qualification context still has
	// budget. The caller checks ctx.Err() before reaching this predicate, so only
	// a bare deadline or a differently typed failure remains non-retryable here.
	if errors.Is(err, context.DeadlineExceeded) && failure.Class() != domain.FailureTimeout {
		return false
	}
	class := runtimeDiagnosticFailureClass(err)
	if nonPublishableCoordinatorFailure(class) && (class != domain.FailureCancelled ||
		failure.Class() != domain.FailureTimeout || !errors.Is(err, context.DeadlineExceeded)) {
		return false
	}
	switch failure.Class() {
	case domain.FailureTimeout, domain.FailureQuota, domain.FailureRateLimit, domain.FailureProviderUnavailable:
		return true
	case domain.FailureInvalidOutput:
		cause, ok := typedQualificationDiagnosticCause(err)
		if !ok {
			return false
		}
		switch cause {
		case domain.DiagnosticCauseProviderExecutionFailed, domain.DiagnosticCauseProviderSpawnFailed,
			domain.DiagnosticCauseProviderProcessWaitFailed,
			domain.DiagnosticCauseTimedOut, domain.DiagnosticCauseRateLimited, domain.DiagnosticCauseQuotaExceeded:
			return true
		}
	}
	return false
}

func currentProbeAppReceipts(
	receipts []ports.ProviderCurrentProbeReceipt,
	identity Identity,
) ([]Receipt, error) {
	kinds := map[string]ReceiptKind{
		"workspace": ReceiptWorkspace, "environment": ReceiptEnvironment, "transport": ReceiptTransport,
		"native-reference": ReceiptNativeReference, "capability": ReceiptCapability,
		"base-role": ReceiptBaseRole, "assignment": ReceiptAssignment,
	}
	expected := map[string]struct{}{
		"workspace": {}, "manifest": {}, "namespace": {}, "environment": {}, "transport": {},
		"native-reference": {}, "version": {}, "capability": {}, "base-role": {}, "assignment": {},
	}
	seen := make(map[string]struct{}, len(receipts))
	mapped := make([]Receipt, 0, len(ReceiptKinds()))
	var expiresAt time.Time
	for _, receipt := range receipts {
		if _, ok := expected[receipt.Kind]; !ok {
			return nil, fmt.Errorf("review run: unrecognized current probe receipt %q", receipt.Kind)
		}
		if _, duplicate := seen[receipt.Kind]; duplicate || receipt.ExpiresAt.IsZero() {
			return nil, fmt.Errorf("review run: invalid current probe receipt %q", receipt.Kind)
		}
		if expiresAt.IsZero() {
			expiresAt = receipt.ExpiresAt
		} else if !expiresAt.Equal(receipt.ExpiresAt) {
			return nil, fmt.Errorf("review run: current probe receipt expiry mismatch")
		}
		seen[receipt.Kind] = struct{}{}
		if kind, ok := kinds[receipt.Kind]; ok {
			mapped = append(mapped, Receipt{Kind: kind, State: ReceiptPass, ExpiresAt: receipt.ExpiresAt, Identity: identity})
		}
	}
	if len(seen) != len(expected) {
		return nil, fmt.Errorf("review run: incomplete current probe receipts")
	}
	mapped = append(mapped, Receipt{Kind: ReceiptSecurityPolicy, State: ReceiptPass, ExpiresAt: expiresAt, Identity: identity})
	sort.Slice(mapped, func(i, j int) bool {
		return receiptKindOrdinal(mapped[i].Kind) < receiptKindOrdinal(mapped[j].Kind)
	})
	return mapped, nil
}

func receiptKindOrdinal(kind ReceiptKind) int {
	for index, candidate := range ReceiptKinds() {
		if kind == candidate {
			return index
		}
	}
	return len(ReceiptKinds())
}
