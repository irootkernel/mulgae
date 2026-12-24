package reviewrun

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/providercli"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestGroupCandidatesByFamilyRuntimeProfileSharesEquivalentZCodeProfiles(t *testing.T) {
	zcodeLogic := authorityCandidateForFamilyRole(t, FamilyZCode, domain.RoleLogic)
	zcodeSecurity := authorityCandidateForFamilyRole(t, FamilyZCode, domain.RoleSecurity)
	grokLogic := authorityCandidateForFamilyRole(t, FamilyGrok, domain.RoleLogic)
	groups, err := groupCandidatesByFamilyRuntimeProfile([]QualifiedRunCandidate{zcodeLogic, zcodeSecurity, grokLogic})
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want 2 (1 shared ZCode, 1 Grok)", len(groups))
	}
	batches := scheduleFamilyQualificationGroups(groups)
	scheduled := 0
	for _, batch := range batches {
		scheduled += len(batch)
	}
	if scheduled != len(groups) {
		t.Fatalf("scheduled groups = %d, want %d: %#v", scheduled, len(groups), batches)
	}
	var zcodeGroups int
	var zcodeRoles, grokRoles []domain.Role
	for _, group := range groups {
		switch group.family {
		case FamilyZCode:
			zcodeGroups++
			zcodeRoles = group.roles
		case FamilyGrok:
			grokRoles = group.roles
		}
	}
	if zcodeGroups != 1 {
		t.Fatalf("zcode groups = %d, want 1 shared group", zcodeGroups)
	}
	if !reflect.DeepEqual(zcodeRoles, []domain.Role{domain.RoleLogic, domain.RoleSecurity}) {
		t.Fatalf("zcode roles = %v, want [logic security]", zcodeRoles)
	}
	if !reflect.DeepEqual(grokRoles, []domain.Role{domain.RoleLogic}) {
		t.Fatalf("grok roles = %v", grokRoles)
	}

	zcodeMutated := withFamilyTestSettings(t, zcodeSecurity, "account:zai-individual-coding-plan/GLM-5.3-Flash")
	splitGroups, err := groupCandidatesByFamilyRuntimeProfile([]QualifiedRunCandidate{zcodeLogic, zcodeMutated})
	if err != nil {
		t.Fatal(err)
	}
	if len(splitGroups) != 2 {
		t.Fatalf("capability-mutated ZCode groups = %d, want 2 distinct groups", len(splitGroups))
	}
}

func TestFamilyQualificationSharesEquivalentZCodeProfile(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	runQualification := func(t *testing.T, candidates []QualifiedRunCandidate) (*QualifiedRun, int32) {
		t.Helper()
		var calls atomic.Int32
		qualifier := &familyDerivingQualifier{
			qualify: func(_ context.Context, request CurrentQualificationRequest) (CurrentQualificationResult, error) {
				calls.Add(1)
				return syntheticFamilyQualificationResult(t, request, now), nil
			},
		}
		factory, err := NewQualifiedRunFactory(qualifier, guardRegistryFactoryFor(t, candidates...), qualifierClock{now: now})
		if err != nil {
			t.Fatal(err)
		}
		run, err := factory.NewQualifiedRun(context.Background(), candidates)
		if err != nil {
			t.Fatalf("candidates=%q/%q err=%v failures=%v", candidates[0].Definition.Instance(), candidates[1].Definition.Instance(), err, func() []ProviderQualificationFailure {
				if run != nil {
					return run.QualificationFailures()
				}
				return nil
			}())
		}
		return run, calls.Load()
	}

	t.Run("same-profile ZCode shares one probe and remaps sibling", func(t *testing.T) {
		candidates := []QualifiedRunCandidate{
			authorityCandidateForFamilyRole(t, FamilyZCode, domain.RoleLogic),
			authorityCandidateForFamilyRole(t, FamilyZCode, domain.RoleSecurity),
		}
		run, calls := runQualification(t, candidates)
		if calls != 1 {
			t.Fatalf("QualifyCurrent calls = %d, want 1 shared ZCode probe", calls)
		}
		if len(run.Routes()) != 2 {
			t.Fatalf("routes = %d, want 2 role routes", len(run.Routes()))
		}
		observations := run.QualificationObservations()
		if len(observations) != 2 {
			t.Fatalf("qualification observations = %d, want one per admitted sibling route", len(observations))
		}
		seen := map[string]bool{}
		for _, observation := range observations {
			if observation.Outcome() != qualificationOutcomeQualified {
				t.Fatalf("observation outcome = %q, want qualified", observation.Outcome())
			}
			seen[observation.ProviderInstance()] = true
		}
		if !seen["zcode-logic"] || !seen["zcode-security"] {
			t.Fatalf("sibling routes missing qualification observations: %#v", observations)
		}
	})

	t.Run("distinct-profile ZCode probes independently", func(t *testing.T) {
		logic := authorityCandidateForFamilyRole(t, FamilyZCode, domain.RoleLogic)
		security := withFamilyTestSettings(t, authorityCandidateForFamilyRole(t, FamilyZCode, domain.RoleSecurity), "account:zai-individual-coding-plan/GLM-5.3-Flash")
		run, calls := runQualification(t, []QualifiedRunCandidate{logic, security})
		if calls != 2 || len(run.Routes()) != 2 {
			t.Fatalf("distinct ZCode calls=%d routes=%d, want 2/2", calls, len(run.Routes()))
		}
	})
}

func TestFamilyQualificationRetainsRetryMitigatedRejectionOnSuccess(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	transient := currentQualifierProbeFailure(t, domain.FailureInvalidOutput, domain.DiagnosticCauseProviderExecutionFailed)
	qualifier := &familyDerivingQualifier{
		qualify: func(_ context.Context, request CurrentQualificationRequest) (CurrentQualificationResult, error) {
			result := syntheticFamilyQualificationResult(t, request, now)
			result.Observations = []ProviderQualificationObservation{
				rejectedQualificationObservation(request.Definition.Instance(), transient, true),
				qualifiedQualificationObservation(request.Definition.Instance()),
			}
			return result, nil
		},
	}
	registryFactory := qualifierRegistryFactory{registry: newAuthorityRegistry(t)}
	factory, err := NewQualifiedRunFactory(qualifier, registryFactory, qualifierClock{now: now})
	if err != nil {
		t.Fatal(err)
	}
	candidates := []QualifiedRunCandidate{
		authorityCandidateForFamilyRole(t, FamilyZCode, domain.RoleLogic),
		authorityCandidateForFamilyRole(t, FamilyZCode, domain.RoleSecurity),
	}
	run, err := factory.NewQualifiedRun(context.Background(), candidates)
	if err != nil {
		t.Fatalf("bounded retry mitigated family probe failed: %v", err)
	}
	if len(run.Routes()) != 2 {
		t.Fatalf("routes = %d, want 2 derived role routes", len(run.Routes()))
	}
	observations := run.QualificationObservations()
	if len(observations) != 3 {
		t.Fatalf("qualification observations = %#v, want [rejected(zcode-logic), qualified(zcode-logic), qualified(zcode-security)]", observations)
	}
	if observations[0].Outcome() != qualificationOutcomeRejected ||
		observations[0].Mitigation() != qualificationMitigationRetry ||
		observations[0].Cause() != domain.DiagnosticCauseProviderExecutionFailed ||
		observations[0].ProviderInstance() != "zcode-logic" {
		t.Fatalf("observations[0] = %#v, want retry-mitigated rejection for zcode-logic", observations[0])
	}
	if observations[1].Outcome() != qualificationOutcomeQualified || observations[1].ProviderInstance() != "zcode-logic" {
		t.Fatalf("observations[1] = %#v, want qualified for zcode-logic", observations[1])
	}
	if observations[2].Outcome() != qualificationOutcomeQualified || observations[2].ProviderInstance() != "zcode-security" {
		t.Fatalf("observations[2] = %#v, want qualified for zcode-security", observations[2])
	}
}

func TestRemapCurrentQualificationResultRebindsSiblingIdentity(t *testing.T) {
	expires := time.Unix(1_700_000_000, 0).UTC().Add(time.Minute)
	sourceIdentity := Identity{
		Family: FamilyZCode, Instance: "zcode-logic", ProfileGeneration: productionProfileGeneration,
		AdapterProfile: "zcode-logic", Version: "0.2.0", Executable: "/private/bin/herdr-zcode",
		ExecutableSHA256: "sha256:runtime", Launcher: "/private/bin/herdr-zcode", LauncherSHA256: "sha256:runtime",
		ApplicationVersion:      "4.0.0",
		ExecutionTargetIdentity: "snapshot", NamespaceLease: "zcode-logic:generation-1", NamespaceGeneration: "generation-1",
	}
	receipts := make([]Receipt, 0, len(ReceiptKinds()))
	for _, kind := range ReceiptKinds() {
		receipts = append(receipts, Receipt{Kind: kind, State: ReceiptPass, ExpiresAt: expires, Identity: sourceIdentity})
	}
	result := CurrentQualificationResult{
		VersionArgv: []string{"/private/bin/herdr-zcode", "--version", "--json"}, Version: "0.2.0",
		SupportedRoles: []domain.Role{domain.RoleLogic}, BaseRole: domain.RoleLogic, Receipts: receipts,
	}
	siblingIdentity := sourceIdentity
	siblingIdentity.Instance = "zcode-security"
	siblingIdentity.AdapterProfile = "zcode-security"
	siblingIdentity.NamespaceLease = "zcode-security:generation-2"
	siblingIdentity.NamespaceGeneration = "generation-2"
	remapped, err := remapCurrentQualificationResult(result, siblingIdentity, []domain.Role{domain.RoleSecurity}, domain.RoleSecurity)
	if err != nil || len(remapped.Receipts) != len(ReceiptKinds()) || remapped.Receipts[0].Identity != siblingIdentity {
		t.Fatalf("remap sibling identity = %+v, err=%v", remapped, err)
	}
}

func TestScheduleFamilyQualificationGroupsDoesNotDropNonEquivalentGroups(t *testing.T) {
	zcodeA := authorityCandidateForFamilyRole(t, FamilyZCode, domain.RoleLogic)
	zcodeB := withFamilyQualificationKey(authorityCandidateForFamilyRole(t, FamilyZCode, domain.RoleSecurity), "distinct-profile")
	grokA := authorityCandidateForFamilyRole(t, FamilyGrok, domain.RoleLogic)
	grokB := authorityCandidateForFamilyRole(t, FamilyGrok, domain.RoleSecurity)
	groups, err := groupCandidatesByFamilyRuntimeProfile([]QualifiedRunCandidate{zcodeA, zcodeB, grokA, grokB})
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 3 {
		t.Fatalf("groups = %d, want 3 non-equivalent family profiles", len(groups))
	}
	batches := scheduleFamilyQualificationGroups(groups)
	scheduled := 0
	for _, batch := range batches {
		scheduled += len(batch)
	}
	if scheduled != len(groups) {
		t.Fatalf("scheduled groups = %d from %#v, want %d", scheduled, batches, len(groups))
	}
}

func TestGrokInstancesShareEquivalentFamilyProfileKey(t *testing.T) {
	grokLogic := authorityCandidateForFamilyRole(t, FamilyGrok, domain.RoleLogic)
	grokSecurity := authorityCandidateForFamilyRole(t, FamilyGrok, domain.RoleSecurity)
	if grokLogic.Definition.FamilyQualificationKey() != grokSecurity.Definition.FamilyQualificationKey() {
		t.Fatal("equivalent Grok instances did not share one family profile key")
	}
}

func TestGrokSettingsPartitionFamilyQualification(t *testing.T) {
	providerDefault := authorityCandidateForFamilyRole(t, FamilyGrok, domain.RoleLogic)
	configured := withFamilyTestSettings(t, authorityCandidateForFamilyRole(t, FamilyGrok, domain.RoleSecurity), "grok-4.5")
	if providerDefault.Definition.FamilyQualificationKey() == configured.Definition.FamilyQualificationKey() {
		t.Fatal("different Grok settings shared qualification key")
	}
}

func authorityCandidateForFamilyRole(t *testing.T, family Family, role domain.Role) QualifiedRunCandidate {
	t.Helper()
	instance := string(family) + "-" + string(role)
	// Sibling role routes must share capability-relevant runtime fields, including
	// working directory, so family-profile deduplication can be exercised.
	version := "1.0.34"
	if familyGuidance, ok := Guidance(family); ok {
		version = familyGuidance.VerifiedLatest
	}
	definition, _ := authorityProbeDefinition(t, family, instance, version)
	limits, err := review.NewInvocationLimits(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return QualifiedRunCandidate{
		Profile:                 testDiscoveredProfile(definition),
		Definition:              definition,
		ExecutionTargetIdentity: "manifest-1",
		SupportedRoles:          []domain.Role{role},
		BaseRole:                role,
		Limits:                  limits,
	}
}

type familyDerivingQualifier struct {
	qualify func(context.Context, CurrentQualificationRequest) (CurrentQualificationResult, error)
}

func (qualifier *familyDerivingQualifier) QualifyCurrent(ctx context.Context, request CurrentQualificationRequest) (CurrentQualificationResult, error) {
	return qualifier.qualify(ctx, request)
}

func syntheticFamilyQualificationResult(t *testing.T, request CurrentQualificationRequest, now time.Time) CurrentQualificationResult {
	t.Helper()
	version := request.Definition.Version()
	if companion := request.Profile.ZCodeCompanion(); companion.Valid() {
		version = companion.Version
	} else if version == "" {
		version = "1.0.89"
	}
	identity := request.Identity
	identity.Version = version
	expires := now.Add(time.Minute)
	receipts := []Receipt{
		{Kind: ReceiptWorkspace, State: ReceiptPass, ExpiresAt: expires, Identity: identity},
		{Kind: ReceiptEnvironment, State: ReceiptPass, ExpiresAt: expires, Identity: identity},
		{Kind: ReceiptTransport, State: ReceiptPass, ExpiresAt: expires, Identity: identity},
		{Kind: ReceiptNativeReference, State: ReceiptPass, ExpiresAt: expires, Identity: identity},
		{Kind: ReceiptCapability, State: ReceiptPass, ExpiresAt: expires, Identity: identity},
		{Kind: ReceiptBaseRole, State: ReceiptPass, ExpiresAt: expires, Identity: identity},
		{Kind: ReceiptAssignment, State: ReceiptPass, ExpiresAt: expires, Identity: identity},
		{Kind: ReceiptSecurityPolicy, State: ReceiptPass, ExpiresAt: expires, Identity: identity},
	}
	roleReceipts := make([]CurrentRoleReceipt, 0, len(request.RequestedRoles))
	for _, role := range request.RequestedRoles {
		roleReceipts = append(roleReceipts, CurrentRoleReceipt{Role: role, State: ReceiptPass, Identity: identity})
	}
	argv := append(request.Profile.Argv(), "--version")
	if companion := request.Profile.ZCodeCompanion(); companion.Valid() {
		argv = append(argv, "--json")
		if companion.BundleOverride != "" {
			argv = append(argv, "--app-bundle", companion.BundleOverride)
		}
	}
	return CurrentQualificationResult{
		VersionArgv: argv, Version: version,
		Receipts: receipts, SupportedRoles: append([]domain.Role(nil), request.RequestedRoles...),
		RoleReceipts: roleReceipts, BaseRole: request.BaseRole,
		Observations: []ProviderQualificationObservation{qualifiedQualificationObservation(request.Definition.Instance())},
	}
}

type sharedZCodeExecutionRegistry struct {
	*qualifierRegistry
	observe func(context.Context, ports.ProviderInvocation) (ports.ProviderExecutionObservation, error)
}

func (registry *sharedZCodeExecutionRegistry) Observe(ctx context.Context, invocation ports.ProviderInvocation) (ports.ProviderExecutionObservation, error) {
	return registry.observe(ctx, invocation)
}

type sharedZCodeExecutionRegistryFactory struct {
	registries map[string]*sharedZCodeExecutionRegistry
}

func (factory *sharedZCodeExecutionRegistryFactory) NewProviderQualificationRegistry(_ context.Context, definitions []ports.ProviderRuntimeDefinition) (ports.ProviderQualificationRegistry, error) {
	if len(definitions) != 1 {
		return nil, errors.New("expected one runtime definition per qualification registry")
	}
	registry, ok := factory.registries[definitions[0].Instance()]
	if !ok {
		return nil, errors.New("missing test registry for " + definitions[0].Instance())
	}
	return registry, nil
}

func (factory *sharedZCodeExecutionRegistryFactory) RegistryFromConstructionError(error) (ports.ProviderQualificationRegistry, bool) {
	return nil, false
}

type qualifiedRunLiveAuthorityAdapter struct {
	run   *QualifiedRun
	plan  ExecutionPlan
	build BuildIdentity
}

func (authority *qualifiedRunLiveAuthorityAdapter) Provider() ports.ObservedReviewProvider {
	return authority.run.Registry()
}

func (authority *qualifiedRunLiveAuthorityAdapter) Planner() ExecutionPlanner {
	return sharedZCodeLivePlanner{plan: authority.plan}
}

func (authority *qualifiedRunLiveAuthorityAdapter) BuildIdentity() BuildIdentity {
	return authority.build
}

func (authority *qualifiedRunLiveAuthorityAdapter) QualificationObservations() []ProviderQualificationObservation {
	return authority.run.QualificationObservations()
}

func (authority *qualifiedRunLiveAuthorityAdapter) DrainTerminal(ctx context.Context) (QualifiedRunTerminalReceipt, error) {
	return authority.run.DrainTerminal(ctx)
}

type sharedZCodeLivePlanner struct{ plan ExecutionPlan }

func (planner sharedZCodeLivePlanner) PlanSelectedRoles(context.Context, []domain.Role) (ExecutionPlan, error) {
	return planner.plan.clone(), nil
}

type sharedZCodeLiveAuthorityFactory struct {
	factory    *QualifiedRunFactory
	candidates []QualifiedRunCandidate
	plan       ExecutionPlan
	build      BuildIdentity
	mu         sync.Mutex
	runs       int
}

func (factory *sharedZCodeLiveAuthorityFactory) NewQualifiedLiveRun(ctx context.Context, _ ports.LiveReviewExecution, _ RunSelection) (RunAuthority, error) {
	factory.mu.Lock()
	factory.runs++
	factory.mu.Unlock()
	run, err := factory.factory.NewQualifiedRun(ctx, factory.candidates)
	if err != nil {
		return nil, err
	}
	return &qualifiedRunLiveAuthorityAdapter{run: run, plan: factory.plan, build: factory.build}, nil
}

type sharedZCodeTestIDs struct {
	seq atomic.Uint64
}

func (ids *sharedZCodeTestIDs) nextSuffix() string {
	return fmt.Sprintf("%012x", ids.seq.Add(1))
}

func (ids *sharedZCodeTestIDs) NewSessionID(time.Time) (domain.SessionID, error) {
	return domain.ParseSessionID("s_019f5a09-5eec-7001-8001-" + ids.nextSuffix())
}

func (ids *sharedZCodeTestIDs) NewRunID(time.Time) (domain.RunID, error) {
	return domain.ParseRunID("r_019f5a09-5eec-7001-8001-" + ids.nextSuffix())
}

func (ids *sharedZCodeTestIDs) NewAttemptID(time.Time) (domain.AttemptID, error) {
	return domain.ParseAttemptID("a_019f5a09-5eec-7001-8001-" + ids.nextSuffix())
}

func (ids *sharedZCodeTestIDs) NewRoleTaskID(time.Time) (string, error) {
	return "rt_019f5a09-5eec-7001-8001-" + ids.nextSuffix(), nil
}

func (ids *sharedZCodeTestIDs) NewSourceInvocationID(time.Time) (string, error) {
	return "i_019f5a09-5eec-7001-8001-" + ids.nextSuffix(), nil
}

func (ids *sharedZCodeTestIDs) NewExecutionInvocationID(time.Time) (string, error) {
	return "019f5a09-5eec-7001-8001-" + ids.nextSuffix(), nil
}

type sharedZCodeCleanDetector struct{}

func (sharedZCodeCleanDetector) DetectReviewInput(context.Context, ports.ReviewInputChannel, string, []byte) (ports.ReviewInputDetection, error) {
	return ports.NewReviewInputDetection(ports.ReviewInputClean, "", 0)
}

func TestDerivedZCodeSiblingExecutionConfigurationFailureBlocksPublication(t *testing.T) {
	for _, diagnosticCode := range []string{"login_required", "zcode_model_selection"} {
		t.Run(diagnosticCode, func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0).UTC()
			logic := authorityCandidateForFamilyRole(t, FamilyZCode, domain.RoleLogic)
			security := authorityCandidateForFamilyRole(t, FamilyZCode, domain.RoleSecurity)
			candidates := []QualifiedRunCandidate{logic, security}

			var probeCalls atomic.Int32
			qualifier := &familyDerivingQualifier{
				qualify: func(_ context.Context, request CurrentQualificationRequest) (CurrentQualificationResult, error) {
					probeCalls.Add(1)
					return syntheticFamilyQualificationResult(t, request, now), nil
				},
			}

			var observedLogic, observedSecurity atomic.Int32
			registries := map[string]*sharedZCodeExecutionRegistry{
				"zcode-logic": {
					qualifierRegistry: guardRegistry(t, "zcode-logic", logic.Definition.RuntimeSafetyPolicyIdentity()),
					observe: func(_ context.Context, invocation ports.ProviderInvocation) (ports.ProviderExecutionObservation, error) {
						observedLogic.Add(1)
						raw := []byte(`{"schema_version":"mulgae-provider-review-output.v1","summary":"No logic findings.","completeness":"complete","limitations":[],"findings":[]}`)
						receipt, err := ports.NewStdinWriteReceipt(int64(invocation.InputIdentity().ByteLength()), int64(invocation.InputIdentity().ByteLength()), invocation.CompleteStdinSHA256(), true)
						if err != nil {
							return ports.ProviderExecutionObservation{}, err
						}
						code := 0
						process, err := ports.NewProcessObservation(raw, nil, &code, ports.ProcessTerminationExited, receipt, now, now.Add(time.Millisecond))
						if err != nil {
							return ports.ProviderExecutionObservation{}, err
						}
						result, err := ports.NewProviderResultForInput(raw, invocation.InputIdentity())
						if err != nil {
							return ports.ProviderExecutionObservation{}, err
						}
						return ports.NewSuccessfulProviderExecutionObservation(invocation, result, process)
					},
				},
				"zcode-security": {
					qualifierRegistry: guardRegistry(t, "zcode-security", security.Definition.RuntimeSafetyPolicyIdentity()),
					observe: func(_ context.Context, invocation ports.ProviderInvocation) (ports.ProviderExecutionObservation, error) {
						observedSecurity.Add(1)
						if diagnosticCode == "login_required" {
							return ports.NewPartialFailedProviderExecutionObservation(
								ports.ProviderExecutionStatusAuthentication, invocation, nil, nil,
								diagnosticCode, domain.DiagnosticCauseLoginRequired, "",
							)
						}
						receipt, err := ports.NewStdinWriteReceipt(int64(invocation.InputIdentity().ByteLength()), int64(invocation.InputIdentity().ByteLength()), invocation.CompleteStdinSHA256(), true)
						if err != nil {
							return ports.ProviderExecutionObservation{}, err
						}
						code := 1
						process, err := ports.NewProcessObservation(nil, []byte("configuration rejected"), &code, ports.ProcessTerminationExited, receipt, now, now.Add(time.Millisecond))
						if err != nil {
							return ports.ProviderExecutionObservation{}, err
						}
						return ports.NewFailedProviderExecutionObservationWithCause(
							ports.ProviderExecutionStatusConfigurationViolation,
							invocation,
							process,
							diagnosticCode,
							domain.DiagnosticCauseObservationInvalid,
							"",
						)
					},
				},
			}

			qualifiedFactory, err := NewQualifiedRunFactory(qualifier, &sharedZCodeExecutionRegistryFactory{registries: registries}, qualifierClock{now: now})
			if err != nil {
				t.Fatal(err)
			}

			limits, err := review.NewInvocationLimits(time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			logicRoute, err := ports.NewProviderRoute("zcode-logic")
			if err != nil {
				t.Fatal(err)
			}
			securityRoute, err := ports.NewProviderRoute("zcode-security")
			if err != nil {
				t.Fatal(err)
			}
			logicAssignment, err := review.NewScheduledAssignment(domain.RoleLogic, false, logicRoute)
			if err != nil {
				t.Fatal(err)
			}
			securityAssignment, err := review.NewScheduledAssignment(domain.RoleSecurity, false, securityRoute)
			if err != nil {
				t.Fatal(err)
			}
			logicRouteBudget, err := review.NewRouteBudget(logicRoute, limits)
			if err != nil {
				t.Fatal(err)
			}
			securityRouteBudget, err := review.NewRouteBudget(securityRoute, limits)
			if err != nil {
				t.Fatal(err)
			}
			logicBudget, err := review.NewRoleBudget(domain.RoleLogic, logicRouteBudget)
			if err != nil {
				t.Fatal(err)
			}
			securityBudget, err := review.NewRoleBudget(domain.RoleSecurity, securityRouteBudget)
			if err != nil {
				t.Fatal(err)
			}
			plan := ExecutionPlan{
				Assignments: []review.Assignment{logicAssignment, securityAssignment},
				Budgets:     []review.RoleBudget{logicBudget, securityBudget},
				Threshold:   domain.SeverityLow,
				MaxWorkers:  2,
				Ceilings:    review.DefaultHarnessCeilings(),
			}

			selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
			path, _ := ports.NewSafeRelativePath("source.go")
			target, _ := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, ports.GitObjectID{}, false, []ports.LiveSourceChange{{Kind: "included", After: path}})
			root, _ := ports.NewAnchoredRoot("/project")
			git, _ := ports.NewAnchoredRoot("/project/.git")
			neutral, _ := ports.NewAnchoredRoot("/neutral")
			credential, _ := ports.NewAnchoredRoot("/credentials")
			binding := ports.ProjectBindingObservation{
				Root: root, GitDirectory: git, CommonDirectory: git,
				RootIdentity:   ports.ProjectDirectoryIdentity{Device: 1, Inode: 2},
				GitIdentity:    ports.ProjectDirectoryIdentity{Device: 1, Inode: 3},
				CommonIdentity: ports.ProjectDirectoryIdentity{Device: 1, Inode: 3},
			}
			source := &serviceLiveSource{promptLiveReader: promptLiveReader{target: target, binding: binding}}
			build := BuildIdentity{Product: "mulgae", Version: "1.0.0", Module: "github.com/irootkernel/mulgae", VCSRevision: "abc123"}
			publisher := &serviceLivePublisher{t: t, source: source, stop: errors.New("unexpected publication")}
			calls := []string{}
			diagnostics := &serviceDiagnosticFactory{calls: &calls}
			common, err := LoadLiveReviewCommon(context.Background(), builtin.NewCatalog())
			if err != nil {
				t.Fatal(err)
			}
			authorityFactory := &sharedZCodeLiveAuthorityFactory{
				factory:    qualifiedFactory,
				candidates: candidates,
				plan:       plan,
				build:      build,
			}
			service, err := NewLiveService(LiveDependencies{
				Coordination:    testLiveCoordination(t),
				Sources:         serviceLiveOpener{source},
				ReviewerHome:    promptLiveHome{root: neutral},
				CredentialRoots: []ports.AnchoredRoot{credential},
				Admission:       serviceLiveAdmission{plan},
				Clock:           serviceClock{},
				IDs:             &sharedZCodeTestIDs{},
				Build:           build,
				Authority:       authorityFactory,
				Validator:       &validation.ReviewValidator{},
				Publication:     publisher,
				Templates:       mustServiceTemplates(t),
				Common:          common,
				Diagnostics:     diagnostics,
				Detector:        sharedZCodeCleanDetector{},
			})
			if err != nil {
				t.Fatal(err)
			}
			selection, err := NewRunSelection([]domain.Role{domain.RoleLogic, domain.RoleSecurity}, nil)
			if err != nil {
				t.Fatal(err)
			}

			result, err := service.Execute(context.Background(), LiveRequest{
				ProjectRoot: root, ArtifactRoot: root, Target: selector, Selection: selection,
			})
			if probeCalls.Load() != 1 {
				t.Fatalf("shared ZCode qualification calls=%d, want 1", probeCalls.Load())
			}
			if observedLogic.Load() != 1 || observedSecurity.Load() != 1 {
				t.Fatalf("execution observations logic=%d security=%d, want 1/1", observedLogic.Load(), observedSecurity.Load())
			}
			if diagnosticCode == "login_required" {
				if publisher.calls != 1 || !errors.Is(err, publisher.stop) {
					t.Fatalf("derived sibling login prevented a valid peer from reaching publication: %v", err)
				}
				return
			}
			var failure *domain.Failure
			if !errors.As(err, &failure) || failure.Class() != domain.FailureConfiguration {
				t.Fatalf("derived sibling configuration failure err = %v, want typed FailureConfiguration", err)
			}
			if publisher.calls != 0 {
				t.Fatalf("publisher calls = %d, want 0", publisher.calls)
			}
			if !reflect.DeepEqual(result, Result{}) {
				t.Fatalf("non-publishable result = %+v, want empty Result", result)
			}
		})
	}
}

type keyedTestRuntime struct {
	ports.ProviderRuntimeDefinition
	companion ports.ZCodeCompanionObservation
	key       string
}

func (runtime keyedTestRuntime) FamilyQualificationKey() string { return runtime.key }

func (runtime keyedTestRuntime) ZCodeCompanion() ports.ZCodeCompanionObservation {
	return runtime.companion
}

func withFamilyQualificationKey(candidate QualifiedRunCandidate, key string) QualifiedRunCandidate {
	candidate.Definition = keyedTestRuntime{candidate.Definition, candidate.Profile.ZCodeCompanion(), key}
	return candidate
}

func withFamilyTestSettings(t *testing.T, candidate QualifiedRunCandidate, model string) QualifiedRunCandidate {
	t.Helper()
	d := candidate.Definition
	spec := ports.ProviderRuntimeSpec{
		Family: d.Family(), Instance: d.Instance(), Version: d.Version(),
		Executable: d.Executable(), ExecutableSHA256: d.ExecutableSHA256(), Launcher: d.Launcher(), LauncherSHA256: d.LauncherSHA256(),
		ZCodeCompanion: candidate.Profile.ZCodeCompanion(), ApplicationVersion: d.ApplicationVersion(),
		ProfileID: d.ProfileID(), ProfileGeneration: d.ProfileGeneration(),
		RuntimeSafetyPolicyIdentity: d.RuntimeSafetyPolicyIdentity(), Timeout: d.Timeout(),
	}
	if candidate.Profile.Family() == FamilyZCode {
		spec.ZCodeModel = model
	} else {
		spec.GrokModel = model
	}
	definition, err := (providercli.RuntimeBuilder{}).BuildProductionRuntime(spec)
	if err != nil {
		t.Fatal(err)
	}
	candidate.Definition = definition
	return candidate
}
