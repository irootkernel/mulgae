package reviewrun

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/app/review"

	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
)

func TestCoordinatorNonPublishableFailurePrecedence(t *testing.T) {
	got := reduceNonPublishableCoordinatorFailures(
		domain.FailureCancelled,
		domain.FailureProviderUnavailable,
		domain.FailureArtifact,
		domain.FailureSecurityPolicy,
	)
	if got != domain.FailureSecurityPolicy {
		t.Fatalf("non-publishable failure = %q, want %q", got, domain.FailureSecurityPolicy)
	}
	if got := reduceNonPublishableCoordinatorFailures(domain.FailureTimeout, domain.FailureInvalidOutput); got != "" {
		t.Fatalf("publishable operational failures reduced to %q", got)
	}
}

func TestProviderExecutionFailuresAreSafeAndCanonical(t *testing.T) {
	security, err := NewProviderExecutionFailure(
		"zcode-default",
		domain.RoleSecurity,
		string(review.AttemptConditionUnrepairableProviderOutput),
		domain.FailureInvalidOutput,
	)
	if err != nil {
		t.Fatal(err)
	}
	logic, err := NewProviderExecutionFailure(
		"zcode-default",
		domain.RoleLogic,
		string(review.AttemptConditionInternalInvariant),
		domain.FailureInternal,
	)
	if err != nil {
		t.Fatal(err)
	}
	aggregate := NewProviderExecutionFailuresError([]TerminalProviderFailure{security, logic})
	failures, ok := ProviderExecutionFailuresFromError(aggregate)
	if !ok || len(failures) != 2 || failures[0].ProviderInstance() != "zcode-default" ||
		failures[0].Role() != domain.RoleLogic || failures[0].FailureClass() != domain.FailureInternal ||
		failures[1].ProviderInstance() != "zcode-default" ||
		failures[1].Role() != domain.RoleSecurity || failures[1].FailureClass() != domain.FailureInvalidOutput {
		t.Fatalf("provider execution failures = %#v, present=%t", failures, ok)
	}
	if _, err := NewProviderExecutionFailure(
		"zcode-default",
		domain.RoleLogic,
		"provider-supplied free form text",
		domain.FailureSecurityPolicy,
	); err == nil {
		t.Fatal("free-form provider execution reason was accepted")
	}
}

func TestProviderExecutionFailurePreservesOnlySafeTimeoutFacts(t *testing.T) {
	facts, err := review.NewProviderTimeoutFacts(30*time.Minute, 30*time.Minute+125*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	failure, err := NewProviderExecutionFailureWithTimeoutFacts(
		"zcode-logic", domain.RoleLogic, string(review.AttemptConditionProviderTimeout), domain.FailureTimeout, facts,
	)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := failure.ProviderTimeoutFacts()
	if !ok || got.ConfiguredTimeout() != 30*time.Minute || got.Elapsed() != 30*time.Minute+125*time.Millisecond {
		t.Fatalf("timeout facts = %#v/%t", got, ok)
	}
	if _, err := NewProviderExecutionFailureWithTimeoutFacts(
		"zcode-logic", domain.RoleLogic, string(review.AttemptConditionProviderOutputMissing), domain.FailureInvalidOutput, facts,
	); err == nil {
		t.Fatal("timeout facts were accepted for a non-timeout failure")
	}
}

func TestProviderLoginRequiredProvidersIncludeTerminalExecutionFacts(t *testing.T) {
	login, err := NewProviderExecutionFailure("zcode-default", domain.RoleSecurity, string(review.AttemptConditionLoginRequired), domain.FailureAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, err := NewProviderExecutionFailure("zcode-default", domain.RoleLogic, string(review.AttemptConditionCancelled), domain.FailureCancelled)
	if err != nil {
		t.Fatal(err)
	}
	providers, ok := ProviderLoginRequiredProvidersFromError(NewProviderExecutionFailuresError([]TerminalProviderFailure{cancelled, login}))
	if !ok || len(providers) != 1 || providers[0] != "zcode-default" {
		t.Fatalf("execution login providers = %v, present=%t", providers, ok)
	}
}

func TestCoordinatorExecutionFailureWithLogin(t *testing.T) {
	fact := func(provider string, role domain.Role, reason review.AttemptCondition, class domain.FailureClass) TerminalProviderFailure {
		t.Helper()
		failure, err := NewProviderExecutionFailure(provider, role, string(reason), class)
		if err != nil {
			t.Fatal(err)
		}
		return failure
	}
	login := fact("zcode-security", domain.RoleSecurity, review.AttemptConditionLoginRequired, domain.FailureAuthentication)
	secondLogin := fact("grok-logic", domain.RoleLogic, review.AttemptConditionLoginRequired, domain.FailureAuthentication)
	duplicateLogin := fact("zcode-security", domain.RoleTesting, review.AttemptConditionLoginRequired, domain.FailureAuthentication)
	err := terminalExecutionFailure("", 0, []TerminalProviderFailure{login, duplicateLogin, secondLogin})
	providers, ok := ProviderLoginRequiredProvidersFromError(err)
	if !ok || !slices.Equal(providers, []string{"grok-logic", "zcode-security"}) {
		t.Fatalf("multi-provider login = %v / %v", providers, err)
	}
	for _, local := range []struct {
		reason review.AttemptCondition
		class  domain.FailureClass
	}{
		{review.AttemptConditionQuota, domain.FailureQuota},
		{review.AttemptConditionRateLimit, domain.FailureRateLimit},
		{review.AttemptConditionProviderUnavailable, domain.FailureProviderUnavailable},
		{review.AttemptConditionProviderTimeout, domain.FailureTimeout},
	} {
		other := fact("grok-logic", domain.RoleLogic, local.reason, local.class)
		for _, order := range [][]TerminalProviderFailure{{login, other}, {other, login}} {
			err := terminalExecutionFailure("", 0, order)
			facts, _ := ProviderExecutionFailuresFromError(err)
			providers, ok := ProviderLoginRequiredProvidersFromError(err)
			if !ok || !errors.Is(err, ports.ErrProviderLoginRequired) || !slices.Equal(providers, []string{"zcode-security"}) ||
				!slices.Equal(facts, []TerminalProviderFailure{other, login}) || runtimeDiagnosticFailureClass(err) != domain.FailureAuthentication {
				t.Fatalf("mixed %s outcome = %v / %v / %v", local.class, err, providers, facts)
			}
		}
	}
	if err := terminalExecutionFailure("", 1, []TerminalProviderFailure{login}); err != nil {
		t.Fatalf("accepted peer blocked: %v", err)
	}
	mismatched := fact("grok-logic", domain.RoleLogic, review.AttemptConditionLoginRequired, domain.FailureProviderUnavailable)
	if err := terminalExecutionFailure("", 0, []TerminalProviderFailure{mismatched}); err != nil {
		t.Fatalf("untrusted login fact was accepted: %v", err)
	}
	for _, protected := range []domain.FailureClass{domain.FailureInternal, domain.FailureSecurityPolicy, domain.FailureArtifact, domain.FailureCancelled, domain.FailureConfiguration} {
		for _, accepted := range []int{0, 1} {
			err := terminalExecutionFailure(reduceNonPublishableCoordinatorFailures(login.FailureClass(), protected), accepted, []TerminalProviderFailure{login})
			if runtimeDiagnosticFailureClass(err) != protected || errors.Is(err, ports.ErrProviderLoginRequired) {
				t.Fatalf("protected class %s was hidden: %v", protected, err)
			}
		}
	}
}

func TestCoordinatorExecutionFailureRetainsRunCancellationWithTerminalLogin(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		t.Run(fmt.Sprintf("accepted=%t", accepted), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			roles := []domain.Role{domain.RoleLogic, domain.RoleSecurity}
			selection, err := NewRunSelection(roles, nil)
			if err != nil {
				t.Fatal(err)
			}
			plan := reviewRunPlan(t, roles)
			plan.Ceilings = review.DefaultHarnessCeilings()
			receipt, err := validatePlan(plan, roles)
			if err != nil {
				t.Fatal(err)
			}
			clock, ids := serviceClock{}, &sharedZCodeTestIDs{}
			identity, err := issueRootRunIdentity(clock, ids, selection)
			if err != nil {
				t.Fatal(err)
			}
			target, err := domain.NewTargetIdentity(domain.TargetIdentityInput{Kind: domain.TargetStdin, SHA256: strings.Repeat("a", 64)})
			if err != nil {
				t.Fatal(err)
			}
			run, err := newRootReviewRun(identity, target, plan.Assignments)
			if err != nil {
				t.Fatal(err)
			}
			root, err := ports.NewAnchoredRoot("/project")
			if err != nil {
				t.Fatal(err)
			}
			var calls []string
			remaining := len(roles)
			factory := &serviceDiagnosticFactory{calls: &calls, emitCheck: func(_ context.Context, event domain.RuntimeDiagnosticEventCode) {
				if event == domain.DiagnosticRolePathCompleted {
					remaining--
					if remaining == 0 {
						cancel()
					}
				}
			}}
			diagnostics, err := openRuntimeDiagnosticLifecycle(ctx, factory, root, identity, roles, clock, ports.UnknownRunAdmission())
			if err != nil {
				t.Fatal(err)
			}
			runtime := serviceCoordinatorInvocation(func(job review.InvocationJob) review.AttemptOutcome {
				condition := review.AttemptConditionLoginRequired
				if job.Role() == domain.RoleLogic {
					if accepted {
						output, err := review.NewValidatedRoleOutput(job.Role(), job.Route().ProviderInstance(), job.Target(), nil, "complete", nil)
						if err != nil {
							t.Fatal(err)
						}
						outcome, err := review.NewAttemptOutcome(job, &output, nil)
						if err != nil {
							t.Fatal(err)
						}
						return outcome
					}
					condition = review.AttemptConditionQuota
				}
				outcome, err := review.NewAttemptOutcome(job, nil, &condition)
				if err != nil {
					t.Fatal(err)
				}
				return outcome
			})
			coordinator, err := review.NewCoordinatorWithRuntimeDiagnostics(clock, ids, runtime, plan.MaxWorkers, receipt, diagnostics.Sink())
			if err != nil {
				t.Fatal(err)
			}
			result, err := coordinator.ExecuteRun(ctx, &run, plan.Assignments, plan.Threshold, plan.Policy)
			if err != nil || result.RunState() != domain.RunCancelled {
				t.Fatalf("coordinator did not produce a cancelled snapshot: %s / %v", result.RunState(), err)
			}
			summaries := result.RoleSummaries()
			if len(summaries) != 2 || summaries[0].Valid() != accepted ||
				summaries[0].FailureClass() == domain.FailureCancelled || summaries[1].ReasonCode() != "login_required" {
				t.Fatalf("fixture did not settle the expected roles before cancellation: %+v", summaries)
			}

			err = CoordinatorExecutionFailure(result)
			facts, _ := ProviderExecutionFailuresFromError(err)
			providers, login := ProviderLoginRequiredProvidersFromError(err)
			if runtimeDiagnosticFailureClass(err) != domain.FailureCancelled || errors.Is(err, ports.ErrProviderLoginRequired) ||
				!login || !slices.Equal(providers, []string{"provider.security"}) ||
				!slices.ContainsFunc(facts, func(fact TerminalProviderFailure) bool {
					return fact.Role() == domain.RoleSecurity && fact.LoginRequired()
				}) {
				t.Fatalf("reducer lost cancellation precedence or login facts: %v / %+v", err, facts)
			}
		})
	}
}

type serviceCoordinatorInvocation func(review.InvocationJob) review.AttemptOutcome

func (invoke serviceCoordinatorInvocation) Invoke(_ context.Context, job review.InvocationJob) review.AttemptOutcome {
	return invoke(job)
}

func TestDefaultTemplateSetContainsProductionReviewRoles(t *testing.T) {
	templates, err := LoadDefaultTemplateSet(context.Background(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range domain.FixedRoleOrder() {
		layer, ok := templates.RoleTemplate(role)
		if !ok || layer.ID() != "builtin:roles/"+string(role) || layer.Version() != "1" {
			t.Fatalf("template for %s = %#v, present=%t", role, layer, ok)
		}
	}
	if templates.Common().Version() != "1" || templates.ReviewRun().Version() != "1" || templates.JSONOutput().Version() != "1" || templates.Repair().Version() != "1" {
		t.Fatal("default template versions are not explicit")
	}
}

func TestProviderReviewWirePromptRetainsOptionalJSONNestedContract(t *testing.T) {
	t.Parallel()
	assetID, err := ports.ParseAssetID("sot:prompts/root-review/output-provider-review-wire.v1.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := builtin.NewCatalog().Read(context.Background(), assetID)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 || raw[len(raw)-1] == '\n' {
		t.Fatalf("wire prompt trailing byte = %q, want non-empty without EOF LF", raw[len(raw)-1:])
	}
	text := string(raw)
	if !strings.Contains(text, "Markdown is the primary success form") ||
		!strings.Contains(text, "Optional exact JSON compatibility branch:") ||
		!strings.Contains(text, "Otherwise return Markdown only") {
		t.Fatal("wire prompt lost Markdown-primary / optional JSON branch framing")
	}
	for _, required := range []string{
		`schema_version: exactly "mulgae-provider-review-output.v1"`,
		"Top level: exactly schema_version, summary, completeness, limitations, findings.",
		"Each finding has exactly severity, title, description, evidence, recommendation, confidence.",
		"severity: exactly one of info, low, medium, high, critical, blocker.",
		"evidence: array of 1..20 objects; each has current and may include visual.",
		"current has exactly path, line_start, line_end, side, quote.",
		"side: exactly base, head, worktree, or index.",
		`quote: meaningful exact target bytes for that inclusive range, represented as a JSON string; include every selected line's terminating LF as \n when the target line has one, including the final selected line.`,
		"For artist findings, visual has path, sha256, and bbox with non-negative x and y plus positive width and height.",
		`Do not emit target_sha256, verification, source, any session/run/attempt/review/finding ID, role/provider identity, lifecycle/evidence state, verdict/coverage/CI/publication state, hashes, or any other field.`,
		`Mulgae injects target_sha256 and verification="claimed"`,
		"Before returning, silently perform this final output check:",
		"every evidence quote exactly matches the selected target lines and includes each terminating LF as \\n",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("optional JSON branch omitted nested requirement %q", required)
		}
	}
}

type packetDetectorFake struct {
	detection   ports.ReviewInputDetection
	packet      []byte
	detectorErr error
}

func (fake *packetDetectorFake) DetectReviewInput(_ context.Context, channel ports.ReviewInputChannel, _ string, bytes []byte) (ports.ReviewInputDetection, error) {
	if channel != ports.ReviewInputPacket {
		return ports.ReviewInputDetection{}, errors.New("unexpected detector channel")
	}
	fake.packet = append([]byte(nil), bytes...)
	return fake.detection, fake.detectorErr
}

type observedProviderFake struct{ calls int }

func (fake *observedProviderFake) Observe(context.Context, ports.ProviderInvocation) (ports.ProviderExecutionObservation, error) {
	fake.calls++
	return ports.ProviderExecutionObservation{}, nil
}

type serviceContextKey struct{}
type serviceClock struct{}

func (serviceClock) Now() time.Time { return time.Date(2026, 7, 19, 12, 0, 0, 0, time.UTC) }

type serviceCoordinatorRuntime struct{}

func (serviceCoordinatorRuntime) Invoke(context.Context, review.InvocationJob) review.AttemptOutcome {
	return review.AttemptOutcome{}
}

type serviceIDs struct {
	calls  *[]string
	runErr error
}

func (ids *serviceIDs) NewSessionID(time.Time) (domain.SessionID, error) {
	if ids.calls != nil {
		*ids.calls = append(*ids.calls, "session")
	}
	id, _ := domain.ParseSessionID("s_019f5a09-5eec-7001-8001-000000000001")
	return id, nil
}
func (ids *serviceIDs) NewRunID(time.Time) (domain.RunID, error) {
	if ids.calls != nil {
		*ids.calls = append(*ids.calls, "run")
	}
	if ids.runErr != nil {
		return domain.RunID{}, ids.runErr
	}
	id, _ := domain.ParseRunID("r_019f5a09-5eec-7001-8001-000000000002")
	return id, nil
}
func (*serviceIDs) NewAttemptID(time.Time) (domain.AttemptID, error) {
	return domain.AttemptID{}, errors.New("unexpected attempt")
}
func (*serviceIDs) NewRoleTaskID(time.Time) (string, error) {
	return "", errors.New("unexpected role task")
}
func (*serviceIDs) NewSourceInvocationID(time.Time) (string, error) {
	return "", errors.New("unexpected source invocation")
}
func (*serviceIDs) NewExecutionInvocationID(time.Time) (string, error) {
	return "", errors.New("unexpected execution invocation")
}

type serviceDiagnosticFactory struct {
	mu               sync.Mutex
	calls            *[]string
	openErr          error
	finalizeErr      error
	refuseEvent      domain.RuntimeDiagnosticEventCode
	refusal          error
	refusals         int
	events           []domain.RuntimeDiagnosticEventCode
	inputs           []domain.RuntimeDiagnosticEventInput
	finalizeRequests []ports.RuntimeDiagnosticFinalizeRequest
	emitCheck        func(context.Context, domain.RuntimeDiagnosticEventCode)
}

func (factory *serviceDiagnosticFactory) Open(_ context.Context, request ports.RuntimeDiagnosticOpenRequest) (ports.RuntimeDiagnosticSink, error) {
	factory.mu.Lock()
	*factory.calls = append(*factory.calls, "sink")
	openErr := factory.openErr
	factory.mu.Unlock()
	if openErr != nil {
		return nil, openErr
	}
	sink, err := binaryfixture.NewInMemoryRuntimeDiagnosticSink(request)
	if err != nil {
		return nil, err
	}
	return &serviceDiagnosticSink{RuntimeDiagnosticSink: sink, factory: factory}, nil
}

type serviceDiagnosticSink struct {
	ports.RuntimeDiagnosticSink
	factory *serviceDiagnosticFactory
}

func (sink *serviceDiagnosticSink) Emit(ctx context.Context, draft domain.RuntimeDiagnosticEventDraft) (domain.RuntimeDiagnosticEvent, error) {
	event := draft.Input().Event
	sink.factory.mu.Lock()
	emitCheck := sink.factory.emitCheck
	sink.factory.mu.Unlock()
	if emitCheck != nil {
		emitCheck(ctx, event)
	}
	sink.factory.mu.Lock()
	if sink.factory.refuseEvent != "" && event == sink.factory.refuseEvent && sink.factory.refusals == 0 {
		sink.factory.refusals++
		refusal := sink.factory.refusal
		sink.factory.mu.Unlock()
		return domain.RuntimeDiagnosticEvent{}, refusal
	}
	sink.factory.events = append(sink.factory.events, event)
	sink.factory.inputs = append(sink.factory.inputs, draft.Input())
	sink.factory.mu.Unlock()
	return sink.RuntimeDiagnosticSink.Emit(ctx, draft)
}

func (sink *serviceDiagnosticSink) Finalize(ctx context.Context, request ports.RuntimeDiagnosticFinalizeRequest) (ports.RuntimeDiagnosticFinalizeResult, error) {
	sink.factory.mu.Lock()
	sink.factory.finalizeRequests = append(sink.factory.finalizeRequests, request)
	finalizeErr := sink.factory.finalizeErr
	sink.factory.mu.Unlock()
	if finalizeErr != nil {
		return ports.RuntimeDiagnosticFinalizeResult{}, finalizeErr
	}
	return sink.RuntimeDiagnosticSink.Finalize(ctx, request)
}

type serviceAuthority struct {
	calls                *[]string
	terminal             QualifiedRunTerminalReceipt
	drainErrors          []error
	drains               int
	cancelPlan           func()
	drainCheck           func(context.Context)
	drainTerminalOnError bool
	invalidProvider      bool
	plan                 *ExecutionPlan
}

func (authority *serviceAuthority) Provider() ports.ObservedReviewProvider {
	if authority.invalidProvider {
		return nil
	}
	return &observedProviderFake{}
}
func (authority *serviceAuthority) Planner() ExecutionPlanner {
	return servicePlanner{calls: authority.calls, cancel: authority.cancelPlan, plan: authority.plan}
}
func (authority *serviceAuthority) BuildIdentity() BuildIdentity {
	return BuildIdentity{Product: "mulgae", Version: "1.0.0", Module: "github.com/irootkernel/mulgae", VCSRevision: "abc123"}
}
func (authority *serviceAuthority) DrainTerminal(ctx context.Context) (QualifiedRunTerminalReceipt, error) {
	*authority.calls = append(*authority.calls, "drain")
	if authority.drainCheck != nil {
		authority.drainCheck(ctx)
	}
	index := authority.drains
	authority.drains++
	if index < len(authority.drainErrors) && authority.drainErrors[index] != nil {
		if authority.drainTerminalOnError {
			return authority.terminal, authority.drainErrors[index]
		}
		return QualifiedRunTerminalReceipt{}, authority.drainErrors[index]
	}
	return authority.terminal, nil
}

type servicePlanner struct {
	calls  *[]string
	cancel func()
	plan   *ExecutionPlan
}

func (planner servicePlanner) PlanSelectedRoles(ctx context.Context, _ []domain.Role) (ExecutionPlan, error) {
	*planner.calls = append(*planner.calls, "plan")
	if planner.cancel != nil {
		planner.cancel()
	}
	if err := ctx.Err(); err != nil {
		return ExecutionPlan{}, err
	}
	if planner.plan != nil {
		return planner.plan.clone(), nil
	}
	return ExecutionPlan{}, errors.New("planning failed")
}

func mustServiceTemplates(t *testing.T) review.TemplateSet {
	t.Helper()
	templates, err := LoadDefaultTemplateSet(context.Background(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	return templates
}

func serviceQualifiedTerminal(t *testing.T) QualifiedRunTerminalReceipt {
	t.Helper()
	namespace := acquiredProviderNamespaceTerminalReceipt(t, "provider", "generation")
	aggregate := mustProviderRunTerminalReceipt(t, namespace)
	terminal, err := newQualifiedRunTerminalReceipt([]qualifiedProviderEvidence{{identity: Identity{
		Family: FamilyZCode, Instance: "provider", ProfileGeneration: "profile", AdapterProfile: "adapter", Version: "0.16.5",
		Executable: "/private/bin/provider", ExecutableSHA256: "sha256", Launcher: "/private/bin/provider", LauncherSHA256: "sha256",
		ApplicationVersion: "3.12.3", ApplicationMetadata: "/Applications/ZCode.app/Contents/Info.plist", ApplicationMetadataSHA256: "sha256:application",
		ExecutionTargetIdentity: "manifest", NamespaceLease: "lease", NamespaceGeneration: "generation",
	}, qualificationReceiptIDs: []string{"qualification"}, packetTransportReceiptIDs: []string{"transport"}}}, aggregate)
	if err != nil {
		t.Fatal(err)
	}
	return terminal
}

type stagingObservedProviderFake struct {
	observedProviderFake
}

func (fake *stagingObservedProviderFake) ProviderOutputStagingDestination(
	providerInstance string,
	attemptID domain.AttemptID,
	purpose ports.ProviderInvocationPurpose,
) (ports.StagedOutputDestination, ports.ProviderOutputTransport, bool) {
	if providerInstance != "zcode-logic" {
		return ports.StagedOutputDestination{}, ports.ProviderOutputTransportStdout, true
	}
	ordinal := 0
	if purpose == ports.ProviderInvocationRepair {
		ordinal = 1
	}
	destination, err := ports.NewStagedOutputDestination(
		fmt.Sprintf("/scratch/output/%s-%d", attemptID.String(), ordinal), "role-report.md",
	)
	if err != nil {
		return ports.StagedOutputDestination{}, ports.ProviderOutputTransportStdout, false
	}
	return destination, ports.ProviderOutputTransportStagedFile, true
}
