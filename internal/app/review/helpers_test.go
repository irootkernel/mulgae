package review

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/prompt"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"io"
	"strings"
	"testing"
	"time"
)

type preparationRuntime struct {
	prepare func(context.Context, []InvocationJob) error
	invoke  func(InvocationJob) AttemptOutcome
}

func (runtime *preparationRuntime) PrepareInitial(ctx context.Context, jobs []InvocationJob) error {
	return runtime.prepare(ctx, jobs)
}
func (runtime *preparationRuntime) Invoke(_ context.Context, job InvocationJob) AttemptOutcome {
	return runtime.invoke(job)
}

func coordinatorTypesRoute(t *testing.T, providerInstance string) ports.ProviderRoute {
	t.Helper()
	route, err := ports.NewProviderRoute(providerInstance)
	if err != nil {
		t.Fatalf("NewProviderRoute() error = %v", err)
	}
	return route
}

func coordinatorTypesAttemptID(t *testing.T, suffix int) domain.AttemptID {
	t.Helper()

	value := fmt.Sprintf("a_00000000-0000-7000-8000-%012d", suffix)
	attemptID, err := domain.ParseAttemptID(value)
	if err != nil {
		t.Fatalf("ParseAttemptID() error = %v", err)
	}
	return attemptID
}
func coordinatorTypesTarget(t *testing.T, suffix int) domain.TargetIdentity {
	t.Helper()

	target, err := domain.NewTargetIdentity(domain.TargetIdentityInput{
		Kind:   domain.TargetStdin,
		SHA256: fmt.Sprintf("%064x", suffix),
	})
	if err != nil {
		t.Fatalf("NewTargetIdentity() error = %v", err)
	}
	return target
}

func coordinatorTypesJob(t *testing.T, role domain.Role, providerInstance string, ordinal uint64) InvocationJob {
	t.Helper()

	job, err := NewInvocationJob(
		role,
		coordinatorTypesRoute(t, providerInstance),
		coordinatorTypesTarget(t, 1),
		coordinatorTypesLimits(t),
		coordinatorTypesAttemptID(t, int(ordinal)),
		domain.InvocationInitial,
		ordinal,
	)
	if err != nil {
		t.Fatalf("NewInvocationJob() error = %v", err)
	}
	return job
}
func coordinatorTypesLimits(t *testing.T) InvocationLimits {
	t.Helper()

	limits, err := NewInvocationLimits(time.Second)
	if err != nil {
		t.Fatalf("NewInvocationLimits() error = %v", err)
	}
	return limits
}

type coordinatorTypesNilRuntime struct{}

func (*coordinatorTypesNilRuntime) Invoke(context.Context, InvocationJob) AttemptOutcome {
	return AttemptOutcome{}
}

type templateLiveReader struct {
	binding ports.ProjectBindingObservation
	target  ports.LiveSourceTarget
	bySide  map[domain.LiveSourceSide][]ports.SafeRelativePath
}

func (reader *templateLiveReader) Root() ports.AnchoredRoot       { return reader.binding.Root }
func (reader *templateLiveReader) Target() ports.LiveSourceTarget { return reader.target }
func (reader *templateLiveReader) RevalidateExecution(context.Context) (ports.ProjectBindingObservation, error) {
	return reader.binding, nil
}
func (reader *templateLiveReader) List(_ context.Context, side domain.LiveSourceSide) ([]ports.SafeRelativePath, error) {
	return append([]ports.SafeRelativePath(nil), reader.bySide[side]...), nil
}
func (*templateLiveReader) Read(context.Context, domain.LiveSourceSide, ports.SafeRelativePath) (ports.LiveSourceFile, error) {
	return ports.LiveSourceFile{}, fmt.Errorf("unexpected live read during template composition")
}
func (*templateLiveReader) AdmitPath(context.Context, domain.LiveSourceSide, ports.SafeRelativePath) error {
	return fmt.Errorf("unexpected live path admission during template composition")
}
func (*templateLiveReader) Close() error { return nil }

type templateLiveHome struct {
	ports.ReviewerHome
	root ports.AnchoredRoot
}

func (home templateLiveHome) Root() ports.AnchoredRoot { return home.root }
func (templateLiveHome) Revalidate() error             { return nil }
func (templateLiveHome) Guide() []byte                 { return []byte("Shared reviewer guide fixture.") }

type failingRecordingSink struct {
	*requirementsRecordingSink
	failEmitEvent domain.RuntimeDiagnosticEventCode
	emitErr       error
	persistRawErr error
	replaceErr    error
}

func (sink *failingRecordingSink) Emit(ctx context.Context, draft domain.RuntimeDiagnosticEventDraft) (domain.RuntimeDiagnosticEvent, error) {
	if sink.emitErr != nil && (sink.failEmitEvent == "" || draft.Input().Event == sink.failEmitEvent) {
		return domain.RuntimeDiagnosticEvent{}, sink.emitErr
	}
	return sink.requirementsRecordingSink.Emit(ctx, draft)
}

func (sink *failingRecordingSink) PersistRaw(ctx context.Context, request ports.RuntimeDiagnosticRawRequest) (ports.RuntimeDiagnosticRawResult, error) {
	if sink.persistRawErr != nil {
		return ports.RuntimeDiagnosticRawResult{}, sink.persistRawErr
	}
	return sink.requirementsRecordingSink.PersistRaw(ctx, request)
}

func (sink *failingRecordingSink) ReplaceInvocationStatus(ctx context.Context, status ports.RuntimeDiagnosticInvocationStatus) error {
	if sink.replaceErr != nil {
		return sink.replaceErr
	}
	return sink.requirementsRecordingSink.ReplaceInvocationStatus(ctx, status)
}

type funcObservedProvider struct {
	observe func(context.Context, ports.ProviderInvocation) (ports.ProviderExecutionObservation, error)
}

func (p *funcObservedProvider) Observe(ctx context.Context, invocation ports.ProviderInvocation) (ports.ProviderExecutionObservation, error) {
	return p.observe(ctx, invocation)
}

type runtimeLiveReader struct {
	coordinatorLiveReader
	binding      ports.ProjectBindingObservation
	err          error
	onRevalidate func()
}

func (reader *runtimeLiveReader) Root() ports.AnchoredRoot { return reader.binding.Root }
func (reader *runtimeLiveReader) RevalidateExecution(context.Context) (ports.ProjectBindingObservation, error) {
	if reader.onRevalidate != nil {
		reader.onRevalidate()
	}
	return reader.binding, reader.err
}

type runtimeLiveHome struct {
	ports.ReviewerHome
	root ports.AnchoredRoot
}

func (home runtimeLiveHome) Root() ports.AnchoredRoot { return home.root }
func (runtimeLiveHome) Revalidate() error             { return nil }

type providerRuntimeDiagnosticResolver struct {
	runID domain.RunID
	sink  ports.RuntimeDiagnosticSink
}

func (resolver providerRuntimeDiagnosticResolver) RuntimeDiagnosticSink(runID domain.RunID) (ports.RuntimeDiagnosticSink, bool) {
	return resolver.sink, resolver.sink != nil && runID == resolver.runID
}

type providerRuntimeRawSink struct {
	streams map[domain.RuntimeDiagnosticStream][]byte
	events  []domain.RuntimeDiagnosticEventCode
}

type providerRuntimeDropSink struct {
	providerRuntimeRawSink
	result ports.RuntimeDiagnosticRawResult
	err    error
}

type providerRuntimeEventSink struct {
	providerRuntimeRawSink
	sequence uint64
	err      error
	input    domain.RuntimeDiagnosticEventInput
}

type providerRuntimeInvocationStatusSink struct {
	providerRuntimeRawSink
	sequence uint64
	status   ports.RuntimeDiagnosticInvocationStatus
	replaced bool
}

func (sink *providerRuntimeInvocationStatusSink) Emit(_ context.Context, draft domain.RuntimeDiagnosticEventDraft) (domain.RuntimeDiagnosticEvent, error) {
	sink.events = append(sink.events, draft.Input().Event)
	sink.sequence++
	return domain.StampRuntimeDiagnosticEvent(draft, sink.sequence, time.Date(2026, time.August, 6, 12, 0, 0, 0, time.UTC), sink.sequence)
}

func (sink *providerRuntimeInvocationStatusSink) ReplaceInvocationStatus(_ context.Context, status ports.RuntimeDiagnosticInvocationStatus) error {
	sink.status, sink.replaced = status, true
	return nil
}

func (sink *providerRuntimeEventSink) Emit(_ context.Context, draft domain.RuntimeDiagnosticEventDraft) (domain.RuntimeDiagnosticEvent, error) {
	sink.input = draft.Input()
	if sink.err != nil {
		return domain.RuntimeDiagnosticEvent{}, sink.err
	}
	return domain.StampRuntimeDiagnosticEvent(draft, sink.sequence, time.Date(2026, time.August, 6, 12, 0, 0, 0, time.UTC), 1)
}

func (sink *providerRuntimeDropSink) PersistRaw(context.Context, ports.RuntimeDiagnosticRawRequest) (ports.RuntimeDiagnosticRawResult, error) {
	return sink.result, sink.err
}

func (sink *providerRuntimeRawSink) Emit(_ context.Context, draft domain.RuntimeDiagnosticEventDraft) (domain.RuntimeDiagnosticEvent, error) {
	sink.events = append(sink.events, draft.Input().Event)
	return domain.RuntimeDiagnosticEvent{}, nil
}
func (sink *providerRuntimeRawSink) PersistRaw(_ context.Context, request ports.RuntimeDiagnosticRawRequest) (ports.RuntimeDiagnosticRawResult, error) {
	content, err := io.ReadAll(request.Source())
	if err != nil {
		return ports.RuntimeDiagnosticRawResult{}, err
	}
	if sink.streams == nil {
		sink.streams = make(map[domain.RuntimeDiagnosticStream][]byte)
	}
	sink.streams[request.Stream()] = append([]byte(nil), content...)
	path, err := ports.NewSafeRelativePath("diagnostics/test/" + string(request.Stream()) + ".raw")
	if err != nil {
		return ports.RuntimeDiagnosticRawResult{}, err
	}
	return ports.NewRuntimeDiagnosticRawResult(request.Stream(), path, nil, int64(len(content)))
}
func (*providerRuntimeRawSink) ReplaceRunStatus(context.Context, ports.RuntimeDiagnosticRunStatus) error {
	return nil
}
func (*providerRuntimeRawSink) ReplaceAttemptStatus(context.Context, ports.RuntimeDiagnosticAttemptStatus) error {
	return nil
}
func (*providerRuntimeRawSink) ReplaceInvocationStatus(context.Context, ports.RuntimeDiagnosticInvocationStatus) error {
	return nil
}
func (*providerRuntimeRawSink) Finalize(context.Context, ports.RuntimeDiagnosticFinalizeRequest) (ports.RuntimeDiagnosticFinalizeResult, error) {
	return ports.RuntimeDiagnosticFinalizeResult{}, nil
}
func (*providerRuntimeRawSink) URI() (ports.SafeRelativePath, bool) {
	return ports.SafeRelativePath{}, false
}

type explicitRuntimeTestIssuer struct {
	source    prompt.SourceInvocationID
	execution prompt.ExecutionInvocationID
}

func (issuer explicitRuntimeTestIssuer) NewSourceInvocationID() (prompt.SourceInvocationID, error) {
	return issuer.source, nil
}

func (issuer explicitRuntimeTestIssuer) NewExecutionInvocationID() (prompt.ExecutionInvocationID, error) {
	return issuer.execution, nil
}

type concurrentExplicitRuntimeProvider struct {
	entered chan<- domain.Role
	release <-chan struct{}
}

func (provider concurrentExplicitRuntimeProvider) Invoke(ctx context.Context, invocation ports.ProviderInvocation) (ports.ProviderResult, error) {
	select {
	case provider.entered <- invocation.Role():
	case <-ctx.Done():
		return ports.ProviderResult{}, ctx.Err()
	}
	select {
	case <-provider.release:
		return ports.ProviderResult{}, errors.New("test provider stopped")
	case <-ctx.Done():
		return ports.ProviderResult{}, ctx.Err()
	}
}

type providerRuntimeWorkspaceAuthority struct {
	identity ports.WorkspaceSnapshotIdentity
}

func (authority providerRuntimeWorkspaceAuthority) WorkspaceSnapshotIdentity() ports.WorkspaceSnapshotIdentity {
	return authority.identity
}

func (providerRuntimeWorkspaceAuthority) RevalidateForExecution() (ports.WorkspaceExecutionGuard, error) {
	return nil, nil
}

type cleanupFailureObservedProvider struct {
	t *testing.T
}

func (p *cleanupFailureObservedProvider) Observe(_ context.Context, invocation ports.ProviderInvocation) (ports.ProviderExecutionObservation, error) {
	return ports.NewPartialFailedProviderExecutionObservation(
		ports.ProviderExecutionStatusInternalFailure,
		invocation,
		nil,
		nil,
		"process_wait_failed",
		domain.DiagnosticCauseProviderProcessWaitFailed,
		domain.DiagnosticCauseProcessGroupCleanupFailed,
	)
}

func providerRuntimeExplicitFixture(t *testing.T, provider ports.ReviewProvider) (*ProviderInvocationRuntime, InvocationJob, RuntimePrompt) {
	t.Helper()
	targetBytes := []byte("immutable target")
	target, err := domain.NewTargetIdentity(domain.TargetIdentityInput{
		Kind: domain.TargetStdin, SHA256: strings.TrimPrefix(sha256Identifier(targetBytes), "sha256:"),
	})
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := domain.ParseSessionID("s_019f5a09-5eec-7001-8001-000000000010")
	if err != nil {
		t.Fatal(err)
	}
	runID, err := domain.ParseRunID("r_019f5a09-5eec-7001-8001-000000000011")
	if err != nil {
		t.Fatal(err)
	}
	attemptID := coordinatorTypesAttemptID(t, 21)
	limits, err := NewInvocationLimits(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	job, err := newCoordinatorInvocationJob(
		sessionID, runID, domain.RoleLogic,
		coordinatorTypesRoute(t, "fake.logic"), target,
		limits, attemptID, domain.InvocationInitial, 1,
	)
	if err != nil {
		t.Fatal(err)
	}
	layer, err := prompt.NewTrustedLayer("explicit-runtime-logic", "v1", []byte("Return a review."))
	if err != nil {
		t.Fatal(err)
	}
	template, err := prompt.ComposeTrustedTemplate("explicit-runtime-logic", "v1", layer)
	if err != nil {
		t.Fatal(err)
	}
	roleTaskID, err := prompt.ParseRoleTaskID("rt_019f5a09-5eec-7001-8001-000000000020")
	if err != nil {
		t.Fatal(err)
	}
	coordinates, err := prompt.NewScopeCoordinates(sessionID, runID, roleTaskID, attemptID)
	if err != nil {
		t.Fatal(err)
	}
	sourceID, err := prompt.ParseSourceInvocationID("i_019f5a09-5eec-7001-8001-000000000030")
	if err != nil {
		t.Fatal(err)
	}
	executionID, err := prompt.ParseExecutionInvocationID("019f5a09-5eec-7001-8001-000000000040")
	if err != nil {
		t.Fatal(err)
	}
	compiler, err := prompt.NewCompiler(template, explicitRuntimeTestIssuer{source: sourceID, execution: executionID})
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile(prompt.CompileInput{Scope: coordinates, ReviewTarget: prompt.NewPayload(targetBytes)})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := evidence.NewVerifier(&reviewTestEvidenceReader{})
	if err != nil {
		t.Fatal(err)
	}
	runtime := &ProviderInvocationRuntime{
		provider: provider, validator: newReviewValidator(t), verifier: verifier, policy: DefaultEvidencePolicy(),
		pending: make(map[domain.AttemptID]InvocationRepairInput), pendingExtraction: make(map[domain.AttemptID]InvocationExtractionInput), captures: make(map[captureKey]AttemptCapture),
		inventory: make(map[captureKey]RuntimeArtifactInventory),
	}
	return runtime, job, RuntimePrompt{Prompt: compiled, Target: targetBytes, AdapterProfile: "test-profile"}
}

func providerRuntimePacketDigest(packet []byte) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("Mulgae-PROVIDER-STDIN/1"))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write(packet)
	return hex.EncodeToString(hash.Sum(nil))
}

type providerRuntimeObservation struct {
	staged     []byte
	stdout     []byte
	stderr     []byte
	status     ports.ProviderExecutionStatus
	diagnostic string
	cause      domain.RuntimeDiagnosticCause
	boundary   error
}

type recordingObservedProvider struct {
	t           *testing.T
	responses   []providerRuntimeObservation
	invocations []ports.ProviderInvocation
}

func (provider *recordingObservedProvider) Observe(_ context.Context, invocation ports.ProviderInvocation) (ports.ProviderExecutionObservation, error) {
	provider.t.Helper()
	index := len(provider.invocations)
	provider.invocations = append(provider.invocations, invocation)
	if index >= len(provider.responses) {
		return ports.ProviderExecutionObservation{}, fmt.Errorf("unexpected provider invocation %d", index+1)
	}
	response := provider.responses[index]
	if response.boundary != nil {
		return ports.ProviderExecutionObservation{}, response.boundary
	}
	process := providerRuntimeProcessObservation(provider.t, invocation, response.stdout, response.stderr)
	if response.cause != "" {
		observation, err := ports.NewFailedProviderExecutionObservationWithCause(
			response.status, invocation, process, response.diagnostic, response.cause, "",
		)
		if err != nil {
			provider.t.Fatal(err)
		}
		return observation, nil
	}
	if response.staged != nil {
		result, err := ports.NewProviderResultForInput(response.staged, invocation.InputIdentity())
		if err != nil {
			provider.t.Fatal(err)
		}
		receipt, err := ports.NewStagedOutputReceipt(sha256Identifier(response.staged), int64(len(response.staged)))
		if err != nil {
			provider.t.Fatal(err)
		}
		observation, err := ports.NewStagedFileSuccessfulProviderExecutionObservation(
			invocation, result, process, receipt,
		)
		if err != nil {
			provider.t.Fatal(err)
		}
		return observation, nil
	}
	result, err := ports.NewProviderResultForInput(response.stdout, invocation.InputIdentity())
	if err != nil {
		provider.t.Fatal(err)
	}
	observation, err := ports.NewSuccessfulProviderExecutionObservation(
		invocation, result, process,
	)
	if err != nil {
		provider.t.Fatal(err)
	}
	return observation, nil
}

func providerRuntimeProcessObservation(t *testing.T, invocation ports.ProviderInvocation, stdout, stderr []byte) ports.ProcessObservation {
	t.Helper()
	packet := invocation.PacketBytes()
	receipt, err := ports.NewStdinWriteReceipt(
		int64(len(packet)), int64(len(packet)), providerRuntimePacketDigest(packet), true,
	)
	if err != nil {
		t.Fatal(err)
	}
	exitCode := 0
	started := time.Date(2026, 8, 6, 12, 0, 0, 0, time.UTC)
	process, err := ports.NewProcessObservation(
		stdout, stderr, &exitCode, ports.ProcessTerminationExited, receipt, started, started.Add(250*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	return process
}

type providerRuntimeStagingLocator struct {
	stagedInstance string
}

func (locator providerRuntimeStagingLocator) ProviderOutputStagingDestination(
	providerInstance string,
	attemptID domain.AttemptID,
	purpose ports.ProviderInvocationPurpose,
) (ports.StagedOutputDestination, ports.ProviderOutputTransport, bool) {
	if providerInstance != locator.stagedInstance {
		return ports.StagedOutputDestination{}, ports.ProviderOutputTransportStdout, true
	}
	ordinal := 0
	if purpose == ports.ProviderInvocationRepair {
		ordinal = 1
	}
	destination, err := ports.NewStagedOutputDestination(
		fmt.Sprintf("/mulgae/scratch/output/%s-%d", attemptID.String(), ordinal), "role-report.md",
	)
	if err != nil {
		return ports.StagedOutputDestination{}, ports.ProviderOutputTransportStdout, false
	}
	return destination, ports.ProviderOutputTransportStagedFile, true
}

type providerRuntimeStagingPromptSource struct {
	t           *testing.T
	template    prompt.TrustedTemplate
	scope       prompt.ScopeCoordinates
	target      []byte
	locator     ports.ProviderOutputStagingLocator
	sourceID    prompt.SourceInvocationID
	executionID prompt.ExecutionInvocationID
	prompts     []RuntimePrompt
}

func (source *providerRuntimeStagingPromptSource) Prompt(_ context.Context, job InvocationJob, repair *InvocationRepairInput) (RuntimePrompt, error) {
	source.t.Helper()
	template := source.template
	if repair != nil {
		layers, err := trustedLayersForRepair(template)
		if err != nil {
			return RuntimePrompt{}, err
		}
		repairLayer, err := prompt.NewTrustedLayer(
			"review:repair-plan", "1", []byte("Mulgae ROOT REVIEW REPAIR PLAN/1\nmode:"+string(repair.Plan().Mode())),
		)
		if err != nil {
			return RuntimePrompt{}, err
		}
		template, err = prompt.ComposeTrustedTemplate(template.ID()+"/repair", "1", append(layers, repairLayer)...)
		if err != nil {
			return RuntimePrompt{}, err
		}
	}
	if destination, staged := ResolveStagedOutputDestination(source.locator, job); staged {
		composed, err := ComposeRootReviewOutputDestination(template, destination)
		if err != nil {
			return RuntimePrompt{}, err
		}
		template = composed
	}
	compiler, err := prompt.NewCompiler(template, explicitRuntimeTestIssuer{source: source.sourceID, execution: source.executionID})
	if err != nil {
		return RuntimePrompt{}, err
	}
	compiled, err := compiler.Compile(prompt.CompileInput{Scope: source.scope, ReviewTarget: prompt.NewPayload(source.target)})
	if err != nil {
		return RuntimePrompt{}, err
	}
	material := RuntimePrompt{
		Prompt: compiled, Target: append([]byte(nil), source.target...), AdapterProfile: "test-profile",
	}
	source.prompts = append(source.prompts, material)
	return material, nil
}

type runtimeFixturePrompts map[domain.AttemptID]RuntimePrompt

func (source runtimeFixturePrompts) Prompt(ctx context.Context, job InvocationJob, repair *InvocationRepairInput) (RuntimePrompt, error) {
	return (explicitRuntimePromptSource{material: source[job.AttemptID()]}).Prompt(ctx, job, repair)
}

type retainedTemplateIssuer struct{}

func (retainedTemplateIssuer) NewSourceInvocationID() (prompt.SourceInvocationID, error) {
	return prompt.ParseSourceInvocationID("i_019f5a09-5eec-7001-8001-000000000005")
}
func (retainedTemplateIssuer) NewExecutionInvocationID() (prompt.ExecutionInvocationID, error) {
	return prompt.ParseExecutionInvocationID("019f5a09-5eec-7001-8001-000000000006")
}

type reviewTestClock struct{ now time.Time }

func (clock reviewTestClock) Now() time.Time { return clock.now }

type reviewTestIDs struct{ next int }

func (ids *reviewTestIDs) nextUUID() string {
	ids.next++
	return fmt.Sprintf("019f5a09-5eec-7%03x-8%03x-%012x", ids.next&0x0fff, ids.next&0x0fff, ids.next)
}

func (ids *reviewTestIDs) NewSessionID(time.Time) (domain.SessionID, error) {
	return domain.ParseSessionID("s_" + ids.nextUUID())
}
func (ids *reviewTestIDs) NewRunID(time.Time) (domain.RunID, error) {
	return domain.ParseRunID("r_" + ids.nextUUID())
}
func (ids *reviewTestIDs) NewAttemptID(time.Time) (domain.AttemptID, error) {
	return domain.ParseAttemptID("a_" + ids.nextUUID())
}
func (ids *reviewTestIDs) NewReviewID(time.Time) (domain.ReviewID, error) {
	return domain.ParseReviewID(ids.nextUUID())
}
func (ids *reviewTestIDs) NewRoleTaskID(time.Time) (string, error) {
	return "rt_" + ids.nextUUID(), nil
}
func (ids *reviewTestIDs) NewSourceInvocationID(time.Time) (string, error) {
	return "i_" + ids.nextUUID(), nil
}
func (ids *reviewTestIDs) NewExecutionInvocationID(time.Time) (string, error) {
	return ids.nextUUID(), nil
}

type controlledReviewIDs struct {
	*reviewTestIDs
	sourceCalls      int
	sourceFailureAt  int
	reuseSourceAt    int
	sourceFailure    error
	cancelSourceAt   int
	cancel           context.CancelFunc
	executionCalls   int
	reuseExecutionAt int
}

func (ids *controlledReviewIDs) NewSourceInvocationID(now time.Time) (string, error) {
	ids.sourceCalls++
	if ids.cancel != nil && ids.sourceCalls == ids.cancelSourceAt {
		ids.cancel()
	}
	if ids.sourceFailure != nil && ids.sourceCalls == ids.sourceFailureAt {
		return "", ids.sourceFailure
	}
	if ids.reuseSourceAt == ids.sourceCalls {
		return fmt.Sprintf("i_019f5a09-5eec-7%03x-8%03x-%012x", ids.next&0x0fff, ids.next&0x0fff, ids.next), nil
	}
	return ids.reviewTestIDs.NewSourceInvocationID(now)
}

func (ids *controlledReviewIDs) NewExecutionInvocationID(now time.Time) (string, error) {
	ids.executionCalls++
	if ids.reuseExecutionAt == ids.executionCalls {
		return fmt.Sprintf("019f5a09-5eec-7%03x-8%03x-%012x", ids.next&0x0fff, ids.next&0x0fff, ids.next), nil
	}
	return ids.reviewTestIDs.NewExecutionInvocationID(now)
}

type permissiveReviewSchema struct{}

func (permissiveReviewSchema) Validate(context.Context, ports.AssetID, []byte) error { return nil }

type reviewProviderResponse struct {
	stdout      []byte
	wireFail    bool
	lengthDelta int
	err         error
}

type recordingReviewProvider struct {
	responses   []reviewProviderResponse
	invocations []ports.ProviderInvocation
}

func (provider *recordingReviewProvider) Invoke(ctx context.Context, invocation ports.ProviderInvocation) (ports.ProviderResult, error) {
	if err := ctx.Err(); err != nil {
		return ports.ProviderResult{}, err
	}
	provider.invocations = append(provider.invocations, invocation)
	if len(provider.responses) == 0 {
		return ports.ProviderResult{}, errors.New("unexpected provider invocation")
	}
	response := provider.responses[0]
	provider.responses = provider.responses[1:]
	if response.err != nil {
		return ports.ProviderResult{}, response.err
	}
	digest := invocation.CompleteStdinSHA256()
	length := len(invocation.Stdin()) + response.lengthDelta
	if response.wireFail {
		digest = "0000000000000000000000000000000000000000000000000000000000000000"
	}
	return ports.NewProviderResult(response.stdout, length, digest)
}

func newReviewValidator(t *testing.T) *validation.ReviewValidator {
	t.Helper()
	schemaID, err := ports.ParseAssetID(validation.ProviderReviewSchemaID)
	if err != nil {
		t.Fatal(err)
	}
	validator, err := validation.NewReviewValidator(permissiveReviewSchema{}, schemaID)
	if err != nil {
		t.Fatal(err)
	}
	return validator
}

type reviewTestEvidenceResponse struct {
	availability evidence.ImmutableTargetAvailability
	bytes        []byte
	err          error
	cancel       context.CancelFunc
}

type reviewTestEvidenceReader struct {
	responses map[string]reviewTestEvidenceResponse
	calls     int
}

func (reader *reviewTestEvidenceReader) ReadImmutableTarget(
	_ context.Context,
	_ string,
	side evidence.Side,
	path ports.SafeRelativePath,
) (evidence.ImmutableTargetAvailability, []byte, error) {
	reader.calls++
	response, ok := reader.responses[reviewTestEvidenceKey(side, path.String())]
	if !ok {
		return "", nil, fmt.Errorf("unexpected immutable target read for %s %s", side, path.String())
	}
	if response.cancel != nil {
		response.cancel()
	}
	return response.availability, append([]byte(nil), response.bytes...), response.err
}

func reviewTestEvidenceKey(side evidence.Side, path string) string {
	return string(side) + "\x00" + path
}
