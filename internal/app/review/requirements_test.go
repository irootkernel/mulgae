package review

import (
	"context"
	"encoding/json"

	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/prompt"
	"github.com/irootkernel/mulgae/internal/app/validation"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type requirementsTestPrompts struct{ explicitRuntimePromptSource }

func (s requirementsTestPrompts) ExtractionPrompt(context.Context, InvocationJob, InvocationExtractionInput) (RuntimePrompt, error) {
	return s.material, nil
}
func requirementsRuntimeFixture(t *testing.T, responses ...[]byte) (*ProviderInvocationRuntime, InvocationJob, *recordingObservedProvider) {
	t.Helper()
	selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	path, _ := ports.NewSafeRelativePath("source.go")
	target, _ := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, ports.GitObjectID{}, false, []ports.LiveSourceChange{{Kind: "included", After: path}})
	root, _ := ports.NewAnchoredRoot("/source")
	neutral, _ := ports.NewAnchoredRoot("/neutral")
	credential, _ := ports.NewAnchoredRoot("/credentials")
	reader := &runtimeLiveReader{coordinatorLiveReader: coordinatorLiveReader{target}, binding: ports.ProjectBindingObservation{Root: root, RootIdentity: ports.ProjectDirectoryIdentity{Device: 1, Inode: 2}}}
	execution, err := ports.NewLiveReviewExecution(context.Background(), reader, runtimeLiveHome{root: neutral}, []ports.AnchoredRoot{credential})
	if err != nil {
		t.Fatal(err)
	}
	identity, _ := evidence.NewLiveSourceIdentity(target)
	_, job, material := providerRuntimeExplicitFixture(t, nil)
	job.target, _ = identity.RunTarget()
	compiler, _ := prompt.NewCompiler(material.Prompt.TrustedTemplate(), explicitRuntimeTestIssuer{source: material.Prompt.Scope().SourceInvocationID(), execution: material.Prompt.Scope().ExecutionInvocationID()})
	material.Target = identity.Bytes()
	material.Prompt, err = compiler.Compile(prompt.CompileInput{Scope: material.Prompt.Scope().FrameScope().Coordinates(), ReviewTarget: prompt.NewPayload(material.Target)})
	if err != nil {
		t.Fatal(err)
	}
	provider := &recordingObservedProvider{t: t}
	for _, raw := range responses {
		provider.responses = append(provider.responses, providerRuntimeObservation{stdout: raw})
	}
	runtime, err := NewObservedProviderInvocationRuntimeInLiveSource(provider, requirementsTestPrompts{explicitRuntimePromptSource{material}}, execution, newReviewValidator(t), providerRuntimeDiagnosticResolver{runID: job.RunID(), sink: &providerRuntimeRawSink{}})
	if err != nil {
		t.Fatal(err)
	}
	input, err := validation.DecodeRequirementsInput([]byte(`{"schema_version":"mulgae-requirements-input.v1","requirements":[{"id":"A","text":"description","acceptance_criteria":["criterion"],"owner_role":"logic"},{"id":"B","text":"description","acceptance_criteria":["criterion"],"owner_role":"logic"},{"id":"C","text":"description","acceptance_criteria":["criterion"],"owner_role":"logic"}]}`), []domain.Role{domain.RoleLogic})
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.BindRequirements(input, "requirements.json"); err != nil {
		t.Fatal(err)
	}
	return runtime, job, provider
}
func requirementsRuntimeRow(id string) map[string]any {
	return map[string]any{"requirement_id": id, "verdict": "met", "rationale": "Source supports the criterion.", "examined_scope": "source.go", "limitations": []string{"No execution."}, "reason": "", "evidence": []any{map[string]any{"current": map[string]any{"path": "source.go", "side": "worktree", "line_start": 1, "line_end": 1, "quote": "observed\n"}}}}
}
func requirementsRuntimeResponse(findings any, rows ...map[string]any) []byte {
	object := map[string]any{"schema_version": validation.RequirementsProviderOutputVersion, "summary": "Primary role report.", "completeness": "complete", "limitations": []string{}, "findings": findings}
	if rows != nil {
		object["requirements"] = map[string]any{"schema_version": "mulgae-provider-requirements.v1", "assessments": rows}
	}
	raw, _ := json.Marshal(object)
	return raw
}
func TestRequirementsRuntimePreservesIndependentInitialSections(t *testing.T) {
	for _, test := range []struct {
		name        string
		findings    any
		rows        []map[string]any
		reportsOnly bool
		evaluated   int
		reason      domain.AssessmentReason
	}{
		{"valid with disabled extraction", []any{}, []map[string]any{requirementsRuntimeRow("A")}, false, 1, domain.AssessmentAnswerOmitted},
		{"assessment only", "invalid findings", []map[string]any{requirementsRuntimeRow("A")}, true, 1, domain.AssessmentAnswerOmitted},
		{"duplicate assessment", []any{}, []map[string]any{requirementsRuntimeRow("A"), requirementsRuntimeRow("A")}, false, 0, domain.AssessmentInvalidContent},
		{"absent section", []any{}, nil, false, 0, domain.AssessmentExtractionDisabled},
	} {
		t.Run(test.name, func(t *testing.T) {
			runtime, job, provider := requirementsRuntimeFixture(t, requirementsRuntimeResponse(test.findings, test.rows...))
			outcome := runtime.Invoke(context.Background(), job)
			output, ok := outcome.Output()
			if !ok || !outcome.Succeeded() || output.ReportsOnly() != test.reportsOnly {
				t.Fatalf("independent section output: %+v", outcome)
			}
			result, err := runtime.RequirementsResult(false, nil)
			if err != nil {
				t.Fatal(err)
			}
			selected, evaluated, _ := result.Evaluation().Counts()
			if selected != 3 || evaluated != test.evaluated || result.Evaluation().Assessments()[2].Reason() != test.reason || len(provider.invocations) != 1 {
				t.Fatalf("counts/reason/calls: %+v", result.Evaluation())
			}
		})
	}
}
func TestRequirementsRuntimeExtractionRetainsValidPeerAndPrimaryReport(t *testing.T) {
	initial := requirementsRuntimeResponse([]any{})
	second := requirementsRuntimeResponse("invalid findings", requirementsRuntimeRow("A"))
	runtime, job, provider := requirementsRuntimeFixture(t, initial, second)
	first := runtime.Invoke(context.Background(), job)
	prior, _ := first.Output()
	if !prior.assessmentPending || prior.ReportsOnly() {
		t.Fatal("missing section did not preserve finding axis")
	}
	job.purpose = domain.InvocationExtract
	outcome := runtime.Invoke(context.Background(), job)
	output, ok := outcome.Output()
	if !ok || output.ReportsOnly() || string(output.ReportMarkdown()) != string(prior.ReportMarkdown()) {
		t.Fatal("ordinary extraction peer failure erased initial findings/report")
	}
	result, err := runtime.RequirementsResult(true, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, evaluated, _ := result.Evaluation().Counts()
	if evaluated != 1 || len(provider.invocations) != 2 {
		t.Fatal("extraction lost assessment or exceeded shared calls")
	}
}

func TestRequirementsMarkdownExtractionPreservesEveryVerdict(t *testing.T) {
	for _, verdict := range []domain.RequirementVerdict{domain.RequirementMet, domain.RequirementPartiallyMet, domain.RequirementUnmet, domain.RequirementUnverified} {
		t.Run(string(verdict), func(t *testing.T) {
			report := []byte("# Logic review\n\nA: " + string(verdict) + ". Examined source.go:1 (observed). No execution evidence.\n")
			row := requirementsRuntimeRow("A")
			row["verdict"] = string(verdict)
			if verdict == domain.RequirementUnverified {
				row["reason"] = "insufficient_evidence"
				row["evidence"] = []any{}
			}
			runtime, job, provider := requirementsRuntimeFixture(t, report, requirementsRuntimeResponse([]any{}, row))
			if !runtime.Invoke(context.Background(), job).Succeeded() {
				t.Fatal("primary Markdown report was rejected")
			}
			job.purpose = domain.InvocationExtract
			outcome := runtime.Invoke(context.Background(), job)
			output, ok := outcome.Output()
			if !ok || string(output.ReportMarkdown()) != string(report) {
				t.Fatal("extraction replaced the original report")
			}
			result, err := runtime.RequirementsResult(true, nil)
			if err != nil {
				t.Fatal(err)
			}
			selected, evaluated, _ := result.Evaluation().Counts()
			rows := result.Evaluation().Assessments()
			if selected != 3 || evaluated != 1 || len(provider.invocations) != 2 || rows[0].Verdict() != verdict || rows[0].Origin() != domain.AssessmentProvider {
				t.Fatalf("lost verdict/origin/counts or exceeded shared budget: %+v", result.Evaluation())
			}
			for _, omitted := range rows[1:] {
				if omitted.Verdict() != domain.RequirementUnverified || omitted.Origin() != domain.AssessmentDerived || omitted.Reason() != domain.AssessmentAnswerOmitted {
					t.Fatal("extraction invented an unsupported answer")
				}
			}
		})
	}
}
func TestRequirementsRuntimeExtractionInvalidAssessmentRetainsAcceptedFindings(t *testing.T) {
	finding := map[string]any{
		"severity": "high", "title": "Accepted source defect", "description": "The observed source demonstrates the defect.",
		"evidence":       []any{map[string]any{"current": map[string]any{"path": "source.go", "side": "worktree", "line_start": 1, "line_end": 1, "quote": "observed\n"}}},
		"recommendation": "Correct the defect.", "confidence": "high",
	}
	replacement := make(map[string]any, len(finding))
	for key, value := range finding {
		replacement[key] = value
	}
	replacement["title"] = "Extraction replacement finding"
	initial := requirementsRuntimeResponse([]any{finding})
	second := requirementsRuntimeResponse([]any{replacement}, requirementsRuntimeRow("A"), requirementsRuntimeRow("A"))
	second = []byte(strings.Replace(string(second), "Primary role report.", "Extraction replacement report.", 1))
	runtime, job, provider := requirementsRuntimeFixture(t, initial, second)
	first := runtime.Invoke(context.Background(), job)
	prior, ok := first.Output()
	if !first.Succeeded() || !ok || prior.ReportsOnly() || !prior.assessmentPending || len(prior.Findings()) != 1 {
		t.Fatal("initial findings/report were not accepted with an absent assessment")
	}
	extract, err := newCoordinatorInvocationJob(job.SessionID(), job.RunID(), job.Role(), job.Route(), job.Target(), job.Limits(), job.AttemptID(), domain.InvocationExtract, 2)
	if err != nil {
		t.Fatal(err)
	}
	outcome := runtime.Invoke(context.Background(), extract)
	output, ok := outcome.Output()
	if !outcome.Succeeded() || !ok || output.ReportsOnly() || output.assessmentPending || len(output.Findings()) != 1 ||
		!sameCoordinatorFinding(output.Findings()[0], prior.Findings()[0]) || string(output.ReportMarkdown()) != string(prior.ReportMarkdown()) {
		t.Fatal("ordinary invalid extraction assessment replaced accepted findings/report or left another extraction pending")
	}
	result, err := runtime.RequirementsResult(true, nil)
	if err != nil {
		t.Fatal(err)
	}
	selected, evaluated, known := result.Evaluation().Counts()
	rows := result.Evaluation().Assessments()
	if !known || selected != 3 || evaluated != 0 || len(rows) != 3 {
		t.Fatal("invalid owning section supplied provider rows or dishonest counts")
	}
	for i, id := range []string{"A", "B", "C"} {
		row := rows[i]
		if row.RequirementID() != id || row.OwnerRole() != domain.RoleLogic || row.Verdict() != domain.RequirementUnverified ||
			row.Origin() != domain.AssessmentDerived || row.Reason() != domain.AssessmentInvalidContent {
			t.Fatalf("invalid extraction section row %d: %+v", i, row)
		}
	}
	if len(provider.invocations) != 2 || len(runtime.pending) != 0 {
		t.Fatal("ordinary invalid assessment requested repair or exceeded the shared two-call allowance")
	}
	for i, purpose := range []ports.ProviderInvocationPurpose{ports.ProviderInvocationInitial, ports.ProviderInvocationExtract} {
		invocation := provider.invocations[i]
		if invocation.Purpose() != purpose || invocation.ProviderInstance() != job.Route().ProviderInstance() || invocation.Role() != job.Role() {
			t.Fatal("inverse extraction changed invocation purpose, provider or role")
		}
	}
}

func TestRequirementsRuntimeSpentAllowanceAndProtectedFailure(t *testing.T) {
	runtime, job, provider := requirementsRuntimeFixture(t, requirementsRuntimeResponse([]any{}))
	job.purpose = domain.InvocationRetry
	outcome := runtime.Invoke(context.Background(), job)
	if !outcome.Succeeded() {
		t.Fatal("retry report was lost")
	}
	result, err := runtime.RequirementsResult(true, nil)
	if err != nil || result.Evaluation().Assessments()[0].Reason() != domain.AssessmentExtractionAllowanceSpent || len(provider.invocations) != 1 {
		t.Fatal("spent reason/count")
	}
	row := requirementsRuntimeRow("A")
	row["origin"] = "provider"
	runtime, job, provider = requirementsRuntimeFixture(t, requirementsRuntimeResponse([]any{}, row))
	outcome = runtime.Invoke(context.Background(), job)
	condition, _ := outcome.Condition()
	if outcome.Succeeded() || condition != AttemptConditionSecurityViolation || len(provider.invocations) != 1 {
		t.Fatal("protected field accepted")
	}
}

func TestRequirementsCoordinatorSharesAdditionalSlot(t *testing.T) {
	for _, test := range []struct {
		name                  string
		admit, pending, retry bool
		want                  int
	}{
		{"disabled", false, true, false, 1}, {"valid section omissions", true, false, false, 1}, {"missing section", true, true, false, 2}, {"retry already consumed", true, true, true, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			assignments, receipt := coordinatorTestPlan(t)
			var purposes []domain.InvocationPurpose
			var instances []string
			runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
				if job.Role() != domain.RoleLogic {
					return coordinatorSuccessOutcome(t, job)
				}
				purposes = append(purposes, job.Purpose())
				instances = append(instances, job.Route().ProviderInstance())
				if test.retry && job.Purpose() == domain.InvocationInitial {
					return coordinatorConditionOutcome(t, job, AttemptConditionProviderUnavailable)
				}
				output, err := NewValidatedRoleOutput(job.Role(), job.Route().ProviderInstance(), job.Target(), nil, "complete", nil)
				if err != nil {
					t.Fatal(err)
				}
				output.assessmentPending = test.pending
				return coordinatorOutputOutcome(job, output)
			}}
			result := coordinatorExtractionExecute(t, assignments, receipt, runtime, test.admit)
			if len(purposes) != test.want || len(purposes) > 2 {
				t.Fatalf("additional slot changed: %v", purposes)
			}
			for _, instance := range instances {
				if instance != instances[0] {
					t.Fatal("provider substituted")
				}
			}
			if test.retry && purposes[1] != domain.InvocationRetry {
				t.Fatal("retry allowance reused for assessment")
			}
			if !test.retry && test.want == 2 && purposes[1] != domain.InvocationExtract {
				t.Fatal("missing section did not share existing transcription slot")
			}
			summary := coordinatorRoleSummary(t, result, domain.RoleLogic)
			if summary.ReportsOnly() || summary.State() != domain.RoleTaskSucceeded {
				t.Fatal("assessment availability changed finding/role axes")
			}
		})
	}
}

type requirementsFaultReader struct {
	ports.LiveSourceReader
	err error
}

func (r requirementsFaultReader) Read(context.Context, domain.LiveSourceSide, ports.SafeRelativePath) (ports.LiveSourceFile, error) {
	return ports.LiveSourceFile{}, r.err
}

type requirementsInfrastructureDiagnostic struct{}

func (requirementsInfrastructureDiagnostic) Error() string           { return "schema infrastructure failure" }
func (requirementsInfrastructureDiagnostic) DocumentViolation() bool { return false }

type requirementsFaultSchema struct{ err error }

func (s requirementsFaultSchema) Validate(context.Context, ports.AssetID, []byte) error { return s.err }

type requirementsRecordingSink struct {
	providerRuntimeInvocationStatusSink
	inputs          []domain.RuntimeDiagnosticEventInput
	statuses        []ports.RuntimeDiagnosticInvocationStatus
	rawPersistCalls int
	rawStreams      []map[domain.RuntimeDiagnosticStream][]byte
}

func (sink *requirementsRecordingSink) Emit(ctx context.Context, draft domain.RuntimeDiagnosticEventDraft) (domain.RuntimeDiagnosticEvent, error) {
	sink.inputs = append(sink.inputs, draft.Input())
	return sink.providerRuntimeInvocationStatusSink.Emit(ctx, draft)
}

func (sink *requirementsRecordingSink) PersistRaw(ctx context.Context, request ports.RuntimeDiagnosticRawRequest) (ports.RuntimeDiagnosticRawResult, error) {
	sink.rawPersistCalls++
	res, err := sink.providerRuntimeInvocationStatusSink.PersistRaw(ctx, request)
	if err == nil {
		cp := make(map[domain.RuntimeDiagnosticStream][]byte, len(sink.streams))
		for k, v := range sink.streams {
			cp[k] = append([]byte(nil), v...)
		}
		sink.rawStreams = append(sink.rawStreams, cp)
	}
	return res, err
}

func (sink *requirementsRecordingSink) ReplaceInvocationStatus(ctx context.Context, status ports.RuntimeDiagnosticInvocationStatus) error {
	sink.statuses = append(sink.statuses, status)
	return sink.providerRuntimeInvocationStatusSink.ReplaceInvocationStatus(ctx, status)
}

type anyRunDiagnosticResolver struct {
	sink ports.RuntimeDiagnosticSink
}

func (resolver anyRunDiagnosticResolver) RuntimeDiagnosticSink(domain.RunID) (ports.RuntimeDiagnosticSink, bool) {
	return resolver.sink, resolver.sink != nil
}

type requirementsTestDynamicPrompts struct {
	material RuntimePrompt
}

func (s requirementsTestDynamicPrompts) Prompt(_ context.Context, job InvocationJob, _ *InvocationRepairInput) (RuntimePrompt, error) {
	return s.compileForJob(job)
}

func (s requirementsTestDynamicPrompts) ExtractionPrompt(_ context.Context, job InvocationJob, _ InvocationExtractionInput) (RuntimePrompt, error) {
	return s.compileForJob(job)
}

func (s requirementsTestDynamicPrompts) compileForJob(job InvocationJob) (RuntimePrompt, error) {
	roleTask, err := prompt.ParseRoleTaskID("rt_019f5a09-5eec-7001-8001-000000000001")
	if err != nil {
		return RuntimePrompt{}, err
	}
	coords, err := prompt.NewScopeCoordinates(job.SessionID(), job.RunID(), roleTask, job.AttemptID())
	if err != nil {
		return RuntimePrompt{}, err
	}
	compiler, err := prompt.NewCompiler(s.material.Prompt.TrustedTemplate(), explicitRuntimeTestIssuer{
		source:    s.material.Prompt.Scope().SourceInvocationID(),
		execution: s.material.Prompt.Scope().ExecutionInvocationID(),
	})
	if err != nil {
		return RuntimePrompt{}, err
	}
	compiled, err := compiler.Compile(prompt.CompileInput{
		Scope:        coords,
		ReviewTarget: prompt.NewPayload(s.material.Target),
	})
	if err != nil {
		return RuntimePrompt{}, err
	}
	out := s.material
	out.Prompt = compiled
	return out, nil
}

type requirementsPathFuncReader struct {
	ports.LiveSourceReader
	onRead func(ctx context.Context, side domain.LiveSourceSide, path ports.SafeRelativePath) (ports.LiveSourceFile, error)
}

func (r requirementsPathFuncReader) Read(ctx context.Context, side domain.LiveSourceSide, path ports.SafeRelativePath) (ports.LiveSourceFile, error) {
	return r.onRead(ctx, side, path)
}
