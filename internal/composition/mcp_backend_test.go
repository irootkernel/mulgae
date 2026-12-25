//go:build darwin && arm64

package composition

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/irootkernel/mulgae/internal/app/report"
	"github.com/irootkernel/mulgae/internal/app/runstatus"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/environment"
	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	mcpentry "github.com/irootkernel/mulgae/internal/entrypoint/mcp"
	mulgaeentry "github.com/irootkernel/mulgae/internal/entrypoint/mulgae"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestMCPReviewRequestUsesApplicationFields(t *testing.T) {
	request, err := mcpentry.NewReviewRequest(mcpentry.RunReviewInput{Target: mcpentry.ReviewTarget{Kind: "diff", Value: "origin/main...HEAD"}, Objective: "Review the boundary.", Roles: []string{"logic", "security"}}, "/fixture", "i_019f596a-cf80-7c67-b265-f37053d51ccf", false)
	if err != nil {
		t.Fatal(err)
	}
	objective, present := request.Objective()
	if request.Target().Kind() != "diff" || request.Target().Value() != "origin/main...HEAD" || !present || objective != "Review the boundary." || !request.RequestedRolesExplicit() || !reflect.DeepEqual(request.Roles(), []string{"logic", "security"}) {
		t.Fatalf("mapped request = %+v", request)
	}
	if _, err := mcpentry.NewReviewRequest(mcpentry.RunReviewInput{Target: mcpentry.ReviewTarget{Kind: "stdin"}}, "/fixture", "i_019f596a-cf80-7c67-b265-f37053d51ccf", false); err == nil {
		t.Fatal("MCP mapping accepted transport stdin as a review target")
	}
}

func TestMCPCompositeStatusAndFindingsAgreeWithCLI(t *testing.T) {
	projectRoot := mustMCPRoot(t, canonicalTestTempDir(t))
	artifactRoot := mustMCPRoot(t, filepath.Join(projectRoot.String(), ".mulgae"))
	if err := os.Mkdir(artifactRoot.String(), 0o700); err != nil {
		t.Fatal(err)
	}
	sessionID := mustMCPSessionID(t, "s_019f596a-cf80-7c67-b265-f37053d51ccf")
	runID := mustMCPRunID(t, "r_019f596a-cf83-7c67-b265-f37053d51ccf")
	reviewID := "019f596a-d174-7321-b920-c2d312c82cc2"
	prefix := ".mulgae/" + sessionID.String() + "/" + runID.String() + "/"
	statusView := runstatus.PublicationStatus{FailedRunRecovery: domain.UnavailableFailedRunRecovery("source_not_retained"),
		SessionID: sessionID.String(), RunID: runID.String(), RunState: domain.RunCompleted, HasRunState: true,
		PublicationState: domain.PublicationCommitted, RecoveryAction: domain.RecoveryActionReconstructCompletedStatus,
		FinalArtifactURI: prefix + "review_" + reviewID + ".json", HasFinalArtifact: true,
		ContentVerdict: domain.ContentRequestChanges, CoverageStatus: domain.CoverageComplete, CIDecision: domain.CIFail, HasAxes: true,
		RoleReportURIs: []mulgaeentry.RoleReportURI{{Role: string(domain.RoleLogic), URI: prefix + "role-reports/logic.md"}},
	}
	findingsView := mcpFixtureFindings{
		RunID: runID.String(), ReviewArtifactURI: statusView.FinalArtifactURI, TargetSHA256: "sha256:" + strings.Repeat("a", 64),
		Findings: []mcpFixtureFinding{{ID: "F001", Severity: domain.SeverityHigh, Title: "Composite boundary", HasEvidence: false}},
	}
	queries := &mcpMultiQueryFake{
		root: artifactRoot, sessionID: sessionID,
		statuses: map[domain.RunID]runstatus.PublicationStatus{runID: statusView},
		findings: map[domain.RunID]mcpFixtureFindings{runID: findingsView},
	}
	application := newMCPTestApplication(t, queries)
	backend, err := newMCPBoundTestBackend(projectRoot, artifactRoot, reviewrun.NewUnavailableRunService(nil), queries, &mcpDiagnosticQueryFake{}, &mcpReportFake{}, filesystem.NewRunSelector())
	if err != nil {
		t.Fatal(err)
	}

	cliStatus := application.Run(context.Background(), []string{"status", "--run", runID.String(), "--output", "json"}, projectRoot.String())
	var cliStatusEnvelope struct {
		Result map[string]any `json:"result"`
	}
	if cliStatus.ExitCode() != 0 || json.Unmarshal(cliStatus.Stdout(), &cliStatusEnvelope) != nil {
		t.Fatalf("CLI composite status = exit %d stdout %q stderr %q", cliStatus.ExitCode(), cliStatus.Stdout(), cliStatus.Stderr())
	}
	mcpStatus, err := backend.GetRun(context.Background(), mcpentry.GetRunInput{RunID: runID.String()})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"run_id", "run_state", "publication_status", "recovery_action", "final_artifact_uri", "content_verdict", "coverage_status", "ci_decision", "role_report_uris"} {
		if !reflect.DeepEqual(cliStatusEnvelope.Result[key], mcpStatus[key]) {
			t.Fatalf("composite status %s drifted: CLI=%#v MCP=%#v", key, cliStatusEnvelope.Result[key], mcpStatus[key])
		}
	}

	cliFindings := application.Run(context.Background(), []string{"findings", "--run", runID.String(), "--severity", "low", "--output", "json"}, projectRoot.String())
	var cliFindingsEnvelope struct {
		Result map[string]any `json:"result"`
	}
	if cliFindings.ExitCode() != 0 || json.Unmarshal(cliFindings.Stdout(), &cliFindingsEnvelope) != nil {
		t.Fatalf("CLI composite findings = exit %d stdout %q stderr %q", cliFindings.ExitCode(), cliFindings.Stdout(), cliFindings.Stderr())
	}
	mcpFindings, err := backend.ListFindings(context.Background(), mcpentry.ListFindingsInput{RunID: runID.String(), MinimumSeverity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if cliFindingsEnvelope.Result["run_id"] != mcpFindings["run_id"] ||
		cliFindingsEnvelope.Result["review_artifact_uri"] != mcpFindings["review_artifact_uri"] ||
		cliFindingsEnvelope.Result["finding_count"] != float64(mcpFindings["finding_count"].(int)) {
		t.Fatalf("composite findings drifted: CLI=%#v MCP=%#v", cliFindingsEnvelope.Result, mcpFindings)
	}
	rows := mcpFindings["findings"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["evidence_resource_uri"] != nil {
		t.Fatalf("composite MCP evidence projection = %#v", rows)
	}
}

type mcpTestClock struct{}

func (mcpTestClock) Now() time.Time { return time.Date(2026, 9, 4, 8, 0, 0, 0, time.UTC) }

type mcpTestRequestIDs struct{}

func (mcpTestRequestIDs) NewRequestID(time.Time) (string, error) {
	return "i_019f596a-cf80-7c67-b265-f37053d51ccf", nil
}

type mcpReviewRunFake struct {
	result reviewrun.RunResult
	calls  int
}

func (fake *mcpReviewRunFake) StartReviewRun(context.Context, reviewrun.Request, ports.AnchoredRoot) (reviewrun.RunResult, error) {
	fake.calls++
	return fake.result, nil
}

var (
	sharedCompositionAssetsOnce   sync.Once
	sharedCompositionTestCatalog  *builtin.Catalog
	sharedCompositionValidator    *jsonschema.Validator
	sharedCompositionValidatorErr error
)

func sharedCompositionTestAssets() (*builtin.Catalog, *jsonschema.Validator, error) {
	sharedCompositionAssetsOnce.Do(func() {
		sharedCompositionTestCatalog = builtin.NewCatalog()
		sharedCompositionValidator, sharedCompositionValidatorErr = jsonschema.New(context.Background(), sharedCompositionTestCatalog)
	})
	return sharedCompositionTestCatalog, sharedCompositionValidator, sharedCompositionValidatorErr
}

func mustSharedCompositionTestAssets(t *testing.T) (*builtin.Catalog, *jsonschema.Validator) {
	t.Helper()
	catalog, validator, err := sharedCompositionTestAssets()
	if err != nil {
		t.Fatal(err)
	}
	return catalog, validator
}

func newMCPTestApplication(t *testing.T, queries runstatus.PublicationQueries) *mulgaeentry.Application {
	return newMCPTestApplicationWithReviewRuns(t, queries, nil)
}

func newMCPTestApplicationWithReviewRuns(
	t *testing.T,
	queries runstatus.PublicationQueries,
	reviewRuns reviewrun.RunService,
) *mulgaeentry.Application {
	t.Helper()
	catalog, validator := mustSharedCompositionTestAssets(t)
	reader, err := gittarget.New(gittarget.NewExecRunner())
	if err != nil {
		t.Fatal(err)
	}
	application, err := mulgaeentry.NewApplication(mulgaeentry.Dependencies{
		Clock: mcpTestClock{}, RequestIDGenerator: mcpTestRequestIDs{}, Catalog: catalog, JSONSchemaValidator: validator,
		SecureWriter: filesystem.NewSecureWriter(), TrustedProjectReader: reader, EnvironmentInspector: environment.NewInspector(),
		ReviewRuns: reviewRuns, ProjectContexts: inspectionContexts(),
		PublicationQueries: queries, PublicationReports: &mcpReportFake{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return application
}

func TestMCPBackendRejectsReplacedStartupRootBeforeReviewDispatch(t *testing.T) {
	fixture := canonicalTestTempDir(t)
	projectPath := filepath.Join(fixture, "project")
	if err := os.Mkdir(projectPath, 0700); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("/usr/bin/git", "-C", projectPath, "init", "--quiet")
	if raw, err := command.CombinedOutput(); err != nil {
		t.Fatalf("git fixture: %v %s", err, raw)
	}
	projectRoot := mustMCPRoot(t, projectPath)
	artifactRoot := mustMCPRoot(t, filepath.Join(projectPath, ".mulgae"))
	reviewRuns := &mcpReviewRunFake{}
	queries := &mcpQueryFake{}
	backend, err := newMCPBoundTestBackend(projectRoot, artifactRoot, reviewRuns, queries, &mcpDiagnosticQueryFake{}, &mcpReportFake{}, filesystem.NewRunSelector())
	if err != nil {
		t.Fatal(err)
	}
	backend.projectContexts, err = query.NewProjectContextService(gittarget.ProjectBindingObserver{})
	if err != nil {
		t.Fatal(err)
	}
	backend.contextLease, err = backend.projectContexts.Open(context.Background(), projectRoot)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := backend.contextLease.Close(); err != nil {
			t.Error(err)
		}
	})
	if _, err := backend.GetContext(context.Background()); err != nil {
		t.Fatalf("startup lease was not initially valid: %v", err)
	}
	if err := os.Rename(projectPath, filepath.Join(fixture, "original")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(projectPath, 0700); err != nil {
		t.Fatal(err)
	}
	for _, execute := range []func(context.Context, string, mcpentry.RunReviewInput) (mcpentry.BackendResult, error){backend.RunReview, backend.PreflightReview} {
		result, err := execute(context.Background(), "i_019f596a-cf80-7c67-b265-f37053d51ccf", mcpentry.RunReviewInput{Target: mcpentry.ReviewTarget{Kind: "workspace"}})
		var failure *domain.Failure
		if !errors.As(err, &failure) || failure.Class() != domain.FailureSecurityPolicy || result.Data != nil {
			t.Fatalf("replaced startup root admission: result=%#v err=%v", result, err)
		}
	}
	if reviewRuns.calls != 0 {
		t.Fatalf("stale startup lease dispatched %d reviews", reviewRuns.calls)
	}
}

func TestMCPBackendClassifiesCanonicalReviewGrammarRejection(t *testing.T) {
	projectRoot := mustMCPRoot(t, canonicalTestTempDir(t))
	artifactRoot := mustMCPRoot(t, filepath.Join(projectRoot.String(), ".mulgae"))
	backend, err := newMCPBoundTestBackend(
		projectRoot, artifactRoot, reviewrun.NewUnavailableRunService(nil), &mcpQueryFake{}, &mcpDiagnosticQueryFake{}, &mcpReportFake{}, filesystem.NewRunSelector(),
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = backend.RunReview(context.Background(), "i_019f596a-cf80-7c67-b265-f37053d51ccf", mcpentry.RunReviewInput{
		Target: mcpentry.ReviewTarget{Kind: "workspace"}, Objective: "\n",
	})
	var failure *domain.Failure
	if !errors.As(err, &failure) || failure.Class() != domain.FailureConfiguration {
		t.Fatalf("review grammar failure = %v", err)
	}
}

func TestMCPBackendRunReviewPreservesCommittedProviderReasons(t *testing.T) {
	projectRoot := mustMCPRoot(t, canonicalTestTempDir(t))
	artifactPath := filepath.Join(projectRoot.String(), ".mulgae")
	if err := os.Mkdir(artifactPath, 0o700); err != nil {
		t.Fatal(err)
	}
	artifactRoot := mustMCPRoot(t, artifactPath)
	const sessionID = "s_019f596a-cf80-7c67-b265-f37053d51ccf"
	const runID = "r_019f596a-cfe4-7c9c-b82e-7149158243ba"
	reasonCodes := []string{"provider_protocol_event_decode_failed", "provider_output_decode_failed"}
	reasons := make([]domain.ExitReason, len(reasonCodes))
	for index, reasonCode := range reasonCodes {
		var err error
		reasons[index], err = domain.NewExitReason(domain.ExitIncompleteCoverage, reasonCode)
		if err != nil {
			t.Fatal(err)
		}
	}
	exitInput, err := domain.NewOperationalExitInput(reasons)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := domain.ReduceOperationalExit(exitInput)
	if err != nil {
		t.Fatal(err)
	}
	prefix := ".mulgae/" + sessionID + "/" + runID + "/"
	logic, err := reviewrun.NewProviderExecutionFailure("grok-logic", domain.RoleLogic, "provider_protocol_event_decode_failed", domain.FailureInvalidOutput)
	if err != nil {
		t.Fatal(err)
	}
	security, err := reviewrun.NewProviderExecutionFailure("zcode-security", domain.RoleSecurity, "login_required", domain.FailureAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	manifest, _ := ports.NewSafeRelativePath(prefix + "manifest.json")
	final, _ := ports.NewSafeRelativePath(prefix + "review_test.json")
	reviewRuns := &mcpReviewRunFake{result: reviewrun.NewRunResult(reviewrun.RunResultInput{
		SessionID: mustMCPSessionID(t, sessionID), RunID: mustMCPRunID(t, runID), RunManifestURI: manifest, ReviewArtifactURI: final,
		TerminalExit: decision, Coverage: domain.CoverageIncomplete, TerminalFailures: []reviewrun.TerminalProviderFailure{logic, security},
	})}
	backend, err := newMCPBoundTestBackend(
		projectRoot, artifactRoot, reviewRuns, &mcpQueryFake{}, &mcpDiagnosticQueryFake{}, &mcpReportFake{}, filesystem.NewRunSelector(),
	)
	if err != nil {
		t.Fatal(err)
	}

	result, err := backend.RunReview(context.Background(), "i_019f596a-cf80-7c67-b265-f37053d51ccf", mcpentry.RunReviewInput{
		Target: mcpentry.ReviewTarget{Kind: "workspace"}, Roles: []string{"logic", "security"},
	})
	if err != nil {
		t.Fatal(err)
	}
	projected, ok := result.Data["reasons"].([]any)
	if !ok || len(projected) != len(reasonCodes) {
		t.Fatalf("MCP review reasons = %#v", result.Data["reasons"])
	}
	for index, reasonCode := range reasonCodes {
		row, ok := projected[index].(map[string]any)
		if !ok || row["code"] != reasonCode || row["exit_code"] != int(domain.ExitIncompleteCoverage) {
			t.Fatalf("MCP review reason %d = %#v", index, projected[index])
		}
	}
	if result.Data["terminal_exit_code"] != int(domain.ExitIncompleteCoverage) || result.Data["coverage_status"] != "incomplete" || reviewRuns.calls != 1 {
		t.Fatalf("MCP review result = %#v, calls = %d", result, reviewRuns.calls)
	}

	wantRows := []any{
		map[string]any{"role": "logic", "provider_instance": "grok-logic", "reason_code": "provider_protocol_event_decode_failed", "stage": "execution", "class": domain.FailureInvalidOutput, "attempt_count": 1},
		map[string]any{"role": "security", "provider_instance": "zcode-security", "reason_code": "login_required", "stage": "execution", "class": domain.FailureAuthentication, "attempt_count": 1, "login_guidance": "Authenticate outside Mulgae, then rerun."},
	}
	if !reflect.DeepEqual(result.Data["role_failures"], wantRows) || !reflect.DeepEqual(result.Data["reasons"], projected) {
		t.Fatalf("MCP attributed role failures = %#v", result.Data)
	}
}

func TestMCPBackendListsAndReadsOnlyVerifiedPublicViews(t *testing.T) {
	projectRoot := mustMCPRoot(t, canonicalTestTempDir(t))
	artifactRoot := mustMCPRoot(t, filepath.Join(projectRoot.String(), ".mulgae"))
	sessionID := mustMCPSessionID(t, "s_019f596a-cf80-7c67-b265-f37053d51ccf")
	runID := mustMCPRunID(t, "r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	runPath := filepath.Join(artifactRoot.String(), sessionID.String(), runID.String())
	if err := os.MkdirAll(runPath, 0o700); err != nil {
		t.Fatal(err)
	}
	run, err := ports.NewPublicationRun(artifactRoot, sessionID, runID)
	if err != nil {
		t.Fatal(err)
	}
	queries := &mcpQueryFake{
		run: run,
		status: runstatus.PublicationStatus{FailedRunRecovery: domain.UnavailableFailedRunRecovery("source_not_retained"),
			SessionID: sessionID.String(), RunID: runID.String(), RunState: domain.RunCompleted, HasRunState: true,
			PublicationState: domain.PublicationCommitted, RecoveryAction: domain.RecoveryActionReconstructCompletedStatus,
			FinalArtifactURI: ".mulgae/" + sessionID.String() + "/" + runID.String() + "/review_019f596a-d174-7321-b920-c2d312c82cc2.json", HasFinalArtifact: true,
			ContentVerdict: domain.ContentNoFindings, CoverageStatus: domain.CoverageComplete, CIDecision: domain.CIPass, HasAxes: true,
		},
		findings: mcpFixtureFindings{
			RunID: runID.String(), ReviewArtifactURI: ".mulgae/review_019f596a-d174-7321-b920-c2d312c82cc2.json",
			TargetSHA256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Findings:     []mcpFixtureFinding{{ID: "F001", Severity: domain.SeverityHigh, Title: "Boundary regression", HasEvidence: true}},
		},
	}
	backend, err := newMCPBoundTestBackend(projectRoot, artifactRoot, reviewrun.NewUnavailableRunService(nil), queries, &mcpDiagnosticQueryFake{}, &mcpReportFake{}, filesystem.NewRunSelector())
	if err != nil {
		t.Fatal(err)
	}

	listed, err := backend.ListRuns(context.Background(), mcpentry.ListRunsInput{Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	runs := listed["runs"].([]any)
	if len(runs) != 1 || runs[0].(map[string]any)["run_id"] != runID.String() || listed["omitted_count"] != 0 {
		t.Fatalf("listed runs = %#v", listed)
	}
	status, err := backend.GetRun(context.Background(), mcpentry.GetRunInput{RunID: runID.String()})
	if err != nil || status["final_artifact_uri"] == nil || status["ci_decision"] != string(domain.CIPass) ||
		status["report_resource_uri"] != mustMCPReportResourceURI(t, runID.String()) {
		t.Fatalf("run status = %#v, %v", status, err)
	}
	findings, err := backend.ListFindings(context.Background(), mcpentry.ListFindingsInput{RunID: runID.String(), MinimumSeverity: "high"})
	if err != nil || findings["finding_count"] != 1 || findings["minimum_severity"] != "high" {
		t.Fatalf("findings = %#v, %v", findings, err)
	}
	rows := findings["findings"].([]any)
	if rows[0].(map[string]any)["evidence_resource_uri"] != mustMCPEvidenceResourceURI(
		t, runID.String(), "F001", queries.findings.TargetSHA256,
	) {
		t.Fatalf("finding resource link = %#v", rows[0])
	}
	queries.findings.Findings[0].ID = "F1000"
	if _, err := backend.ListFindings(context.Background(), mcpentry.ListFindingsInput{RunID: runID.String(), MinimumSeverity: "high"}); err != nil {
		t.Fatalf("four-digit finding sequence was rejected: %v", err)
	}
}

func mustMCPReportResourceURI(t *testing.T, runID string) string {
	t.Helper()
	uri, err := mcpentry.NewReportResourceURI(runID)
	if err != nil {
		t.Fatal(err)
	}
	return uri
}

func mustMCPEvidenceResourceURI(t *testing.T, runID, findingID, targetSHA256 string) string {
	t.Helper()
	uri, err := mcpentry.NewEvidenceResourceURI(runID, findingID, targetSHA256)
	if err != nil {
		t.Fatal(err)
	}
	return uri
}

type mcpQueryFake struct {
	run            ports.PublicationRun
	resolveErr     error
	status         runstatus.PublicationStatus
	findings       mcpFixtureFindings
	excerpt        []byte
	excerptErr     error
	excerptFinding string
	excerptTarget  string
}

type mcpMultiQueryFake struct {
	root      ports.AnchoredRoot
	sessionID domain.SessionID
	statuses  map[domain.RunID]runstatus.PublicationStatus
	findings  map[domain.RunID]mcpFixtureFindings
}

func (fake *mcpMultiQueryFake) ResolveRun(_ context.Context, root ports.AnchoredRoot, runID domain.RunID) (ports.PublicationRun, error) {
	if root != fake.root {
		return ports.PublicationRun{}, errors.New("root mismatch")
	}
	return ports.NewPublicationRun(root, fake.sessionID, runID)
}

func (fake *mcpMultiQueryFake) ReadRunStatus(_ context.Context, run ports.PublicationRun) (runstatus.PublicationStatus, error) {
	status, ok := fake.statuses[run.RunID()]
	if !ok {
		return runstatus.PublicationStatus{FailedRunRecovery: domain.UnavailableFailedRunRecovery("source_not_retained")}, errors.New("status unavailable")
	}
	return status, nil
}

func (fake *mcpMultiQueryFake) ListFindings(_ context.Context, run ports.PublicationRun, _ domain.Severity) (mcpFixtureFindings, error) {
	findings, ok := fake.findings[run.RunID()]
	if !ok {
		return mcpFixtureFindings{}, errors.New("findings unavailable")
	}
	return findings, nil
}

func (*mcpMultiQueryFake) RenderExcerpt(context.Context, ports.PublicationRun, string, string) ([]byte, error) {
	return nil, nil
}

type mcpDiagnosticQueryFake struct {
	status       ports.RuntimeDiagnosticRunStatus
	err          error
	calls        int
	sessionCalls int
	sessionID    domain.SessionID
	runID        domain.RunID
}

func (fake *mcpDiagnosticQueryFake) ReadRunStatus(context.Context, ports.AnchoredRoot, domain.RunID) (ports.RuntimeDiagnosticRunStatus, error) {
	fake.calls++
	return fake.status, fake.err
}

func (fake *mcpDiagnosticQueryFake) ReadSessionRunStatus(_ context.Context, _ ports.AnchoredRoot, sessionID domain.SessionID, runID domain.RunID) (ports.RuntimeDiagnosticRunStatus, error) {
	fake.sessionCalls++
	fake.sessionID, fake.runID = sessionID, runID
	return fake.status, fake.err
}

type mcpReportFake struct {
	rendered report.RenderedReport
	err      error
}

func (fake *mcpReportFake) Render(context.Context, ports.PublicationRun) (report.RenderedReport, error) {
	return fake.rendered, fake.err
}

func (fake *mcpQueryFake) ResolveRun(context.Context, ports.AnchoredRoot, domain.RunID) (ports.PublicationRun, error) {
	return fake.run, fake.resolveErr
}

func (fake *mcpQueryFake) ReadRunStatus(context.Context, ports.PublicationRun) (runstatus.PublicationStatus, error) {
	return fake.status, nil
}

func (fake *mcpQueryFake) ListFindings(context.Context, ports.PublicationRun, domain.Severity) (mcpFixtureFindings, error) {
	return fake.findings, nil
}

func (fake *mcpQueryFake) RenderExcerpt(_ context.Context, _ ports.PublicationRun, findingID, targetSHA256 string) ([]byte, error) {
	fake.excerptFinding, fake.excerptTarget = findingID, targetSHA256
	return append([]byte(nil), fake.excerpt...), fake.excerptErr
}

func mustMCPRoot(t *testing.T, value string) ports.AnchoredRoot {
	t.Helper()
	root, err := ports.NewAnchoredRoot(value)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func mustMCPSessionID(t *testing.T, value string) domain.SessionID {
	t.Helper()
	id, err := domain.ParseSessionID(value)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustMCPRunID(t *testing.T, value string) domain.RunID {
	t.Helper()
	id, err := domain.ParseRunID(value)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
