//go:build darwin && arm64

package composition

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	"github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
	mcpentry "github.com/irootkernel/mulgae/internal/entrypoint/mcp"
	mulgaeentry "github.com/irootkernel/mulgae/internal/entrypoint/mulgae"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/preflightfixture"
)

type requestCaptureService struct {
	calls, preflightCalls, resumePreflightCalls int
	request                                     reviewrun.Request
}

func (service *requestCaptureService) capture(request reviewrun.Request) error {
	service.request = request
	failure, _ := domain.NewFailure("test.capture", domain.FailureArtifact, "captured review request", nil)
	return failure
}
func (service *requestCaptureService) StartReviewRun(_ context.Context, request reviewrun.Request, _ ports.AnchoredRoot) (reviewrun.RunResult, error) {
	service.calls++
	return reviewrun.RunResult{}, service.capture(request)
}
func (service *requestCaptureService) PreflightReview(_ context.Context, request reviewrun.Request, _ ports.AnchoredRoot) (reviewrun.PreflightResult, error) {
	service.preflightCalls++
	return reviewrun.PreflightResult{}, service.capture(request)
}

func (service *requestCaptureService) PreflightResume(_ context.Context, request reviewrun.Request, _ ports.AnchoredRoot) (reviewrun.ResumePreflightResult, error) {
	service.resumePreflightCalls++
	return reviewrun.ResumePreflightResult{}, service.capture(request)
}

func TestMCPReviewRequestMappingCompatibility(t *testing.T) {
	for _, preflight := range []bool{false, true} {
		for _, target := range []mcpentry.ReviewTarget{{Kind: "workspace"}, {Kind: "stage"}, {Kind: "head"}, {Kind: "commit", Value: "HEAD"}, {Kind: "diff", Value: "main...HEAD"}} {
			for _, roles := range [][]string{nil, {}, {"testing", "logic"}} {
				root := mustMCPRoot(t, canonicalTestTempDir(t))
				artifact := mustMCPRoot(t, filepath.Join(root.String(), ".mulgae"))
				capture := &requestCaptureService{}
				backend, err := newMCPBoundTestBackend(root, artifact, capture, &mcpQueryFake{}, &mcpDiagnosticQueryFake{}, &mcpReportFake{}, filesystem.NewRunSelector())
				if err != nil {
					t.Fatal(err)
				}
				input := mcpentry.RunReviewInput{Target: target, Roles: roles}
				execute := backend.RunReview
				if preflight {
					execute = backend.PreflightReview
				}
				_, err = execute(context.Background(), "i_019f596a-cf80-7c67-b265-f37053d51ccf", input)
				var failure *domain.Failure
				if !errors.As(err, &failure) || failure.Stage() != "test.capture" || failure.Class() != domain.FailureArtifact || capture.calls+capture.preflightCalls != 1 {
					t.Fatalf("dispatch err=%v calls=%d/%d", err, capture.calls, capture.preflightCalls)
				}
				request := capture.request
				wantRoles := []string{"logic", "security", "maintainability", "product", "documentation", "testing"}
				if len(roles) != 0 {
					wantRoles = []string{"logic", "testing"}
				}
				objective, present := request.Objective()
				if request.Target().Kind() != target.Kind || request.Target().Value() != target.Value || request.Preflight() != preflight || request.RequestedRolesExplicit() != (len(roles) != 0) || !reflect.DeepEqual(request.Roles(), wantRoles) || present || objective != "" {
					t.Fatalf("mapped request=%+v", request)
				}
			}
		}
	}
	for _, preflight := range []bool{false, true} {
		for _, test := range []struct {
			name, objective, binding, id string
			guard                        bool
		}{
			{"newline before binding", "\n", "bad", rejectionRequestID, false},
			{"leading flag reaches binding check", "--focus", "bad", rejectionRequestID, true},
			{"malformed id", "focus", "", "i_bad", false},
			{"binding", "focus", "bad", rejectionRequestID, true},
		} {
			root := mustMCPRoot(t, canonicalTestTempDir(t))
			artifact := mustMCPRoot(t, filepath.Join(root.String(), ".mulgae"))
			capture := &requestCaptureService{}
			backend, err := newMCPBoundTestBackend(root, artifact, capture, &mcpQueryFake{}, &mcpDiagnosticQueryFake{}, &mcpReportFake{}, filesystem.NewRunSelector())
			if err != nil {
				t.Fatal(err)
			}
			input := mcpentry.RunReviewInput{Target: mcpentry.ReviewTarget{Kind: "workspace"}, Objective: test.objective}
			if test.binding != "" {
				input.ExpectedProjectBinding = &test.binding
			}
			execute := backend.RunReview
			if preflight {
				execute = backend.PreflightReview
			}
			_, err = execute(context.Background(), test.id, input)
			var failure *domain.Failure
			if !errors.As(err, &failure) || failure.Class() != domain.FailureConfiguration || failure.Stage() != "mcp.admission" || capture.calls+capture.preflightCalls != 0 {
				t.Fatalf("%s: err=%v calls=%d/%d", test.name, err, capture.calls, capture.preflightCalls)
			}
			if errors.Is(err, reviewrun.ErrGuardInvalid) != test.guard {
				t.Fatalf("binding precedence: %v, want guard error %t", err, test.guard)
			}
		}
	}
}

func TestTypedReviewWorkflowCLIAndMCP(t *testing.T) {
	t.Run("startup admission", testTypedWorkflowStartupAdmission)
	t.Run("request parity", testTypedWorkflowRequestParity)
	t.Run("MCP objective mapping", testTypedWorkflowMCPObjectiveMapping)
	t.Run("execution wire", testTypedWorkflowExecutionWire)
	t.Run("preflight wire", testTypedWorkflowPreflightWire)
}

type countingStartupLease struct {
	ports.ProjectBindingLease
	calls int
}

func (lease *countingStartupLease) Revalidate(ctx context.Context) error {
	lease.calls++
	return lease.ProjectBindingLease.Revalidate(ctx)
}

func testTypedWorkflowStartupAdmission(t *testing.T) {
	for _, test := range []struct {
		name                    string
		git, replace, malformed bool
	}{
		{name: "malformed before stale Git lease", git: true, replace: true, malformed: true},
		{name: "replaced Git root before binding mismatch", git: true, replace: true},
		{name: "intact Git binding mismatch", git: true},
		{name: "non-Git retained startup error"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()
			parent := canonicalTestTempDir(t)
			project := filepath.Join(parent, "project")
			if err := os.Mkdir(project, 0700); err != nil {
				t.Fatal(err)
			}
			root := mustMCPRoot(t, project)
			artifact := mustMCPRoot(t, filepath.Join(project, ".mulgae"))
			if test.git {
				if output, err := exec.Command("/usr/bin/git", "-C", project, "init", "--quiet").CombinedOutput(); err != nil {
					t.Fatalf("git init: %s %v", output, err)
				}
			}
			runCalls, preflightCalls := 0, 0
			capture := &requestCaptureService{}
			runs := reviewrun.NewDeferredRunServiceWithPreflight(
				func(context.Context, ports.AnchoredRoot) (reviewrun.RunService, error) {
					runCalls++
					return capture, nil
				},
				func(context.Context, ports.AnchoredRoot) (reviewrun.PreflightService, error) {
					preflightCalls++
					return capture, nil
				},
			)
			backend, err := newMCPBackend(root, artifact, runs, &mcpQueryFake{}, &mcpDiagnosticQueryFake{}, &mcpReportFake{}, filesystem.NewRunSelector())
			if err != nil {
				t.Fatal(err)
			}
			backend.projectContexts, err = query.NewProjectContextService(gittarget.ProjectBindingObserver{})
			if err != nil {
				t.Fatal(err)
			}
			lease, startupErr := backend.projectContexts.Open(ctx, root)
			backend.contextError = startupErr
			var pinned *countingStartupLease
			expected := "sha256:" + strings.Repeat("a", 64)
			if test.git {
				if startupErr != nil {
					t.Fatal(startupErr)
				}
				pinned = &countingStartupLease{ProjectBindingLease: lease}
				backend.contextLease = pinned
				t.Cleanup(func() {
					if err := lease.Close(); err != nil {
						t.Error(err)
					}
				})
				observed, err := backend.GetContext(ctx)
				if err != nil || expected == observed["project_binding"] {
					t.Fatalf("fixture binding %+v: %v", observed, err)
				}
				pinned.calls = 0
			} else {
				if startupErr == nil || lease != nil {
					t.Fatal("non-Git project unexpectedly admitted")
				}
				workspace, err := gittarget.OpenUnboundWorkspaceRoot(ctx, root)
				if err != nil {
					t.Fatal(err)
				}
				backend.workspaceLease = workspace
				t.Cleanup(func() {
					if err := workspace.Close(); err != nil {
						t.Error(err)
					}
				})
			}
			if test.replace {
				if err := os.Rename(project, filepath.Join(parent, "old")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(project, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if test.malformed {
				expected = "bad"
			}
			input := mcpentry.RunReviewInput{Target: mcpentry.ReviewTarget{Kind: "workspace"}, ExpectedProjectBinding: &expected}
			for _, route := range []struct {
				invoke        func(context.Context, string, mcpentry.RunReviewInput) (mcpentry.BackendResult, error)
				mappingReason string
			}{
				{backend.RunReview, "MCP review request is invalid"},
				{backend.PreflightReview, "MCP preflight request is invalid"},
			} {
				result, err := route.invoke(ctx, rejectionRequestID, input)
				var failure *domain.Failure
				if result.Data != nil || !errors.As(err, &failure) {
					t.Fatalf("startup admitted: %+v / %v", result, err)
				}
				switch {
				case test.malformed:
					if failure.Stage() != "mcp.admission" || failure.Class() != domain.FailureConfiguration || failure.Reason() != route.mappingReason || pinned.calls != 0 {
						t.Fatalf("mapping did not win before lease check: %v / %d", err, pinned.calls)
					}
				case test.replace:
					if failure.Class() != domain.FailureSecurityPolicy || errors.Is(err, reviewrun.ErrProjectBindingMismatch) {
						t.Fatalf("replacement did not win: %v", err)
					}
				case test.git:
					if !errors.Is(err, reviewrun.ErrProjectBindingMismatch) {
						t.Fatalf("wrong intact binding: %v", err)
					}
				default:
					if err != startupErr {
						t.Fatalf("startup error identity changed: %v / %v", err, startupErr)
					}
				}
				if runCalls != 0 || preflightCalls != 0 {
					t.Fatalf("refusal reached factories: %d/%d", runCalls, preflightCalls)
				}
			}
			if test.replace && !test.malformed && pinned.calls != 2 {
				t.Fatalf("want two startup checks, got %d", pinned.calls)
			}
			if test.git && !test.malformed {
				for _, resume := range []bool{false, true} {
					pinned.calls = 0
					assertAsyncReviewBinding(t, backend, expected, resume, test.replace)
					if pinned.calls != 1 || runCalls != 0 || preflightCalls != 0 || capture.calls != 0 {
						t.Fatalf("async admission effects: lease=%d, run factory=%d, preflight factory=%d, run=%d",
							pinned.calls, runCalls, preflightCalls, capture.calls)
					}
					if _, err := os.Stat(artifact.String()); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("async binding refusal created run state: %v", err)
					}
				}
			}
			if !test.git {
				input.ExpectedProjectBinding = nil
				_, err = backend.RunReview(ctx, rejectionRequestID, input)
				if runCalls != 1 || capture.calls != 1 || err == startupErr {
					t.Fatalf("intact unbound workspace control: %v", err)
				}
			}
		})
	}
}

func assertAsyncReviewBinding(t *testing.T, backend *mcpBackend, binding string, resume, replaced bool) {
	t.Helper()
	input := map[string]any{"target": map[string]string{"kind": "workspace"}, "expected_project_binding": binding}
	if resume {
		delete(input, "target")
		input["resume_run_id"] = preflightfixture.ResumeRunID
	}
	const awaitID = "i_019f596a-cf81-7c67-b265-f37053d51ccf"
	withReviewToolClient(t, backend, func(call reviewToolCall) {
		start := call("start_review", input)
		assertMCPReviewWire(t, start, "start_review", "success",
			map[string]any{"invocation_id": rejectionRequestID, "state": "running", "cancellation_requested": false}, nil)
		invocation := reviewWireObject(t, start)["data"].(map[string]any)["invocation_id"]
		raw := call("await_review", map[string]any{"invocation_id": invocation})
		got := reviewWireObject(t, raw)
		class, code, message := "usage", "project_binding_mismatch", "Review admission rejected the request."
		if replaced {
			class, code, message = "security", "security_rejected", "Mulgae rejected the request at a security boundary."
		}
		want := map[string]any{"schema_version": "mulgae-mcp-tool-result.v1", "tool": "await_review", "request_id": awaitID,
			"outcome": "error", "data": nil, "error": map[string]any{"class": class, "code": code, "stage": "admission",
				"message": message, "retryable": false, "run_id": nil, "session_id": nil, "invocation_id": invocation}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("resume=%t replaced=%t: await = %#v, want %#v", resume, replaced, got, want)
		}
	}, rejectionRequestID, awaitID)
}

func testTypedWorkflowRequestParity(t *testing.T) {
	for _, branch := range []string{"ordinary", "resume"} {
		for _, tool := range []string{"run_review", "preflight_review"} {
			t.Run(branch+"/"+tool, func(t *testing.T) {
				capture := &requestCaptureService{}
				root := mustMCPRoot(t, canonicalTestTempDir(t))
				artifact := mustMCPRoot(t, filepath.Join(root.String(), ".mulgae"))
				queries := &mcpQueryFake{}
				application := newMCPTestApplicationWithReviewRuns(t, queries, capture)
				backend, err := newMCPBoundTestBackend(root, artifact, capture, queries, &mcpDiagnosticQueryFake{}, &mcpReportFake{}, filesystem.NewRunSelector())
				if err != nil {
					t.Fatal(err)
				}
				project, err := backend.GetContext(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				binding := project["project_binding"].(string)
				const objective = "Review the change. "
				argv := []string{"review", "--objective", objective, "--expected-project-binding", binding, "--output", "json"}
				input := map[string]any{"objective": objective, "expected_project_binding": binding}
				if branch == "resume" {
					argv = append(argv, "--resume-run", preflightfixture.ResumeRunID)
					input["resume_run_id"] = preflightfixture.ResumeRunID
				} else {
					argv = append(argv, "--diff", "main...HEAD", "--roles", "testing,logic", "--requirements", "requirements.json")
					input["target"] = map[string]any{"kind": "diff", "value": "main...HEAD"}
					input["roles"] = []string{"testing", "logic"}
					input["requirements_path"] = "requirements.json"
				}
				if tool == "preflight_review" {
					argv = append(argv, "--preflight")
				}
				cli := application.Run(t.Context(), argv, root.String())
				cliRequest := capture.request
				if cli.ExitCode() != app.ExitCodeArtifact || reviewWireObject(t, cli.Stdout())["schema_version"] != "mulgae-command-result.v27" {
					t.Fatalf("CLI capture exit %d: %s / %s", cli.ExitCode(), cli.Stdout(), cli.Stderr())
				}
				withReviewToolClient(t, backend, func(call reviewToolCall) {
					raw := call(tool, input)
					failure := reviewWireObject(t, raw)["error"].(map[string]any)
					if failure["class"] != "artifact" || failure["code"] != "artifact_unavailable" {
						t.Fatalf("MCP capture error: %s", raw)
					}
				})
				var want [3]int
				switch {
				case tool == "run_review":
					want = [3]int{2, 0, 0}
				case branch == "ordinary":
					want = [3]int{0, 2, 0}
				default:
					want = [3]int{0, 0, 2}
				}
				if got := [3]int{capture.calls, capture.preflightCalls, capture.resumePreflightCalls}; got != want {
					t.Fatalf("execution, ordinary preflight and resume preflight calls = %v, want %v", got, want)
				}
				if !reflect.DeepEqual(cliRequest, capture.request) {
					t.Fatalf("CLI request differs from MCP\nCLI: %+v\nMCP: %+v", cliRequest, capture.request)
				}
			})
		}
	}
}

func testTypedWorkflowMCPObjectiveMapping(t *testing.T) {
	for _, test := range []struct {
		objective, code, message string
		calls                    int
	}{
		{"--focus ", "artifact_unavailable", "The requested verified artifact is unavailable.", 3},
		{"focus\x00", "configuration_rejected", "The project configuration or request is invalid.", 0},
		{"focus\r", "configuration_rejected", "The project configuration or request is invalid.", 0},
		{"focus\n", "configuration_rejected", "The project configuration or request is invalid.", 0},
	} {
		t.Run(test.objective, func(t *testing.T) {
			fixture := &typedWorkflowFixture{}
			failure, _ := domain.NewFailure("test.capture", domain.FailureArtifact, "captured review request", nil)
			fixture.runErr, fixture.preflightErr = failure, failure
			_, backend, prepares, preflights := typedWorkflowTransports(t, fixture, nil)
			input := mcpentry.RunReviewInput{Target: mcpentry.ReviewTarget{Kind: "workspace"}, Objective: test.objective}
			withReviewToolClient(t, backend, func(call reviewToolCall) {
				for _, tool := range []string{"run_review", "preflight_review", "start_review"} {
					raw := call(tool, input)
					resultTool := tool
					if tool == "start_review" {
						assertMCPReviewWire(t, raw, tool, "success",
							map[string]any{"invocation_id": rejectionRequestID, "state": "running", "cancellation_requested": false}, nil)
						resultTool = "await_review"
						raw = call(resultTool, map[string]any{"invocation_id": rejectionRequestID})
					}
					class, stage := "usage", "admission"
					if test.calls != 0 {
						class, stage = "artifact", "execution"
						if tool == "preflight_review" {
							stage = "query"
						}
					}
					want := map[string]any{"class": class, "code": test.code, "message": test.message, "stage": stage,
						"retryable": false, "session_id": nil, "run_id": nil}
					if resultTool == "await_review" {
						want["invocation_id"] = rejectionRequestID
					}
					assertMCPReviewWire(t, raw, resultTool, "error", nil, want)
				}
			})
			if len(fixture.requests) != test.calls || *prepares+*preflights != test.calls {
				t.Fatalf("objective dispatch count = %d/%d, want %d", len(fixture.requests), *prepares+*preflights, test.calls)
			}
			for _, request := range fixture.requests {
				if objective, present := request.Objective(); !present || objective != test.objective {
					t.Fatalf("objective at application boundary = %q/%t", objective, present)
				}
			}
		})
	}
}

type typedWorkflowFixture struct {
	response     reviewrun.RunResult
	runErr       error
	preflight    reviewrun.PreflightResult
	preflightErr error
	requests     []reviewrun.Request
	roots        []ports.AnchoredRoot
}

func (fixture *typedWorkflowFixture) StartReviewRun(_ context.Context, request reviewrun.Request, root ports.AnchoredRoot) (reviewrun.RunResult, error) {
	fixture.requests = append(fixture.requests, request)
	fixture.roots = append(fixture.roots, root)
	return fixture.response, fixture.runErr
}

func (fixture *typedWorkflowFixture) PreflightReview(_ context.Context, request reviewrun.Request, root ports.AnchoredRoot) (reviewrun.PreflightResult, error) {
	fixture.requests = append(fixture.requests, request)
	fixture.roots = append(fixture.roots, root)
	return fixture.preflight, fixture.preflightErr
}

func typedWorkflowTransports(t *testing.T, fixture *typedWorkflowFixture, prepareErr error) (*mulgaeentry.Application, *mcpBackend, *int, *int) {
	t.Helper()
	root := mustMCPRoot(t, canonicalTestTempDir(t))
	artifact := mustMCPRoot(t, filepath.Join(root.String(), ".mulgae"))
	prepares, preflights := new(int), new(int)
	runs := reviewrun.NewDeferredRunServiceWithPreflight(
		func(context.Context, ports.AnchoredRoot) (reviewrun.RunService, error) {
			*prepares++
			return fixture, prepareErr
		},
		func(context.Context, ports.AnchoredRoot) (reviewrun.PreflightService, error) {
			*preflights++
			return fixture, nil
		},
	)
	queries := &mcpQueryFake{}
	app := newMCPTestApplicationWithReviewRuns(t, queries, runs)
	backend, err := newMCPBoundTestBackend(root, artifact, runs, queries, &mcpDiagnosticQueryFake{}, &mcpReportFake{}, filesystem.NewRunSelector())
	if err != nil {
		t.Fatal(err)
	}
	return app, backend, prepares, preflights
}

func reviewWireObject(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("wire JSON: %v: %s", err, raw)
	}
	return value
}

func assertMCPReviewWire(t *testing.T, raw []byte, tool, outcome string, data, failure any) {
	t.Helper()
	want := map[string]any{
		"schema_version": "mulgae-mcp-tool-result.v1", "request_id": rejectionRequestID,
		"tool": tool, "outcome": outcome, "data": data, "error": failure,
	}
	if got := reviewWireObject(t, raw); !reflect.DeepEqual(got, want) {
		t.Fatalf("MCP %s envelope = %s, want %+v", tool, raw, want)
	}
}

func testTypedWorkflowExecutionWire(t *testing.T) {
	const sid = "s_019f596a-cf80-7c67-b265-f37053d51ccf"
	const rid = "r_019f596a-cfe4-7c9c-b82e-7149158243ba"
	const prefix = ".mulgae/" + sid + "/" + rid + "/"
	const guidance = "Authenticate outside Mulgae, then rerun."
	sourceDigest := "sha256:" + strings.Repeat("a", 64)
	login, err := reviewrun.NewProviderExecutionFailure("zcode-security", domain.RoleSecurity, "login_required", domain.FailureAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	quota, err := reviewrun.NewProviderExecutionFailure("grok-documentation", domain.RoleDocumentation, "quota", domain.FailureQuota)
	if err != nil {
		t.Fatal(err)
	}
	session := mustMCPSessionID(t, sid)
	run := mustMCPRunID(t, rid)
	diagnostic, _ := ports.NewSafeRelativePath(".mulgae/diagnostics/" + sid + "/" + rid)
	diagnosticError := func(failures ...reviewrun.TerminalProviderFailure) error {
		auth, _ := domain.NewFailure("reviewrun.execute", domain.FailureAuthentication, "provider login required", reviewrun.NewProviderExecutionFailuresError(failures))
		return reviewrun.NewRuntimeDiagnosticReferenceErrorWithIdentity(diagnostic, session, run, auth)
	}
	preparation := reviewrun.NewRuntimeDiagnosticReferenceErrorWithIdentity(diagnostic, session, run,
		reviewrun.NewReviewPreparationFailure(reviewrun.ReviewPreparationCoordinatorAdmission, errors.New("/private/preparation-detail")))
	for _, tc := range []struct {
		name                string
		exit                domain.OperationalExitCode
		reason, mcpOutcome  string
		failure, prepareErr error
		failures            []reviewrun.TerminalProviderFailure
		errorClass          string
	}{
		{name: "pass", exit: domain.ExitCommittedPass, reason: "policy_evaluated", mcpOutcome: "success"},
		{name: "CI rejection", exit: domain.ExitCommittedCIRejected, reason: "request_changes_threshold", mcpOutcome: "request_changes"},
		{name: "published mixed partial", exit: domain.ExitIncompleteCoverage, reason: "required_role_incomplete", mcpOutcome: "success", failures: []reviewrun.TerminalProviderFailure{login, quota}},
		{name: "diagnostic login first", exit: 4, reason: "provider_login_required", failure: diagnosticError(login, quota), errorClass: "readiness"},
		{name: "diagnostic quota first", exit: 4, reason: "provider_login_required", failure: diagnosticError(quota, login), errorClass: "readiness"},
		{name: "composer refusal", exit: 2, reason: "configuration_rejected", prepareErr: errors.New("/private/composer-detail"), errorClass: "usage"},
		{name: "runtime preparation refusal", exit: 10, reason: "review_preparation_failed", failure: preparation, errorClass: "internal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := &typedWorkflowFixture{runErr: tc.failure}
			committed := tc.failure == nil && tc.prepareErr == nil
			partial := len(tc.failures) != 0
			reportRows := []any{}
			if committed {
				reason, _ := domain.NewExitReason(tc.exit, tc.reason)
				seed, _ := domain.NewOperationalExitInput([]domain.ExitReason{reason})
				decision, _ := domain.ReduceOperationalExit(seed)
				manifest, _ := ports.NewSafeRelativePath(prefix + "manifest.json")
				final, _ := ports.NewSafeRelativePath(prefix + "review_test.json")
				coverage := domain.CoverageComplete
				var reports []reviewrun.RoleReportURI
				if partial {
					coverage = domain.CoverageIncomplete
					reports = []reviewrun.RoleReportURI{{Role: "logic", URI: prefix + "role-reports/logic.md"}}
					reportRows = append(reportRows, map[string]any{"role": "logic", "uri": prefix + "role-reports/logic.md"})
				}
				fixture.response = reviewrun.NewRunResult(reviewrun.RunResultInput{
					SessionID: session, RunID: run, RunManifestURI: manifest, ReviewArtifactURI: final, TerminalExit: decision,
					Coverage: coverage, TerminalFailures: tc.failures, RoleReports: reports, SourceIdentitySHA256: sourceDigest,
				})
			}
			app, backend, prepares, preflights := typedWorkflowTransports(t, fixture, tc.prepareErr)
			cli := app.Run(t.Context(), []string{"review", "--workspace", "--roles", "logic", "--output", "json"}, backend.projectRoot.String())
			if int(cli.ExitCode()) != int(tc.exit) || strings.Contains(string(cli.Stdout()), "/private/") {
				t.Fatalf("CLI exit %v: %s / %s", cli.ExitCode(), cli.Stdout(), cli.Stderr())
			}
			cliWire := reviewWireObject(t, cli.Stdout())
			cliWant := map[string]any{"kind": "review_started", "session_id": sid, "run_id": rid, "run_manifest_uri": nil, "review_artifact_uri": nil}
			if tc.prepareErr != nil {
				cliWant["session_id"], cliWant["run_id"] = nil, nil
			}
			if committed {
				cliWant["run_manifest_uri"], cliWant["review_artifact_uri"] = prefix+"manifest.json", prefix+"review_test.json"
				cliWant["guarded"], cliWant["project_binding"], cliWant["source_identity_sha256"], cliWant["role_report_uris"] = false, "", sourceDigest, reportRows
			}
			if cliWire["schema_version"] != "mulgae-command-result.v27" || !reflect.DeepEqual(cliWant, cliWire["result"]) {
				t.Fatalf("CLI v27 result = %s, want %+v", cli.Stdout(), cliWant)
			}
			reasons := cliWire["reasons"].([]any)
			wantCodes := []string{tc.reason}
			if partial {
				wantCodes = append(wantCodes, "login_required", "provider_execution_failed")
			}
			if len(reasons) != len(wantCodes) {
				t.Fatalf("CLI reasons = %+v, want %v", reasons, wantCodes)
			}
			for i, expected := range wantCodes {
				reason := reasons[i].(map[string]any)
				if reason["code"] != expected || reason["retryable"] != false {
					t.Fatalf("CLI reason = %+v, want %s", reason, expected)
				}
				if committed && reason["artifact_uri"] != nil {
					t.Fatalf("committed reason has an artifact pointer: %+v", reason)
				}
			}
			if partial {
				if reasons[1].(map[string]any)["message"] != "Role security on provider zcode-security requires login. "+guidance ||
					!strings.Contains(reasons[2].(map[string]any)["message"].(string), "grok-documentation") {
					t.Fatalf("CLI attribution: %+v", reasons)
				}
			} else if tc.reason == "provider_login_required" {
				detail := reasons[0].(map[string]any)
				if detail["artifact_uri"] != diagnostic.String() || detail["message"] != "Login is required for provider zcode-security. Authenticate outside Mulgae, then rerun the command." {
					t.Fatalf("CLI diagnostic: %+v", detail)
				}
			}

			input := mcpentry.RunReviewInput{Target: mcpentry.ReviewTarget{Kind: "workspace"}, Roles: []string{"logic"}}
			withReviewToolClient(t, backend, func(call reviewToolCall) {
				fg := call("run_review", input)
				const id = rejectionRequestID
				assertMCPReviewWire(t, call("start_review", input), "start_review", "success",
					map[string]any{"invocation_id": id, "state": "running", "cancellation_requested": false}, nil)
				aw := call("await_review", map[string]any{"invocation_id": id})
				for _, response := range []struct {
					tool string
					raw  json.RawMessage
				}{{"run_review", fg}, {"await_review", aw}} {
					isAwait := response.tool == "await_review"
					if committed {
						want := map[string]any{
							"session_id": sid, "run_id": rid, "run_manifest_uri": prefix + "manifest.json", "review_artifact_uri": prefix + "review_test.json",
							"report_resource_uri": "mulgae://runs/" + rid + "/report", "role_report_uris": reportRows, "terminal_exit_code": float64(tc.exit),
							"reasons": []any{map[string]any{"code": tc.reason, "exit_code": float64(tc.exit)}}, "guarded": false, "project_binding": "", "source_identity_sha256": sourceDigest,
						}
						if isAwait {
							want["invocation_id"] = id
						}
						if partial {
							want["coverage_status"] = "incomplete"
							want["role_failures"] = []any{
								map[string]any{"role": "security", "provider_instance": "zcode-security", "reason_code": "login_required", "stage": "execution", "class": "auth", "attempt_count": float64(1), "login_guidance": guidance},
								map[string]any{"role": "documentation", "provider_instance": "grok-documentation", "reason_code": "quota", "stage": "execution", "class": "quota", "attempt_count": float64(1)},
							}
						}
						assertMCPReviewWire(t, response.raw, response.tool, tc.mcpOutcome, want, nil)
						continue
					}
					want := map[string]any{"class": tc.errorClass, "code": tc.reason, "stage": "execution", "retryable": false, "session_id": sid, "run_id": rid}
					switch tc.reason {
					case "provider_login_required":
						want["message"] = "Authenticate outside Mulgae, then rerun: zcode-security"
					case "configuration_rejected":
						want["stage"], want["message"], want["session_id"], want["run_id"] = "admission", "The project configuration or request is invalid.", nil, nil
					case "review_preparation_failed":
						want["message"] = "Review preparation failed at review.prepare.coordinator_admission. Inspect the returned run identity with get_run."
					}
					if isAwait {
						want["invocation_id"] = id
					}
					assertMCPReviewWire(t, response.raw, response.tool, "error", nil, want)
				}
			})
			if *prepares != 3 || *preflights != 0 {
				t.Fatalf("shared factory calls %d/%d", *prepares, *preflights)
			}
			if tc.prepareErr == nil {
				if len(fixture.requests) != 3 {
					t.Fatalf("typed calls %d", len(fixture.requests))
				}
				for i, request := range fixture.requests {
					if !reflect.DeepEqual(fixture.requests[0], request) || fixture.roots[i] != backend.projectRoot {
						t.Fatalf("typed dispatch changed at call %d", i)
					}
				}
			} else if len(fixture.requests) != 0 {
				t.Fatal("invalid composition reached execution")
			}
		})
	}
}

func testTypedWorkflowPreflightWire(t *testing.T) {
	for _, input := range preflightfixture.Cases() {
		t.Run(input.Name, func(t *testing.T) {
			fixture := &typedWorkflowFixture{preflight: input.Build(t)}
			app, backend, prepares, preflights := typedWorkflowTransports(t, fixture, nil)
			scope := "stage"
			if input.Unbound {
				scope = "workspace"
			}
			cli := app.Run(t.Context(), []string{"review", "--" + scope, "--roles", "logic", "--preflight", "--output", "json"}, backend.projectRoot.String())
			wantCLI := map[string]any{"kind": "review_preflight", "preflight": input.Expected(t, false)}
			if cli.ExitCode() != 0 || !reflect.DeepEqual(reviewWireObject(t, cli.Stdout())["result"], wantCLI) {
				t.Fatalf("CLI preflight %s: %s / %s", input.Name, cli.Stdout(), cli.Stderr())
			}
			withReviewToolClient(t, backend, func(call reviewToolCall) {
				raw := call("preflight_review", mcpentry.RunReviewInput{Target: mcpentry.ReviewTarget{Kind: scope}, Roles: []string{"logic"}})
				assertMCPReviewWire(t, raw, "preflight_review", "success", input.Expected(t, true), nil)
			})
			if *prepares != 0 || *preflights != 2 || len(fixture.requests) != 2 || !reflect.DeepEqual(fixture.requests[0], fixture.requests[1]) {
				t.Fatalf("preflight dispatch mismatch %d/%d", *prepares, *preflights)
			}
		})
	}
	_, summaryErr := reviewrun.NewRequirementsPreflightSummary("bad", nil, false, true)
	for _, tc := range []struct {
		name                    string
		cause                   error
		cliExit                 int
		cliCode, mcpCode, stage string
	}{
		{"invalid summary", summaryErr, 2, "configuration_rejected", "configuration_rejected", "admission"},
		{"service invariant", reviewrun.ErrPreflightResultInvariant, 10, "preflight_result_validation_failed", "configuration_rejected", "admission"},
		{"invalid returned result", nil, 10, "preflight_result_validation_failed", "internal_failure", "query"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := &typedWorkflowFixture{preflightErr: tc.cause}
			app, backend, prepares, preflights := typedWorkflowTransports(t, fixture, nil)
			cli := app.Run(t.Context(), []string{"review", "--workspace", "--preflight", "--output", "json"}, backend.projectRoot.String())
			wire := reviewWireObject(t, cli.Stdout())
			reasons := wire["reasons"].([]any)
			if int(cli.ExitCode()) != tc.cliExit || len(reasons) != 1 || reasons[0].(map[string]any)["code"] != tc.cliCode ||
				!reflect.DeepEqual(wire["result"], map[string]any{"kind": "review_preflight_failed", "schema_version": "mulgae-review-preflight.v14", "eligible": false}) {
				t.Fatalf("CLI preflight failure: %s", cli.Stdout())
			}
			withReviewToolClient(t, backend, func(call reviewToolCall) {
				raw := call("preflight_review", mcpentry.RunReviewInput{Target: mcpentry.ReviewTarget{Kind: "workspace"}})
				class, message := "usage", "The project configuration or request is invalid."
				if tc.mcpCode == "internal_failure" {
					class, message = "internal", "Mulgae could not complete the tool request."
				}
				assertMCPReviewWire(t, raw, "preflight_review", "error", nil, map[string]any{
					"class": class, "code": tc.mcpCode, "stage": tc.stage, "message": message,
					"retryable": false, "session_id": nil, "run_id": nil,
				})
			})
			if *prepares != 0 || *preflights != 2 {
				t.Fatalf("preflight failure factory calls %d/%d", *prepares, *preflights)
			}
		})
	}
}
