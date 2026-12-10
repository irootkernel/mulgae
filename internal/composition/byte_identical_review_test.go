//go:build darwin && arm64

package composition

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/environment"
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

// This file is a byte-identical baseline (EPIC-021) for CLI review, version
// human output, and the MCP run_review, start_review, and preflight_review
// results. It must compile and pass against production code at 522dbbc, so it
// uses no API added by EPIC-021. Committed goldens change only by copying a
// capture made at that commit.

// byteIdenticalCaptureEnv names an absolute directory. When it is set, the
// baseline test writes observed stdout there instead of comparing it.
const byteIdenticalCaptureEnv = "MULGAE_GOLDEN_CAPTURE_DIR"

type byteIdenticalGoldens struct {
	group   string
	capture string
	mu      sync.Mutex
	seen    map[string]bool
}

func newByteIdenticalGoldens(t *testing.T, group string) *byteIdenticalGoldens {
	t.Helper()
	capture := os.Getenv(byteIdenticalCaptureEnv)
	if capture != "" && (!filepath.IsAbs(capture) || filepath.Clean(capture) != capture) {
		t.Fatalf("%s must be an absolute clean path", byteIdenticalCaptureEnv)
	}
	return &byteIdenticalGoldens{group: group, capture: capture, seen: map[string]bool{}}
}

func (goldens *byteIdenticalGoldens) check(t *testing.T, name string, got []byte) {
	t.Helper()
	goldens.mu.Lock()
	duplicate := goldens.seen[name]
	goldens.seen[name] = true
	goldens.mu.Unlock()
	if duplicate {
		t.Fatalf("golden %s checked twice", name)
	}
	if goldens.capture != "" {
		directory := filepath.Join(goldens.capture, goldens.group)
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, name), got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(filepath.Join("testdata", "byte-identical", goldens.group, name))
	if err != nil {
		t.Fatalf("golden %s: %v", name, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("golden %s differs\n got: %q\nwant: %q", name, got, want)
	}
}

// complete fails when the committed directory holds a file no case checked.
func (goldens *byteIdenticalGoldens) complete(t *testing.T) {
	t.Helper()
	if goldens.capture != "" {
		return
	}
	entries, err := os.ReadDir(filepath.Join("testdata", "byte-identical", goldens.group))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !goldens.seen[entry.Name()] {
			t.Errorf("golden directory %s holds unchecked file %s", goldens.group, entry.Name())
		}
	}
}

// byteIdenticalObservation is one fixed project observation. The project
// binding hashes the root path, so the temporary root must not feed it.
func byteIdenticalObservation(t *testing.T) ports.ProjectBindingObservation {
	t.Helper()
	identity := ports.ProjectDirectoryIdentity{Device: 1, Inode: 2, BirthSeconds: 3}
	git := mustMCPRoot(t, "/golden/project/.git")
	return ports.ProjectBindingObservation{
		Root: mustMCPRoot(t, "/golden/project"), GitDirectory: git, CommonDirectory: git,
		RootIdentity: identity, GitIdentity: identity, CommonIdentity: identity,
	}
}

func byteIdenticalBinding(t *testing.T) domain.ProjectBinding {
	t.Helper()
	observation := byteIdenticalObservation(t)
	binding, err := app.NewProjectBinding(observation.Root, observation.GitDirectory, observation.CommonDirectory,
		observation.RootIdentity, observation.GitIdentity, observation.CommonIdentity)
	if err != nil {
		t.Fatal(err)
	}
	return binding
}

type byteIdenticalObserver struct {
	observation ports.ProjectBindingObservation
}

func (observer byteIdenticalObserver) ObserveProjectBinding(context.Context, ports.AnchoredRoot) (ports.ProjectBindingLease, error) {
	return byteIdenticalLease(observer), nil
}

type byteIdenticalLease struct {
	observation ports.ProjectBindingObservation
}

func (lease byteIdenticalLease) Observation() ports.ProjectBindingObservation {
	return lease.observation
}
func (byteIdenticalLease) Revalidate(ctx context.Context) error { return ctx.Err() }
func (byteIdenticalLease) Close() error                         { return nil }

type byteIdenticalReviewHarness struct {
	application *mulgaeentry.Application
	backend     *mcpBackend
	root        string
	binding     string
}

// newByteIdenticalReviewHarness wires one fixture into both transports with
// fixed time, request identity, and project binding.
func newByteIdenticalReviewHarness(t *testing.T, fixture *typedWorkflowFixture) byteIdenticalReviewHarness {
	t.Helper()
	observation := byteIdenticalObservation(t)
	binding := byteIdenticalBinding(t)
	contexts, err := query.NewProjectContextService(byteIdenticalObserver{observation})
	if err != nil {
		t.Fatal(err)
	}
	admission, _ := preflightfixture.ResumeWithRequirements(t, observation)
	runs := reviewrun.NewDeferredRunServiceWithPreflight(
		func(context.Context, ports.AnchoredRoot) (reviewrun.RunService, error) { return fixture, nil },
		func(context.Context, ports.AnchoredRoot) (reviewrun.PreflightService, error) { return fixture, nil },
		admission,
	)
	// Resume admission requires the observed root to equal the requested
	// root. The fixtures never touch the filesystem, so the fixed root is used.
	root := observation.Root
	artifact := mustMCPRoot(t, filepath.Join(root.String(), ".mulgae"))
	catalog, validator := mustSharedCompositionTestAssets(t)
	reader, err := gittarget.New(gittarget.NewExecRunner())
	if err != nil {
		t.Fatal(err)
	}
	queries := &mcpQueryFake{}
	application, err := mulgaeentry.NewApplication(mulgaeentry.Dependencies{
		Clock: mcpTestClock{}, RequestIDGenerator: mcpTestRequestIDs{}, Catalog: catalog, JSONSchemaValidator: validator,
		SecureWriter: filesystem.NewSecureWriter(), TrustedProjectReader: reader, EnvironmentInspector: environment.NewInspector(),
		ReviewRuns: runs, ProjectContexts: contexts, PublicationQueries: queries, PublicationReports: &mcpReportFake{},
	})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := newMCPBackend(root, artifact, runs, queries, &mcpDiagnosticQueryFake{}, &mcpReportFake{}, filesystem.NewRunSelector())
	if err != nil {
		t.Fatal(err)
	}
	backend.projectContexts = contexts
	backend.contextLease = byteIdenticalLease{observation}
	return byteIdenticalReviewHarness{application: application, backend: backend, root: root.String(), binding: binding.String()}
}

// cli runs one CLI review in json and human form and checks both goldens.
func (harness byteIdenticalReviewHarness) cli(t *testing.T, goldens *byteIdenticalGoldens, golden string, exit int, arguments ...string) {
	t.Helper()
	for _, format := range []struct{ output, suffix string }{{"json", ".json"}, {"human", ".txt"}} {
		argv := append(append([]string{}, arguments...), "--output", format.output)
		result := harness.application.Run(t.Context(), argv, harness.root)
		if int(result.ExitCode()) != exit {
			t.Fatalf("%v: exit = %d, want %d; stdout %q stderr %q", argv, result.ExitCode(), exit, result.Stdout(), result.Stderr())
		}
		goldens.check(t, golden+format.suffix, result.Stdout())
	}
}

type byteIdenticalToolCall func(tool string, input any) []byte

// withByteIdenticalToolClient serves the backend over stdio and returns each
// tool call's raw JSON-RPC result member, which carries both the structured
// content and its text rendering.
func withByteIdenticalToolClient(t *testing.T, backend mcpentry.Backend, use func(byteIdenticalToolCall)) {
	t.Helper()
	schema, err := os.ReadFile(filepath.Join("..", "builtin", "assets", "schemas", "mulgae-mcp-tool-result.v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	serverInput, input := io.Pipe()
	output, serverOutput := io.Pipe()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	defer output.Close()
	done := make(chan error, 1)
	go func() {
		defer serverOutput.Close()
		defer serverInput.Close()
		done <- mcpentry.Serve(ctx, serverInput, serverOutput, mcpentry.Config{Name: "mulgae", Version: "test", ProjectRoot: "/fixture", Backend: backend,
			NewRequestID: func() (string, error) { return rejectionRequestID, nil }, ToolResultSchema: schema})
	}()
	defer func() {
		_ = input.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	decoder := json.NewDecoder(output)
	id := 0
	use(func(tool string, fields any) []byte {
		t.Helper()
		id++
		arguments, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		request := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"%s","arguments":%s,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}`+"\n", id, tool, arguments)
		if _, err := io.WriteString(input, request); err != nil {
			t.Fatal(err)
		}
		var response struct {
			Error  json.RawMessage `json:"error"`
			Result json.RawMessage `json:"result"`
		}
		if err := decoder.Decode(&response); err != nil {
			t.Fatal(err)
		}
		if len(response.Error) != 0 || len(response.Result) == 0 {
			t.Fatalf("%s: JSON-RPC error %s", tool, response.Error)
		}
		return append([]byte(nil), response.Result...)
	})
}

type byteIdenticalRunOutcome struct {
	name    string
	exit    int
	fixture func(t *testing.T) *typedWorkflowFixture
}

// byteIdenticalRunOutcomes mirrors the committed, partial, and diagnostic
// shapes of testTypedWorkflowExecutionWire.
func byteIdenticalRunOutcomes() []byteIdenticalRunOutcome {
	const sid = "s_019f596a-cf80-7c67-b265-f37053d51ccf"
	const rid = "r_019f596a-cfe4-7c9c-b82e-7149158243ba"
	const prefix = ".mulgae/" + sid + "/" + rid + "/"
	const resumedRunID = "r_019f596a-d048-79e7-b2b7-59822f012273"
	failures := func(t *testing.T) (reviewrun.TerminalProviderFailure, reviewrun.TerminalProviderFailure) {
		login, err := reviewrun.NewProviderExecutionFailure("zcode-security", domain.RoleSecurity, "login_required", domain.FailureAuthentication)
		if err != nil {
			t.Fatal(err)
		}
		quota, err := reviewrun.NewProviderExecutionFailure("grok-documentation", domain.RoleDocumentation, "quota", domain.FailureQuota)
		if err != nil {
			t.Fatal(err)
		}
		return login, quota
	}
	committed := func(t *testing.T, exit domain.OperationalExitCode, code string, partial, resume bool) *typedWorkflowFixture {
		reason, _ := domain.NewExitReason(exit, code)
		seed, _ := domain.NewOperationalExitInput([]domain.ExitReason{reason})
		decision, _ := domain.ReduceOperationalExit(seed)
		manifest, _ := ports.NewSafeRelativePath(prefix + "manifest.json")
		final, _ := ports.NewSafeRelativePath(prefix + "review_test.json")
		input := reviewrun.RunResultInput{
			SessionID: mustMCPSessionID(t, sid), RunID: mustMCPRunID(t, rid), RunManifestURI: manifest, ReviewArtifactURI: final,
			TerminalExit: decision, Coverage: domain.CoverageComplete, SourceIdentitySHA256: "sha256:" + strings.Repeat("a", 64),
		}
		if resume {
			input.RunID = mustMCPRunID(t, resumedRunID)
			input.ResumeParent = mustMCPRunID(t, preflightfixture.ResumeRunID)
			input.RunManifestURI, _ = ports.NewSafeRelativePath(".mulgae/" + sid + "/" + resumedRunID + "/manifest.json")
			input.ReviewArtifactURI, _ = ports.NewSafeRelativePath(".mulgae/" + sid + "/" + resumedRunID + "/review_test.json")
			input.Binding, input.Guarded = byteIdenticalBinding(t), true
		}
		if partial {
			login, quota := failures(t)
			input.Coverage = domain.CoverageIncomplete
			input.TerminalFailures = []reviewrun.TerminalProviderFailure{login, quota}
			input.RoleReports = []reviewrun.RoleReportURI{{Role: "logic", URI: prefix + "role-reports/logic.md"}}
		}
		return &typedWorkflowFixture{response: reviewrun.NewRunResult(input)}
	}
	return []byteIdenticalRunOutcome{
		{"pass", int(domain.ExitCommittedPass), func(t *testing.T) *typedWorkflowFixture {
			return committed(t, domain.ExitCommittedPass, "policy_evaluated", false, false)
		}},
		{"resume", int(domain.ExitCommittedPass), func(t *testing.T) *typedWorkflowFixture {
			return committed(t, domain.ExitCommittedPass, "policy_evaluated", false, true)
		}},
		{"partial", int(domain.ExitIncompleteCoverage), func(t *testing.T) *typedWorkflowFixture {
			return committed(t, domain.ExitIncompleteCoverage, "required_role_incomplete", true, false)
		}},
		{"diagnostic", 4, func(t *testing.T) *typedWorkflowFixture {
			login, quota := failures(t)
			diagnostic, _ := ports.NewSafeRelativePath(".mulgae/diagnostics/" + sid + "/" + rid)
			auth, _ := domain.NewFailure("reviewrun.execute", domain.FailureAuthentication, "provider login required", reviewrun.NewProviderExecutionFailuresError([]reviewrun.TerminalProviderFailure{login, quota}))
			return &typedWorkflowFixture{runErr: reviewrun.NewRuntimeDiagnosticReferenceErrorWithIdentity(diagnostic, mustMCPSessionID(t, sid), mustMCPRunID(t, rid), auth)}
		}},
	}
}

func TestByteIdenticalReviewGoldens(t *testing.T) {
	goldens := newByteIdenticalGoldens(t, "review")
	t.Run("version", func(t *testing.T) {
		for _, version := range []struct{ golden, argument string }{{"version.txt", "version"}, {"version-flag.txt", "--version"}} {
			var stdout, stderr bytes.Buffer
			exit := Run([]string{"mulgae", version.argument}, strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "v0.0.0-golden"})
			if exit != 0 || stderr.Len() != 0 {
				t.Fatalf("%s: exit %d stderr %q", version.argument, exit, stderr.String())
			}
			goldens.check(t, version.golden, stdout.Bytes())
		}
	})
	workspace := map[string]any{"target": map[string]string{"kind": "workspace"}, "roles": []string{"logic"}}
	for _, outcome := range byteIdenticalRunOutcomes() {
		t.Run("run/"+outcome.name, func(t *testing.T) {
			harness := newByteIdenticalReviewHarness(t, outcome.fixture(t))
			arguments := []string{"review", "--workspace", "--roles", "logic"}
			input := workspace
			if outcome.name == "resume" {
				arguments = []string{"review", "--resume-run", preflightfixture.ResumeRunID, "--expected-project-binding", harness.binding}
				input = map[string]any{"resume_run_id": preflightfixture.ResumeRunID, "expected_project_binding": harness.binding}
			}
			harness.cli(t, goldens, "cli-review-"+outcome.name, outcome.exit, arguments...)
			withByteIdenticalToolClient(t, harness.backend, func(call byteIdenticalToolCall) {
				goldens.check(t, "mcp-run-review-"+outcome.name+".json", call("run_review", input))
				if outcome.name != "pass" && outcome.name != "resume" {
					return
				}
				suffix := map[string]string{"pass": "", "resume": "-resume"}[outcome.name]
				goldens.check(t, "mcp-start-review"+suffix+".json", call("start_review", input))
				call("await_review", map[string]any{"invocation_id": rejectionRequestID})
			})
		})
	}
	for _, input := range preflightfixture.Cases() {
		slug := map[string]string{"eligible with requirements": "eligible-with-requirements", "no change": "no-change", "unbound": "unbound"}[input.Name]
		if slug == "" {
			continue
		}
		t.Run("preflight/"+slug, func(t *testing.T) {
			harness := newByteIdenticalReviewHarness(t, &typedWorkflowFixture{preflight: input.Build(t)})
			scope := "stage"
			if input.Unbound {
				scope = "workspace"
			}
			harness.cli(t, goldens, "cli-review-preflight-"+slug, 0, "review", "--"+scope, "--roles", "logic", "--preflight")
			withByteIdenticalToolClient(t, harness.backend, func(call byteIdenticalToolCall) {
				raw := call("preflight_review", map[string]any{"target": map[string]string{"kind": scope}, "roles": []string{"logic"}})
				goldens.check(t, "mcp-preflight-review-"+slug+".json", raw)
			})
		})
	}
	t.Run("resume-preflight", func(t *testing.T) {
		harness := newByteIdenticalReviewHarness(t, &typedWorkflowFixture{preflightErr: errors.New("ordinary preflight is not expected")})
		harness.cli(t, goldens, "cli-review-resume-preflight", 0, "review", "--resume-run", preflightfixture.ResumeRunID, "--expected-project-binding", harness.binding, "--preflight")
		withByteIdenticalToolClient(t, harness.backend, func(call byteIdenticalToolCall) {
			raw := call("preflight_review", map[string]any{"resume_run_id": preflightfixture.ResumeRunID, "expected_project_binding": harness.binding})
			goldens.check(t, "mcp-preflight-review-resume.json", raw)
		})
	})
	goldens.complete(t)
}
