//go:build darwin && arm64

package composition

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/environment"
	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	appconfig "github.com/irootkernel/mulgae/internal/app/config"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	mcpentry "github.com/irootkernel/mulgae/internal/entrypoint/mcp"
	mulgaeentry "github.com/irootkernel/mulgae/internal/entrypoint/mulgae"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
	"github.com/irootkernel/mulgae/internal/testsupport/preflightfixture"
)

const requirementsFixture = `{"schema_version":"mulgae-requirements-input.v1","requirements":[{"id":"R","text":"Private requirement phrase.","acceptance_criteria":["Private criterion phrase."],"owner_role":"logic"}]}`

func requirementsProject(t *testing.T, emptyCommit bool) (ports.AnchoredRoot, *gittarget.Adapter) {
	t.Helper()
	path := canonicalTestTempDir(t)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("/usr/bin/git", append([]string{"-C", path}, args...)...)
		if raw, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git fixture: %v %s", err, raw)
		}
	}
	git("init", "--quiet")
	if emptyCommit {
		git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--allow-empty", "--quiet", "-m", "Empty")
	}
	if err := os.Mkdir(filepath.Join(path, ".mulgae"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"config.yaml": compositionProjectConfig, "local.yaml": compositionLocalConfig} {
		if err := os.WriteFile(filepath.Join(path, ".mulgae", name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	reader, err := gittarget.New(gittarget.NewExecRunner())
	if err != nil {
		t.Fatal(err)
	}
	root, _ := ports.NewAnchoredRoot(path)
	return root, reader
}

func requirementsPreflight(t *testing.T, root ports.AnchoredRoot, reader ports.TrustedProjectReader, selector []string, extra ...string) (reviewrun.PreflightResult, error) {
	t.Helper()
	argv := append([]string{"review"}, selector...)
	argv = append(argv, "--roles", "logic", "--preflight", "--requirements", "requirements.json")
	invocation, err := mulgaeentry.Parse(append(argv, extra...), root.String(), rejectionRequestID)
	if err != nil {
		return reviewrun.PreflightResult{}, err
	}
	catalog, _ := mustSharedCompositionTestAssets(t)
	service, err := composeReviewPreflight(context.Background(), catalog, root, reader)
	if err != nil {
		return reviewrun.PreflightResult{}, err
	}
	request, _ := invocation.Review()
	return service.PreflightReview(context.Background(), request, root)
}

func TestRequirementsPreflightAdmitsInputBeforeEveryNoChangeBranch(t *testing.T) {
	t.Parallel()
	for _, unborn := range []bool{false, true} {
		root, reader := requirementsProject(t, !unborn)
		selectors := [][]string{{"--workspace"}, {"--stage"}}
		if !unborn {
			selectors = append(selectors, []string{"--head"}, []string{"--commit", "HEAD"}, []string{"--diff", "HEAD..HEAD"}, []string{"--diff", "HEAD...HEAD"})
		}
		for _, selector := range selectors {
			t.Run(strings.Join(selector, " "), func(t *testing.T) {
				if _, err := requirementsPreflight(t, root, reader, selector); err == nil {
					t.Fatal("missing input bypassed admission on empty target")
				}
			})
		}
		if err := os.WriteFile(filepath.Join(root.String(), "requirements.json"), []byte(requirementsFixture), 0644); err != nil {
			t.Fatal(err)
		}
		for _, selector := range selectors {
			result, err := requirementsPreflight(t, root, reader, selector, "--objective", "Preserve behavior.")
			if err != nil {
				t.Fatalf("valid local input %v: %v", selector, err)
			}
			summary, present := result.Requirements()
			if !present || len(summary.Items()) != 1 || !summary.ExecutionAvailable() || summary.ExtractionEnabled() {
				t.Fatalf("invalid admission summary: %+v", summary)
			}
			if selector[0] != "--workspace" && !result.NoChange() {
				t.Fatalf("selected empty tree changed: %v %+v", selector, result)
			}
		}
		entries, err := os.ReadDir(filepath.Join(root.String(), ".mulgae"))
		if err != nil || len(entries) != 2 {
			t.Fatal("provider-free admission created run/publication state")
		}
	}
}

func TestRequirementsPreflightRejectsStrictInputAndBinding(t *testing.T) {
	t.Parallel()
	root, reader := requirementsProject(t, true)
	path := filepath.Join(root.String(), "requirements.json")
	for _, raw := range []string{`{}`, requirementsFixture + `{}`, strings.Replace(requirementsFixture, `"id":"R"`, `"id":"R","id":"S"`, 1), strings.Replace(requirementsFixture, `"logic"`, `"security"`, 1), strings.Replace(requirementsFixture, `Private requirement phrase.`, `\ud800`, 1)} {
		if err := os.WriteFile(path, []byte(raw), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := requirementsPreflight(t, root, reader, []string{"--head"}); err == nil {
			t.Fatal("invalid requirements admitted on empty-tree HEAD")
		}
	}
	if err := os.WriteFile(path, []byte(requirementsFixture), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := requirementsPreflight(t, root, reader, []string{"--stage"}, "--expected-project-binding", "sha256:"+strings.Repeat("a", 64)); !errors.Is(err, reviewrun.ErrProjectBindingMismatch) {
		t.Fatalf("binding guard changed: %v", err)
	}
	configPath := filepath.Join(root.String(), ".mulgae", "config.yaml")
	configured := strings.Replace(compositionProjectConfig, "validation:\n", "validation:\n  extraction: {enabled: true}\n", 1)
	if err := os.WriteFile(configPath, []byte(configured), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := requirementsPreflight(t, root, reader, []string{"--stage"})
	summary, present := result.Requirements()
	if err != nil || !present || !summary.ExtractionEnabled() {
		t.Fatalf("configured extraction projection: %+v %v", summary, err)
	}
}

func TestRequirementsPreflightKeepsUntrackedInputOutsideSelectedGitEvidence(t *testing.T) {
	t.Parallel()
	root, reader := requirementsProject(t, false)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("/usr/bin/git", append([]string{"-C", root.String()}, args...)...)
		if raw, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git fixture: %v %s", err, raw)
		}
	}
	code := filepath.Join(root.String(), "code.txt")
	if err := os.WriteFile(code, []byte("committed\n"), 0644); err != nil {
		t.Fatal(err)
	}
	git("add", "code.txt")
	git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--quiet", "-m", "Code")
	if err := os.WriteFile(code, []byte("index\n"), 0644); err != nil {
		t.Fatal(err)
	}
	git("add", "code.txt")
	if err := os.WriteFile(code, []byte("worktree\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root.String(), "requirements.json"), []byte(requirementsFixture), 0644); err != nil {
		t.Fatal(err)
	}
	for _, selector := range [][]string{{"--stage"}, {"--head"}, {"--commit", "HEAD"}, {"--diff", "HEAD..HEAD"}} {
		result, err := requirementsPreflight(t, root, reader, selector)
		if err != nil {
			t.Fatalf("local requirements with %v: %v", selector, err)
		}
		summary, present := result.Requirements()
		if !present || len(summary.Items()) != 1 || summary.Items()[0].ID != "R" {
			t.Fatal("untracked local input was lost")
		}
		for _, read := range result.ReadPlan() {
			if read.Path.String() == "requirements.json" || read.Side == "worktree" {
				t.Fatal("local input widened selected Git evidence")
			}
		}
	}
	if raw, err := os.ReadFile(code); err != nil || string(raw) != "worktree\n" {
		t.Fatal("preflight changed caller source")
	}
}

type requirementsWriter struct {
	ports.SecureFileWriter
	ensures, writes int
}

func (writer *requirementsWriter) EnsurePrivateDir(root ports.AnchoredRoot, path ports.SafeRelativePath) error {
	writer.ensures++
	return writer.SecureFileWriter.EnsurePrivateDir(root, path)
}
func (writer *requirementsWriter) Write(ctx context.Context, request ports.SecureWriteRequest) (ports.SecureWriteReceipt, *ports.DropMetadata, error) {
	writer.writes++
	return writer.SecureFileWriter.Write(ctx, request)
}

func TestIntegrationRequirementsPreflightCLIAndMCPRemainProviderFree(t *testing.T) {
	root, reader := requirementsProject(t, true)
	const path = "requirements.json"
	const objective = "Preserve behavior."
	requirementsPath := filepath.Join(root.String(), path)
	if err := os.WriteFile(requirementsPath, []byte(requirementsFixture), 0644); err != nil {
		t.Fatal(err)
	}
	provider := filepath.Join(canonicalTestTempDir(t), "grok")
	providerMarker := provider + ".called"
	if err := os.WriteFile(provider, []byte("#!/bin/sh\n: > \"$0.called\"\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	artifact := mustMCPRoot(t, filepath.Join(root.String(), ".mulgae"))
	localConfig := strings.Replace(compositionLocalConfig, "/bin/grok", provider, 1)
	if err := os.WriteFile(filepath.Join(artifact.String(), "local.yaml"), []byte(localConfig), 0600); err != nil {
		t.Fatal(err)
	}
	controller := haeparifixture.New(t)
	t.Setenv("HAEPARI_HOME", controller.Home)
	t.Setenv("HAEPARI_PARENT_CONTEXT", "")

	prepared, preflightCalls := 0, 0
	catalog, validator := mustSharedCompositionTestAssets(t)
	runs := reviewrun.NewDeferredRunServiceWithPreflight(func(context.Context, ports.AnchoredRoot) (reviewrun.RunService, error) {
		prepared++
		return nil, errors.New("provider preparation must not run")
	}, func(ctx context.Context, root ports.AnchoredRoot) (reviewrun.PreflightService, error) {
		preflightCalls++
		return composeReviewPreflight(ctx, catalog, root, reader)
	})
	writer := &requirementsWriter{SecureFileWriter: filesystem.NewSecureWriter()}
	contexts, err := query.NewProjectContextService(gittarget.ProjectBindingObserver{})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := contexts.Open(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := lease.Close(); err != nil {
			t.Error(err)
		}
	})
	project, err := contexts.ReadLease(t.Context(), lease)
	if err != nil {
		t.Fatal(err)
	}
	application, err := mulgaeentry.NewApplication(mulgaeentry.Dependencies{Clock: mcpTestClock{}, RequestIDGenerator: mcpTestRequestIDs{}, Catalog: catalog, JSONSchemaValidator: validator, SecureWriter: writer, TrustedProjectReader: reader, EnvironmentInspector: environment.NewInspector(), ReviewRuns: runs, ProjectContexts: contexts, PublicationQueries: &mcpQueryFake{}, PublicationReports: &mcpReportFake{}})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := newMCPBackend(root, artifact, runs, &mcpQueryFake{}, &mcpDiagnosticQueryFake{}, &mcpReportFake{}, filesystem.NewRunSelector())
	if err != nil {
		t.Fatal(err)
	}
	backend.projectContexts, backend.contextLease = contexts, lease

	head, err := exec.CommandContext(t.Context(), "/usr/bin/git", "-C", root.String(), "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	// Pin the v13 projection and substitute identities derived from the fixture
	// inputs. Each transport has its own expected read inventory shape.
	source := fmt.Sprintf(`{"schema_version":"mulgae-live-source.v1","scope":"stage","operand":"","base_oid":%q,"head_oid":"","empty_base":false}`, strings.TrimSpace(string(head)))
	wantPreflight := func(mcp bool) map[string]any {
		want := (preflightfixture.Case{NoChange: true, Requirements: true}).Expected(t, mcp)
		want["target"] = reviewWireObject(t, []byte(source))
		want["source_identity_sha256"] = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(source)))
		want["project_binding"] = project.ProjectBinding
		want["configuration_sha256"] = appconfig.BundleSHA256([]byte(compositionProjectConfig), []byte(localConfig))
		want["budget"].(map[string]any)["ceilings"].(map[string]any)["max_invocations_per_run"] = float64(2)
		requirements := want["requirements"].(map[string]any)
		requirements["input_sha256"] = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(requirementsFixture)))
		requirements["items"] = []any{map[string]any{"requirement_id": "R", "owner_role": "logic"}}
		if mcp {
			want["read_count"] = float64(0)
		} else {
			want["read_plan"] = []any{}
		}
		return want
	}
	assertNoEffects := func(wantCalls int) {
		t.Helper()
		if preflightCalls != wantCalls || prepared != 0 || writer.ensures != 0 || writer.writes != 0 {
			t.Fatalf("preflight=%d (want %d), execution prepare=%d, directory creates=%d, file writes=%d",
				preflightCalls, wantCalls, prepared, writer.ensures, writer.writes)
		}
		if _, err := os.Stat(providerMarker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("provider acquired an execution effect: %v", err)
		}
		if requests := controller.HTTPRequestCount(); requests != 0 {
			t.Fatalf("controller received %d HTTP requests after preflight call %d", requests, wantCalls)
		}
		if events := controller.Events(); len(events) != 0 {
			t.Fatalf("preflight affected the coordination controller: %v", events)
		}
		entries, err := os.ReadDir(artifact.String())
		if err != nil || len(entries) != 2 || entries[0].Name() != "config.yaml" || entries[1].Name() != "local.yaml" {
			t.Fatalf("preflight created run or diagnostic state: %v / %v", entries, err)
		}
	}
	args := []string{"review", "--stage", "--roles", "logic", "--requirements", path, "--objective", objective, "--output", "json", "--preflight"}
	assertCLI := func(exit int, kind string, reasons []any, result map[string]any) {
		t.Helper()
		want := map[string]any{
			"schema_version": "mulgae-command-result.v27", "command": "review", "completed_at": "2026-09-04T08:00:00.000Z",
			"request": map[string]any{
				"request_id": rejectionRequestID, "command": "review", "target": map[string]any{"kind": "stage", "value": ""},
				"roles": []any{"logic"}, "role_selection": "explicit", "objective": objective, "requirements_path": path,
				"artist_brief": nil, "artist_design_specs": []any{}, "session_id": nil, "preflight": true, "output_format": "json",
			},
			"exit": map[string]any{"code": float64(exit), "kind": kind}, "reasons": reasons, "result": result,
		}
		cli := application.Run(t.Context(), args, root.String())
		if int(cli.ExitCode()) != exit || len(cli.Stderr()) != 0 || !reflect.DeepEqual(reviewWireObject(t, cli.Stdout()), want) {
			t.Fatalf("CLI preflight exit %d: %s / %s, want %+v", cli.ExitCode(), cli.Stdout(), cli.Stderr(), want)
		}
	}

	assertCLI(0, "success", []any{}, map[string]any{"kind": "review_preflight", "preflight": wantPreflight(false)})
	assertNoEffects(1)
	input := mcpentry.RunReviewInput{Target: mcpentry.ReviewTarget{Kind: "stage"}, Roles: []string{"logic"}, Objective: objective, RequirementsPath: new(path)}
	withReviewToolClient(t, backend, func(call reviewToolCall) {
		assertMCPReviewWire(t, call("preflight_review", input), "preflight_review", "success", wantPreflight(true), nil)
	})
	assertNoEffects(2)

	if err := os.Remove(requirementsPath); err != nil {
		t.Fatal(err)
	}
	assertCLI(8, "security", []any{map[string]any{
		"category": "security", "code": "unsafe_source", "retryable": false, "artifact_uri": nil,
		"message": "Review source admission failed at stage review.source; hint: run mulgae help workflows.",
	}}, map[string]any{"kind": "review_preflight_failed", "schema_version": "mulgae-review-preflight.v14", "eligible": false})
	assertNoEffects(3)
	withReviewToolClient(t, backend, func(call reviewToolCall) {
		assertMCPReviewWire(t, call("preflight_review", input), "preflight_review", "error", nil, map[string]any{
			"class": "security", "code": "unsafe_source", "stage": "admission", "retryable": false, "session_id": nil, "run_id": nil,
			"message": "Review source admission failed; run mulgae help workflows for source requirements.",
		})
	})
	assertNoEffects(4)
}

type preflightTestWire struct {
	ProjectBinding string                         `json:"project_binding"`
	Capabilities   query.VerifiedReadCapabilities `json:"capabilities"`
	Requirements   *struct {
		InputSHA256   string `json:"input_sha256"`
		SelectedCount int    `json:"selected_count"`
		Items         []struct {
			RequirementID string `json:"requirement_id"`
			OwnerRole     string `json:"owner_role"`
		} `json:"items"`
		EvaluationStatus   string `json:"evaluation_status"`
		ExtractionPolicy   string `json:"extraction_policy"`
		SourceLimit        string `json:"source_limit"`
		ExecutionAvailable bool   `json:"execution_available"`
	} `json:"requirements"`
}
