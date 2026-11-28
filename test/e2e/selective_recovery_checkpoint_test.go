//go:build darwin && arm64

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	adapterruntime "github.com/irootkernel/mulgae/internal/adapters/runtime"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestIntegrationSelectiveRecoveryCheckpoint(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	project, environment, log := newQualificationIsolationFixture(t, source, binary, "probe-login-blocked", "", "", "logic")
	sharedPath := filepath.Join(project, ".mulgae", "config.yaml")
	localPath := filepath.Join(project, ".mulgae", "local.yaml")
	shared, err := os.ReadFile(sharedPath)
	if err != nil {
		t.Fatal(err)
	}
	local, err := os.ReadFile(localPath)
	if err != nil {
		t.Fatal(err)
	}
	config, err := adapterconfig.DecodeSplit(shared, local)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []*adapterconfig.RoleConfig{&config.Roles.Logic, &config.Roles.Maintainability, &config.Roles.Product, &config.Roles.Documentation} {
		role.Enabled, role.PrimaryProvider = true, "grok"
	}
	for _, role := range []*adapterconfig.RoleConfig{&config.Roles.Security, &config.Roles.Testing} {
		role.Enabled, role.PrimaryProvider = true, "zcode"
	}
	config.Resources.RunMaxInvocations = 12
	shared, local, err = adapterconfig.EncodeSplit(config)
	if err != nil {
		t.Fatal(err)
	}
	mustWriteTestFile(t, sharedPath, shared)
	mustWriteTestFile(t, localPath, local)
	ordinary := loginFixtureCLI(t, binary, project, environment, 4, "review", "--workspace", "--roles", "logic,security,maintainability,product,documentation,testing")
	run := ordinary["result"].(map[string]any)
	runID := run["run_id"].(string)
	support := filepath.Join(project, ".mulgae", run["session_id"].(string), runID, "support", "selective-recovery.json")
	member, err := os.ReadFile(support)
	if err != nil || !strings.Contains(string(member), `"schema_version":"mulgae-selective-recovery.v1"`) {
		t.Fatalf("ordinary review omitted recovery metadata: %v", err)
	}
	root, _ := ports.NewAnchoredRoot(filepath.Join(project, ".mulgae"))
	id, _ := domain.ParseRunID(runID)
	validator, err := jsonschema.New(t.Context(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	store, err := filesystem.NewPublicationStore(validator, adapterruntime.SystemClock{}, adapterruntime.NewUUIDv7Generator(), filesystem.NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	err = store.WithResumePreflightStore(t.Context(), root, func(view filesystem.ResumePreflightStore) error {
		service, err := query.NewService(view, validator, ports.PublicationStructuredMemberMaxBytes)
		if err != nil {
			return err
		}
		parent, err := service.ReadResumeParent(t.Context(), root, id)
		if err != nil {
			return err
		}
		if !parent.Receipt.Valid() || len(parent.Accepted) != 4 || parent.Accepted[0] != domain.RoleLogic ||
			len(parent.Pending) != 2 || parent.Pending[0] != domain.RoleSecurity || parent.Pending[1] != domain.RoleTesting {
			t.Fatal("verified parent lost its pending or retained roles")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("read-only parent verification: %v", err)
	}
	readLog := func() string {
		t.Helper()
		raw, err := os.ReadFile(log + ".panes")
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	originalLog := readLog()
	preflight := loginFixtureCLI(t, binary, project, environment, 0, "review", "--resume-run", runID, "--preflight")
	facts := preflight["result"].(map[string]any)["preflight"].(map[string]any)
	if facts["parent_run_id"] != runID || facts["qualification"] != "not_run" {
		t.Fatalf("resume preflight did not bind the parent: %#v", facts)
	}
	for _, args := range [][]string{
		{"review", "--resume-run", "latest"},
		{"review", "--resume-run", runID, "--workspace"},
		{"review", "--resume-run", runID, "--requirements", "replacement.json"},
	} {
		command := exec.CommandContext(t.Context(), binary, args...)
		command.Dir, command.Env = project, environment
		if err := command.Run(); err == nil || command.ProcessState == nil || command.ProcessState.ExitCode() != 2 {
			t.Fatalf("public CLI accepted invalid resume request: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	client := startCoordinationMCP(t, ctx, binary, project, environment)
	mcpPreflight, err := client.tool("preflight_review", map[string]any{"resume_run_id": runID})
	if err != nil || mcpPreflight["outcome"] != "success" {
		t.Fatalf("resume MCP preflight: %#v / %v", mcpPreflight, err)
	}
	for _, tool := range []string{"preflight_review", "run_review", "start_review"} {
		response, err := client.tool(tool, map[string]any{"resume_run_id": "latest"})
		if err == nil && response["outcome"] == "success" {
			t.Fatalf("%s accepted resume_run_id latest: %#v", tool, response)
		}
	}
	if originalLog != readLog() {
		t.Fatal("preflight or rejected resume reached a provider")
	}

	refused := loginFixtureCLI(t, binary, project, environment, 4, "review", "--resume-run", runID)
	refusedResult := refused["result"].(map[string]any)
	if refusedResult["run_id"] == nil || refusedResult["run_id"] == runID || refusedResult["run_manifest_uri"] != nil ||
		!hasFixtureReason(refused, "provider_login_required") {
		t.Fatalf("zero accepted resume was not diagnostic-only: %#v", refused)
	}
	refusedID := refusedResult["run_id"].(string)
	if _, err := os.Stat(filepath.Join(project, ".mulgae", refusedResult["session_id"].(string), refusedID, "attempts")); !os.IsNotExist(err) {
		t.Fatalf("diagnostic resume has committed attempts: %v", err)
	}
	diagnostic, err := client.tool("get_run", map[string]any{"run_id": refusedID})
	if err != nil || diagnostic["outcome"] != "success" {
		t.Fatalf("get_run for diagnostic resume: %#v (%v)", diagnostic, err)
	}
	status := diagnostic["data"].(map[string]any)
	if status["kind"] != "diagnostic_status_read" || status["terminal_cause"] != string(domain.DiagnosticCauseLoginRequired) ||
		status["publication_authority"] != false || len(status["role_failures"].([]any)) != 2 {
		t.Fatalf("diagnostic resume lost the pending-role reasons: %#v", diagnostic)
	}
	mcpRefused, err := client.tool("run_review", map[string]any{"resume_run_id": runID})
	if err != nil || mcpRefused["outcome"] != "error" || mcpRefused["data"] != nil {
		t.Fatalf("zero accepted MCP resume was not a tool error: %#v (%v)", mcpRefused, err)
	}
	failure := mcpRefused["error"].(map[string]any)
	if failure["code"] != "provider_login_required" || failure["run_id"] == nil ||
		slices.Contains([]any{runID, refusedID}, failure["run_id"]) || failure["run_manifest_uri"] != nil {
		t.Fatalf("MCP resume lost diagnostic identity or exposed committed URIs: %#v", mcpRefused)
	}

	_, companion, core := fakeZCodeAppPaths(filepath.Dir(config.Providers.ZCode.AppBundle))
	resumeLog := filepath.Join(canonicalTestTempDir(t), "resume-provider.jsonl")
	buildFakeZCodeWithReport(t, source, companion, core, resumeLog, "success", "", fakeZCodeReportTemplate)
	completed := loginFixtureCLI(t, binary, project, environment, 0, "review", "--resume-run", runID)
	composite := completed["result"].(map[string]any)
	if composite["run_id"] == runID || composite["parent_run_id"] != runID || composite["coverage_status"] != "complete" ||
		composite["run_manifest_uri"] == nil || len(composite["role_report_uris"].([]any)) != 6 {
		t.Fatalf("resume did not publish both role reports: %#v", completed)
	}
	reviews := fakeZCodeReviewObservations(t, resumeLog)
	roleCalls := make(map[string]int)
	for _, call := range reviews {
		for _, role := range domain.FixedRoleOrder() {
			if strings.Contains(call.Prompt, ": "+strings.ToUpper(string(role))+"\n") {
				roleCalls[string(role)]++
			}
		}
	}
	if len(reviews) != 2 || len(roleCalls) != 2 || roleCalls["security"] != 1 || roleCalls["testing"] != 1 {
		t.Fatalf("provider observed unexpected resume calls: count %d, roles %v", len(reviews), roleCalls)
	}
	child, err := domain.ParseRunID(composite["run_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	childService, err := query.NewService(store, validator, ports.PublicationStructuredMemberMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	childRun, err := childService.ResolveRun(t.Context(), root, child)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := childService.ReadCommitted(t.Context(), childRun)
	if err != nil || verified.RunType() != domain.RunTypeComposite || len(verified.Attempts()) != 2 || len(verified.Roles()) != 6 {
		t.Fatalf("resume child did not verify: %v (cause %v)", err, errors.Unwrap(err))
	}
	for _, attempt := range verified.Attempts() {
		if attempt.Role() != domain.RoleSecurity && attempt.Role() != domain.RoleTesting {
			t.Fatalf("retained role unexpectedly has child attempt: %s", attempt.Role())
		}
	}
	var manifest struct {
		Attempts []struct {
			InvocationCount int `json:"invocation_count"`
		} `json:"attempts"`
	}
	if err := json.Unmarshal(verified.ManifestBytes(), &manifest); err != nil || len(manifest.Attempts) != 2 ||
		manifest.Attempts[0].InvocationCount != 1 || manifest.Attempts[1].InvocationCount != 1 {
		t.Fatalf("pending roles did not execute exactly once: %+v (%v)", manifest, err)
	}
	binding, err := domain.ParseProjectBinding(facts["project_binding"].(string))
	if err != nil {
		t.Fatal(err)
	}
	page, err := childService.Inspect(t.Context(), childRun, binding, query.InspectionRequest{QueryKind: "inspect"})
	if err != nil {
		t.Fatalf("inspect verified composite: %v (cause %v)", err, errors.Unwrap(err))
	}
	if page.Receipt.SchemaVersion != query.LiveCompositeInspectionReceiptVersion || page.Requirements.SchemaVersion != query.LiveCompositeRequirementsReadVersion {
		t.Fatalf("composite inspection used unexpected contracts: %s / %s", page.Receipt.SchemaVersion, page.Requirements.SchemaVersion)
	}
	retained := 0
	for _, attempt := range page.CompositeAttempts {
		if attempt.Reused {
			if attempt.RunID != runID || attempt.PublicationReceipt != facts["parent_publication_receipt"] {
				t.Fatalf("retained role did not preserve its exact origin: %+v", attempt)
			}
			retained++
		}
	}
	if retained != 4 {
		t.Fatalf("verified attempts contain %d retained origins, want four", retained)
	}
	inspected := loginFixtureCLI(t, binary, project, environment, 0, "inspect", "--run", child.String())
	inspection := inspected["result"].(map[string]any)
	if attempts, ok := inspection["composite_attempts"].([]any); !ok || len(attempts) != 6 {
		t.Fatalf("inspection omitted composite attempt lineage: %#v", inspection)
	}
	mcpChild, err := client.tool("get_run", map[string]any{"run_id": child.String()})
	if err != nil || mcpChild["outcome"] != "success" {
		t.Fatalf("get_run for composite: %#v (%v)", mcpChild, err)
	}
	if attempts, ok := mcpChild["data"].(map[string]any)["composite_attempts"].([]any); !ok || len(attempts) != 6 {
		t.Fatalf("MCP get_run omitted composite attempt lineage: %#v", mcpChild)
	}
	loginFixtureCLI(t, binary, project, environment, 0, "export", "--run", child.String())
	loginFixtureCLI(t, binary, project, environment, 0, "read-report", "--run", child.String())
	loginFixtureCLI(t, binary, project, environment, 0, "read-report", "--run", child.String(), "--role", "logic")

	buildFakeZCodeWithReport(t, source, companion, core, filepath.Join(canonicalTestTempDir(t), "partial-provider.jsonl"), "resume-partial-repair", "", fakeZCodeReportTemplate)
	part := loginFixtureCLI(t, binary, project, environment, 4, "review", "--resume-run", runID)
	partial := part["result"].(map[string]any)
	partialID := partial["run_id"].(string)
	if partialID == child.String() || partialID == runID || partial["coverage_status"] != "incomplete" || partial["run_manifest_uri"] == nil ||
		len(partial["role_report_uris"].([]any)) != 5 {
		t.Fatalf("partial sibling did not publish five accepted roles: %#v", part)
	}
	recoveryBytes, err := os.ReadFile(filepath.Join(project, ".mulgae", partial["session_id"].(string), partialID, artifactwire.SelectiveRecoveryPath))
	if err != nil {
		t.Fatal(err)
	}
	var recovery artifactwire.CompositeSelectiveRecovery
	if err := json.Unmarshal(recoveryBytes, &recovery); err != nil {
		t.Fatal(err)
	}
	repairs := 0
	for _, invocation := range recovery.Execution.Invocations {
		if invocation.Role == string(domain.RoleTesting) && invocation.Purpose == string(domain.InvocationRepair) {
			repairs++
		}
	}
	if repairs != 1 {
		t.Fatalf("partial sibling executed %d repairs, want exactly one: %#v", repairs, recovery.Execution.Invocations)
	}
	mcpPart, err := client.tool("run_review", map[string]any{"resume_run_id": runID})
	if err != nil || mcpPart["outcome"] != "success" {
		t.Fatalf("MCP partial resume: %#v (%v)", mcpPart, err)
	}
	mcpPartial := mcpPart["data"].(map[string]any)
	if mcpPartial["coverage_status"] != "incomplete" || mcpPartial["terminal_exit_code"] != float64(4) ||
		slices.Contains([]any{runID, child.String(), partialID}, mcpPartial["run_id"]) {
		t.Fatalf("MCP partial resume did not publish a distinct sibling: %#v", mcpPart)
	}
	buildFakeZCodeWithReport(t, source, companion, core, filepath.Join(canonicalTestTempDir(t), "chain-provider.jsonl"), "success", "", fakeZCodeReportTemplate)
	chain := loginFixtureCLI(t, binary, project, environment, 0, "review", "--resume-run", partialID)["result"].(map[string]any)
	if chain["parent_run_id"] != partialID || chain["coverage_status"] != "complete" || len(chain["role_report_uris"].([]any)) != 6 {
		t.Fatalf("chained resume did not complete the original roster: %#v", chain)
	}
	childDir := filepath.Join(project, ".mulgae", childRun.SessionID().String(), child.String())
	originDir := filepath.Join(project, ".mulgae", run["session_id"].(string), runID)
	foreignReport, err := os.ReadFile(filepath.Join(childDir, artifactwire.RoleReportPath("security")))
	if err != nil {
		t.Fatal(err)
	}
	for _, location := range []string{childDir, originDir} {
		path := filepath.Join(location, artifactwire.RoleReportPath("logic"))
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		mustWriteTestFile(t, path, foreignReport)
		if location == childDir {
			loginFixtureCLI(t, binary, project, environment, 7, "read-report", "--run", child.String(), "--role", "logic")
		} else {
			loginFixtureCLI(t, binary, project, environment, 7, "review", "--resume-run", runID, "--preflight")
		}
		mustWriteTestFile(t, path, original)
	}
	// Keep the verified result, then remove only the exact origin namespace
	// from this isolated fixture to exercise the post-cleanup read state.
	if err := os.Rename(originDir, filepath.Join(canonicalTestTempDir(t), "removed-origin")); err != nil {
		t.Fatal(err)
	}
	page, err = childService.Inspect(t.Context(), childRun, binding, query.InspectionRequest{QueryKind: "inspect"})
	if err != nil {
		t.Fatalf("absent origin broke inspection of bound result copies: %v", err)
	}
	for _, attempt := range page.CompositeAttempts {
		if attempt.Reused && attempt.Availability != "attempt_unavailable" || !attempt.Reused && attempt.Availability != "verified" {
			t.Fatalf("unexpected post-cleanup attempt availability: %+v", attempt)
		}
	}
	loginFixtureCLI(t, binary, project, environment, 0, "read-report", "--run", child.String(), "--role", "logic")
	loginFixtureCLI(t, binary, project, environment, 0, "export", "--run", child.String(), "--output-path", ".mulgae/exports/after-origin-cleanup.zip")
}

func TestIntegrationSelectiveRecoveryRetainsOwnedRequirements(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	const quote = "// Next returns the following integer.\nfunc Next(value int) int { return value - 1 }\n"
	const retainedText = "Retained logic criterion."
	const pendingText = "Pending security criterion."
	report := func(id, rationale string) string {
		t.Helper()
		evidence := []any{map[string]any{"current": map[string]any{
			"path": "review.go", "line_start": 5, "line_end": 6, "side": "worktree", "quote": quote,
		}}}
		wire, err := json.Marshal(map[string]any{
			"schema_version": "mulgae-provider-review-output.v3", "summary": "A verified assessment.",
			"completeness": "complete", "limitations": []any{}, "findings": []any{},
			"requirements": map[string]any{"schema_version": "mulgae-provider-requirements.v1", "assessments": []any{map[string]any{
				"requirement_id": id, "verdict": "unmet", "rationale": rationale, "evidence": evidence,
				"examined_scope": "Selected review.go.", "limitations": []any{}, "reason": "",
			}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return "# Requirement assessment\n\n```json\n" + string(wire) + "\n```\n"
	}
	project, env, _ := newZCodeLoginFixture(t, source, binary, "exec-login-blocked", "logic,security", report("A", "Original logic answer."))
	mustWriteTestFile(t, filepath.Join(project, "review.go"), []byte("package review\n\nconst state = \"after\"\n\n"+quote))
	input := []byte(`{"schema_version":"mulgae-requirements-input.v1","requirements":[
		{"id":"A","text":"` + retainedText + `","acceptance_criteria":["Check logic."],"owner_role":"logic"},
		{"id":"B","text":"` + pendingText + `","acceptance_criteria":["Check security."],"owner_role":"security"}]}`)
	inputPath := filepath.Join(project, "requirements.json")
	mustWriteTestFile(t, inputPath, input)
	cli := func(exit int, args ...string) map[string]any {
		t.Helper()
		return loginFixtureCLI(t, binary, project, env, exit, args...)["result"].(map[string]any)
	}
	binding := cli(0, "context")["project_binding"].(string)
	parent := cli(4, "review", "--workspace", "--roles", "logic,security", "--requirements", "requirements.json", "--expected-project-binding", binding)
	parentID := parent["run_id"].(string)
	items := func(runID string) []any {
		t.Helper()
		page := cli(0, "inspect", "--run", runID)["requirements"].(map[string]any)
		return page["items"].([]any)
	}
	prior := items(parentID)
	if len(prior) != 2 || prior[0].(map[string]any)["origin"] != "provider" || prior[1].(map[string]any)["origin"] != "mulgae_derived" {
		t.Fatalf("unexpected parent requirements: %#v", prior)
	}
	mustWriteTestFile(t, inputPath, []byte("replaced inputs must not reach the provider"))
	cli(0, "review", "--resume-run", parentID, "--preflight")
	local, err := os.ReadFile(filepath.Join(project, ".mulgae", "local.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	shared, err := os.ReadFile(filepath.Join(project, ".mulgae", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	config, err := adapterconfig.DecodeSplit(shared, local)
	if err != nil {
		t.Fatal(err)
	}
	_, companion, core := fakeZCodeAppPaths(filepath.Dir(config.Providers.ZCode.AppBundle))
	log := filepath.Join(canonicalTestTempDir(t), "requirements-resume.jsonl")
	buildFakeZCodeWithReport(t, source, companion, core, log, "success", "", report("B", "New security answer."))
	child := cli(0, "review", "--resume-run", parentID)
	result := items(child["run_id"].(string))
	if len(result) != 2 || result[0].(map[string]any)["content_sha256"] == nil ||
		result[0].(map[string]any)["content_sha256"] != prior[0].(map[string]any)["content_sha256"] ||
		result[1].(map[string]any)["origin"] != "provider" || result[1].(map[string]any)["verdict"] != "unmet" {
		t.Fatalf("retained or newly verified requirement answer missing: %#v (parent %#v)", result, prior)
	}
	for _, identity := range []map[string]any{parent, child} {
		raw, err := os.ReadFile(filepath.Join(project, ".mulgae", identity["session_id"].(string), identity["run_id"].(string), validation.RequirementsInputPath))
		if err != nil || !bytes.Equal(raw, input) {
			t.Fatalf("run %s lost the exact admitted requirements input: %v", identity["run_id"], err)
		}
	}
	calls := fakeZCodeReviewObservations(t, log)
	if len(calls) != 1 || !strings.Contains(calls[0].Prompt, pendingText) || strings.Contains(calls[0].Prompt, retainedText) ||
		strings.Contains(calls[0].Prompt, "replaced inputs") {
		t.Fatalf("pending security role received incorrect requirements (%d review invocations)", len(calls))
	}
	itemPath := filepath.Join(project, ".mulgae", child["session_id"].(string), child["run_id"].(string), "requirements", "items", "000.json")
	item, err := os.ReadFile(itemPath)
	if err != nil {
		t.Fatal(err)
	}
	mustWriteTestFile(t, itemPath, append(bytes.Clone(item), '\n'))
	loginFixtureCLI(t, binary, project, env, 7, "inspect", "--run", child["run_id"].(string))
	mustWriteTestFile(t, itemPath, item)

	copiedInput := filepath.Join(project, ".mulgae", child["session_id"].(string), child["run_id"].(string), validation.RequirementsInputPath)
	mustWriteTestFile(t, copiedInput, bytes.Replace(input, []byte(retainedText), []byte("Changed logic criterion."), 1))
	loginFixtureCLI(t, binary, project, env, 7, "inspect", "--run", child["run_id"].(string))
	mustWriteTestFile(t, copiedInput, input)
}
