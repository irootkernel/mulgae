//go:build darwin && arm64

package releasefixture

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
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
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
)

func TestIntegrationSelectiveRecoveryCheckpoint(t *testing.T) {
	t.Parallel()
	source := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	project, environment, log := binaryfixture.NewQualificationIsolationFixture(t, source, binary, "probe-login-blocked", "", "", "logic")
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
	binaryfixture.MustWriteTestFile(t, sharedPath, shared)
	binaryfixture.MustWriteTestFile(t, localPath, local)
	ordinary := binaryfixture.LoginFixtureCLI(t, binary, project, environment, 4, "review", "--workspace", "--roles", "logic,security,maintainability,product,documentation,testing")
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
	preflight := binaryfixture.LoginFixtureCLI(t, binary, project, environment, 0, "review", "--resume-run", runID, "--preflight")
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
	client := binaryfixture.StartCoordinationMCP(t, ctx, binary, project, environment)
	mcpPreflight, err := client.Tool("preflight_review", map[string]any{"resume_run_id": runID})
	if err != nil || mcpPreflight["outcome"] != "success" {
		t.Fatalf("resume MCP preflight: %#v / %v", mcpPreflight, err)
	}
	ordinaryPreflight, err := client.Tool("preflight_review", map[string]any{
		"target": map[string]any{"kind": "workspace"}, "roles": []string{"logic", "security"},
	})
	if err != nil || ordinaryPreflight["outcome"] != "success" {
		t.Fatalf("ordinary MCP preflight: %#v / %v", ordinaryPreflight, err)
	}
	schema, err := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-review-preflight.v14.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, response := range []map[string]any{ordinaryPreflight, mcpPreflight} {
		raw, err := json.Marshal(response["data"])
		if err != nil {
			t.Fatal(err)
		}
		if err := validator.Validate(t.Context(), schema, raw); err != nil {
			t.Fatalf("MCP preflight response violates v14: %v\n%s", err, raw)
		}
	}
	for _, tool := range []string{"preflight_review", "run_review", "start_review"} {
		response, err := client.Tool(tool, map[string]any{"resume_run_id": "latest"})
		if err == nil && response["outcome"] == "success" {
			t.Fatalf("%s accepted resume_run_id latest: %#v", tool, response)
		}
	}
	if originalLog != readLog() {
		t.Fatal("preflight or rejected resume reached a provider")
	}

	refused := binaryfixture.LoginFixtureCLI(t, binary, project, environment, 4, "review", "--resume-run", runID)
	refusedResult := refused["result"].(map[string]any)
	if refusedResult["run_id"] == nil || refusedResult["run_id"] == runID || refusedResult["run_manifest_uri"] != nil ||
		!binaryfixture.HasFixtureReason(refused, "provider_login_required") {
		t.Fatalf("zero accepted resume was not diagnostic-only: %#v", refused)
	}
	refusedID := refusedResult["run_id"].(string)
	if _, err := os.Stat(filepath.Join(project, ".mulgae", refusedResult["session_id"].(string), refusedID, "attempts")); !os.IsNotExist(err) {
		t.Fatalf("diagnostic resume has committed attempts: %v", err)
	}
	diagnostic, err := client.Tool("get_run", map[string]any{"run_id": refusedID})
	if err != nil || diagnostic["outcome"] != "success" {
		t.Fatalf("get_run for diagnostic resume: %#v (%v)", diagnostic, err)
	}
	status := diagnostic["data"].(map[string]any)
	if status["kind"] != "diagnostic_status_read" || status["terminal_cause"] != string(domain.DiagnosticCauseLoginRequired) ||
		status["publication_authority"] != false || len(status["role_failures"].([]any)) != 2 {
		t.Fatalf("diagnostic resume lost the pending-role reasons: %#v", diagnostic)
	}
	mcpRefused, err := client.Tool("run_review", map[string]any{"resume_run_id": runID})
	if err != nil || mcpRefused["outcome"] != "error" || mcpRefused["data"] != nil {
		t.Fatalf("zero accepted MCP resume was not a tool error: %#v (%v)", mcpRefused, err)
	}
	failure := mcpRefused["error"].(map[string]any)
	if failure["code"] != "provider_login_required" || failure["run_id"] == nil ||
		slices.Contains([]any{runID, refusedID}, failure["run_id"]) || failure["run_manifest_uri"] != nil {
		t.Fatalf("MCP resume lost diagnostic identity or exposed committed URIs: %#v", mcpRefused)
	}

	_, companion, core := binaryfixture.FakeZCodeAppPaths(filepath.Dir(config.Providers.ZCode.AppBundle))
	t.Run("version-incompatible pending roles", func(t *testing.T) {
		versionLog := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "version-provider.jsonl")
		binaryfixture.BuildFakeZCodeWithReport(t, source, companion, core, versionLog, "app-version", "", binaryfixture.FakeZCodeReportTemplate)
		blocked := binaryfixture.LoginFixtureCLI(t, binary, project, environment, 4, "review", "--resume-run", runID)
		view := blocked["result"].(map[string]any)
		blockedID, _ := view["run_id"].(string)
		if _, err := domain.ParseRunID(blockedID); err != nil || blockedID == runID || view["run_manifest_uri"] != nil {
			t.Fatalf("version-incompatible resume did not return a diagnostic run: %#v", blocked)
		}
		status := binaryfixture.LoginFixtureCLI(t, binary, project, environment, 0, "status", "--run", blockedID)
		for _, role := range []string{"security", "testing"} {
			if !binaryfixture.HasFixtureReason(status, "application_version_incompatible") || !strings.Contains(binaryfixture.ReadReasonMessages(status), "zcode-"+role) {
				t.Fatalf("version-incompatible resume lost its pending role %s: %#v", role, status)
			}
		}
		if count := strings.Count(binaryfixture.ReadReasonMessages(status), "Review attempts 0"); count != 2 {
			t.Fatalf("version-incompatible resume used attempts: %#v", status)
		}
	})
	t.Run("rate-limited pending roles", func(t *testing.T) {
		rateLog := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "rate-limited-provider.jsonl")
		binaryfixture.BuildFakeZCodeWithReport(t, source, companion, core, rateLog, "probe-rate_limit", "", binaryfixture.FakeZCodeReportTemplate)
		cli := binaryfixture.LoginFixtureCLI(t, binary, project, environment, 4, "review", "--resume-run", runID)
		view := cli["result"].(map[string]any)
		cliRun, _ := view["run_id"].(string)
		if _, err := domain.ParseRunID(cliRun); err != nil || cliRun == runID || view["run_manifest_uri"] != nil ||
			!binaryfixture.HasFixtureReason(cli, "provider_qualification_failed") || strings.Count(binaryfixture.ReadReasonMessages(cli), "=rate_limit") != 2 {
			t.Fatalf("rate-limited CLI resume lost diagnostic identity or qualification attribution: %#v", cli)
		}
		args := map[string]any{"resume_run_id": runID}
		assertRateLimit := func(tool string, arguments map[string]any, invocation any) string {
			t.Helper()
			response, err := client.Tool(tool, arguments)
			if err != nil || response["outcome"] != "error" || response["data"] != nil {
				t.Fatalf("rate-limited %s: %#v / %v", tool, response, err)
			}
			failure := response["error"].(map[string]any)
			child, _ := failure["run_id"].(string)
			if _, err := domain.ParseRunID(child); err != nil || child == runID || child == cliRun ||
				failure["class"] != "readiness" || failure["code"] != "provider_rate_limited" ||
				failure["stage"] != "execution" || failure["retryable"] != false || failure["invocation_id"] != invocation {
				t.Fatalf("rate-limited %s lost terminal attribution: %#v", tool, failure)
			}
			return child
		}
		foreground := assertRateLimit("run_review", args, nil)
		start, err := client.Tool("start_review", args)
		if err != nil || start["outcome"] != "success" {
			t.Fatalf("start rate-limited resume: %#v / %v", start, err)
		}
		invocation := start["data"].(map[string]any)["invocation_id"]
		if awaited := assertRateLimit("await_review", map[string]any{"invocation_id": invocation}, invocation); awaited == foreground {
			t.Fatal("foreground and detached resumes shared a diagnostic run ID")
		}
	})
	t.Run("mixed provider-local pending blocks", func(t *testing.T) {
		assertMixedBlockedResume(t, source, binary)
	})
	resumeLog := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "resume-provider.jsonl")
	binaryfixture.BuildFakeZCodeWithReport(t, source, companion, core, resumeLog, "success", "", binaryfixture.FakeZCodeReportTemplate)
	completed := binaryfixture.LoginFixtureCLI(t, binary, project, environment, 0, "review", "--resume-run", runID)
	composite := completed["result"].(map[string]any)
	if composite["run_id"] == runID || composite["parent_run_id"] != runID || composite["coverage_status"] != "complete" ||
		composite["run_manifest_uri"] == nil || len(composite["role_report_uris"].([]any)) != 6 {
		t.Fatalf("resume did not publish both role reports: %#v", completed)
	}
	reviews := binaryfixture.FakeZCodeReviewObservations(t, resumeLog)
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
	inspected := binaryfixture.LoginFixtureCLI(t, binary, project, environment, 0, "inspect", "--run", child.String())
	inspection := inspected["result"].(map[string]any)
	if attempts, ok := inspection["composite_attempts"].([]any); !ok || len(attempts) != 6 {
		t.Fatalf("inspection omitted composite attempt lineage: %#v", inspection)
	}
	mcpChild, err := client.Tool("get_run", map[string]any{"run_id": child.String()})
	if err != nil || mcpChild["outcome"] != "success" {
		t.Fatalf("get_run for composite: %#v (%v)", mcpChild, err)
	}
	if attempts, ok := mcpChild["data"].(map[string]any)["composite_attempts"].([]any); !ok || len(attempts) != 6 {
		t.Fatalf("MCP get_run omitted composite attempt lineage: %#v", mcpChild)
	}
	binaryfixture.LoginFixtureCLI(t, binary, project, environment, 0, "export", "--run", child.String())
	binaryfixture.LoginFixtureCLI(t, binary, project, environment, 0, "read-report", "--run", child.String())
	binaryfixture.LoginFixtureCLI(t, binary, project, environment, 0, "read-report", "--run", child.String(), "--role", "logic")

	binaryfixture.BuildFakeZCodeWithReport(t, source, companion, core, filepath.Join(binaryfixture.CanonicalTestTempDir(t), "partial-provider.jsonl"), "resume-partial-repair", "", binaryfixture.FakeZCodeReportTemplate)
	part := binaryfixture.LoginFixtureCLI(t, binary, project, environment, 4, "review", "--resume-run", runID)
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
	mcpPart, err := client.Tool("run_review", map[string]any{"resume_run_id": runID})
	if err != nil || mcpPart["outcome"] != "success" {
		t.Fatalf("MCP partial resume: %#v (%v)", mcpPart, err)
	}
	mcpPartial := mcpPart["data"].(map[string]any)
	if mcpPartial["coverage_status"] != "incomplete" || mcpPartial["terminal_exit_code"] != float64(4) ||
		slices.Contains([]any{runID, child.String(), partialID}, mcpPartial["run_id"]) {
		t.Fatalf("MCP partial resume did not publish a distinct sibling: %#v", mcpPart)
	}
	binaryfixture.BuildFakeZCodeWithReport(t, source, companion, core, filepath.Join(binaryfixture.CanonicalTestTempDir(t), "chain-provider.jsonl"), "success", "", binaryfixture.FakeZCodeReportTemplate)
	chain := binaryfixture.LoginFixtureCLI(t, binary, project, environment, 0, "review", "--resume-run", partialID)["result"].(map[string]any)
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
		binaryfixture.MustWriteTestFile(t, path, foreignReport)
		if location == childDir {
			binaryfixture.LoginFixtureCLI(t, binary, project, environment, 7, "read-report", "--run", child.String(), "--role", "logic")
		} else {
			binaryfixture.LoginFixtureCLI(t, binary, project, environment, 7, "review", "--resume-run", runID, "--preflight")
		}
		binaryfixture.MustWriteTestFile(t, path, original)
	}
	// Keep the verified result, then remove only the exact origin namespace
	// from this isolated fixture to exercise the post-cleanup read state.
	if err := os.Rename(originDir, filepath.Join(binaryfixture.CanonicalTestTempDir(t), "removed-origin")); err != nil {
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
	binaryfixture.LoginFixtureCLI(t, binary, project, environment, 0, "read-report", "--run", child.String(), "--role", "logic")
	binaryfixture.LoginFixtureCLI(t, binary, project, environment, 0, "export", "--run", child.String(), "--output-path", ".mulgae/exports/after-origin-cleanup.zip")
}

func assertMixedBlockedResume(t *testing.T, source, binary string) {
	t.Helper()
	project, env, _ := binaryfixture.NewQualificationIsolationFixture(t, source, binary, "exec-login-blocked", "unavailable", "", "logic")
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
	config.Roles.Testing.Enabled, config.Roles.Testing.PrimaryProvider = true, "zcode"
	config.Resources.RunMaxInvocations = 6
	shared, local, err = adapterconfig.EncodeSplit(config)
	if err != nil {
		t.Fatal(err)
	}
	binaryfixture.MustWriteTestFile(t, sharedPath, shared)
	binaryfixture.MustWriteTestFile(t, localPath, local)
	parent := binaryfixture.LoginFixtureCLI(t, binary, project, env, 4, "review", "--workspace", "--roles", "logic,security,testing")
	parentResult := parent["result"].(map[string]any)
	parentID, _ := parentResult["run_id"].(string)
	if parentResult["run_manifest_uri"] == nil {
		t.Fatalf("mixed fixture failed to publish its partial parent: %#v", parent)
	}

	_, companion, core := binaryfixture.FakeZCodeAppPaths(filepath.Dir(config.Providers.ZCode.AppBundle))
	versionLog := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "version-provider.jsonl")
	binaryfixture.BuildFakeZCodeWithReport(t, source, companion, core, versionLog, "app-version", "", binaryfixture.FakeZCodeReportTemplate)
	if err := os.Remove(config.Providers.Grok.Executable); err != nil {
		t.Fatal(err)
	}
	cli := binaryfixture.LoginFixtureCLI(t, binary, project, env, 4, "review", "--resume-run", parentID)
	cliResult := cli["result"].(map[string]any)
	if !binaryfixture.HasFixtureReason(cli, "provider_unavailable") || cliResult["run_manifest_uri"] != nil {
		t.Fatalf("mixed resume lacked readiness or exposed a manifest: %#v", cli)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	client := binaryfixture.StartCoordinationMCP(t, ctx, binary, project, env)
	mcp, err := client.Tool("run_review", map[string]any{"resume_run_id": parentID})
	if err != nil || mcp["outcome"] != "error" || mcp["data"] != nil {
		t.Fatalf("mixed MCP resume = %#v / %v", mcp, err)
	}
	mcpError := mcp["error"].(map[string]any)
	if mcpError["class"] != "readiness" || mcpError["code"] != "review_unavailable" || mcpError["run_id"] == cliResult["run_id"] {
		t.Fatalf("mixed MCP readiness = %#v", mcpError)
	}
	wantReasons := map[string]string{"logic": "provider_unavailable", "security": "application_version_incompatible"}
	for _, result := range []map[string]any{cliResult, mcpError} {
		child, _ := result["run_id"].(string)
		session, _ := result["session_id"].(string)
		if _, err := domain.ParseRunID(child); err != nil || child == parentID {
			t.Fatalf("mixed resume lacked a fresh diagnostic run ID: %#v", result)
		}
		if _, err := domain.ParseSessionID(session); err != nil {
			t.Fatalf("mixed resume lacked a session ID: %#v", result)
		}
		for _, member := range []string{"attempts", "manifest.json"} {
			if _, err := os.Stat(filepath.Join(project, ".mulgae", session, child, member)); !os.IsNotExist(err) {
				t.Fatalf("mixed diagnostic run persisted %s: %v", member, err)
			}
		}
		lookup, err := client.Tool("get_run", map[string]any{"run_id": child})
		if err != nil || lookup["outcome"] != "success" {
			t.Fatalf("read mixed diagnostic run: %#v / %v", lookup, err)
		}
		view := lookup["data"].(map[string]any)
		rows, _ := view["role_failures"].([]any)
		if view["kind"] != "diagnostic_status_read" || view["publication_authority"] != false || len(rows) != len(wantReasons) {
			t.Fatalf("mixed diagnostic status = %#v", view)
		}
		gotReasons := make(map[string]string, len(rows))
		for _, entry := range rows {
			row := entry.(map[string]any)
			if row["stage"] != "qualification" || row["attempt_count"] != float64(0) {
				t.Fatalf("mixed blocked role ran an attempt: %#v", row)
			}
			gotReasons[row["role"].(string)] = row["reason_code"].(string)
		}
		if !maps.Equal(gotReasons, wantReasons) {
			t.Fatalf("mixed blocked role reasons = %v, want %v", gotReasons, wantReasons)
		}
	}
}
