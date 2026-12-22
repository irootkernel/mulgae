//go:build darwin && arm64

package recovery

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
)

func TestIntegrationSelectiveRecoveryRetainsOwnedRequirements(t *testing.T) {
	t.Parallel()
	source := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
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
	project, env, _ := binaryfixture.NewZCodeLoginFixture(t, source, binary, "exec-login-blocked", "logic,security", report("A", "Original logic answer."))
	binaryfixture.MustWriteTestFile(t, filepath.Join(project, "review.go"), []byte("package review\n\nconst state = \"after\"\n\n"+quote))
	input := []byte(`{"schema_version":"mulgae-requirements-input.v1","requirements":[
		{"id":"A","text":"` + retainedText + `","acceptance_criteria":["Check logic."],"owner_role":"logic"},
		{"id":"B","text":"` + pendingText + `","acceptance_criteria":["Check security."],"owner_role":"security"}]}`)
	inputPath := filepath.Join(project, "requirements.json")
	binaryfixture.MustWriteTestFile(t, inputPath, input)
	cli := func(exit int, args ...string) map[string]any {
		t.Helper()
		return binaryfixture.LoginFixtureCLI(t, binary, project, env, exit, args...)["result"].(map[string]any)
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
	binaryfixture.MustWriteTestFile(t, inputPath, []byte("replaced inputs must not reach the provider"))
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
	_, companion, core := binaryfixture.FakeZCodeAppPaths(filepath.Dir(config.Providers.ZCode.AppBundle))
	log := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "requirements-resume.jsonl")
	binaryfixture.BuildFakeZCodeWithReport(t, source, companion, core, log, "success", "", report("B", "New security answer."))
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
	calls := binaryfixture.FakeZCodeReviewObservations(t, log)
	if len(calls) != 1 || !strings.Contains(calls[0].Prompt, pendingText) || strings.Contains(calls[0].Prompt, retainedText) ||
		strings.Contains(calls[0].Prompt, "replaced inputs") {
		t.Fatalf("pending security role received incorrect requirements (%d review invocations)", len(calls))
	}
	itemPath := filepath.Join(project, ".mulgae", child["session_id"].(string), child["run_id"].(string), "requirements", "items", "000.json")
	item, err := os.ReadFile(itemPath)
	if err != nil {
		t.Fatal(err)
	}
	binaryfixture.MustWriteTestFile(t, itemPath, append(bytes.Clone(item), '\n'))
	binaryfixture.LoginFixtureCLI(t, binary, project, env, 7, "inspect", "--run", child["run_id"].(string))
	binaryfixture.MustWriteTestFile(t, itemPath, item)

	copiedInput := filepath.Join(project, ".mulgae", child["session_id"].(string), child["run_id"].(string), validation.RequirementsInputPath)
	binaryfixture.MustWriteTestFile(t, copiedInput, bytes.Replace(input, []byte(retainedText), []byte("Changed logic criterion."), 1))
	binaryfixture.LoginFixtureCLI(t, binary, project, env, 7, "inspect", "--run", child["run_id"].(string))
	binaryfixture.MustWriteTestFile(t, copiedInput, input)
}
