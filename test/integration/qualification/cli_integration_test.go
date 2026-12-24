//go:build darwin && arm64

package qualification

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
)

func TestIntegrationReviewExecutionLoginCLIAndMCP(t *testing.T) {
	t.Parallel()
	source := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	const findingTitle = "Next decrements its input"
	const quote = "// Next returns the following integer.\nfunc Next(value int) int { return value - 1 }\n"
	evidence := map[string]any{"current": map[string]any{"path": "review.go", "line_start": 5, "line_end": 6, "side": "worktree", "quote": quote}}
	wire, err := json.Marshal(map[string]any{
		"schema_version": "mulgae-provider-review-output.v3", "summary": "One verified finding and one assessment.",
		"completeness": "complete", "limitations": []any{},
		"findings": []any{map[string]any{
			"severity": "low", "title": findingTitle, "description": "Next returns the preceding integer.",
			"evidence": []any{evidence}, "recommendation": "Add one to the input.", "confidence": "high",
		}},
		"requirements": map[string]any{"schema_version": "mulgae-provider-requirements.v1", "assessments": []any{map[string]any{
			"requirement_id": "A", "verdict": "unmet", "rationale": "The implementation returns the preceding integer.",
			"evidence": []any{evidence}, "examined_scope": "Selected review.go.", "limitations": []any{}, "reason": "",
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	report := "# Accepted peer report\n\n" + "```json\n" + string(wire) + "\n```\n"
	for _, mode := range []string{"blocked", "account", "keychain", "mixed"} {
		t.Run(mode, func(t *testing.T) {
			project, environment, log := binaryfixture.NewZCodeLoginFixture(t, source, binary, "exec-login-"+mode, "logic,security", report)
			mixed := mode == "mixed"
			binaryfixture.MustWriteTestFile(t, filepath.Join(project, "review.go"), []byte("package review\n\nconst state = \"after\"\n\n"+quote))
			binaryfixture.MustWriteTestFile(t, filepath.Join(project, "requirements.json"), []byte(`{"schema_version":"mulgae-requirements-input.v1","requirements":[{"id":"A","text":"Return the following integer.","acceptance_criteria":["Increment the input."],"owner_role":"logic"},{"id":"B","text":"Preserve safe inputs.","acceptance_criteria":["Assess input safety."],"owner_role":"security"}]}`))
			cli := func(exit int, args ...string) map[string]any {
				t.Helper()
				return binaryfixture.LoginFixtureCLI(t, binary, project, environment, exit, args...)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			t.Cleanup(cancel)
			client := binaryfixture.StartCoordinationMCP(t, ctx, binary, project, environment)
			tool := func(name string, args map[string]any) map[string]any {
				t.Helper()
				result, err := client.Tool(name, args)
				if err != nil {
					t.Fatalf("MCP %s: %v", name, err)
				}
				return result
			}
			success := func(name string, args map[string]any) map[string]any {
				t.Helper()
				result := tool(name, args)
				if result["outcome"] != "success" || result["error"] != nil {
					t.Fatalf("MCP %s: %#v", name, result)
				}
				return result["data"].(map[string]any)
			}
			binding := cli(0, "context")["result"].(map[string]any)["project_binding"].(string)
			args := map[string]any{"target": map[string]any{"kind": "workspace"}, "roles": []string{"logic", "security"}, "requirements_path": "requirements.json", "expected_project_binding": binding}
			cliResult := cli(4, "review", "--workspace", "--roles", "logic,security", "--requirements", "requirements.json", "--expected-project-binding", binding)
			foreground := tool("run_review", args)
			invocation := success("start_review", args)["invocation_id"]
			awaited := tool("await_review", map[string]any{"invocation_id": invocation})
			seen := make(map[string]bool)
			for _, response := range []struct {
				name, field string
				wire        map[string]any
			}{{"cli", "result", cliResult}, {"foreground", "data", foreground}, {"await", "data", awaited}} {
				field := response.field
				if mixed && response.name != "cli" {
					field = "error"
				}
				result, ok := response.wire[field].(map[string]any)
				if !ok {
					t.Fatalf("%s review result = %#v", response.name, response.wire)
				}
				session, _ := result["session_id"].(string)
				run, _ := result["run_id"].(string)
				if _, err := domain.ParseSessionID(session); err != nil {
					t.Fatal(err)
				}
				if _, err := domain.ParseRunID(run); err != nil || seen[run] {
					t.Fatalf("%s run identity = %q / %v", response.name, run, err)
				}
				seen[run] = true
				if response.name == "await" && result["invocation_id"] != invocation {
					t.Fatalf("await lost invocation identity: %#v", result)
				}
				if mixed {
					binaryfixture.AssertMixedLoginFixture(t, project, session, run, response.name, response.wire, result)
					cliStatus := cli(0, "status", "--run", run)["result"].(map[string]any)
					mcpStatus := success("get_run", map[string]any{"run_id": run})
					for _, status := range []map[string]any{cliStatus, mcpStatus} {
						if status["kind"] != "diagnostic_status_read" || status["terminal_cause"] != string(domain.DiagnosticCauseLoginRequired) ||
							status["publication_authority"] != false || status["session_id"] != session || status["run_id"] != run {
							t.Fatalf("diagnostic read = %#v", status)
						}
					}
					continue
				}
				if manifest, _ := result["run_manifest_uri"].(string); manifest == "" {
					t.Fatalf("partial result lost manifest URI: %#v", result)
				}
				if final, _ := result["review_artifact_uri"].(string); final == "" {
					t.Fatalf("partial result lost review URI: %#v", result)
				}
				if response.name == "cli" {
					binaryfixture.RequireLoginFixtureCLIReasons(t, response.wire, false)
				} else {
					want := []any{map[string]any{"role": "security", "provider_instance": "zcode-security",
						"reason_code": "login_required", "login_guidance": "Authenticate outside Mulgae, then rerun.",
						"stage": "execution", "class": "auth", "attempt_count": float64(1)}}
					if response.wire["outcome"] != "success" || response.wire["error"] != nil ||
						result["coverage_status"] != "incomplete" || result["terminal_exit_code"] != float64(4) ||
						!reflect.DeepEqual(result["role_failures"], want) {
						t.Fatalf("MCP partial result = %#v", response.wire)
					}
				}
				page := cli(0, "inspect", "--run", run, "--expected-project-binding", binding)["result"].(map[string]any)
				receipt, _ := page["publication_receipt"].(string)
				peerPage := success("inspect_review", map[string]any{"run_id": run, "expected_project_binding": binding, "expected_publication_receipt": receipt})
				peerStatus := success("get_run", map[string]any{"run_id": run})
				for _, verified := range []map[string]any{peerPage, peerStatus} {
					rows, _ := verified["role_failures"].([]any)
					if len(rows) != 1 || verified["selected_roles"] != nil {
						t.Fatalf("verified execution-only read lost facts or added a qualification roster: %#v", verified)
					}
					row := rows[0].(map[string]any)
					if row["role"] != "security" || row["provider_instance"] != "zcode-security" ||
						row["stage"] != "execution" || row["reason_code"] != "login_required" || row["attempt_count"] != float64(1) {
						t.Fatalf("verified execution-only role failure: %#v", row)
					}
				}
				requirements := page["requirements"].(map[string]any)
				items := requirements["items"].([]any)
				if receipt == "" || page["coverage_status"] != "incomplete" || page["publication_authority"] != "P2" ||
					peerPage["publication_receipt"] != receipt || peerPage["publication_authority"] != "P2" ||
					requirements["selected_count"] != float64(2) || requirements["evaluated_count"] != float64(1) ||
					len(items) != 2 || !reflect.DeepEqual(peerPage["requirements"], requirements) {
					t.Fatalf("inconsistent partial publication = %#v / %#v", page, peerPage)
				}
				answer, missing := items[0].(map[string]any), items[1].(map[string]any)
				if answer["requirement_id"] != "A" || answer["verdict"] != "unmet" || answer["origin"] != "provider" ||
					missing["requirement_id"] != "B" || missing["verdict"] != "unverified" || missing["reason"] != "answer_omitted" ||
					missing["origin"] != "mulgae_derived" {
					t.Fatalf("partial requirements answers = %#v", items)
				}
				findings := page["findings"].([]any)
				if len(findings) != 1 {
					t.Fatalf("verified peer finding count = %d", len(findings))
				}
				finding := findings[0].(map[string]any)
				findingID := finding["id"].(string)
				bound := func(command string, selectors ...string) map[string]any {
					t.Helper()
					args := append([]string{command, "--run", run, "--expected-project-binding", binding, "--expected-publication-receipt", receipt}, selectors...)
					return cli(0, args...)["result"].(map[string]any)
				}
				detail := bound("read-finding", "--finding", findingID)
				excerpt := bound("excerpt", "--finding", findingID, "--source-identity-sha256", page["source_identity_sha256"].(string), "--evidence-index", "0")
				peerReport := bound("read-report", "--role", "logic")
				if finding["role"] != "logic" || finding["title"] != findingTitle || detail["publication_receipt"] != receipt ||
					!strings.Contains(detail["content"].(string), findingTitle) || excerpt["publication_receipt"] != receipt ||
					excerpt["content"] != quote || peerReport["publication_receipt"] != receipt || peerReport["content"] != report {
					t.Fatalf("retained peer report/finding/evidence lost its content or receipt: %v / %v / %v", peerReport, detail, excerpt)
				}
			}
			binaryfixture.RequireFixtureLoginPanes(t, log, mode == "blocked" || mixed)
		})
	}
}

func TestIntegrationZCodeQualificationAndHeartbeatLoginProjection(t *testing.T) {
	t.Parallel()
	source := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	for _, mode := range []string{"blocked", "account", "keychain"} {
		t.Run(mode, func(t *testing.T) {
			project, environment, log := binaryfixture.NewZCodeLoginFixture(t, source, binary, "probe-login-"+mode, "logic", binaryfixture.FakeZCodeReportTemplate)
			if mode == "blocked" {
				// Offline review admission makes zero synthetic probe.json turns;
				// live synthetic probe authentication belongs exclusively to heartbeat.
				review := binaryfixture.LoginFixtureCLI(t, binary, project, environment, 0, "review", "--workspace", "--roles", "logic")
				if review["result"].(map[string]any)["review_artifact_uri"] == nil {
					t.Fatalf("offline review admission failed to publish without probe turn: %#v", review)
				}
				if gotAll, gotReviews := len(binaryfixture.ReadFakeZCodeObservations(t, log)), len(binaryfixture.FakeZCodeReviewObservations(t, log)); gotAll != 1 || gotReviews != 1 {
					t.Fatalf("review invoked synthetic qualification probe: total=%d reviews=%d", gotAll, gotReviews)
				}
				hb := binaryfixture.LoginFixtureCLI(t, binary, project, environment, 4, "heartbeat", "--provider", "zcode", "--authorize-live-request")["result"].(map[string]any)["heartbeat"].(map[string]any)
				if hb["schema_version"] != "mulgae-provider-heartbeat-result.v6" || hb["status"] != "authentication_failure" ||
					hb["reason_code"] != "authentication_required" || hb["attempted"] != true {
					t.Fatalf("heartbeat login = %#v", hb)
				}
				if gotAll, gotReviews := len(binaryfixture.ReadFakeZCodeObservations(t, log)), len(binaryfixture.FakeZCodeReviewObservations(t, log)); gotAll != 2 || gotReviews != 1 {
					t.Fatalf("expected heartbeat to run one live synthetic probe, got total=%d reviews=%d", gotAll, gotReviews)
				}
				return
			}
			cli := func(args ...string) map[string]any {
				t.Helper()
				return binaryfixture.LoginFixtureCLI(t, binary, project, environment, 4, args...)
			}
			review := cli("review", "--workspace", "--roles", "logic")
			binaryfixture.RequireLoginFixtureCLIReasons(t, review, true)
			result := review["result"].(map[string]any)
			session, run := result["session_id"].(string), result["run_id"].(string)
			binaryfixture.AssertRuntimeDiagnosticStatus(t, project, session, run, domain.RunFailed, "")
			diagnostics := binaryfixture.ReadRuntimeDiagnosticLog(t, project, session, run)
			if result["review_artifact_uri"] != nil || !bytes.Contains(diagnostics, []byte(`"event":"qualification_rejected"`)) ||
				!bytes.Contains(diagnostics, []byte(`"cause":"`+string(domain.DiagnosticCauseLoginRequired)+`"`)) ||
				bytes.Contains(diagnostics, []byte(`"event":"attempt_created"`)) {
				t.Fatalf("qualification login reached review dispatch: %s", diagnostics)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			t.Cleanup(cancel)
			client := binaryfixture.StartCoordinationMCP(t, ctx, binary, project, environment)
			mcp, err := client.Tool("run_review", map[string]any{"target": map[string]any{"kind": "workspace"}, "roles": []string{"logic"}})
			if err != nil || mcp["outcome"] != "error" || mcp["data"] != nil {
				t.Fatalf("MCP qualification result = %#v / %v", mcp, err)
			}
			failure := mcp["error"].(map[string]any)
			if failure["code"] != "provider_login_required" || failure["class"] != "readiness" || failure["stage"] != "execution" ||
				failure["message"] != "Authenticate outside Mulgae, then rerun: zcode-logic" || failure["retryable"] != false {
				t.Fatalf("MCP qualification login = %#v", failure)
			}
			binaryfixture.AssertRuntimeDiagnosticStatus(t, project, failure["session_id"].(string), failure["run_id"].(string), domain.RunFailed, "")
			hb := cli("heartbeat", "--provider", "zcode", "--authorize-live-request")["result"].(map[string]any)["heartbeat"].(map[string]any)
			if hb["schema_version"] != "mulgae-provider-heartbeat-result.v6" || hb["status"] != "authentication_failure" ||
				hb["reason_code"] != "authentication_required" || hb["attempted"] != true {
				t.Fatalf("heartbeat login = %#v", hb)
			}
			if _, err := os.Stat(log + ".panes"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed host probes started a pane: %v", err)
			}
		})
	}
}

func TestIntegrationPriorStateCLIAndMCP(t *testing.T) {
	t.Parallel()
	root := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	project := binaryfixture.CanonicalTestTempDir(t)
	binaryfixture.InitializeReviewGitRepository(t, project)
	providers := binaryfixture.CanonicalTestTempDir(t)
	bundle, node, launcher := binaryfixture.FakeZCodeAppPaths(providers)
	providerLog := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "provider.jsonl")
	const sentence = "The retained criterion needs independent runtime evidence. "
	rationale := strings.TrimSpace(strings.Repeat(sentence, 360))
	wire := `{"schema_version":"mulgae-provider-review-output.v3","summary":"Retain independent requirements results.","completeness":"complete","limitations":[],"findings":[],"requirements":{"schema_version":"mulgae-provider-requirements.v1","assessments":[{"requirement_id":"KEEP-1","verdict":"unverified","rationale":"` + rationale + `","evidence":[],"examined_scope":"Selected review.go.","limitations":["No runtime execution."],"reason":"insufficient_evidence"}]}}`
	roleMarkdown := "# logic role report\n\n```json\n" + wire + "\n```\n"
	binaryfixture.BuildFakeZCodeWithReport(t, root, node, launcher, providerLog, "success", "", roleMarkdown)
	native := binaryfixture.IntegrationNativeHome(t, binary)
	shared, err := os.ReadFile(filepath.Join(root, "internal/entrypoint/mulgae/testdata/coordination-upgrade/project-config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	private, err := os.ReadFile(filepath.Join(root, "internal/entrypoint/mulgae/testdata/coordination-upgrade/local-config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	config, err := adapterconfig.DecodeSplit(shared, private)
	if err != nil {
		t.Fatal(err)
	}
	config.Project.Name, config.NativeUser.Home = "retained-upgrade", native
	config.Providers.ZCode.AppBundle, config.Providers.ZCode.Timeout = bundle, "7m"
	config.Providers.Grok = &adapterconfig.GrokProviderConfig{
		Executable: node, Timeout: "9m",
	}
	config.Roles.Documentation.PrimaryProvider = "grok"
	config.Validation.Extraction.Enabled, config.Validation.Extraction.EnabledExplicit = false, true
	shared, private, err = adapterconfig.EncodeSplit(config)
	if err != nil {
		t.Fatal(err)
	}
	// Seed the already configured v5 pair; never invoke init during upgrade.
	binaryfixture.MustWriteTestFile(t, filepath.Join(project, ".mulgae/config.yaml"), shared)
	binaryfixture.MustWriteTestFile(t, filepath.Join(project, ".mulgae/local.yaml"), private)
	input := []byte(`{"schema_version":"mulgae-requirements-input.v1","requirements":[{"id":"KEEP-1","text":"Retain the existing review workflow.","acceptance_criteria":["Existing results remain independently readable."],"owner_role":"logic"}]}`)
	binaryfixture.MustWriteTestFile(t, filepath.Join(project, "requirements.json"), input)
	environment := binaryfixture.IsolatedMulgaeEnvWith(t, native, providers)
	withoutController := binaryfixture.WithHaepariHome(environment, filepath.Join(binaryfixture.CanonicalTestTempDir(t), "unavailable"))
	run := func(env []string, want int, args ...string) map[string]any {
		t.Helper()
		result := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, env, append(args, "--output", "json")...)
		if result.ExitCode != want {
			t.Fatalf("%v: exit=%d stdout=%s stderr=%s", args, result.ExitCode, result.Stdout, result.Stderr)
		}
		var envelope map[string]any
		if err := json.Unmarshal(result.Stdout, &envelope); err != nil {
			t.Fatal(err)
		}
		return envelope
	}
	binding := run(withoutController, 0, "context")["result"].(map[string]any)["project_binding"].(string)
	for _, mode := range []string{"effective", "provenance"} {
		run(withoutController, 0, "config", "--mode", mode)
	}
	preflight := run(withoutController, 0, "review", "--workspace", "--roles", "logic", "--requirements", "requirements.json", "--preflight", "--expected-project-binding", binding)["result"].(map[string]any)["preflight"].(map[string]any)
	if preflight["project_binding"] != binding || preflight["requirements"].(map[string]any)["execution_available"] != true {
		t.Fatalf("prior-state preflight: %+v", preflight)
	}
	// A real provider-free publication supplies retained requirements state.
	// This fixture is current producer output, not claimed v0.1.26 execution.
	prior := run(withoutController, 0, "review", "--stage", "--roles", "logic", "--requirements", "requirements.json", "--expected-project-binding", binding)["result"].(map[string]any)
	priorRun := prior["run_id"].(string)
	priorPage := run(withoutController, 0, "inspect", "--run", priorRun, "--expected-project-binding", binding)["result"].(map[string]any)
	priorRequirements := priorPage["requirements"].(map[string]any)
	if priorRequirements["availability"] != "not_run" || priorRequirements["selected_count"] != float64(1) || priorRequirements["evaluated_count"] != float64(0) {
		t.Fatalf("prior requirements: %+v", priorRequirements)
	}
	priorRoot := filepath.Join(project, ".mulgae", prior["session_id"].(string), priorRun)
	before := binaryfixture.SnapshotTestTreeMaterial(t, priorRoot)
	beforeLog, _ := os.ReadFile(providerLog)
	rejected := run(withoutController, 2, "review", "--workspace", "--roles", "logic", "--requirements", "requirements.json", "--expected-project-binding", binding)
	reasons, _ := json.Marshal(rejected["reasons"])
	if !bytes.Contains(reasons, []byte("haepari_readiness_failed")) {
		t.Fatalf("wrong coordination refusal: %s", reasons)
	}
	if after, _ := os.ReadFile(providerLog); !bytes.Equal(beforeLog, after) {
		t.Fatal("unavailable controller or provider-free setup invoked providers")
	}
	controller := haeparifixture.New(t)
	environment = binaryfixture.WithHaepariHome(environment, controller.Home)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	client := binaryfixture.StartCoordinationMCP(t, ctx, binary, project, environment)
	call := func(name string, arguments any) map[string]any {
		t.Helper()
		result, err := client.Tool(name, arguments)
		if err != nil || result["outcome"] != "success" {
			t.Fatalf("%s: %+v / %v", name, result, err)
		}
		return result["data"].(map[string]any)
	}
	if call("get_context", map[string]any{})["project_binding"] != binding {
		t.Fatal("MCP is bound to another project")
	}
	arguments := map[string]any{"target": map[string]any{"kind": "workspace"}, "roles": []string{"logic"}, "requirements_path": "requirements.json", "expected_project_binding": binding}
	if call("preflight_review", arguments)["project_binding"] != binding {
		t.Fatal("MCP preflight binding changed")
	}
	seen := map[string]bool{priorRun: true}
	for _, route := range []string{"cli", "foreground", "async"} {
		var result map[string]any
		switch route {
		case "cli":
			result = run(environment, 0, "review", "--workspace", "--roles", "logic", "--requirements", "requirements.json", "--expected-project-binding", binding)["result"].(map[string]any)
		case "foreground":
			result = call("run_review", arguments)
		case "async":
			started := call("start_review", arguments)
			result = call("await_review", map[string]any{"invocation_id": started["invocation_id"]})
		}
		id, ok := result["run_id"].(string)
		if !ok || id == "" || seen[id] {
			t.Fatalf("%s did not create a distinct current run: %+v", route, result)
		}
		seen[id] = true
		page := run(environment, 0, "inspect", "--run", id, "--expected-project-binding", binding)["result"].(map[string]any)
		receipt, ok := page["publication_receipt"].(string)
		if !ok || receipt == "" || page["publication_authority"] != "P2" || page["coverage_status"] != "complete" {
			t.Fatalf("%s publication: %+v", route, page)
		}
		requirements := page["requirements"].(map[string]any)
		if requirements["availability"] != "evaluated" || requirements["selected_count"] != float64(1) || requirements["evaluated_count"] != float64(1) {
			t.Fatalf("%s did not evaluate selected requirement: %+v", route, requirements)
		}
		row := requirements["items"].([]any)[0].(map[string]any)
		if row["requirement_id"] != "KEEP-1" || row["origin"] != "provider" || row["verdict"] != "unverified" || row["reason"] != "insufficient_evidence" {
			t.Fatalf("%s requirement identity/meaning changed: %+v", route, row)
		}
		report := run(environment, 0, "read-report", "--run", id, "--requirement", "KEEP-1", "--expected-project-binding", binding, "--expected-publication-receipt", receipt)["result"].(map[string]any)
		mcpPage := call("inspect_review", map[string]any{"run_id": id, "expected_project_binding": binding, "expected_publication_receipt": receipt})
		if !reflect.DeepEqual(mcpPage["requirements"], requirements) || mcpPage["publication_receipt"] != receipt {
			t.Fatalf("%s CLI/MCP read disagreement", route)
		}
		uri := mcpPage["requirement_content_uris"].(map[string]any)["KEEP-1"].(string)
		raw, err := client.RPC("resources/read", map[string]any{"uri": uri})
		if err != nil {
			t.Fatal(err)
		}
		var resource struct {
			Contents []struct {
				Text string         `json:"text"`
				Meta map[string]any `json:"_meta"`
			} `json:"contents"`
		}
		if err := json.Unmarshal(raw, &resource); err != nil || len(resource.Contents) != 1 || resource.Contents[0].Text != report["content"] || resource.Contents[0].Meta["publication_receipt"] != receipt {
			t.Fatalf("%s receipt-bound resource: %s / %v", route, raw, err)
		}
		if route == "cli" {
			assertReceiptBoundReports(t, binary, project, environment, client, id, binding, receipt, roleMarkdown, rationale)
		}
		// get_run has only a run selector; this server was independently bound above.
		call("get_run", map[string]any{"run_id": id})
		if got := binaryfixture.SnapshotTestTreeMaterial(t, priorRoot); !reflect.DeepEqual(got, before) {
			t.Fatal("new review changed prior requirements publication")
		}
	}
	priorAfter := run(environment, 0, "inspect", "--run", priorRun, "--expected-project-binding", binding, "--expected-publication-receipt", priorPage["publication_receipt"].(string))["result"].(map[string]any)
	if !reflect.DeepEqual(priorAfter["requirements"], priorRequirements) {
		t.Fatal("prior derived requirements were reclassified")
	}
	if got := binaryfixture.ReadE2EConfig(t, project); !reflect.DeepEqual(got, config) {
		t.Fatalf("prior provider/role/profile configuration changed: %+v", got)
	}
	for name, want := range map[string][]byte{".mulgae/config.yaml": shared, ".mulgae/local.yaml": private, "requirements.json": input} {
		path := filepath.Join(project, name)
		raw, err := os.ReadFile(path)
		info, statErr := os.Stat(path)
		if err != nil || statErr != nil || !bytes.Equal(raw, want) || info.Mode().Perm() != 0600 {
			t.Fatalf("retained input changed: %s / %v / %v", name, err, statErr)
		}
	}
	if reviews := binaryfixture.FakeZCodeReviewObservations(t, providerLog); len(reviews) != 3 {
		t.Fatalf("want exactly 3 nonempty root provider executions, got %d", len(reviews))
	}
	grants, releases := 0, 0
	for _, event := range controller.Events() {
		if strings.HasPrefix(event, "granted:") {
			grants++
		}
		if strings.HasPrefix(event, "release:") {
			releases++
		}
	}
	if grants != 3 || releases != 3 {
		t.Fatalf("current reviews did not settle their own grants: %v", controller.Events())
	}
}

func assertReceiptBoundReports(t *testing.T, binary, project string, environment []string, client *binaryfixture.CoordinationMCP, runID, binding, receipt, roleMarkdown, rationale string) {
	t.Helper()
	for _, role := range []string{"", "logic"} {
		base := []string{"read-report", "--run", runID, "--expected-project-binding", binding, "--expected-publication-receipt", receipt}
		if role != "" {
			base = append(base, "--role", role)
		}
		uri := query.ReportContentURI(runID, role, binding, receipt, "", 0)
		var cliBytes, mcpBytes strings.Builder
		var offset int64
		var digest string
		chunks := 0
		for {
			args := append([]string(nil), base...)
			if offset != 0 {
				args = append(args, "--offset", strconv.FormatInt(offset, 10), "--expected-content-sha256", digest)
			}
			cli := binaryfixture.LoginFixtureCLI(t, binary, project, environment, 0, args...)["result"].(map[string]any)
			raw, err := client.RPC("resources/read", map[string]any{"uri": uri})
			if err != nil {
				t.Fatal(err)
			}
			var mcp struct {
				Contents []struct {
					Text string         `json:"text"`
					Meta map[string]any `json:"_meta"`
				} `json:"contents"`
			}
			if err := json.Unmarshal(raw, &mcp); err != nil || len(mcp.Contents) != 1 {
				t.Fatalf("MCP report content: %s / %v", raw, err)
			}
			resource := mcp.Contents[0]
			if cli["publication_receipt"] != receipt || resource.Meta["publication_receipt"] != receipt || resource.Meta["project_binding"] != binding ||
				cli["content"] != resource.Text || cli["offset"] != float64(offset) || resource.Meta["offset"] != float64(offset) ||
				cli["total_bytes"] != resource.Meta["total_bytes"] || cli["returned_bytes"] != resource.Meta["returned_bytes"] {
				t.Fatalf("report chunk mismatch for role %q at %d", role, offset)
			}
			cliRole, cliHasRole := cli["role"]
			mcpRole, mcpHasRole := resource.Meta["role"]
			if cliHasRole != (role != "") || mcpHasRole != cliHasRole || mcpRole != cliRole || (cliHasRole && cliRole != role) {
				t.Fatalf("wrong role field for %q: CLI %v (%t), MCP %v (%t)", role, cliRole, cliHasRole, mcpRole, mcpHasRole)
			}
			if digest == "" {
				digest, _ = cli["content_sha256"].(string)
			}
			cliNext, cliHasNext := cli["next_offset"]
			mcpNext, mcpHasNext := resource.Meta["next_offset"]
			if digest == "" || cli["content_sha256"] != digest || resource.Meta["content_sha256"] != digest ||
				!cliHasNext || !mcpHasNext || cliNext != mcpNext {
				t.Fatalf("report continuation identity drifted for %q at %d", role, offset)
			}
			cliBytes.WriteString(cli["content"].(string))
			mcpBytes.WriteString(resource.Text)
			chunks++
			if cliNext == nil {
				if next, present := resource.Meta["io.mulgae/nextURI"]; !present || next != nil {
					t.Fatal("terminal MCP report must include a null continuation URI")
				}
				break
			}
			offset = int64(cliNext.(float64))
			uri, _ = resource.Meta["io.mulgae/nextURI"].(string)
			if uri != query.ReportContentURI(runID, role, binding, receipt, digest, offset) {
				t.Fatalf("wrong MCP report continuation: %s", uri)
			}
		}
		body := cliBytes.String()
		if chunks < 2 || body != mcpBytes.String() || digest != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(body))) {
			t.Fatalf("report did not reassemble for %q", role)
		}
		if role == "" {
			if !strings.Contains(body, "Requirements assessment") || !strings.Contains(body, rationale) {
				t.Fatal("whole report lost verified requirement content")
			}
		} else if body != roleMarkdown {
			t.Fatal("role report did not return retained bytes")
		}
		bad := "sha256:" + strings.Repeat("a", 64)
		for _, mismatch := range []struct{ receipt, digest, reason string }{
			{bad, digest, "publication_receipt_mismatch"},
			{receipt, bad, "content_digest_mismatch"},
		} {
			args := []string{"read-report", "--run", runID, "--expected-project-binding", binding, "--expected-publication-receipt", mismatch.receipt, "--expected-content-sha256", mismatch.digest, "--offset", strconv.FormatInt(offset, 10)}
			if role != "" {
				args = append(args, "--role", role)
			}
			cli := binaryfixture.LoginFixtureCLI(t, binary, project, environment, 2, args...)
			if !reflect.DeepEqual(cli["result"], map[string]any{"kind": "verified_read_failed"}) ||
				cli["reasons"].([]any)[0].(map[string]any)["code"] != mismatch.reason {
				t.Fatalf("CLI accepted altered continuation for %q: %+v", role, cli)
			}
			uri := query.ReportContentURI(runID, role, binding, mismatch.receipt, mismatch.digest, offset)
			if raw, err := client.RPC("resources/read", map[string]any{"uri": uri}); err == nil || len(raw) != 0 {
				t.Fatalf("MCP accepted altered continuation for %q: %s %v", role, raw, err)
			}
		}
	}
}

// Unbound capability evidence is an operational qualification rejection:
// exit 4 readiness, retryable, one family probe, and no publication artifacts.
func TestIntegrationIndependentProcessesDoNotShareProviderLocks(t *testing.T) {
	root := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	nativeHome := binaryfixture.IntegrationNativeHome(t, binary)
	providerDirectory := binaryfixture.CanonicalTestTempDir(t)
	barrier := binaryfixture.CanonicalTestTempDir(t)
	zcodeAppBundle, zcodeNode, zcodeLauncher := binaryfixture.FakeZCodeAppPaths(providerDirectory)
	binaryfixture.BuildFakeZCodeWithBarrier(t, root, zcodeNode, zcodeLauncher, filepath.Join(binaryfixture.CanonicalTestTempDir(t), "zcode.jsonl"), barrier)

	for _, runtimeRoot := range []struct {
		name   string
		useXDG bool
	}{
		{name: "XDG runtime directory", useXDG: true},
		{name: "TMPDIR fallback", useXDG: false},
	} {
		t.Run(runtimeRoot.name, func(t *testing.T) {
			for _, projects := range []struct {
				name   string
				shared bool
			}{
				{name: "different projects", shared: false},
				{name: "same project", shared: true},
			} {
				t.Run(projects.name, func(t *testing.T) {
					binaryfixture.ClearProviderBarrier(t, barrier)
					sharedRuntimeRoot := binaryfixture.CanonicalTestTempDir(t)
					environment := binaryfixture.SharedMulgaeProcessEnv(t, nativeHome, providerDirectory, sharedRuntimeRoot, runtimeRoot.useXDG)

					firstProject := binaryfixture.CanonicalTestTempDir(t)
					binaryfixture.InitializeReviewGitRepository(t, firstProject)
					secondProject := firstProject
					if !projects.shared {
						secondProject = binaryfixture.CanonicalTestTempDir(t)
						binaryfixture.InitializeReviewGitRepository(t, secondProject)
					}
					for _, project := range binaryfixture.UniqueStrings(firstProject, secondProject) {
						binaryfixture.RunTestCommand(t, project, "git", "add", "review.go")
						binaryfixture.RunTestCommand(t, project, "git", "-c", "user.name=Mulgae E2E", "-c", "user.email=mulgae-e2e@example.invalid", "commit", "-m", "review target")
						initialized := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, environment,
							"init", "--providers", "zcode", "--roles", "logic",
							"--zcode-app-bundle", zcodeAppBundle)
						if initialized.ExitCode != 0 {
							t.Fatalf("initialize concurrent review config: exit=%d stdout=%q stderr=%q", initialized.ExitCode, initialized.Stdout, initialized.Stderr)
						}
					}

					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					arguments := []string{"review", "--diff", "HEAD~1..HEAD", "--roles", "logic", "--objective", "Review the selected change.", "--output", "json"}
					first := binaryfixture.StartMulgaeBinaryWithEnv(t, ctx, binary, firstProject, environment, arguments...)
					second := binaryfixture.StartMulgaeBinaryWithEnv(t, ctx, binary, secondProject, binaryfixture.WithHaepariHome(environment, haeparifixture.New(t).Home), arguments...)
					firstResult := binaryfixture.WaitMulgaeBinary(t, first)
					secondResult := binaryfixture.WaitMulgaeBinary(t, second)
					firstEnvelope := binaryfixture.AssertSuccessfulConcurrentReview(t, firstProject, firstResult)
					secondEnvelope := binaryfixture.AssertSuccessfulConcurrentReview(t, secondProject, secondResult)
					if *firstEnvelope.Result.SessionID == *secondEnvelope.Result.SessionID || *firstEnvelope.Result.RunID == *secondEnvelope.Result.RunID {
						t.Fatalf("concurrent reviews reused identity: first=%#v second=%#v", firstEnvelope.Result, secondEnvelope.Result)
					}

					markers, err := filepath.Glob(filepath.Join(barrier, "*.ready"))
					if err != nil || len(markers) != 2 {
						t.Fatalf("provider overlap markers = %v, %v; want exactly two review processes", markers, err)
					}
					binaryfixture.AssertNoGlobalProviderLockNamespace(t, sharedRuntimeRoot, runtimeRoot.useXDG)
				})
			}
		})
	}
}

func TestIntegrationPublicationLockCancellationPreservesTypedFailureAndArtifacts(t *testing.T) {
	root := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	project := binaryfixture.CanonicalTestTempDir(t)
	binaryfixture.InitializeReviewGitRepository(t, project)
	binaryfixture.RunTestCommand(t, project, "git", "add", "review.go")
	binaryfixture.RunTestCommand(t, project, "git", "-c", "user.name=Mulgae E2E", "-c", "user.email=mulgae-e2e@example.invalid", "commit", "-m", "review target")

	nativeHome := binaryfixture.IntegrationNativeHome(t, binary)
	providerDirectory := binaryfixture.CanonicalTestTempDir(t)
	zcodeLog := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "zcode.jsonl")
	zcodeAppBundle, zcodeNode, zcodeLauncher := binaryfixture.FakeZCodeAppPaths(providerDirectory)
	binaryfixture.BuildFakeZCode(t, root, zcodeNode, zcodeLauncher, zcodeLog, "success")
	environment := binaryfixture.IsolatedMulgaeEnvWith(t, nativeHome, providerDirectory)
	initialized := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, environment,
		"init", "--providers", "zcode", "--roles", "logic",
		"--zcode-app-bundle", zcodeAppBundle)
	if initialized.ExitCode != 0 {
		t.Fatalf("initialize publication-lock config: exit=%d stdout=%q stderr=%q", initialized.ExitCode, initialized.Stdout, initialized.Stderr)
	}

	arguments := []string{"review", "--diff", "HEAD~1..HEAD", "--roles", "logic", "--objective", "Review the selected change.", "--output", "json"}
	baseline := binaryfixture.AssertSuccessfulConcurrentReview(t, project, binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, environment, arguments...))
	baselineRoot := filepath.Join(project, ".mulgae", *baseline.Result.SessionID, *baseline.Result.RunID)
	beforeBaseline := binaryfixture.SnapshotTestTreeMaterial(t, baselineRoot)
	storeRoot := filepath.Join(project, ".mulgae", "store")

	lockFile, err := os.OpenFile(filepath.Join(storeRoot, "locks", "store.lock"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lockFile.Close()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("hold publication lock: %v", err)
	}
	defer syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN) //nolint:errcheck -- best-effort test cleanup
	beforeStore := binaryfixture.SnapshotTestTreeMaterial(t, storeRoot)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	running := binaryfixture.StartMulgaeBinaryWithEnv(t, ctx, binary, project, environment, arguments...)

	var diagnosticLogPath string
	deadline := time.Now().Add(20 * time.Second)
	for diagnosticLogPath == "" && time.Now().Before(deadline) {
		logs, globErr := filepath.Glob(filepath.Join(project, ".mulgae", "diagnostics", "s_*", "r_*", "mulgae-runtime.jsonl"))
		if globErr != nil {
			t.Fatal(globErr)
		}
		for _, path := range logs {
			if strings.Contains(path, *baseline.Result.RunID) {
				continue
			}
			data, readErr := os.ReadFile(path)
			if readErr == nil && bytes.Contains(data, []byte(`"event":"coordinator_reduction_completed"`)) {
				diagnosticLogPath = path
				break
			}
		}
		if diagnosticLogPath == "" {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if diagnosticLogPath == "" {
		cancel()
		result := binaryfixture.WaitMulgaeBinary(t, running)
		t.Fatalf("review did not reach publication lock: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
	}
	// Reduction precedes provider drain, source closure and publication. Give
	// the process time to finish cleanup and enter the held lock's bounded
	// polling loop; the typed failure below verifies lock-wait cancellation.
	time.Sleep(100 * time.Millisecond)
	if err := running.Command.Process.Signal(syscall.Signal(0)); err != nil {
		result := binaryfixture.WaitMulgaeBinary(t, running)
		t.Fatalf("review exited before publication-lock cancellation: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
	}
	if err := running.Command.Process.Signal(os.Interrupt); err != nil {
		t.Fatalf("cancel publication-lock waiter: %v", err)
	}
	result := binaryfixture.WaitMulgaeBinary(t, running)
	if result.ExitCode != int(app.ExitCodeArtifact) || len(result.Stderr) != 0 {
		t.Fatalf("publication-lock waiter: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
	}
	var envelope binaryfixture.CommandEnvelope
	if err := json.Unmarshal(result.Stdout, &envelope); err != nil {
		t.Fatalf("decode publication-lock envelope: %v: %q", err, result.Stdout)
	}
	if envelope.Exit.Code != int(app.ExitCodeArtifact) || envelope.Exit.Kind != "artifact" ||
		len(envelope.Reasons) != 1 || envelope.Reasons[0].Category != "artifact" || envelope.Reasons[0].Code != string(domain.DiagnosticCausePublicationStoreLockFailed) ||
		envelope.Reasons[0].Retryable || envelope.Reasons[0].ArtifactURI == nil ||
		envelope.Result.RunManifestURI != nil || envelope.Result.ReviewArtifactURI != nil {
		t.Fatalf("publication-lock envelope = %#v", envelope)
	}
	diagnosticRoot := filepath.Dir(diagnosticLogPath)
	wantDiagnosticURI, err := filepath.Rel(project, diagnosticRoot)
	if err != nil {
		t.Fatal(err)
	}
	if *envelope.Reasons[0].ArtifactURI != filepath.ToSlash(wantDiagnosticURI) {
		t.Fatalf("publication diagnostic URI = %q, want %q", *envelope.Reasons[0].ArtifactURI, filepath.ToSlash(wantDiagnosticURI))
	}
	diagnosticLog, err := os.ReadFile(diagnosticLogPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(diagnosticLog, []byte(`"event":"runtime_diagnostics_closed"`)) ||
		!bytes.Contains(diagnosticLog, []byte(`"event":"run_stopped"`)) ||
		!bytes.Contains(diagnosticLog, []byte(`"state":"failed"`)) ||
		!bytes.Contains(diagnosticLog, []byte(`"cause":"publication_store_lock_failed"`)) {
		t.Fatalf("publication-lock cancellation did not preserve the typed failure:\n%s", diagnosticLog)
	}
	var lifecycleFailure bool
	for line := range bytes.Lines(diagnosticLog) {
		var event struct {
			Event domain.RuntimeDiagnosticEventCode `json:"event"`
			Cause domain.RuntimeDiagnosticCause     `json:"cause"`
		}
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		if event.Event == domain.DiagnosticPublicationFailed {
			lifecycleFailure = true
			if event.Cause != domain.DiagnosticCausePublicationStoreLockFailed {
				t.Fatalf("publication failure event lost its closed cause: %+v", event)
			}
		}
	}
	if !lifecycleFailure {
		t.Fatal("the publication lifecycle observer did not persist publication_failed")
	}
	for _, event := range []domain.RuntimeDiagnosticEventCode{
		domain.DiagnosticPublicationPreparationStarted,
		domain.DiagnosticPublicationStaged,
		domain.DiagnosticPublicationInstalled,
		domain.DiagnosticPublicationCommitted,
	} {
		if bytes.Contains(diagnosticLog, []byte(`"event":"`+string(event)+`"`)) {
			t.Fatalf("publication diagnostics recorded %s before acquiring the lock:\n%s", event, diagnosticLog)
		}
	}
	if got := binaryfixture.SnapshotTestTreeMaterial(t, baselineRoot); !reflect.DeepEqual(got, beforeBaseline) {
		t.Fatalf("publication contention changed the committed baseline: before=%v after=%v", beforeBaseline, got)
	}
	if got := binaryfixture.SnapshotTestTreeMaterial(t, storeRoot); !reflect.DeepEqual(got, beforeStore) {
		t.Fatalf("publication contention changed the epoch store: before=%v after=%v", beforeStore, got)
	}
}
