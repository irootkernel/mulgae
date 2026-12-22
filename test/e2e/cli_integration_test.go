//go:build darwin && arm64

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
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
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
)

const productName = "mulgae"

func currentCommandResultContractURI(t *testing.T) string {
	t.Helper()
	return binaryfixture.CurrentCommandResultContractURI(t)
}

func TestIntegrationReviewExecutionLoginCLIAndMCP(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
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
			project, environment, log := newZCodeLoginFixture(t, source, binary, "exec-login-"+mode, "logic,security", report)
			mixed := mode == "mixed"
			mustWriteTestFile(t, filepath.Join(project, "review.go"), []byte("package review\n\nconst state = \"after\"\n\n"+quote))
			mustWriteTestFile(t, filepath.Join(project, "requirements.json"), []byte(`{"schema_version":"mulgae-requirements-input.v1","requirements":[{"id":"A","text":"Return the following integer.","acceptance_criteria":["Increment the input."],"owner_role":"logic"},{"id":"B","text":"Preserve safe inputs.","acceptance_criteria":["Assess input safety."],"owner_role":"security"}]}`))
			cli := func(exit int, args ...string) map[string]any {
				t.Helper()
				return loginFixtureCLI(t, binary, project, environment, exit, args...)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			t.Cleanup(cancel)
			client := startCoordinationMCP(t, ctx, binary, project, environment)
			tool := func(name string, args map[string]any) map[string]any {
				t.Helper()
				result, err := client.tool(name, args)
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
					assertMixedLoginFixture(t, project, session, run, response.name, response.wire, result)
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
					requireLoginFixtureCLIReasons(t, response.wire, false)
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
			requireFixtureLoginPanes(t, log, mode == "blocked" || mixed)
		})
	}
}

func TestIntegrationZCodeQualificationAndHeartbeatLoginProjection(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	for _, mode := range []string{"blocked", "account", "keychain"} {
		t.Run(mode, func(t *testing.T) {
			project, environment, log := newZCodeLoginFixture(t, source, binary, "probe-login-"+mode, "logic", fakeZCodeReportTemplate)
			cli := func(args ...string) map[string]any {
				t.Helper()
				return loginFixtureCLI(t, binary, project, environment, 4, args...)
			}
			review := cli("review", "--workspace", "--roles", "logic")
			requireLoginFixtureCLIReasons(t, review, true)
			result := review["result"].(map[string]any)
			session, run := result["session_id"].(string), result["run_id"].(string)
			assertRuntimeDiagnosticStatus(t, project, session, run, domain.RunFailed, "")
			diagnostics := readRuntimeDiagnosticLog(t, project, session, run)
			if result["review_artifact_uri"] != nil || !bytes.Contains(diagnostics, []byte(`"event":"qualification_rejected"`)) ||
				!bytes.Contains(diagnostics, []byte(`"cause":"`+string(domain.DiagnosticCauseLoginRequired)+`"`)) ||
				bytes.Contains(diagnostics, []byte(`"event":"attempt_created"`)) {
				t.Fatalf("qualification login reached review dispatch: %s", diagnostics)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			t.Cleanup(cancel)
			client := startCoordinationMCP(t, ctx, binary, project, environment)
			mcp, err := client.tool("run_review", map[string]any{"target": map[string]any{"kind": "workspace"}, "roles": []string{"logic"}})
			if err != nil || mcp["outcome"] != "error" || mcp["data"] != nil {
				t.Fatalf("MCP qualification result = %#v / %v", mcp, err)
			}
			failure := mcp["error"].(map[string]any)
			if failure["code"] != "provider_login_required" || failure["class"] != "readiness" || failure["stage"] != "execution" ||
				failure["message"] != "Authenticate outside Mulgae, then rerun: zcode-logic" || failure["retryable"] != false {
				t.Fatalf("MCP qualification login = %#v", failure)
			}
			assertRuntimeDiagnosticStatus(t, project, failure["session_id"].(string), failure["run_id"].(string), domain.RunFailed, "")
			hb := cli("heartbeat", "--provider", "zcode", "--authorize-live-request")["result"].(map[string]any)["heartbeat"].(map[string]any)
			if hb["schema_version"] != "mulgae-provider-heartbeat-result.v6" || hb["status"] != "authentication_failure" ||
				hb["reason_code"] != "authentication_required" || hb["attempted"] != true {
				t.Fatalf("heartbeat login = %#v", hb)
			}
			if mode == "blocked" {
				observations := readFakeZCodeObservations(t, log)
				if len(observations) != 3 || len(fakeZCodeReviewObservations(t, log)) != 0 {
					t.Fatalf("expected one failed probe per request, got %d observations", len(observations))
				}
			} else if _, err := os.Stat(log + ".panes"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed host probes started a pane: %v", err)
			}
		})
	}
}

func newZCodeLoginFixture(t *testing.T, source, binary, mode, roles, report string) (string, []string, string) {
	t.Helper()
	return binaryfixture.NewZCodeLoginFixture(t, source, binary, mode, roles, report)
}

func loginFixtureCLI(t *testing.T, binary, project string, environment []string, exit int, args ...string) map[string]any {
	t.Helper()
	return binaryfixture.LoginFixtureCLI(t, binary, project, environment, exit, args...)
}

func requireLoginFixtureCLIReasons(t *testing.T, envelope map[string]any, diagnostic bool) {
	t.Helper()
	binaryfixture.RequireLoginFixtureCLIReasons(t, envelope, diagnostic)
}

func assertMixedLoginFixture(t *testing.T, project, session, run, transport string, wire, result map[string]any) {
	t.Helper()
	binaryfixture.AssertMixedLoginFixture(t, project, session, run, transport, wire, result)
}

type fixturePaneEvent = binaryfixture.FixturePaneEvent
type fixtureQualificationDrain = binaryfixture.FixtureQualificationDrain

func requireFixtureLoginPanes(t *testing.T, log string, wantSecurityPane bool) {
	t.Helper()
	binaryfixture.RequireFixtureLoginPanes(t, log, wantSecurityPane)
}

func TestIntegrationPriorStateCLIAndMCP(t *testing.T) {
	root := repositoryRoot(t)
	binary := buildMulgaeBinary(t, root)
	project := canonicalTestTempDir(t)
	initializeReviewGitRepository(t, project)
	providers := canonicalTestTempDir(t)
	bundle, node, launcher := fakeZCodeAppPaths(providers)
	providerLog := filepath.Join(canonicalTestTempDir(t), "provider.jsonl")
	const sentence = "The retained criterion needs independent runtime evidence. "
	rationale := strings.TrimSpace(strings.Repeat(sentence, 360))
	wire := `{"schema_version":"mulgae-provider-review-output.v3","summary":"Retain independent requirements results.","completeness":"complete","limitations":[],"findings":[],"requirements":{"schema_version":"mulgae-provider-requirements.v1","assessments":[{"requirement_id":"KEEP-1","verdict":"unverified","rationale":"` + rationale + `","evidence":[],"examined_scope":"Selected review.go.","limitations":["No runtime execution."],"reason":"insufficient_evidence"}]}}`
	roleMarkdown := "# logic role report\n\n```json\n" + wire + "\n```\n"
	buildFakeZCodeWithReport(t, root, node, launcher, providerLog, "success", "", roleMarkdown)
	native := integrationNativeHome(t, binary)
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
	mustWriteTestFile(t, filepath.Join(project, ".mulgae/config.yaml"), shared)
	mustWriteTestFile(t, filepath.Join(project, ".mulgae/local.yaml"), private)
	input := []byte(`{"schema_version":"mulgae-requirements-input.v1","requirements":[{"id":"KEEP-1","text":"Retain the existing review workflow.","acceptance_criteria":["Existing results remain independently readable."],"owner_role":"logic"}]}`)
	mustWriteTestFile(t, filepath.Join(project, "requirements.json"), input)
	environment := isolatedMulgaeEnvWith(t, native, providers)
	withoutController := withHaepariHome(environment, filepath.Join(canonicalTestTempDir(t), "unavailable"))
	run := func(env []string, want int, args ...string) map[string]any {
		t.Helper()
		result := runMulgaeBinaryWithEnv(t, binary, project, env, append(args, "--output", "json")...)
		if result.exitCode != want {
			t.Fatalf("%v: exit=%d stdout=%s stderr=%s", args, result.exitCode, result.stdout, result.stderr)
		}
		var envelope map[string]any
		if err := json.Unmarshal(result.stdout, &envelope); err != nil {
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
	before := snapshotTestTreeMaterial(t, priorRoot)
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
	environment = withHaepariHome(environment, controller.Home)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	client := startCoordinationMCP(t, ctx, binary, project, environment)
	call := func(name string, arguments any) map[string]any {
		t.Helper()
		result, err := client.tool(name, arguments)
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
		raw, err := client.rpc("resources/read", map[string]any{"uri": uri})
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
		if got := snapshotTestTreeMaterial(t, priorRoot); !reflect.DeepEqual(got, before) {
			t.Fatal("new review changed prior requirements publication")
		}
	}
	priorAfter := run(environment, 0, "inspect", "--run", priorRun, "--expected-project-binding", binding, "--expected-publication-receipt", priorPage["publication_receipt"].(string))["result"].(map[string]any)
	if !reflect.DeepEqual(priorAfter["requirements"], priorRequirements) {
		t.Fatal("prior derived requirements were reclassified")
	}
	if got := readE2EConfig(t, project); !reflect.DeepEqual(got, config) {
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
	if reviews := fakeZCodeReviewObservations(t, providerLog); len(reviews) != 3 {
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

func assertReceiptBoundReports(t *testing.T, binary, project string, environment []string, client *coordinationMCP, runID, binding, receipt, roleMarkdown, rationale string) {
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
			cli := loginFixtureCLI(t, binary, project, environment, 0, args...)["result"].(map[string]any)
			raw, err := client.rpc("resources/read", map[string]any{"uri": uri})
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
			cli := loginFixtureCLI(t, binary, project, environment, 2, args...)
			if !reflect.DeepEqual(cli["result"], map[string]any{"kind": "verified_read_failed"}) ||
				cli["reasons"].([]any)[0].(map[string]any)["code"] != mismatch.reason {
				t.Fatalf("CLI accepted altered continuation for %q: %+v", role, cli)
			}
			uri := query.ReportContentURI(runID, role, binding, mismatch.receipt, mismatch.digest, offset)
			if raw, err := client.rpc("resources/read", map[string]any{"uri": uri}); err == nil || len(raw) != 0 {
				t.Fatalf("MCP accepted altered continuation for %q: %s %v", role, raw, err)
			}
		}
	}
}

type versionOutput struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Unbound capability evidence is an operational qualification rejection:
// exit 4 readiness, retryable, one family probe, and no publication artifacts.
func TestIntegrationIndependentProcessesDoNotShareProviderLocks(t *testing.T) {
	root := repositoryRoot(t)
	binary := buildMulgaeBinary(t, root)
	nativeHome := integrationNativeHome(t, binary)
	providerDirectory := canonicalTestTempDir(t)
	barrier := canonicalTestTempDir(t)
	zcodeAppBundle, zcodeNode, zcodeLauncher := fakeZCodeAppPaths(providerDirectory)
	buildFakeZCodeWithBarrier(t, root, zcodeNode, zcodeLauncher, filepath.Join(canonicalTestTempDir(t), "zcode.jsonl"), barrier)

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
					clearProviderBarrier(t, barrier)
					sharedRuntimeRoot := canonicalTestTempDir(t)
					environment := sharedMulgaeProcessEnv(t, nativeHome, providerDirectory, sharedRuntimeRoot, runtimeRoot.useXDG)

					firstProject := canonicalTestTempDir(t)
					initializeReviewGitRepository(t, firstProject)
					secondProject := firstProject
					if !projects.shared {
						secondProject = canonicalTestTempDir(t)
						initializeReviewGitRepository(t, secondProject)
					}
					for _, project := range uniqueStrings(firstProject, secondProject) {
						runTestCommand(t, project, "git", "add", "review.go")
						runTestCommand(t, project, "git", "-c", "user.name=Mulgae E2E", "-c", "user.email=mulgae-e2e@example.invalid", "commit", "-m", "review target")
						initialized := runMulgaeBinaryWithEnv(t, binary, project, environment,
							"init", "--providers", "zcode", "--roles", "logic",
							"--zcode-app-bundle", zcodeAppBundle)
						if initialized.exitCode != 0 {
							t.Fatalf("initialize concurrent review config: exit=%d stdout=%q stderr=%q", initialized.exitCode, initialized.stdout, initialized.stderr)
						}
					}

					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					arguments := []string{"review", "--diff", "HEAD~1..HEAD", "--roles", "logic", "--objective", "Review the selected change.", "--output", "json"}
					first := startMulgaeBinaryWithEnv(t, ctx, binary, firstProject, environment, arguments...)
					second := startMulgaeBinaryWithEnv(t, ctx, binary, secondProject, withHaepariHome(environment, haeparifixture.New(t).Home), arguments...)
					firstResult := waitMulgaeBinary(t, first)
					secondResult := waitMulgaeBinary(t, second)
					firstEnvelope := assertSuccessfulConcurrentReview(t, firstProject, firstResult)
					secondEnvelope := assertSuccessfulConcurrentReview(t, secondProject, secondResult)
					if *firstEnvelope.Result.SessionID == *secondEnvelope.Result.SessionID || *firstEnvelope.Result.RunID == *secondEnvelope.Result.RunID {
						t.Fatalf("concurrent reviews reused identity: first=%#v second=%#v", firstEnvelope.Result, secondEnvelope.Result)
					}

					markers, err := filepath.Glob(filepath.Join(barrier, "*.ready"))
					if err != nil || len(markers) != 2 {
						t.Fatalf("provider overlap markers = %v, %v; want exactly two review processes", markers, err)
					}
					assertNoGlobalProviderLockNamespace(t, sharedRuntimeRoot, runtimeRoot.useXDG)
				})
			}
		})
	}
}

func TestIntegrationPublicationLockCancellationPreservesTypedFailureAndArtifacts(t *testing.T) {
	root := repositoryRoot(t)
	binary := buildMulgaeBinary(t, root)
	project := canonicalTestTempDir(t)
	initializeReviewGitRepository(t, project)
	runTestCommand(t, project, "git", "add", "review.go")
	runTestCommand(t, project, "git", "-c", "user.name=Mulgae E2E", "-c", "user.email=mulgae-e2e@example.invalid", "commit", "-m", "review target")

	nativeHome := integrationNativeHome(t, binary)
	providerDirectory := canonicalTestTempDir(t)
	zcodeLog := filepath.Join(canonicalTestTempDir(t), "zcode.jsonl")
	zcodeAppBundle, zcodeNode, zcodeLauncher := fakeZCodeAppPaths(providerDirectory)
	buildFakeZCode(t, root, zcodeNode, zcodeLauncher, zcodeLog, "success")
	environment := isolatedMulgaeEnvWith(t, nativeHome, providerDirectory)
	initialized := runMulgaeBinaryWithEnv(t, binary, project, environment,
		"init", "--providers", "zcode", "--roles", "logic",
		"--zcode-app-bundle", zcodeAppBundle)
	if initialized.exitCode != 0 {
		t.Fatalf("initialize publication-lock config: exit=%d stdout=%q stderr=%q", initialized.exitCode, initialized.stdout, initialized.stderr)
	}

	arguments := []string{"review", "--diff", "HEAD~1..HEAD", "--roles", "logic", "--objective", "Review the selected change.", "--output", "json"}
	baseline := assertSuccessfulConcurrentReview(t, project, runMulgaeBinaryWithEnv(t, binary, project, environment, arguments...))
	baselineRoot := filepath.Join(project, ".mulgae", *baseline.Result.SessionID, *baseline.Result.RunID)
	beforeBaseline := snapshotTestTreeMaterial(t, baselineRoot)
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
	beforeStore := snapshotTestTreeMaterial(t, storeRoot)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	running := startMulgaeBinaryWithEnv(t, ctx, binary, project, environment, arguments...)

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
		result := waitMulgaeBinary(t, running)
		t.Fatalf("review did not reach publication lock: exit=%d stdout=%q stderr=%q", result.exitCode, result.stdout, result.stderr)
	}
	// Reduction precedes provider drain, source closure and publication. Give
	// the process time to finish cleanup and enter the held lock's bounded
	// polling loop; the typed failure below verifies lock-wait cancellation.
	time.Sleep(100 * time.Millisecond)
	if err := running.command.Process.Signal(syscall.Signal(0)); err != nil {
		result := waitMulgaeBinary(t, running)
		t.Fatalf("review exited before publication-lock cancellation: exit=%d stdout=%q stderr=%q", result.exitCode, result.stdout, result.stderr)
	}
	if err := running.command.Process.Signal(os.Interrupt); err != nil {
		t.Fatalf("cancel publication-lock waiter: %v", err)
	}
	result := waitMulgaeBinary(t, running)
	if result.exitCode != int(app.ExitCodeArtifact) || len(result.stderr) != 0 {
		t.Fatalf("publication-lock waiter: exit=%d stdout=%q stderr=%q", result.exitCode, result.stdout, result.stderr)
	}
	var envelope commandEnvelope
	if err := json.Unmarshal(result.stdout, &envelope); err != nil {
		t.Fatalf("decode publication-lock envelope: %v: %q", err, result.stdout)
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
	if got := snapshotTestTreeMaterial(t, baselineRoot); !reflect.DeepEqual(got, beforeBaseline) {
		t.Fatalf("publication contention changed the committed baseline: before=%v after=%v", beforeBaseline, got)
	}
	if got := snapshotTestTreeMaterial(t, storeRoot); !reflect.DeepEqual(got, beforeStore) {
		t.Fatalf("publication contention changed the epoch store: before=%v after=%v", beforeStore, got)
	}
}

func commandEnvelopeHasReason(envelope commandEnvelope, code string) bool {
	return binaryfixture.CommandEnvelopeHasReason(envelope, code)
}

func snapshotTestTreeMaterial(t *testing.T, root string) map[string]string {
	t.Helper()
	return binaryfixture.SnapshotTestTreeMaterial(t, root)
}

func environmentValue(t *testing.T, environment []string, name string) string {
	t.Helper()
	return binaryfixture.EnvironmentValue(t, environment, name)
}

func initializeOfflineProviders(t *testing.T, binary, project string, environment []string, providers, zcodeAppBundle string) {
	t.Helper()
	binaryfixture.InitializeOfflineProviders(t, binary, project, environment, providers, zcodeAppBundle)
}

func initializeOfflineProvidersForRoles(t *testing.T, binary, project string, environment []string, providers, roles, zcodeAppBundle string) {
	t.Helper()
	binaryfixture.InitializeOfflineProvidersForRoles(t, binary, project, environment, providers, roles, zcodeAppBundle)
}

func dumpRuntimeDiagnostics(t *testing.T, project string, envelope commandEnvelope) {
	t.Helper()
	binaryfixture.DumpRuntimeDiagnostics(t, project, envelope)
}

func readRuntimeDiagnosticLog(t *testing.T, project, session, run string) []byte {
	t.Helper()
	return binaryfixture.ReadRuntimeDiagnosticLog(t, project, session, run)
}

func assertRuntimeDiagnosticStatus(t *testing.T, project, session, run string, wantState domain.RunState, wantP2 string) {
	t.Helper()
	binaryfixture.AssertRuntimeDiagnosticStatus(t, project, session, run, wantState, wantP2)
}

type commandRoleReportURI = binaryfixture.CommandRoleReportURI
type commandEnvelope = binaryfixture.CommandEnvelope
type manifestRoleReport = binaryfixture.ManifestRoleReport

type publishedRoleReport struct {
	transport        string
	providerInstance string
	content          string
}

func readManifestRoleReports(t *testing.T, project string, envelope commandEnvelope) []manifestRoleReport {
	t.Helper()
	return binaryfixture.ReadManifestRoleReports(t, project, envelope)
}

func assertPublishedRoleReports(t *testing.T, project string, envelope commandEnvelope, want map[string]publishedRoleReport) {
	t.Helper()
	converted := make(map[string]binaryfixture.PublishedRoleReport, len(want))
	for role, report := range want {
		converted[role] = binaryfixture.PublishedRoleReport{
			Transport:        report.transport,
			ProviderInstance: report.providerInstance,
			Content:          report.content,
		}
	}
	binaryfixture.AssertPublishedRoleReports(t, project, envelope, converted)
}

func assertCommandRoleReportInventory(t *testing.T, project string, envelope commandEnvelope) {
	t.Helper()
	binaryfixture.AssertCommandRoleReportInventory(t, project, envelope)
}

type fakeZCodeObservation = binaryfixture.FakeZCodeObservation

func initializeReviewGitRepository(t *testing.T, directory string) {
	t.Helper()
	binaryfixture.InitializeReviewGitRepository(t, directory)
}

const fakeZCodeReportTemplate = binaryfixture.FakeZCodeReportTemplate

func buildFakeZCode(t *testing.T, root, binary, launcher, logPath, mode string) {
	t.Helper()
	binaryfixture.BuildFakeZCode(t, root, binary, launcher, logPath, mode)
}

func fakeZCodeAppPaths(root string) (string, string, string) {
	return binaryfixture.FakeZCodeAppPaths(root)
}

func buildFakeZCodeWithBarrier(t *testing.T, root, binary, launcher, logPath, barrier string) {
	t.Helper()
	binaryfixture.BuildFakeZCodeWithBarrier(t, root, binary, launcher, logPath, barrier)
}

func buildFakeZCodeWithReport(t *testing.T, root, binary, launcher, logPath, mode, barrier, reportBody string) {
	t.Helper()
	binaryfixture.BuildFakeZCodeWithReport(t, root, binary, launcher, logPath, mode, barrier, reportBody)
}

func buildFakeZCodeFixture(t *testing.T, root, binary, launcher, logPath, mode, barrier, reportBody string, journal bool) {
	t.Helper()
	binaryfixture.BuildFakeZCodeFixture(t, root, binary, launcher, logPath, mode, barrier, reportBody, journal)
}

func installFakeZCodeFixture(t *testing.T, root, binary, launcher, logPath, mode, barrier, reportBody string, journal bool) {
	t.Helper()
	binaryfixture.InstallFakeZCodeFixture(t, root, binary, launcher, logPath, mode, barrier, reportBody, journal)
}

func buildFakeHerdrCore(t *testing.T, root, path, socket, paneObservation string) {
	t.Helper()
	binaryfixture.BuildFakeHerdrCore(t, root, path, socket, paneObservation)
}

func readFakeZCodeObservations(t *testing.T, path string) []fakeZCodeObservation {
	t.Helper()
	return binaryfixture.ReadFakeZCodeObservations(t, path)
}

func fakeZCodeReviewObservations(t *testing.T, path string) []fakeZCodeObservation {
	t.Helper()
	return binaryfixture.FakeZCodeReviewObservations(t, path)
}

func mustWriteTestFile(t *testing.T, path string, contents []byte) {
	t.Helper()
	binaryfixture.MustWriteTestFile(t, path, contents)
}

func runTestCommand(t *testing.T, directory, name string, arguments ...string) {
	t.Helper()
	binaryfixture.RunTestCommand(t, directory, name, arguments...)
}

func assertNullResultFields(t *testing.T, result map[string]json.RawMessage, fields []string) {
	t.Helper()
	binaryfixture.AssertNullResultFields(t, result, fields)
}

func goBuildEnv(base []string) []string {
	return binaryfixture.GoBuildEnv(base)
}

func buildMulgaeBinary(t *testing.T, _ string) string {
	t.Helper()
	return binaryfixture.SharedBinary(t)
}

func integrationNativeHome(t *testing.T, binary string) string {
	t.Helper()
	return binaryfixture.IntegrationNativeHome(t, binary)
}

func mustAssetID(t *testing.T, value string) ports.AssetID {
	t.Helper()
	id, err := ports.ParseAssetID(value)
	if err != nil {
		t.Fatalf("parse asset ID %q: %v", value, err)
	}
	return id
}

func terminalLF(value []byte) []byte {
	return append(bytes.TrimRight(append([]byte(nil), value...), "\n"), '\n')
}

func readE2EConfig(t *testing.T, project string) adapterconfig.Config {
	t.Helper()
	return binaryfixture.ReadE2EConfig(t, project)
}

type binaryResult struct {
	stdout   []byte
	stderr   []byte
	exitCode int
}

type runningBinary struct {
	inner   *binaryfixture.RunningBinary
	command *exec.Cmd
}

func runMulgaeBinary(t *testing.T, binary, workingDirectory string, arguments ...string) binaryResult {
	t.Helper()
	got := binaryfixture.RunMulgaeBinary(t, binary, workingDirectory, arguments...)
	return binaryResult{stdout: got.Stdout, stderr: got.Stderr, exitCode: got.ExitCode}
}

func runMulgaeBinaryWithEnv(t *testing.T, binary, workingDirectory string, environment []string, arguments ...string) binaryResult {
	t.Helper()
	got := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, workingDirectory, environment, arguments...)
	return binaryResult{stdout: got.Stdout, stderr: got.Stderr, exitCode: got.ExitCode}
}

func startMulgaeBinaryWithEnv(t *testing.T, ctx context.Context, binary, workingDirectory string, environment []string, arguments ...string) *runningBinary {
	t.Helper()
	inner := binaryfixture.StartMulgaeBinaryWithEnv(t, ctx, binary, workingDirectory, environment, arguments...)
	return &runningBinary{inner: inner, command: inner.Command}
}

func waitMulgaeBinary(t *testing.T, running *runningBinary) binaryResult {
	t.Helper()
	if running == nil || running.inner == nil {
		t.Fatal("wait for nil Mulgae process")
	}
	got := binaryfixture.WaitMulgaeBinary(t, running.inner)
	return binaryResult{stdout: got.Stdout, stderr: got.Stderr, exitCode: got.ExitCode}
}

func assertSuccessfulConcurrentReview(t *testing.T, project string, result binaryResult) commandEnvelope {
	t.Helper()
	return binaryfixture.AssertSuccessfulConcurrentReview(t, project, binaryfixture.BinaryResult{
		Stdout:   result.stdout,
		Stderr:   result.stderr,
		ExitCode: result.exitCode,
	})
}

func isolatedMulgaeEnv(t *testing.T) []string {
	t.Helper()
	return binaryfixture.IsolatedMulgaeEnv(t)
}

func isolatedMulgaeEnvWith(t *testing.T, home, providerDirectory string) []string {
	t.Helper()
	return binaryfixture.IsolatedMulgaeEnvWith(t, home, providerDirectory)
}

func isolatedMulgaeEnvWithController(t *testing.T, home, providerDirectory, controllerHome string) []string {
	t.Helper()
	return binaryfixture.IsolatedMulgaeEnvWithController(t, home, providerDirectory, controllerHome)
}

func sharedMulgaeProcessEnv(t *testing.T, home, providerDirectory, runtimeRoot string, useXDG bool) []string {
	t.Helper()
	return binaryfixture.SharedMulgaeProcessEnv(t, home, providerDirectory, runtimeRoot, useXDG)
}

func withHaepariHome(environment []string, home string) []string {
	return binaryfixture.WithHaepariHome(environment, home)
}

func uniqueStrings(values ...string) []string {
	return binaryfixture.UniqueStrings(values...)
}

func clearProviderBarrier(t *testing.T, barrier string) {
	t.Helper()
	binaryfixture.ClearProviderBarrier(t, barrier)
}

func canonicalTestTempDir(t *testing.T) string {
	t.Helper()
	return binaryfixture.CanonicalTestTempDir(t)
}

func assertNoProjectProviderLocks(t *testing.T, project string) {
	t.Helper()
	binaryfixture.AssertNoProjectProviderLocks(t, project)
}

func assertNoGlobalProviderLockNamespace(t *testing.T, runtimeRoot string, useXDG bool) {
	t.Helper()
	binaryfixture.AssertNoGlobalProviderLockNamespace(t, runtimeRoot, useXDG)
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	return binaryfixture.RepositoryRoot(t)
}

type compositionProjectReader struct {
	commit  ports.GitObjectID
	readErr error
	reads   int
}

func (reader *compositionProjectReader) ResolveCommit(context.Context, ports.AnchoredRoot, string) (ports.GitObjectID, error) {
	return reader.commit, nil
}

func (reader *compositionProjectReader) ReadFileAtCommit(context.Context, ports.AnchoredRoot, ports.GitObjectID, ports.SafeRelativePath) ([]byte, error) {
	reader.reads++
	return nil, reader.readErr
}

func fakeZCodeObserverSocket(log string) string {
	return binaryfixture.FakeZCodeObserverSocket(log)
}

func startFakeZCodeObserver(t *testing.T, logPath, barrierPath string) {
	t.Helper()
	binaryfixture.StartFakeZCodeObserver(t, logPath, barrierPath)
}

func logFakeProviderPanic(t *testing.T, project string) {
	t.Helper()
	binaryfixture.LogFakeProviderPanic(t, project)
}
