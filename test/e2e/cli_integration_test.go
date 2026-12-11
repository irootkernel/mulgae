//go:build darwin && arm64

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	adaptercli "github.com/irootkernel/mulgae/internal/adapters/cli"
	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/adapters/herdr"
	"github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
	"github.com/irootkernel/mulgae/internal/testsupport/zcodefixture"
)

const productName = "mulgae"

func currentCommandResultContractURI(t *testing.T) string {
	t.Helper()
	var contractURI string
	for _, specification := range adaptercli.CommandSpecs() {
		requestURI, fragment, found := strings.Cut(specification.RequestContractURI(), "#")
		wantFragment := "/$defs/requests/" + string(specification.Command())
		if !found || requestURI == "" || fragment != wantFragment {
			t.Fatalf("command %q request contract = %q, want current command-result request fragment %q", specification.Command(), specification.RequestContractURI(), wantFragment)
		}
		if contractURI == "" {
			contractURI = requestURI
		} else if requestURI != contractURI {
			t.Fatalf("command %q request contract base = %q, want %q", specification.Command(), requestURI, contractURI)
		}
		declaredOutput := false
		for _, outputURI := range specification.OutputContractURIs() {
			if outputURI == contractURI {
				declaredOutput = true
				break
			}
		}
		if !declaredOutput {
			t.Fatalf("command %q does not declare current command-result output contract %q", specification.Command(), contractURI)
		}
	}
	if contractURI == "" {
		t.Fatal("CLI registry has no command-result contract authority")
	}
	return contractURI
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
	project, providers := canonicalTestTempDir(t), canonicalTestTempDir(t)
	initializeReviewGitRepository(t, project)
	log := filepath.Join(canonicalTestTempDir(t), "provider.jsonl")
	bundle, node, launcher := fakeZCodeAppPaths(providers)
	buildFakeZCodeWithReport(t, source, node, launcher, log, mode, "", report)
	environment := isolatedMulgaeEnvWith(t, integrationNativeHome(t, binary), providers)
	environment = withHaepariHome(environment, haeparifixture.New(t).Home)
	initializeOfflineProvidersForRoles(t, binary, project, environment, "zcode", roles, bundle)
	return project, environment, log
}

func loginFixtureCLI(t *testing.T, binary, project string, environment []string, exit int, args ...string) map[string]any {
	t.Helper()
	result := runMulgaeBinaryWithEnv(t, binary, project, environment, append(args, "--output", "json")...)
	var envelope map[string]any
	if result.exitCode != exit || json.Unmarshal(result.stdout, &envelope) != nil ||
		envelope["schema_version"] != "mulgae-command-result.v27" {
		logFakeProviderPanic(t, project)
		t.Fatalf("CLI %v: exit=%d want=%d stdout=%s stderr=%s", args, result.exitCode, exit, result.stdout, result.stderr)
	}
	return envelope
}

func requireLoginFixtureCLIReasons(t *testing.T, envelope map[string]any, diagnostic bool) {
	t.Helper()
	provider := "zcode-security"
	if envelope["result"].(map[string]any)["kind"] != "review_started" {
		t.Fatalf("review result kind = %#v", envelope)
	}
	code := "login_required"
	if diagnostic {
		code = "provider_login_required"
	}
	login, incomplete := false, false
	for _, raw := range envelope["reasons"].([]any) {
		reason := raw.(map[string]any)
		if reason["code"] == "required_role_incomplete" {
			incomplete = true
		}
		if reason["code"] != code {
			continue
		}
		message := reason["message"].(string)
		login = (strings.Contains(message, provider) || diagnostic && strings.Contains(message, "zcode-logic")) &&
			strings.Contains(message, "Authenticate outside Mulgae") && reason["category"] == "readiness" && reason["retryable"] == false
		if diagnostic && reason["artifact_uri"] == nil || !diagnostic && reason["artifact_uri"] != nil {
			t.Fatalf("wrong login reason URI: %#v", reason)
		}
	}
	if !login || incomplete == diagnostic {
		t.Fatalf("CLI login reasons = %#v", envelope["reasons"])
	}
}

func assertMixedLoginFixture(t *testing.T, project, session, run, transport string, wire, result map[string]any) {
	t.Helper()
	if transport == "cli" {
		requireLoginFixtureCLIReasons(t, wire, true)
		if result["run_manifest_uri"] != nil || result["review_artifact_uri"] != nil {
			t.Fatalf("diagnostic run claims publication: %#v", result)
		}
	} else if wire["outcome"] != "error" || wire["data"] != nil || result["class"] != "readiness" ||
		result["code"] != "provider_login_required" || result["stage"] != "execution" || result["retryable"] != false ||
		result["message"] != "Authenticate outside Mulgae, then rerun: zcode-security" {
		t.Fatalf("mixed MCP login = %#v", wire)
	}
	assertRuntimeDiagnosticStatus(t, project, session, run, domain.RunFailed, "")
	if _, err := os.Stat(filepath.Join(project, ".mulgae", session, run)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mixed login installed a publication directory: %v", err)
	}
	log := readRuntimeDiagnosticLog(t, project, session, run)
	got := make(map[string]string)
	for line := range bytes.Lines(log) {
		var event struct {
			Event, Role, Provider, Failure string
			SessionID                      string `json:"session_id"`
			RunID                          string `json:"run_id"`
		}
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		if event.Event == "role_exhausted" && event.RunID == run && event.SessionID == session {
			got[event.Role+"/"+event.Provider] = event.Failure
		}
	}
	if !reflect.DeepEqual(got, map[string]string{"logic/zcode-logic": "quota", "security/zcode-security": "login_required"}) {
		t.Fatalf("mixed diagnostic role facts = %#v", got)
	}
}

type fixturePaneEvent struct {
	Event, Namespace string
	Drain            *fixtureQualificationDrain
}

type fixtureQualificationDrain struct {
	Pane, NamespaceRoot, RuntimeRoot, Socket string
	PID                                      int
}

func requireFixtureLoginPanes(t *testing.T, log string, wantSecurityPane bool) {
	t.Helper()
	data, err := os.ReadFile(log + ".panes")
	if err != nil {
		t.Fatal(err)
	}
	started, removed := make(map[string]int), make(map[string]int)
	for line := range bytes.Lines(data) {
		var row fixturePaneEvent
		if err := json.Unmarshal(line, &row); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(row.Namespace, "provider-zcode-security-") {
			switch row.Event {
			case "started":
				started[row.Namespace]++
			case "removed":
				removed[row.Namespace]++
			}
		}
	}
	if wantSecurityPane && len(started) != 3 || !wantSecurityPane && len(started) != 0 || !reflect.DeepEqual(started, removed) {
		t.Fatalf("security pane start/drain mismatch: %v / %v", started, removed)
	}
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

func TestCurrentCommandResultContractAuthority(t *testing.T) {
	if _, err := ports.ParseAssetID(currentCommandResultContractURI(t)); err != nil {
		t.Fatalf("current command-result contract URI is invalid: %v", err)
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
	for _, reason := range envelope.Reasons {
		if reason.Code == code {
			return true
		}
	}
	return false
}

func snapshotTestTreeMaterial(t *testing.T, root string) map[string]string {
	t.Helper()
	material := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(relative)
		if entry.IsDir() {
			material[name] = "directory"
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(data)
		material[name] = hex.EncodeToString(digest[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return material
}

func environmentValue(t *testing.T, environment []string, name string) string {
	t.Helper()
	prefix := name + "="
	for _, value := range environment {
		if strings.HasPrefix(value, prefix) {
			return strings.TrimPrefix(value, prefix)
		}
	}
	t.Fatalf("environment omits %s", name)
	return ""
}

func initializeOfflineProviders(t *testing.T, binary, project string, environment []string, providers, zcodeAppBundle string) {
	initializeOfflineProvidersForRoles(t, binary, project, environment, providers, "security", zcodeAppBundle)
}

func initializeOfflineProvidersForRoles(t *testing.T, binary, project string, environment []string, providers, roles, zcodeAppBundle string) {
	t.Helper()
	arguments := []string{"init", "--providers", providers, "--roles", roles, "--zcode-app-bundle", zcodeAppBundle}
	initialized := runMulgaeBinaryWithEnv(t, binary, project, environment, arguments...)
	if initialized.exitCode != 0 {
		t.Fatalf("initialize offline providers: exit=%d stdout=%q stderr=%q", initialized.exitCode, initialized.stdout, initialized.stderr)
	}
}

// dumpRuntimeDiagnostics logs the runtime diagnostic stream a review left
// behind so an integration failure stays inspectable from the test output.
func dumpRuntimeDiagnostics(t *testing.T, project string, envelope commandEnvelope) {
	t.Helper()
	if envelope.Result.SessionID == nil || envelope.Result.RunID == nil {
		return
	}
	log, err := os.ReadFile(filepath.Join(
		project, ".mulgae", "diagnostics", *envelope.Result.SessionID, *envelope.Result.RunID, "mulgae-runtime.jsonl",
	))
	if err != nil {
		return
	}
	t.Logf("runtime diagnostics:\n%s", log)
}

func readRuntimeDiagnosticLog(t *testing.T, project, session, run string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(project, ".mulgae", "diagnostics", session, run, "mulgae-runtime.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func assertRuntimeDiagnosticStatus(t *testing.T, project, session, run string, wantState domain.RunState, wantP2 string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(project, ".mulgae", "diagnostics", session, run, "status.json"))
	if err != nil {
		t.Fatal(err)
	}
	var status struct {
		State domain.RunState `json:"state"`
		P2URI string          `json:"p2_uri"`
	}
	if err := json.Unmarshal(data, &status); err != nil || status.State != wantState || status.P2URI != wantP2 {
		t.Fatalf("runtime diagnostic status = %#v, %v; want %s/%q", status, err, wantState, wantP2)
	}
}

type commandRoleReportURI struct {
	Role string `json:"role"`
	URI  string `json:"uri"`
}

type commandEnvelope struct {
	SchemaVersion string `json:"schema_version"`
	Command       string `json:"command"`
	Request       struct {
		RequestState string `json:"request_state"`
		OutputFormat string `json:"output_format"`
	} `json:"request"`
	Exit struct {
		Code int    `json:"code"`
		Kind string `json:"kind"`
	} `json:"exit"`
	Result struct {
		Kind                string                 `json:"kind"`
		SessionID           *string                `json:"session_id"`
		RunID               *string                `json:"run_id"`
		ReviewID            *string                `json:"review_id"`
		RootRunID           *string                `json:"root_run_id"`
		RecoveryRunIDs      []string               `json:"recovery_run_ids"`
		ReconciliationState string                 `json:"reconciliation_state"`
		RetrySafe           bool                   `json:"retry_safe"`
		PublicationStatus   string                 `json:"publication_status"`
		CoverageStatus      string                 `json:"coverage_status"`
		CIDecision          string                 `json:"ci_decision"`
		RunManifestURI      *string                `json:"run_manifest_uri"`
		ReviewArtifactURI   *string                `json:"review_artifact_uri"`
		PromptManifestURI   *string                `json:"prompt_manifest_uri"`
		RoleReportURIs      []commandRoleReportURI `json:"role_report_uris"`
	} `json:"result"`
	Reasons []struct {
		Category    string  `json:"category"`
		Code        string  `json:"code"`
		Message     string  `json:"message"`
		Retryable   bool    `json:"retryable"`
		ArtifactURI *string `json:"artifact_uri"`
	} `json:"reasons"`
}

type manifestRoleReport struct {
	Role             string `json:"role"`
	Path             string `json:"path"`
	SHA256           string `json:"sha256"`
	ByteLength       int    `json:"byte_length"`
	ProviderInstance string `json:"provider_instance"`
	AttemptID        string `json:"attempt_id"`
	ContentType      string `json:"content_type"`
	Transport        string `json:"transport"`
}

// publishedRoleReport is the exact transport, provider instance, and bytes one
// committed role report must carry.
type publishedRoleReport struct {
	transport        string
	providerInstance string
	content          string
}

func readManifestRoleReports(t *testing.T, project string, envelope commandEnvelope) []manifestRoleReport {
	t.Helper()
	if envelope.Result.RunManifestURI == nil {
		t.Fatalf("command envelope lacks a committed run manifest: %#v", envelope.Result)
	}
	manifestBytes, err := os.ReadFile(filepath.Join(project, *envelope.Result.RunManifestURI))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		RoleReports []manifestRoleReport `json:"role_reports"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatalf("decode manifest role reports: %v", err)
	}
	return manifest.RoleReports
}

// assertPublishedRoleReports pins the provider output transport recorded for
// each committed role report and the exact bytes that transport carried. Under
// the staged_file transport the published body is the provider-staged file, so
// a role that stages one body while printing another must publish the staged
// one.
func assertPublishedRoleReports(t *testing.T, project string, envelope commandEnvelope, want map[string]publishedRoleReport) {
	t.Helper()
	reports := readManifestRoleReports(t, project, envelope)
	if len(reports) != len(want) {
		t.Fatalf("published role reports = %d, want %d: %#v", len(reports), len(want), reports)
	}
	uris := make(map[string]string, len(envelope.Result.RoleReportURIs))
	for _, uri := range envelope.Result.RoleReportURIs {
		uris[uri.Role] = uri.URI
	}
	for _, report := range reports {
		expected, ok := want[report.Role]
		if !ok {
			t.Fatalf("unexpected published role report %#v", report)
		}
		if report.Transport != expected.transport || report.ProviderInstance != expected.providerInstance {
			t.Fatalf("role %q published transport/provider = %q/%q, want %q/%q",
				report.Role, report.Transport, report.ProviderInstance, expected.transport, expected.providerInstance)
		}
		uri, ok := uris[report.Role]
		if !ok {
			t.Fatalf("role %q has no published report URI: %#v", report.Role, envelope.Result.RoleReportURIs)
		}
		content, err := os.ReadFile(filepath.Join(project, uri))
		if err != nil {
			t.Fatalf("read published role report %q: %v", uri, err)
		}
		if string(content) != expected.content {
			t.Fatalf("role %q published report = %q, want %q", report.Role, content, expected.content)
		}
		if bytes.Contains(content, []byte("Standard output is ignored under the staged file transport.")) {
			t.Fatalf("role %q published the ignored ZCode stdout envelope: %s", report.Role, content)
		}
	}
}

func assertCommandRoleReportInventory(t *testing.T, project string, envelope commandEnvelope) {
	t.Helper()
	if envelope.Result.SessionID == nil || envelope.Result.RunID == nil || envelope.Result.RunManifestURI == nil || envelope.Result.ReviewArtifactURI == nil {
		t.Fatalf("command envelope lacks committed identity for role-report checks: %#v", envelope.Result)
	}
	manifestBytes, err := os.ReadFile(filepath.Join(project, *envelope.Result.RunManifestURI))
	if err != nil {
		t.Fatal(err)
	}
	reviewBytes, err := os.ReadFile(filepath.Join(project, *envelope.Result.ReviewArtifactURI))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		RoleReports []manifestRoleReport `json:"role_reports"`
	}
	var review struct {
		RoleOutcomes []struct {
			Role             string  `json:"role"`
			Outcome          string  `json:"outcome"`
			AttemptID        *string `json:"attempt_id"`
			ProviderInstance *string `json:"provider_instance"`
		} `json:"role_outcomes"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatalf("decode manifest for role reports: %v", err)
	}
	if err := json.Unmarshal(reviewBytes, &review); err != nil {
		t.Fatalf("decode review for role reports: %v", err)
	}
	expectedRoles := make([]string, 0, len(review.RoleOutcomes))
	outcomesByRole := make(map[string]struct {
		AttemptID        *string
		ProviderInstance *string
	}, len(review.RoleOutcomes))
	for _, outcome := range review.RoleOutcomes {
		outcomesByRole[outcome.Role] = struct {
			AttemptID        *string
			ProviderInstance *string
		}{AttemptID: outcome.AttemptID, ProviderInstance: outcome.ProviderInstance}
		if outcome.Outcome == "completed" || outcome.Outcome == "degraded" {
			expectedRoles = append(expectedRoles, outcome.Role)
		}
	}
	if len(manifest.RoleReports) != len(expectedRoles) || len(envelope.Result.RoleReportURIs) != len(expectedRoles) {
		t.Fatalf("role report cardinality mismatch: outcomes=%v manifest=%d uris=%d", expectedRoles, len(manifest.RoleReports), len(envelope.Result.RoleReportURIs))
	}
	prefix := ".mulgae/" + *envelope.Result.SessionID + "/" + *envelope.Result.RunID + "/role-reports/"
	for index, role := range expectedRoles {
		report := manifest.RoleReports[index]
		uri := envelope.Result.RoleReportURIs[index]
		outcome := outcomesByRole[role]
		if report.Role != role || uri.Role != role || report.Path != "role-reports/"+role+".md" ||
			report.ContentType != "text/markdown" || report.ByteLength <= 0 ||
			report.Transport != "stdout" ||
			outcome.AttemptID == nil || outcome.ProviderInstance == nil ||
			report.AttemptID != *outcome.AttemptID || report.ProviderInstance != *outcome.ProviderInstance ||
			uri.URI != prefix+role+".md" {
			t.Fatalf("role report identity mismatch at %d: role=%q report=%#v uri=%#v outcome=%#v", index, role, report, uri, outcome)
		}
		content, err := os.ReadFile(filepath.Join(project, uri.URI))
		if err != nil {
			t.Fatalf("read role report %q: %v", uri.URI, err)
		}
		if len(content) != report.ByteLength {
			t.Fatalf("role report %q byte length = %d, want %d", role, len(content), report.ByteLength)
		}
		sum := sha256.Sum256(content)
		digest := "sha256:" + hex.EncodeToString(sum[:])
		if digest != report.SHA256 {
			t.Fatalf("role report %q digest = %q, want %q", role, digest, report.SHA256)
		}
	}
}

type fakeZCodeObservation struct {
	Argv          []string `json:"argv"`
	CWD           string   `json:"cwd"`
	Prompt        string   `json:"prompt"`
	Destination   string   `json:"destination"`
	ToolAllowlist []string `json:"tool_allowlist"`
	Purpose       string   `json:"purpose,omitempty"`
	Namespace     string   `json:"namespace,omitempty"`
	// AquariumContextPresent reports whether the provider process saw the
	// ambient caller-context variable; Mulgae must never pass it on.
	AquariumContextPresent bool `json:"aquarium_context_present"`
}

func initializeReviewGitRepository(t *testing.T, directory string) {
	t.Helper()
	mustWriteTestFile(t, filepath.Join(directory, "roadmap.md"), []byte("# Roadmap\nReview the linked design.\n"))
	mustWriteTestFile(t, filepath.Join(directory, "docs", "linked.md"), []byte("# Linked design\nThe review must preserve immutable inputs.\n"))
	mustWriteTestFile(t, filepath.Join(directory, "review.go"), []byte("package review\n\nconst state = \"before\"\n"))
	runTestCommand(t, directory, "git", "init")
	runTestCommand(t, directory, "git", "add", ".")
	runTestCommand(t, directory, "git", "-c", "user.name=Mulgae E2E", "-c", "user.email=mulgae-e2e@example.invalid", "commit", "-m", "baseline")
	mustWriteTestFile(t, filepath.Join(directory, "review.go"), []byte("package review\n\nconst state = \"after\"\n"))
}

// The offline provider returns this complete body through native assistant text.
const fakeZCodeReportTemplate = "# __ROLE__ role report\n\n" +
	"Native assistant transport carried this __ROLE__ body.\n\n" +
	"```json\n" +
	"{\"schema_version\":\"mulgae-provider-review-output.v1\",\"summary\":\"No __ROLE__ findings.\"," +
	"\"completeness\":\"complete\",\"limitations\":[],\"findings\":[]}\n" +
	"```\n"

func buildFakeZCode(t *testing.T, root, binary, launcher, logPath, mode string) {
	t.Helper()
	buildFakeZCodeWithReport(t, root, binary, launcher, logPath, mode, "", fakeZCodeReportTemplate)
}

func fakeZCodeAppPaths(root string) (string, string, string) {
	return filepath.Join(root, "ZCode.app"), filepath.Join(root, "bin", "herdr-zcode"), filepath.Join(root, "bin", "hc")
}

func buildFakeZCodeWithBarrier(t *testing.T, root, binary, launcher, logPath, barrier string) {
	t.Helper()
	buildFakeZCodeWithReport(t, root, binary, launcher, logPath, "success", barrier, fakeZCodeReportTemplate)
}

func buildFakeZCodeWithReport(t *testing.T, root, binary, launcher, logPath, mode, barrier, reportBody string) {
	t.Helper()
	buildFakeZCodeFixture(t, root, binary, launcher, logPath, mode, barrier, reportBody, false)
}

func buildFakeZCodeFixture(t *testing.T, root, binary, launcher, logPath, mode, barrier, reportBody string, journal bool) {
	t.Helper()
	startFakeZCodeObserver(t, logPath, barrier)
	installFakeZCodeFixture(t, root, binary, launcher, logPath, mode, barrier, reportBody, journal)
}

func installFakeZCodeFixture(t *testing.T, root, binary, launcher, logPath, mode, barrier, reportBody string, journal bool) {
	t.Helper()
	bundle, expected, err := zcodefixture.Create(filepath.Dir(filepath.Dir(binary)))
	if err != nil || expected != binary {
		t.Fatalf("create companion fixture: %v", err)
	}
	paneObservation := ""
	switch {
	case journal:
		paneObservation = "journal"
	case mode == "probe-login-blocked-drain":
		paneObservation = "drain"
	case strings.HasPrefix(mode, "exec-login-") || strings.HasPrefix(mode, "probe-login-"):
		paneObservation = "1"
	}
	buildFakeHerdrCore(t, root, launcher, fakeZCodeObserverSocket(logPath), paneObservation)
	source := filepath.Join(t.TempDir(), "main.go")
	program := `package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"regexp"
	"crypto/sha256"
	"path/filepath"
	"strings"
	"time"
)

type observation struct {
	Argv          []string ` + "`json:\"argv\"`" + `
	CWD           string   ` + "`json:\"cwd\"`" + `
	Prompt        string   ` + "`json:\"prompt\"`" + `
	Destination   string   ` + "`json:\"destination,omitempty\"`" + `
	ToolAllowlist []string ` + "`json:\"tool_allowlist\"`" + `
	Purpose       string   ` + "`json:\"purpose,omitempty\"`" + `
	Namespace     string   ` + "`json:\"namespace,omitempty\"`" + `
	AquariumContextPresent bool ` + "`json:\"aquarium_context_present\"`" + `
}

const barrierDirectory = __FAKE_ZCODE_BARRIER__
const appBundle = __FAKE_ZCODE_BUNDLE__
const mode = "__FAKE_ZCODE_MODE__"
const journal = __FAKE_ZCODE_JOURNAL__
const observerSocket = __FAKE_ZCODE_OBSERVER_SOCKET__

var roleGuide = regexp.MustCompile("Mulgae ROOT REVIEW ROLE GUIDE/[0-9]+: ([A-Z]+)")

func main() {
	argv := os.Args[1:]
	switch argv[0] {
	case "--version":
		observeHost("version", "")
		fmt.Println("{\"name\":\"herdr-zcode\",\"version\":\"0.2.0\",\"runtimes\":[\"core\"],\"osc7501\":true,\"capabilities\":[\"core\",\"osc7501\",\"catalogFile\",\"prepareIsolated\",\"checkDesktop\"]}")
		return
	case "--check-desktop":
		observeHost("check-desktop", "")
		if value(argv, "--app-bundle") != appBundle { panic("wrong fake app bundle") }
		if mode == "app-version" {
			emit(map[string]any{"compatible":false,"reason":"app_version_below_minimum","appVersion":"3.18.1","appBundle":appBundle,"minZcodeAppVersion":"3.18.2"})
			os.Exit(1)
		}
		emit(map[string]any{"compatible":true,"appVersion":"4.0.0","appBundle":appBundle,"minZcodeAppVersion":"3.18.2"})
		return
	case "prepare-isolated":
		if value(argv, "--app-bundle") != appBundle { panic("wrong preparation app bundle") }
		dir := value(argv, "--out-dir")
		namespace := filepath.Base(filepath.Dir(filepath.Dir(dir)))
		observeHost("prepare-isolated", namespace)
		if mode == "probe-login-account" || mode == "exec-login-account" && strings.HasPrefix(namespace, "provider-zcode-security-") {
			fmt.Println("{\"reason\":\"desktop_account_unavailable\",\"message\":\"fixture\"}")
			os.Exit(1)
		}
		if mode == "probe-login-keychain" || mode == "exec-login-keychain" && strings.HasPrefix(namespace, "provider-zcode-security-") {
			fmt.Println("{\"reason\":\"desktop_keychain_unavailable\",\"message\":\"fixture\"}")
			os.Exit(1)
		}
		auth, catalog := filepath.Join(dir, "auth.json"), filepath.Join(dir, "catalog.json")
		account := "fixture-account"
		contents := []byte("{\"revision\":30}")
		accountBytes := []byte("{\"providerId\":\"account:zai-individual-coding-plan\",\"identity\":\"fixture-account\",\"accountAccess\":{\"type\":\"zhipu-account\",\"mode\":\"individual-coding-plan\",\"accountType\":\"zai\"}}")
		must(os.WriteFile(auth, accountBytes, 0600))
		must(os.WriteFile(catalog, contents, 0400))
		emit(map[string]any{"authFile":auth,"catalogFile":catalog,"catalogRevision":30,
			"catalogSHA256":fmt.Sprintf("%x",sha256.Sum256(contents)),"catalogSource":"bundled",
			"appVersion":"4.0.0","minZcodeAppVersion":"3.18.2","providerId":"account:zai-individual-coding-plan",
			"accountIdentitySHA256":fmt.Sprintf("%x",sha256.Sum256([]byte(account)))})
		return
	case "--runtime":
	default:
		panic("non-canonical companion command")
	}
	if value(argv, "--runtime") != "core" || value(argv, "--mode") != "yolo" || value(argv, "--interaction-policy") != "block" ||
		value(argv, "--app-bundle") != appBundle || value(argv, "--catalog-file") == "" {
		panic("non-canonical companion pane arguments")
	}
	auth := value(argv, "--auth-file")
	namespace := filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(auth))))
	if journal { observe(observation{Purpose:"pane-start", Namespace:namespace}, false) }
	must(os.Remove(auth))
	fmt.Println("MULGAE_FIXTURE_IDLE")
	input, err := bufio.NewReader(os.Stdin).ReadString('\n')
	must(err)
	promptPath := regexp.MustCompile("at (.+?) through EOF").FindStringSubmatch(input)
	destination := regexp.MustCompile("write the required output to (.+?)\\.(?: JSON-only| In the same Write call,|\\r?\\n)").FindStringSubmatch(input)
	if len(promptPath) != 2 || len(destination) != 2 { panic("unexpected terminal input") }
	body, err := os.ReadFile(promptPath[1])
	must(err)
	prompt := string(body)
	nonce := regexp.MustCompile("(?m)^MULGAE_COMPLETE:[0-9a-f]+$").FindString(prompt)
	if nonce == "" { panic("missing completion binding") }
	cwd, err := os.Getwd()
	must(err)
	allow := strings.Split(value(argv, "--tool-allowlist"), ",")
	observed := observation{Argv:argv,CWD:cwd,Prompt:prompt,Destination:destination[1],ToolAllowlist:allow}
	_, observed.AquariumContextPresent = os.LookupEnv("AQUARIUM_CONTEXT")
	if journal {
		observed.Namespace = namespace
		switch {
		case strings.Contains(prompt, "Prove readiness by returning exactly one JSON object and nothing else."):
			observed.Purpose = "qualification"
		case strings.Contains(prompt, "Mulgae admitted extraction target metadata"):
			observed.Purpose = "extraction"
		case strings.Contains(prompt, "Mulgae ROOT REVIEW REPAIR PLAN/1"):
			observed.Purpose = "repair"
		case roleGuide.MatchString(prompt):
			observed.Purpose = "initial-review"
		default:
			panic("unclassified fixture prompt")
		}
	}
	observe(observed, false)
	fmt.Println("MULGAE_FIXTURE_WORKING")
	var output string
	switch {
	case strings.Contains(prompt, "Prove readiness by returning exactly one JSON object and nothing else."):
		switch mode {
		case "probe-login-blocked", "probe-login-blocked-drain":
			block("AUTH")
			return
		case "probe-refusal-wrong-nonce":
			must(os.WriteFile(destination[1], []byte(capabilityProof(prompt)+"\nMULGAE_COMPLETE:wrong-invocation\n"), 0600))
			block("QUOTA")
			return
		case "probe-quota":
			block("QUOTA")
			return
		case "probe-rate_limit":
			block("RATE_LIMIT")
			return
		case "probe-permission":
			block("PERMISSION")
			return
		case "probe-unavailable", "probe-timeout":
			if mode == "probe-unavailable" { fmt.Println("service unavailable") } else { fmt.Println("timeout waiting for response") }
			fmt.Println("MULGAE_FIXTURE_ERROR")
			_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
			return
		}
		output = capabilityProof(prompt)
		if mode == "probe-wrong-nonce" {
			nonce = "MULGAE_COMPLETE:wrong-invocation"
		}
	case strings.Contains(prompt, "Mulgae admitted extraction target metadata"):
		output = extraction(prompt)
	default:
		role := roleGuide.FindStringSubmatch(prompt)
		if len(role) == 2 {
			switch {
			case mode == "exec-login-all" || role[1] == "SECURITY" && (mode == "exec-login-blocked" || mode == "exec-login-mixed" || mode == "resume-partial-repair"):
				block("AUTH")
				return
			case mode == "resume-mixed-parent" && (role[1] == "SECURITY" || role[1] == "TESTING"),
				role[1] == "SECURITY" && (mode == "resume-mixed-unavailable" || mode == "resume-mixed-accepted" || mode == "resume-login-barrier"):
				if mode == "resume-login-barrier" { waitForPeer() }
				block("AUTH")
				return
			case mode == "resume-execution-unavailable", mode == "resume-mixed-unavailable" && role[1] == "TESTING":
				fmt.Println("service unavailable")
				fmt.Println("MULGAE_FIXTURE_ERROR")
				_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
				return
			case role[1] == "LOGIC" && mode == "exec-login-mixed":
				block("QUOTA")
				return
			}
		}
		if !reviewFailureVariant() {
			waitForPeer()
			output = report(prompt)
		}
	}
	must(os.WriteFile(destination[1], []byte(strings.TrimSpace(output)+"\n"+nonce+"\n"), 0600))
	fmt.Println("MULGAE_FIXTURE_DONE")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func block(kind string) {
	fmt.Println("MULGAE_FIXTURE_BLOCKED_" + kind)
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func emit(value any) { must(json.NewEncoder(os.Stdout).Encode(value)) }
func must(err error) { if err != nil { panic(err) } }
func value(args []string, name string) string {
	for index, arg := range args[:len(args)-1] {
		if arg == name { return args[index+1] }
	}
	return ""
}

func extraction(prompt string) string {
	start, end := strings.Index(prompt, "\x60\x60\x60json"), strings.LastIndex(prompt, "\x60\x60\x60")
	if start >= 0 && end > start { return strings.TrimSpace(prompt[start+len("\x60\x60\x60json"):end]) }
	return "{}"
}

// capabilityProof extracts the controlled qualification binding from the
// packet and returns the JSON object a real provider would answer with.
func capabilityProof(prompt string) string {
	root := regexp.MustCompile("(?:root must be |root=)([0-9a-f]{64})").FindStringSubmatch(prompt)
	link := regexp.MustCompile("(?:link must be |link=)([^\\s;]+)").FindStringSubmatch(prompt)
	role := regexp.MustCompile("(?:role must be |role=)([a-z]+)").FindStringSubmatch(prompt)
	if len(root) != 2 || len(link) != 2 || len(role) != 2 {
		panic("native qualification reference did not resolve")
	}
	return fmt.Sprintf("{\"root\":%q,\"link\":%q,\"role\":%q}", root[1], link[1], role[1])
}

// reviewFailureVariant simulates a terminal provider failure or cancellation wait.
func reviewFailureVariant() bool {
	switch "__FAKE_ZCODE_MODE__" {
	case "wait_review":
		if barrierDirectory != "" { observe(observation{}, true) }
		for { time.Sleep(time.Second) }
	case "rate_limit_review":
		fmt.Fprintln(os.Stderr, "rate_limit")
		os.Exit(1)
	case "login_review":
		fmt.Fprintln(os.Stderr, "zcode login required")
		os.Exit(1)
	case "fail_review":
		fmt.Fprintln(os.Stderr, "provider execution failed")
		os.Exit(1)
	}
	return false
}

func observe(value observation, barrier bool) {
	wire, err := json.Marshal(map[string]any{
		"observation":value, "barrier":barrier, "pid":os.Getpid(),
	})
	must(err)
	fmt.Println("MULGAE_FIXTURE_OBSERVE " + string(wire))
	reply, err := bufio.NewReader(os.Stdin).ReadString('\n')
	must(err)
	if strings.TrimSpace(reply) != "acknowledged" { panic("fixture observation failed") }
}

func observeHost(purpose, namespace string) {
	if !journal { return }
	connection, err := net.DialTimeout("unix", observerSocket, time.Second)
	must(err)
	defer connection.Close()
	must(connection.SetDeadline(time.Now().Add(2*time.Second)))
	must(json.NewEncoder(connection).Encode(map[string]observation{
		"observation": {Purpose:purpose, Namespace:namespace},
	}))
	var acknowledged bool
	must(json.NewDecoder(connection).Decode(&acknowledged))
	if !acknowledged { panic("fixture host observation refused") }
}
func waitForPeer() {
	if barrierDirectory != "" { observe(observation{}, true) }
}

// report returns the complete assistant message for the requested role.
func report(prompt string) string {
	role := roleGuide.FindStringSubmatch(prompt)
	if len(role) != 2 {
		panic("ZCode review prompt omits the role guide")
	}
	if "__FAKE_ZCODE_MODE__" == "resume-partial-repair" && role[1] == "TESTING" {
		if strings.Contains(prompt, "Mulgae ROOT REVIEW REPAIR PLAN/1") {
			return "{\"schema_version\":\"mulgae-provider-review-output.v1\",\"summary\":\"Testing report.\",\"completeness\":\"complete\",\"limitations\":[],\"findings\":[]}"
		}
		fence := strings.Repeat(string(rune(96)), 3)
		return fence + "json\n{\"findings\":\n" + fence
	}
	if "__FAKE_ZCODE_MODE__" == "fail_security_review" && role[1] == "SECURITY" {
		deadline := time.Now().Add(30*time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(barrierDirectory+"/fail-security"); err == nil {
				fmt.Fprintln(os.Stderr, "provider execution failed")
				os.Exit(1)
			}
			time.Sleep(10*time.Millisecond)
		}
		panic("controlled security failure was not released")
	}
	return strings.ReplaceAll(__FAKE_ZCODE_REPORT_BODY__, "__ROLE__", strings.ToLower(role[1]))
}


`
	program = strings.ReplaceAll(program, "__FAKE_ZCODE_BUNDLE__", strconv.Quote(bundle))
	program = strings.ReplaceAll(program, "__FAKE_ZCODE_BARRIER__", strconv.Quote(barrier))
	program = strings.ReplaceAll(program, "__FAKE_ZCODE_REPORT_BODY__", strconv.Quote(reportBody))
	program = strings.ReplaceAll(program, "__FAKE_ZCODE_LOG__", logPath)
	program = strings.ReplaceAll(program, "__FAKE_ZCODE_MODE__", mode)
	program = strings.ReplaceAll(program, "__FAKE_ZCODE_JOURNAL__", strconv.FormatBool(journal))
	program = strings.ReplaceAll(program, "__FAKE_ZCODE_OBSERVER_SOCKET__", strconv.Quote(fakeZCodeObserverSocket(logPath)))
	mustWriteTestFile(t, source, []byte(program))
	build := exec.Command("go", "build", "-o", binary, source)
	build.Dir = root
	build.Env = goBuildEnv(os.Environ())
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fake ZCode: %v\n%s", err, output)
	}
	resolved, err := herdr.ResolveZCodePackage(herdr.ResolveOptions{OverridePath: binary, HasOverride: true})
	if err != nil {
		t.Fatalf("fixture companion verification: %v", err)
	}
	if err := herdr.VerifyZCodeAppBundle(bundle); err != nil {
		t.Fatalf("verify fixture bundle: %v", err)
	}
	if _, err := herdr.ObserveZCodeCompanion(t.Context(), resolved, bundle); err != nil {
		t.Fatalf("fixture companion diagnostics: %v", err)
	}

}

func buildFakeHerdrCore(t *testing.T, root, path, socket, paneObservation string) {
	t.Helper()
	linkerFlags := "-X main.observerSocket=" + socket
	if paneObservation != "" {
		linkerFlags += " -X main.observePaneLifecycle=" + paneObservation
	}
	build := exec.Command("go", "build", "-ldflags", linkerFlags, "-o", path, "./test/e2e/testdata/herdr")
	build.Dir, build.Env = root, goBuildEnv(os.Environ())
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fake herdr-core: %v\n%s", err, output)
	}
}

func readFakeZCodeObservations(t *testing.T, path string) []fakeZCodeObservation {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fake ZCode observations: %v", err)
	}
	var observations []fakeZCodeObservation
	if len(data) == 0 {
		return observations
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var observation fakeZCodeObservation
		if err := json.Unmarshal([]byte(line), &observation); err != nil {
			t.Fatalf("decode fake ZCode observation %q: %v", line, err)
		}
		observations = append(observations, observation)
	}
	return observations
}

// fakeZCodeReviewObservations returns only the review launches of the fake
// ZCode: capability probes carry no staged destination and are excluded.
func fakeZCodeReviewObservations(t *testing.T, path string) []fakeZCodeObservation {
	t.Helper()
	reviews := make([]fakeZCodeObservation, 0, 2)
	for _, observation := range readFakeZCodeObservations(t, path) {
		if len(observation.Argv) == 2 && observation.Argv[1] == "--version" {
			continue
		}
		if strings.Contains(observation.Prompt, "Prove readiness by returning exactly one JSON object and nothing else.") {
			continue
		}
		reviews = append(reviews, observation)
	}
	return reviews
}

func mustWriteTestFile(t *testing.T, path string, contents []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatalf("create test file directory %q: %v", path, err)
	}
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatalf("write test file %q: %v", path, err)
	}
}

func runTestCommand(t *testing.T, directory, name string, arguments ...string) {
	t.Helper()
	command := exec.Command(name, arguments...)
	command.Dir = directory
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("run %s %q: %v\n%s", name, arguments, err, output)
	}
}

func assertNullResultFields(t *testing.T, result map[string]json.RawMessage, fields []string) {
	t.Helper()
	for _, field := range fields {
		if got, present := result[field]; !present || !bytes.Equal(got, []byte("null")) {
			t.Fatalf("result.%s = %s, want exact null", field, got)
		}
	}
}

var (
	fallbackGoCacheOnce sync.Once
	fallbackGoCacheDir  string
)

func sharedFallbackGoCache() string {
	fallbackGoCacheOnce.Do(func() {
		dir, err := os.MkdirTemp("", "mulgae-e2e-gocache-*")
		if err == nil {
			if resolved, evalErr := filepath.EvalSymlinks(dir); evalErr == nil {
				dir = resolved
			}
			fallbackGoCacheDir = filepath.Clean(dir)
		}
	})
	return fallbackGoCacheDir
}

// goBuildEnv and buildMulgaeBinary share compilation artifacts in GOCACHE
// across test builds while keeping output binaries, per-fixture .native-home
// linker overrides (buildNativeHomeOverride), repositories, and provider state
// isolated per test. Offline module settings (GOPROXY=off, GOSUMDB=off) and
// caller-confined GOCACHE settings (docs/gating-rules.md) are preserved; test
// cleanup removes only owned temporary directories and never deletes a shared
// GOCACHE. Passing -race to go test does not automatically instrument a child
// binary built without -race.
func goBuildEnv(base []string) []string {
	env := make([]string, 0, len(base)+3)
	var goCache string
	hasGoCache := false
	hasHome := false
	for _, entry := range base {
		if value, ok := strings.CutPrefix(entry, "GOCACHE="); ok {
			hasGoCache = true
			goCache = strings.TrimSpace(value)
			continue
		}
		if value, ok := strings.CutPrefix(entry, "HOME="); ok && strings.TrimSpace(value) != "" {
			hasHome = true
		}
		if strings.HasPrefix(entry, "GOPROXY=") || strings.HasPrefix(entry, "GOSUMDB=") {
			continue
		}
		env = append(env, entry)
	}
	if hasGoCache && goCache != "" && goCache != "off" {
		env = append(env, "GOCACHE="+goCache)
	} else if hasGoCache || !hasHome {
		if fallback := sharedFallbackGoCache(); fallback != "" {
			env = append(env, "GOCACHE="+fallback)
		}
	}
	return append(env, "GOPROXY=off", "GOSUMDB=off")
}

func buildMulgaeBinary(t *testing.T, root string) string {
	t.Helper()
	if binary := os.Getenv("MULGAE_E2E_BINARY"); binary != "" {
		if info, err := os.Stat(binary); err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			t.Fatalf("MULGAE_E2E_BINARY is not an executable file: %q: %v", binary, err)
		}
		return binary
	}
	buildDirectory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(buildDirectory, "mulgae")
	nativeHome := binary + ".native-home"
	if err := os.Mkdir(nativeHome, 0700); err != nil {
		t.Fatal(err)
	}
	ldflags := "-X main.buildVersion=v1.4.2 -X main.buildRevision=0123456789abcdef0123456789abcdef01234567 -X github.com/irootkernel/mulgae/internal/adapters/environment.buildNativeHomeOverride=" + nativeHome
	build := exec.Command("go", "build", "-ldflags", ldflags, "-o", binary, ".")
	build.Dir = root
	build.Env = goBuildEnv(os.Environ())
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build Mulgae binary: %v\n%s", err, output)
	}
	return binary
}

func TestBuildHelpersReuseCompilerCacheAndIsolateMutableOutputs(t *testing.T) {
	confinedCache := canonicalTestTempDir(t)
	envFirst := goBuildEnv([]string{
		"HOME=/tmp/home",
		"GOCACHE=" + confinedCache,
		"GOPROXY=https://proxy.golang.org",
		"GOSUMDB=sum.golang.org",
	})
	envSecond := goBuildEnv([]string{
		"HOME=/tmp/home",
		"GOCACHE=" + confinedCache,
	})
	if got := environmentValue(t, envFirst, "GOCACHE"); got != confinedCache {
		t.Fatalf("goBuildEnv confined GOCACHE = %q, want %q", got, confinedCache)
	}
	if got := environmentValue(t, envSecond, "GOCACHE"); got != confinedCache {
		t.Fatalf("goBuildEnv repeated GOCACHE = %q, want %q", got, confinedCache)
	}
	if got := environmentValue(t, envFirst, "GOPROXY"); got != "off" {
		t.Fatalf("goBuildEnv GOPROXY = %q, want off", got)
	}
	if got := environmentValue(t, envFirst, "GOSUMDB"); got != "off" {
		t.Fatalf("goBuildEnv GOSUMDB = %q, want off", got)
	}
	fallbackOff := environmentValue(t, goBuildEnv([]string{"HOME=/tmp/home", "GOCACHE=off"}), "GOCACHE")
	fallbackEmpty := environmentValue(t, goBuildEnv([]string{"HOME=/tmp/home", "GOCACHE="}), "GOCACHE")
	if fallbackOff == "" || fallbackOff == "off" || fallbackOff != fallbackEmpty {
		t.Fatalf("goBuildEnv fallback GOCACHE = %q / %q, want one shared directory", fallbackOff, fallbackEmpty)
	}

	root := repositoryRoot(t)
	cacheDir := canonicalTestTempDir(t)
	t.Setenv("GOCACHE", cacheDir)
	t.Setenv("MULGAE_E2E_BINARY", "")

	if initial := snapshotTestTreeMaterial(t, cacheDir); len(initial) != 0 {
		t.Fatalf("controlled GOCACHE before first build = %d entries, want 0", len(initial))
	}

	var (
		binaryA, nativeHomeA, zcodeA string
		binaryB, nativeHomeB, zcodeB string
		cacheAfterFirst              map[string]string
		cacheAfterSecond             map[string]string
	)
	t.Run("independent fixture builds share cache and isolate outputs", func(t *testing.T) {
		binaryA = buildMulgaeBinary(t, root)
		nativeHomeA = integrationNativeHome(t, binaryA)
		_, zcodeA, launcherA := fakeZCodeAppPaths(canonicalTestTempDir(t))
		buildFakeZCode(t, root, zcodeA, launcherA, filepath.Join(canonicalTestTempDir(t), "zcode-a.jsonl"), "success")

		cacheAfterFirst = snapshotTestTreeMaterial(t, cacheDir)
		if len(cacheAfterFirst) == 0 {
			t.Fatal("first fixture build did not populate controlled GOCACHE")
		}

		binaryB = buildMulgaeBinary(t, root)
		nativeHomeB = integrationNativeHome(t, binaryB)
		_, zcodeB, launcherB := fakeZCodeAppPaths(canonicalTestTempDir(t))
		buildFakeZCode(t, root, zcodeB, launcherB, filepath.Join(canonicalTestTempDir(t), "zcode-b.jsonl"), "success")

		cacheAfterSecond = snapshotTestTreeMaterial(t, cacheDir)
		for path, digest := range cacheAfterFirst {
			if got, ok := cacheAfterSecond[path]; !ok || got != digest {
				t.Fatalf("second build did not preserve cached artifact %q: got=%q ok=%t want=%q", path, got, ok, digest)
			}
		}
		addedBySecond := len(cacheAfterSecond) - len(cacheAfterFirst)
		t.Logf("controlled GOCACHE entries: after_first=%d after_second=%d added_by_second=%d", len(cacheAfterFirst), len(cacheAfterSecond), addedBySecond)
		if addedBySecond >= len(cacheAfterFirst) {
			t.Fatalf("second build added %d cache entries vs %d initial entries; expected dependency cache reuse", addedBySecond, len(cacheAfterFirst))
		}

		if binaryA == binaryB || zcodeA == zcodeB || nativeHomeA == nativeHomeB {
			t.Fatalf("fixtures shared mutable output paths: binary=%q/%q zcode=%q/%q nativeHome=%q/%q", binaryA, binaryB, zcodeA, zcodeB, nativeHomeA, nativeHomeB)
		}

		credentialsBPath := filepath.Join(nativeHomeB, ".zcode", "v2", "credentials.json")
		beforeCredentialsB, err := os.ReadFile(credentialsBPath)
		if err != nil {
			t.Fatal(err)
		}
		mustWriteTestFile(t, filepath.Join(nativeHomeA, "mutable-sentinel.txt"), []byte("mutated-a"))
		mustWriteTestFile(t, filepath.Join(nativeHomeA, ".zcode", "v2", "credentials.json"), []byte(`{"mutated":true}`))

		if _, err := os.Stat(filepath.Join(nativeHomeB, "mutable-sentinel.txt")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("nativeHomeA mutation leaked into nativeHomeB: %v", err)
		}
		afterCredentialsB, err := os.ReadFile(credentialsBPath)
		if err != nil || !bytes.Equal(afterCredentialsB, beforeCredentialsB) {
			t.Fatalf("nativeHomeB credentials changed after mutating nativeHomeA: err=%v got=%q", err, afterCredentialsB)
		}
	})

	for _, ownedPath := range []string{binaryA, nativeHomeA, zcodeA, binaryB, nativeHomeB, zcodeB} {
		if _, err := os.Stat(ownedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("subtest cleanup left owned fixture path %q: %v", ownedPath, err)
		}
	}
	if afterSubtestCleanup := snapshotTestTreeMaterial(t, cacheDir); !reflect.DeepEqual(afterSubtestCleanup, cacheAfterSecond) {
		t.Fatalf("subtest cleanup modified shared GOCACHE: got %d entries, want %d", len(afterSubtestCleanup), len(cacheAfterSecond))
	}

	var failedOutput, failedNativeHome string
	t.Run("failed build removes owned temp dir and preserves shared cache", func(t *testing.T) {
		buildDir := canonicalTestTempDir(t)
		failedOutput = filepath.Join(buildDir, "broken-mulgae")
		failedNativeHome = failedOutput + ".native-home"
		if err := os.Mkdir(failedNativeHome, 0o700); err != nil {
			t.Fatal(err)
		}
		brokenSource := filepath.Join(canonicalTestTempDir(t), "broken.go")
		mustWriteTestFile(t, brokenSource, []byte("package main\nfunc main() { undefinedSymbol() }\n"))

		build := exec.Command("go", "build", "-o", failedOutput, brokenSource)
		build.Dir = root
		build.Env = goBuildEnv(os.Environ())
		if output, err := build.CombinedOutput(); err == nil {
			t.Fatalf("broken build unexpectedly succeeded:\n%s", output)
		}
		if _, err := os.Stat(failedOutput); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed build produced output binary %q: %v", failedOutput, err)
		}
	})

	for _, ownedPath := range []string{failedOutput, failedNativeHome} {
		if _, err := os.Stat(ownedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed-build subtest cleanup left owned path %q: %v", ownedPath, err)
		}
	}
	afterFailure := snapshotTestTreeMaterial(t, cacheDir)
	for path, digest := range cacheAfterSecond {
		if got, ok := afterFailure[path]; !ok || got != digest {
			t.Fatalf("failed build or cleanup corrupted cached artifact %q: got=%q ok=%t want=%q", path, got, ok, digest)
		}
	}
}

func integrationNativeHome(t *testing.T, binary string) string {
	t.Helper()
	isolated := binary + ".native-home"
	if info, err := os.Stat(isolated); err == nil && info.IsDir() {
		writeFakeZCodeAccountState(t, isolated)
		return isolated
	}
	t.Fatalf("isolated native home unavailable beside E2E binary: %q", isolated)
	return ""
}

func writeFakeZCodeAccountState(t *testing.T, home string) {
	t.Helper()
	v2 := filepath.Join(home, ".zcode", "v2")
	if err := os.MkdirAll(v2, 0700); err != nil {
		t.Fatalf("create fake ZCode account state: %v", err)
	}
	mustWriteTestFile(t, filepath.Join(v2, "setting.json"), []byte(`{"providerFamilyDomain":"zai","providerFamilyConnectionSelections":{"zai":{"kind":"individual-coding-plan"}}}
`))
	credentials := map[string]string{
		"oauth:zai:user_info": `{"user_id":"fake-account"}`,
		"account-provider:coding-plan:account:zai-individual-coding-plan:account:fake-account:api-key": "fake-zcode-api-key",
	}
	encoded, err := json.Marshal(credentials)
	if err != nil {
		t.Fatal(err)
	}
	mustWriteTestFile(t, filepath.Join(v2, "credentials.json"), encoded)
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
	projectData, err := os.ReadFile(filepath.Join(project, ".mulgae", "config.yaml"))
	if err != nil {
		t.Fatalf("read project config: %v", err)
	}
	localData, err := os.ReadFile(filepath.Join(project, ".mulgae", "local.yaml"))
	if err != nil {
		t.Fatalf("read local config: %v", err)
	}
	config, err := adapterconfig.DecodeSplit(projectData, localData)
	if err != nil {
		t.Fatalf("decode Config v2 pair: %v", err)
	}
	return config
}

type binaryResult struct {
	stdout   []byte
	stderr   []byte
	exitCode int
}

type runningBinary struct {
	command *exec.Cmd
	stdout  bytes.Buffer
	stderr  bytes.Buffer
}

func runMulgaeBinary(t *testing.T, binary, workingDirectory string, arguments ...string) binaryResult {
	t.Helper()
	return runMulgaeBinaryWithEnv(t, binary, workingDirectory, isolatedMulgaeEnv(t), arguments...)
}

func runMulgaeBinaryWithEnv(t *testing.T, binary, workingDirectory string, environment []string, arguments ...string) binaryResult {
	t.Helper()
	command := exec.Command(binary, arguments...)
	command.Dir = workingDirectory
	command.Env = environment
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	result := binaryResult{stdout: stdout.Bytes(), stderr: stderr.Bytes()}
	if err == nil {
		return result
	}
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) {
		t.Fatalf("run Mulgae %q: %v", arguments, err)
	}
	result.exitCode = exitError.ExitCode()
	return result
}

func startMulgaeBinaryWithEnv(t *testing.T, ctx context.Context, binary, workingDirectory string, environment []string, arguments ...string) *runningBinary {
	t.Helper()
	running := &runningBinary{command: exec.CommandContext(ctx, binary, arguments...)}
	running.command.Dir = workingDirectory
	running.command.Env = environment
	running.command.Stdout = &running.stdout
	running.command.Stderr = &running.stderr
	if err := running.command.Start(); err != nil {
		t.Fatalf("start Mulgae %q: %v", arguments, err)
	}
	return running
}

func waitMulgaeBinary(t *testing.T, running *runningBinary) binaryResult {
	t.Helper()
	if running == nil || running.command == nil {
		t.Fatal("wait for nil Mulgae process")
	}
	err := running.command.Wait()
	result := binaryResult{stdout: running.stdout.Bytes(), stderr: running.stderr.Bytes()}
	if err == nil {
		return result
	}
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) {
		t.Fatalf("wait for Mulgae: %v", err)
	}
	result.exitCode = exitError.ExitCode()
	return result
}

func assertSuccessfulConcurrentReview(t *testing.T, project string, result binaryResult) commandEnvelope {
	t.Helper()
	if result.exitCode != 0 || len(result.stderr) != 0 {
		t.Fatalf("concurrent review = exit %d stdout %q stderr %q", result.exitCode, result.stdout, result.stderr)
	}
	var envelope commandEnvelope
	if err := json.Unmarshal(result.stdout, &envelope); err != nil {
		t.Fatalf("decode concurrent review: %v: %q", err, result.stdout)
	}
	if envelope.Exit.Code != 0 || envelope.Exit.Kind != "success" ||
		envelope.Result.SessionID == nil || envelope.Result.RunID == nil ||
		envelope.Result.RunManifestURI == nil || envelope.Result.ReviewArtifactURI == nil {
		t.Fatalf("concurrent review did not publish a successful result: %#v", envelope)
	}
	assertCommandRoleReportInventory(t, project, envelope)
	return envelope
}

func isolatedMulgaeEnv(t *testing.T) []string {
	t.Helper()
	root := t.TempDir()
	return []string{
		"HOME=" + root,
		"HAEPARI_HOME=" + haeparifixture.New(t).Home,
		"TMPDIR=" + root,
		"XDG_CACHE_HOME=" + root,
		"XDG_CONFIG_HOME=" + root,
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
		"NO_PROXY=*",
		"GOPROXY=off",
		"GOSUMDB=off",
	}
}
func isolatedMulgaeEnvWith(t *testing.T, home, providerDirectory string) []string {
	t.Helper()
	return isolatedMulgaeEnvWithController(t, home, providerDirectory, haeparifixture.New(t).Home)
}

func isolatedMulgaeEnvWithController(t *testing.T, home, providerDirectory, controllerHome string) []string {
	t.Helper()
	return []string{
		"HAEPARI_HOME=" + controllerHome,
		"HOME=" + home,
		"TMPDIR=" + canonicalTestTempDir(t),
		"XDG_CACHE_HOME=" + canonicalTestTempDir(t),
		"XDG_CONFIG_HOME=" + canonicalTestTempDir(t),
		"PATH=" + filepath.Join(providerDirectory, "bin") + ":" + providerDirectory + ":/usr/bin",
		"NO_PROXY=*",
		"GOPROXY=off",
		"GOSUMDB=off",
	}
}

func sharedMulgaeProcessEnv(t *testing.T, home, providerDirectory, runtimeRoot string, useXDG bool) []string {
	t.Helper()
	environment := []string{
		"HAEPARI_HOME=" + haeparifixture.New(t).Home,
		"HOME=" + home,
		"TMPDIR=" + runtimeRoot,
		"XDG_CACHE_HOME=" + canonicalTestTempDir(t),
		"XDG_CONFIG_HOME=" + canonicalTestTempDir(t),
		"PATH=" + filepath.Join(providerDirectory, "bin") + ":" + providerDirectory + ":/usr/bin",
		"NO_PROXY=*",
		"GOPROXY=off",
		"GOSUMDB=off",
	}
	if useXDG {
		return append(environment, "XDG_RUNTIME_DIR="+runtimeRoot)
	}
	return append(environment, "XDG_RUNTIME_DIR=")
}

func withHaepariHome(environment []string, home string) []string {
	result := make([]string, 0, len(environment)+1)
	for _, value := range environment {
		if !strings.HasPrefix(value, "HAEPARI_HOME=") {
			result = append(result, value)
		}
	}
	return append(result, "HAEPARI_HOME="+home)
}

func uniqueStrings(values ...string) []string {
	seen := make(map[string]bool, len(values))
	unique := make([]string, 0, len(values))
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			unique = append(unique, value)
		}
	}
	return unique
}

func clearProviderBarrier(t *testing.T, barrier string) {
	t.Helper()
	entries, err := os.ReadDir(barrier)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".ready") {
			t.Fatalf("unexpected provider barrier entry %q", entry.Name())
		}
		if err := os.Remove(filepath.Join(barrier, entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
}

func canonicalTestTempDir(t *testing.T) string {
	t.Helper()
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(path)
}

func assertNoProjectProviderLocks(t *testing.T, project string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(project, "locks")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Mulgae created a provider-lock namespace in the review target: %v", err)
	}
}

func assertNoGlobalProviderLockNamespace(t *testing.T, runtimeRoot string, useXDG bool) {
	t.Helper()
	for _, path := range []string{
		filepath.Join(runtimeRoot, "mulgae"),
		filepath.Join(runtimeRoot, "mulgae-"+strconv.Itoa(os.Geteuid())),
	} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Mulgae created global provider lock namespace %q (XDG=%t): %v", path, useXDG, err)
		}
	}
	entries, err := os.ReadDir(runtimeRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".mulgae-lane-") && strings.HasSuffix(entry.Name(), ".guard") {
			t.Fatalf("Mulgae created global provider lock guard %q (XDG=%t)", entry.Name(), useXDG)
		}
	}
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs(filepath.Join(workingDirectory, "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repository root %q: %v", root, err)
	}
	return root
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
	sum := sha256.Sum256([]byte(log))
	return filepath.Join(os.TempDir(), "zcode-observer-"+hex.EncodeToString(sum[:8])+".sock")
}

func startFakeZCodeObserver(t *testing.T, logPath, barrierPath string) {
	t.Helper()
	listener, err := net.Listen("unix", fakeZCodeObserverSocket(logPath))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	done := make(chan struct{})
	t.Cleanup(func() { _ = listener.Close(); <-done })
	go func() {
		defer close(done)
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				var err error
				var request struct {
					Observation fakeZCodeObservation
					Barrier     bool
					PID         int
					PaneEvent   string                     `json:"pane_event"`
					Namespace   string                     `json:"namespace"`
					Drain       *fixtureQualificationDrain `json:"drain"`
				}
				if json.NewDecoder(connection).Decode(&request) != nil {
					return
				}
				mu.Lock()
				if request.PaneEvent != "" {
					var file *os.File
					file, err = os.OpenFile(logPath+".panes", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
					if err == nil {
						err = errors.Join(json.NewEncoder(file).Encode(fixturePaneEvent{Event: request.PaneEvent, Namespace: request.Namespace, Drain: request.Drain}), file.Close())
					}
				} else if request.Barrier {
					err = os.WriteFile(filepath.Join(barrierPath, strconv.Itoa(request.PID)+".ready"), []byte("ready"), 0600)
				} else {
					var file *os.File
					file, err = os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
					if err == nil {
						err = errors.Join(json.NewEncoder(file).Encode(request.Observation), file.Close())
					}
				}
				mu.Unlock()
				if err != nil {
					return
				}
				if request.Barrier {
					deadline := time.Now().Add(15 * time.Second)
					for time.Now().Before(deadline) {
						markers, readErr := filepath.Glob(filepath.Join(barrierPath, "*.ready"))
						if readErr == nil && len(markers) >= 2 {
							break
						}
						time.Sleep(10 * time.Millisecond)
					}
				}
				_ = json.NewEncoder(connection).Encode(true)
			}()
		}
	}()
}

func logFakeProviderPanic(t *testing.T, project string) {
	t.Helper()
	_ = filepath.WalkDir(filepath.Join(project, ".mulgae", "diagnostics"), func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.Contains(entry.Name(), "stderr") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err == nil {
			for _, line := range bytes.Split(data, []byte{'\n'}) {
				if bytes.HasPrefix(line, []byte("panic:")) {
					t.Logf("fake provider panic: %s", line)
				}
			}
		}
		return nil
	})
}
