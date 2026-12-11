//go:build darwin && arm64

package e2e

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
)

func newQualificationIsolationFixture(t *testing.T, source, binary, zcode, grokProbe, grokReview, grokRole string) (string, []string, string) {
	t.Helper()
	project, providers := canonicalTestTempDir(t), canonicalTestTempDir(t)
	initializeReviewGitRepository(t, project)
	bundle, companion, core := fakeZCodeAppPaths(providers)
	log := filepath.Join(canonicalTestTempDir(t), "provider.jsonl")
	installMode := zcode
	if zcode == "app-version" {
		installMode = "success"
	}
	buildFakeZCodeWithReport(t, source, companion, core, log, installMode, "", fakeZCodeReportTemplate)
	grok := filepath.Join(providers, "bin", "grok")
	build := exec.Command("go", "build", "-ldflags", "-X main.qualificationMode="+grokProbe+" -X main.reviewMode="+grokReview, "-o", grok, "./test/e2e/testdata/grok")
	build.Dir, build.Env = source, goBuildEnv(os.Environ())
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fake Grok: %v\n%s", err, output)
	}
	home := integrationNativeHome(t, binary)
	if err := os.MkdirAll(filepath.Join(home, ".grok"), 0700); err != nil {
		t.Fatal(err)
	}
	mustWriteTestFile(t, filepath.Join(home, ".grok", "auth.json"), []byte(`{"api_key":"fixture-credential"}`))
	environment := append(withHaepariHome(isolatedMulgaeEnvWith(t, home, providers), haeparifixture.New(t).Home), "MULGAE_HERDR_CORE_BIN="+core)
	initializeOfflineProvidersForRoles(t, binary, project, environment, "zcode,grok", "logic,security", bundle)
	if installMode != zcode {
		// This fixture models a compatible installation replaced by an
		// independently observed older application version after init.
		log = filepath.Join(canonicalTestTempDir(t), "provider.jsonl")
		buildFakeZCodeWithReport(t, source, companion, core, log, zcode, "", fakeZCodeReportTemplate)
	}
	configPath := filepath.Join(project, ".mulgae", "config.yaml")
	localPath := filepath.Join(project, ".mulgae", "local.yaml")
	shared, err := os.ReadFile(configPath)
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
	config.Roles.Logic.PrimaryProvider, config.Roles.Security.PrimaryProvider = "zcode", "zcode"
	if grokRole == "logic" {
		config.Roles.Logic.PrimaryProvider = "grok"
	} else {
		config.Roles.Security.PrimaryProvider = "grok"
	}
	config.Providers.Grok.Timeout, config.Providers.ZCode.Timeout = "1m", "1m"
	shared, local, err = adapterconfig.EncodeSplit(config)
	if err != nil {
		t.Fatal(err)
	}
	mustWriteTestFile(t, configPath, shared)
	mustWriteTestFile(t, localPath, local)
	return project, environment, log
}

func TestIntegrationQualificationIsolationCLIAndMCP(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	type fixtureCase struct {
		name, zcodeMode, grokProbe, grokReview, grokRole string
		partial, stopsBeforeDispatch, hasNoRoleFacts     bool
		loginList, mcpCode, cliCode, attributedProvider  string
		exit                                             int
	}
	cases := []fixtureCase{
		{name: "partial-blocked", zcodeMode: "probe-login-blocked-drain", grokRole: "logic", partial: true},
		{name: "partial-desktop", zcodeMode: "probe-login-account", grokRole: "security", partial: true},
		{name: "partial-keychain", zcodeMode: "probe-login-keychain", grokRole: "security", partial: true},
		{name: "all-login", zcodeMode: "probe-login-blocked", grokProbe: "login", grokRole: "logic", loginList: "grok-logic, zcode-security"},
		{name: "all-unavailable", zcodeMode: "probe-unavailable", grokProbe: "unavailable", grokRole: "logic", mcpCode: "review_unavailable"},
		{name: "all-rate-limit", zcodeMode: "probe-rate_limit", grokProbe: "rate_limit", grokRole: "logic", mcpCode: "provider_rate_limited"},
		{name: "mixed-permission-and-version", zcodeMode: "probe-permission", grokProbe: "version", grokRole: "logic", mcpCode: "configuration_rejected", cliCode: "provider_permission_denied"},
		{name: "protected-staging-cleanup", zcodeMode: "success", grokProbe: "quota-cleanup", grokRole: "logic", stopsBeforeDispatch: true, hasNoRoleFacts: true, exit: 8, mcpCode: "security_rejected"},
		{name: "protected-refusal-staged-object", zcodeMode: "success", grokProbe: "quota-unsafe-mode", grokRole: "logic", stopsBeforeDispatch: true, hasNoRoleFacts: true, exit: 8, mcpCode: "security_rejected"},
		{name: "protected-refusal-wrong-nonce", zcodeMode: "probe-refusal-wrong-nonce", grokRole: "logic", stopsBeforeDispatch: true, hasNoRoleFacts: true, exit: 8, mcpCode: "security_rejected"},
		{name: "protected-unbound-staged-output", zcodeMode: "probe-wrong-nonce", grokRole: "logic", stopsBeforeDispatch: true, hasNoRoleFacts: true, exit: 8, mcpCode: "security_rejected"},
		{name: "provider-timeout-prose", zcodeMode: "success", grokProbe: "timeout", grokRole: "logic", stopsBeforeDispatch: true, hasNoRoleFacts: true, mcpCode: "review_unavailable"},
	}
	for _, grokRole := range []string{"logic", "security"} {
		zcodeRole := "logic"
		if grokRole == "logic" {
			zcodeRole = "security"
		}
		for _, failure := range []string{"unavailable", "quota", "rate_limit", "timeout"} {
			qualificationCase := "qualification-both-" + failure
			if failure == "timeout" {
				qualificationCase = "qualification-login-with-legacy-timeout-prose"
			}
			cases = append(cases,
				fixtureCase{name: qualificationCase + "-" + grokRole, zcodeMode: "probe-login-account", grokProbe: failure, grokRole: grokRole, loginList: "zcode-" + zcodeRole},
				fixtureCase{name: "qualification-login-execution-peer-" + failure + "-" + grokRole, zcodeMode: "probe-login-blocked", grokReview: failure, grokRole: grokRole, loginList: "zcode-" + zcodeRole},
				fixtureCase{name: "execution-both-" + failure + "-" + grokRole, zcodeMode: "exec-login-all", grokReview: failure, grokRole: grokRole, loginList: "zcode-" + zcodeRole},
			)
			if failure != "timeout" {
				cases = append(cases, fixtureCase{name: "qualification-peer-execution-login-" + failure + "-" + grokRole, zcodeMode: "probe-" + failure, grokReview: "login", grokRole: grokRole, loginList: "grok-" + grokRole})
			}
		}
		cases = append(cases,
			fixtureCase{name: "equal-rate-limit-" + grokRole, zcodeMode: "probe-rate_limit", grokReview: "rate_limit", grokRole: grokRole, mcpCode: "review_unavailable", cliCode: "provider_rate_limited", attributedProvider: "grok-" + grokRole},
			fixtureCase{name: "provider-version-execution-login-" + grokRole, zcodeMode: "exec-login-all", grokProbe: "version", grokRole: grokRole, loginList: "zcode-" + zcodeRole},
			fixtureCase{name: "application-version-execution-login-" + grokRole, zcodeMode: "app-version", grokReview: "login", grokRole: grokRole, loginList: "grok-" + grokRole},
			fixtureCase{name: "mixed-stage-login-" + grokRole, zcodeMode: "probe-login-blocked", grokReview: "login", grokRole: grokRole, loginList: "grok-" + grokRole + ", zcode-" + zcodeRole},
		)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			project, env, log := newQualificationIsolationFixture(t, source, binary, tc.zcodeMode, tc.grokProbe, tc.grokReview, tc.grokRole)
			exit := tc.exit
			if exit == 0 {
				exit = 4
			}
			envelope := loginFixtureCLI(t, binary, project, env, exit, "review", "--workspace", "--roles", "logic,security")
			if !tc.partial && tc.loginList != "" && !strings.Contains(readReasonMessages(envelope), tc.loginList) {
				t.Fatalf("CLI login projection: %#v", envelope)
			}
			if tc.cliCode != "" && !hasFixtureReason(envelope, tc.cliCode) {
				t.Fatalf("CLI legacy projection: %#v", envelope)
			}
			if tc.attributedProvider != "" {
				want := "Provider execution failed at stage provider.execute: role=" + tc.grokRole +
					" provider=" + tc.attributedProvider + " reason=rate_limit"
				if !strings.HasPrefix(readReasonMessages(envelope), want) {
					t.Fatalf("CLI equal-class attribution did not select the reached provider: %#v", envelope)
				}
			}
			result := envelope["result"].(map[string]any)
			session, run := result["session_id"].(string), result["run_id"].(string)
			if tc.zcodeMode == "probe-login-blocked-drain" && result["run_manifest_uri"] == nil {
				journal, err := os.ReadFile(log + ".panes")
				t.Fatalf("peer did not publish: %v; pane journal: %s (%v)", envelope["reasons"], journal, err)
			}
			checkQualificationIsolationReadback(t, project, session, run, tc.partial)
			status := loginFixtureCLI(t, binary, project, env, 0, "status", "--run", run)
			if tc.stopsBeforeDispatch {
				requireNoReviewDispatch(t, project, session, run)
			}
			if tc.name == "provider-timeout-prose" && strings.Contains(readReasonMessages(status), "Review attempts 0") {
				t.Fatalf("provider prose authorized a qualification block: %#v", status)
			}
			if !tc.hasNoRoleFacts && (tc.zcodeMode != "exec-login-all" || tc.grokProbe != "") {
				if !strings.Contains(readReasonMessages(status), "Review attempts 0") {
					t.Fatalf("CLI status omitted qualification reason: %#v", status)
				}
			}
			if tc.partial {
				checkQualificationCLIReadSurfaces(t, binary, project, env, run, tc.grokRole)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			t.Cleanup(cancel)
			client := startCoordinationMCP(t, ctx, binary, project, env)
			args := map[string]any{"target": map[string]any{"kind": "workspace"}, "roles": []string{"security", "logic"}}
			checkTerminal := func(terminal map[string]any) {
				t.Helper()
				var session, run string
				if tc.partial {
					if terminal["outcome"] != "success" {
						t.Fatalf("MCP partial: %#v", terminal)
					}
					view := terminal["data"].(map[string]any)
					if view["coverage_status"] != "incomplete" || view["terminal_exit_code"] != float64(4) {
						t.Fatalf("MCP partial axes: %#v", view)
					}
					session, run = view["session_id"].(string), view["run_id"].(string)
				} else {
					if terminal["outcome"] != "error" {
						t.Fatalf("MCP diagnostic: %#v", terminal)
					}
					failure := terminal["error"].(map[string]any)
					want := tc.mcpCode
					if want == "" {
						want = "provider_login_required"
					}
					if failure["code"] != want || tc.loginList != "" && (failure["stage"] != "execution" ||
						failure["retryable"] != false || !strings.HasSuffix(failure["message"].(string), tc.loginList)) {
						t.Fatalf("MCP login failure: %#v", failure)
					}
					session, run = failure["session_id"].(string), failure["run_id"].(string)
				}
				checkQualificationIsolationReadback(t, project, session, run, tc.partial)
				if tc.stopsBeforeDispatch {
					requireNoReviewDispatch(t, project, session, run)
				}
				read, err := client.tool("get_run", map[string]any{"run_id": run})
				if err != nil || read["outcome"] != "success" {
					t.Fatalf("MCP get_run: %#v %v", read, err)
				}
				view := read["data"].(map[string]any)
				rows, _ := view["role_failures"].([]any)
				if view["run_id"] != run || (len(rows) == 0) != tc.hasNoRoleFacts {
					t.Fatalf("MCP get_run facts: %#v", view)
				}
				if tc.partial {
					if len(rows) != 1 {
						t.Fatalf("expected exactly one rejected role: %#v", rows)
					}
					blocked, ok := rows[0].(map[string]any)
					want := "security"
					if tc.grokRole == "security" {
						want = "logic"
					}
					if !ok || blocked["role"] != want || blocked["provider_instance"] != "zcode-"+want ||
						blocked["stage"] != "qualification" || blocked["attempt_count"] != float64(0) {
						t.Fatalf("unexpected blocked role identity or attempt count: %#v", blocked)
					}
					inspection, err := client.tool("inspect_review", map[string]any{"run_id": run})
					if err != nil || inspection["outcome"] != "success" {
						t.Fatalf("MCP inspect_review: %#v %v", inspection, err)
					}
					if inspected := inspection["data"].(map[string]any); inspected["coverage_status"] != "incomplete" || !reflect.DeepEqual(inspected["role_failures"], rows) {
						t.Fatalf("MCP inspection lost blockers: %#v", inspected)
					}
				}
			}
			foreground, err := client.tool("run_review", args)
			if err != nil {
				t.Fatal(err)
			}
			checkTerminal(foreground)
			start, err := client.tool("start_review", args)
			if err != nil || start["outcome"] != "success" {
				t.Fatalf("MCP start: %#v %v", start, err)
			}
			id := start["data"].(map[string]any)["invocation_id"]
			terminal, err := client.tool("await_review", map[string]any{"invocation_id": id})
			if err != nil {
				t.Fatal(err)
			}
			checkTerminal(terminal)
			if tc.zcodeMode == "probe-login-blocked-drain" {
				requireQualificationDrainBeforeDispatch(t, log)
			}
			listed, err := client.tool("list_runs", map[string]any{})
			if err != nil || listed["outcome"] != "success" {
				t.Fatalf("MCP list_runs: %#v %v", listed, err)
			}
			runs := listed["data"].(map[string]any)["runs"].([]any)
			if tc.partial && len(runs) != 3 || !tc.partial && len(runs) != 0 {
				t.Fatalf("MCP listed %d runs, partial=%t", len(runs), tc.partial)
			}
			repeated, err := client.tool("await_review", map[string]any{"invocation_id": id})
			if err != nil || repeated["outcome"] != terminal["outcome"] ||
				!reflect.DeepEqual(repeated["data"], terminal["data"]) || !reflect.DeepEqual(repeated["error"], terminal["error"]) {
				t.Fatalf("terminal await changed its data or error: %#v / %#v (%v)", terminal, repeated, err)
			}
			if tc.name == "all-login" {
				checkQualificationDiagnosticStrictness(t, binary, project, env, session, run)
			}
		})
	}
}

func readReasonMessages(envelope map[string]any) string {
	var messages strings.Builder
	for _, raw := range envelope["reasons"].([]any) {
		if message, ok := raw.(map[string]any)["message"].(string); ok {
			messages.WriteString(message)
		}
	}
	return messages.String()
}

func TestIntegrationMissingConfiguredExecutablePublishesHealthyRole(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	project, env, log := newQualificationIsolationFixture(t, source, binary, "success", "", "", "security")
	shared, err := os.ReadFile(filepath.Join(project, ".mulgae", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	local, err := os.ReadFile(filepath.Join(project, ".mulgae", "local.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	config, err := adapterconfig.DecodeSplit(shared, local)
	if err != nil {
		t.Fatal(err)
	}
	grok := config.Providers.Grok.Executable
	if err := os.Rename(grok, grok+".fixture"); err != nil {
		t.Fatal(err)
	}
	partial := loginFixtureCLI(t, binary, project, env, 4, "review", "--workspace", "--roles", "logic,security")
	view := partial["result"].(map[string]any)
	run, session := view["run_id"].(string), view["session_id"].(string)
	status := loginFixtureCLI(t, binary, project, env, 0, "status", "--run", run)
	if view["run_manifest_uri"] == nil {
		t.Fatalf("missing Grok prevented partial publication: review=%#v status=%#v", partial, status)
	}
	checkQualificationIsolationReadback(t, project, session, run, true)
	if !hasFixtureReason(status, "provider_unavailable") || !strings.Contains(readReasonMessages(status), "grok-security") ||
		!strings.Contains(readReasonMessages(status), "Review attempts 0") || len(fakeZCodeReviewObservations(t, log)) != 1 {
		t.Fatalf("missing Grok prevented the healthy role or lost its own block: %#v", status)
	}
	loginFixtureCLI(t, binary, project, env, 0, "read-report", "--run", run, "--role", "logic")
}

func checkQualificationIsolationReadback(t *testing.T, project, session, run string, partial bool) {
	t.Helper()
	path := filepath.Join(project, ".mulgae", session, run, "manifest.json")
	raw, err := os.ReadFile(path)
	if !partial {
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("diagnostic run has a manifest: %v", err)
		}
		assertRuntimeDiagnosticStatus(t, project, session, run, domain.RunFailed, "")
		return
	}
	var manifest struct {
		SchemaVersion       string            `json:"schema_version"`
		CoverageStatus      string            `json:"coverage_status"`
		SelectedRoles       []string          `json:"selected_roles"`
		Attempts            []json.RawMessage `json:"attempts"`
		QualificationBlocks []json.RawMessage `json:"qualification_blocks"`
	}
	if err != nil || json.Unmarshal(raw, &manifest) != nil ||
		manifest.SchemaVersion != "mulgae-run-manifest.v7" || manifest.CoverageStatus != "incomplete" ||
		len(manifest.SelectedRoles) != 2 || len(manifest.Attempts) != 1 || len(manifest.QualificationBlocks) != 1 {
		t.Fatalf("v5 partial roster: %s (%v)", raw, err)
	}
}

func hasFixtureReason(envelope map[string]any, code string) bool {
	for _, row := range envelope["reasons"].([]any) {
		if row.(map[string]any)["code"] == code {
			return true
		}
	}
	return false
}

func checkQualificationCLIReadSurfaces(t *testing.T, binary, project string, env []string, run, admittedRole string) {
	t.Helper()
	page := loginFixtureCLI(t, binary, project, env, 0, "inspect", "--run", run)
	if !strings.Contains(readReasonMessages(page), "Review attempts 0") {
		t.Fatalf("CLI inspect omitted qualification reason: %#v", page)
	}
	report := loginFixtureCLI(t, binary, project, env, 0, "read-report", "--run", run, "--role", admittedRole)
	if len(report["reasons"].([]any)) != 0 {
		t.Fatal("successful read-report acquired unrelated review reasons")
	}
	loginFixtureCLI(t, binary, project, env, 0, "report", "--run", run, "--output-path", "rendered.md")
	raw, err := os.ReadFile(filepath.Join(project, "rendered.md"))
	if err != nil || !bytes.Contains(raw, []byte("login_required")) {
		t.Fatalf("rendered report lost typed qualification reason: %v", err)
	}
	if err := os.Remove(filepath.Join(project, "rendered.md")); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationQualificationBlockedArtistExcludesPNG(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	for _, mode := range []string{"probe-login-blocked", "success"} {
		t.Run(mode, func(t *testing.T) {
			project, env, _ := newQualificationIsolationFixture(t, source, binary, mode, "", "", "logic")
			sharedPath, localPath := filepath.Join(project, ".mulgae/config.yaml"), filepath.Join(project, ".mulgae/local.yaml")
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
			config.Project.Kind = adapterconfig.ProjectKindUI
			config.Roles.Security.Enabled = false
			config.Roles.Artist.Enabled, config.Roles.Artist.PrimaryProvider = true, "zcode"
			config.Roles.Artist.Inputs = &adapterconfig.ArtistInputsConfig{TaskPath: "brief.md", DesignSpecGlobs: []string{"figure.png"}}
			shared, local, err = adapterconfig.EncodeSplit(config)
			if err != nil {
				t.Fatal(err)
			}
			mustWriteTestFile(t, sharedPath, shared)
			mustWriteTestFile(t, localPath, local)
			mustWriteTestFile(t, filepath.Join(project, "brief.md"), []byte("Review figure.png.\n"))
			var imageBytes bytes.Buffer
			if err := png.Encode(&imageBytes, image.NewRGBA(image.Rect(0, 0, 2, 2))); err != nil {
				t.Fatal(err)
			}
			mustWriteTestFile(t, filepath.Join(project, "figure.png"), imageBytes.Bytes())
			blocked := mode != "success"
			exit := 0
			if blocked {
				exit = 4
			}
			terminal := loginFixtureCLI(t, binary, project, env, exit, "review", "--workspace", "--roles", "logic,artist")
			result := terminal["result"].(map[string]any)
			run := result["run_id"].(string)
			uri := result["review_artifact_uri"].(string)
			final, err := os.ReadFile(filepath.Join(project, filepath.FromSlash(uri)))
			if err != nil {
				t.Fatal(err)
			}
			var review struct {
				Target struct {
					LiveSource struct {
						BinaryEvidence []json.RawMessage `json:"binary_evidence"`
					} `json:"live_source"`
				} `json:"target"`
			}
			if err := json.Unmarshal(final, &review); err != nil {
				t.Fatal(err)
			}
			if evidenceCount := len(review.Target.LiveSource.BinaryEvidence); blocked && evidenceCount != 0 || !blocked && evidenceCount != 1 {
				t.Fatalf("artist retained binary evidence count %d, blocked=%t", evidenceCount, blocked)
			}
			loginFixtureCLI(t, binary, project, env, 0, "export", "--run", run, "--output-path", "redacted.zip")
			archive, err := zip.OpenReader(filepath.Join(project, "redacted.zip"))
			if err != nil {
				t.Fatal(err)
			}
			defer archive.Close()
			hasImage := false
			for _, member := range archive.File {
				hasImage = hasImage || strings.HasPrefix(member.Name, "evidence/images/")
			}
			if hasImage == blocked {
				t.Fatal("redacted export image inventory did not match qualification")
			}
		})
	}
}

func checkQualificationDiagnosticStrictness(t *testing.T, binary, project string, env []string, session, run string) {
	t.Helper()
	path := filepath.Join(project, ".mulgae", "diagnostics", session, run, "status.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	rows := wire["role_failures"]
	wire["schema_version"] = json.RawMessage(`"mulgae-runtime-run-status.v3"`)
	delete(wire, "role_failures")
	// v3 predates the v5 admission members.
	for _, member := range []string{"context_refs", "parent_run_id", "scope", "base_oid", "head_oid", "head_state"} {
		delete(wire, member)
	}
	legacy, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	mustWriteTestFile(t, path, legacy)
	loginFixtureCLI(t, binary, project, env, 0, "status", "--run", run)
	for _, injected := range []json.RawMessage{json.RawMessage("[]"), json.RawMessage("null"), rows} {
		wire["role_failures"] = injected
		invalid, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		mustWriteTestFile(t, path, invalid)
		for _, command := range []string{"status", "inspect"} {
			if parsed := runMulgaeBinaryWithEnv(t, binary, project, env, command, "--run", run, "--output", "json"); parsed.exitCode == 0 {
				t.Fatalf("CLI %s accepted role_failures in diagnostic v3", command)
			}
		}
	}
}

func requireNoReviewDispatch(t *testing.T, project, session, run string) {
	t.Helper()
	events := readRuntimeDiagnosticLog(t, project, session, run)
	for _, event := range []string{"attempt_created", "provider_invocation_prepared", "publication_preparation_started"} {
		if bytes.Contains(events, []byte(`"event":"`+event+`"`)) {
			t.Fatalf("rejected qualification allowed %s", event)
		}
	}
}

func TestIntegrationQualificationAdapterTimer(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	project, env, _ := newQualificationIsolationFixture(t, source, binary, "success", "wait-for-adapter-timer", "", "logic")
	envelope := loginFixtureCLI(t, binary, project, env, 4, "review", "--workspace", "--roles", "logic,security")
	result := envelope["result"].(map[string]any)
	session, run := result["session_id"].(string), result["run_id"].(string)
	checkQualificationIsolationReadback(t, project, session, run, true)
	status := loginFixtureCLI(t, binary, project, env, 0, "status", "--run", run)
	if !hasFixtureReason(status, "provider_timeout") || !strings.Contains(readReasonMessages(status), "Review attempts 0") {
		t.Fatalf("genuine adapter expiry did not isolate the timed-out role: %#v", status)
	}
}

func requireQualificationDrainBeforeDispatch(t *testing.T, log string) {
	t.Helper()
	data, err := os.ReadFile(log + ".panes")
	if err != nil {
		t.Fatal(err)
	}
	removed, verified := map[string]bool{}, map[string]bool{}
	for line := range bytes.Lines(data) {
		var event fixturePaneEvent
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		switch event.Event {
		case "removed":
			removed[event.Namespace] = true
		case "qualification_drained_before_review":
			drain := event.Drain
			generation := strings.TrimPrefix(event.Namespace, "provider-zcode-security-")
			if !removed[event.Namespace] || verified[event.Namespace] || drain == nil || len(generation) != 32 ||
				drain.Pane == "" || drain.PID <= 0 || filepath.Base(drain.NamespaceRoot) != event.Namespace ||
				filepath.Base(drain.RuntimeRoot) != generation[:16] || drain.Socket != filepath.Join(drain.RuntimeRoot, "fixture.sock") {
				t.Fatalf("invalid proof at admitted peer dispatch: %#v", event)
			}
			verified[event.Namespace] = true
		}
	}
	if len(verified) != 3 || !reflect.DeepEqual(removed, verified) {
		t.Fatalf("missing rejected-generation proof at CLI, run_review or await_review dispatch: removed=%v verified=%v", removed, verified)
	}
}
