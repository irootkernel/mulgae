//go:build darwin && arm64

package e2e

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
)

func newQualificationIsolationFixture(t *testing.T, source, binary, zcode, grokProbe, grokReview, grokRole string) (string, []string, string) {
	t.Helper()
	return binaryfixture.NewQualificationIsolationFixture(t, source, binary, zcode, grokProbe, grokReview, grokRole)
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
	return binaryfixture.ReadReasonMessages(envelope)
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
	binaryfixture.CheckQualificationIsolationReadback(t, project, session, run, partial)
}

func hasFixtureReason(envelope map[string]any, code string) bool {
	return binaryfixture.HasFixtureReason(envelope, code)
}

func checkQualificationCLIReadSurfaces(t *testing.T, binary, project string, env []string, run, admittedRole string) {
	t.Helper()
	binaryfixture.CheckQualificationCLIReadSurfaces(t, binary, project, env, run, admittedRole)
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
	binaryfixture.CheckQualificationDiagnosticStrictness(t, binary, project, env, session, run)
}

func requireNoReviewDispatch(t *testing.T, project, session, run string) {
	t.Helper()
	binaryfixture.RequireNoReviewDispatch(t, project, session, run)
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
	binaryfixture.RequireQualificationDrainBeforeDispatch(t, log)
}
