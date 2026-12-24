//go:build darwin && arm64

package binaryfixture

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
)

func NewQualificationIsolationFixture(t *testing.T, source, binary, zcode, grokProbe, grokReview, grokRole string) (string, []string, string) {
	t.Helper()
	project, providers := CanonicalTestTempDir(t), CanonicalTestTempDir(t)
	InitializeReviewGitRepository(t, project)
	bundle, companion, core := FakeZCodeAppPaths(providers)
	log := filepath.Join(CanonicalTestTempDir(t), "provider.jsonl")
	installMode := zcode
	if zcode == "app-version" {
		installMode = "success"
	}
	BuildFakeZCodeWithReport(t, source, companion, core, log, installMode, "", FakeZCodeReportTemplate)
	grok := filepath.Join(providers, "bin", "grok")
	InstallFakeGrokFixture(t, source, grok, grokProbe, grokReview)
	home := IntegrationNativeHome(t, binary)
	environment := append(WithHaepariHome(IsolatedMulgaeEnvWith(t, home, providers), haeparifixture.New(t).Home), "MULGAE_HERDR_CORE_BIN="+core)
	InitializeOfflineProvidersForRoles(t, binary, project, environment, "zcode,grok", "logic,security", bundle)
	if installMode != zcode {
		// This fixture models a compatible installation replaced by an
		// independently observed older application version after init.
		log = filepath.Join(CanonicalTestTempDir(t), "provider.jsonl")
		BuildFakeZCodeWithReport(t, source, companion, core, log, zcode, "", FakeZCodeReportTemplate)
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
	MustWriteTestFile(t, configPath, shared)
	MustWriteTestFile(t, localPath, local)
	return project, environment, log
}

func NewZCodeLoginFixture(t *testing.T, source, binary, mode, roles, report string) (string, []string, string) {
	t.Helper()
	project, providers := CanonicalTestTempDir(t), CanonicalTestTempDir(t)
	InitializeReviewGitRepository(t, project)
	log := filepath.Join(CanonicalTestTempDir(t), "provider.jsonl")
	bundle, node, launcher := FakeZCodeAppPaths(providers)
	BuildFakeZCodeWithReport(t, source, node, launcher, log, mode, "", report)
	environment := IsolatedMulgaeEnvWith(t, IntegrationNativeHome(t, binary), providers)
	environment = WithHaepariHome(environment, haeparifixture.New(t).Home)
	InitializeOfflineProvidersForRoles(t, binary, project, environment, "zcode", roles, bundle)
	return project, environment, log
}

func LoginFixtureCLI(t *testing.T, binary, project string, environment []string, exit int, args ...string) map[string]any {
	t.Helper()
	result := RunMulgaeBinaryWithEnv(t, binary, project, environment, append(args, "--output", "json")...)
	var envelope map[string]any
	if result.ExitCode != exit || json.Unmarshal(result.Stdout, &envelope) != nil ||
		envelope["schema_version"] != "mulgae-command-result.v27" {
		LogFakeProviderPanic(t, project)
		t.Fatalf("CLI %v: exit=%d want=%d stdout=%s stderr=%s", args, result.ExitCode, exit, result.Stdout, result.Stderr)
	}
	return envelope
}

func HasFixtureReason(envelope map[string]any, code string) bool {
	for _, row := range envelope["reasons"].([]any) {
		if row.(map[string]any)["code"] == code {
			return true
		}
	}
	return false
}

func ReadReasonMessages(envelope map[string]any) string {
	var messages strings.Builder
	for _, raw := range envelope["reasons"].([]any) {
		if message, ok := raw.(map[string]any)["message"].(string); ok {
			messages.WriteString(message)
		}
	}
	return messages.String()
}

func RequireLoginFixtureCLIReasons(t *testing.T, envelope map[string]any, diagnostic bool) {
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

func AssertMixedLoginFixture(t *testing.T, project, session, run, transport string, wire, result map[string]any) {
	t.Helper()
	if transport == "cli" {
		RequireLoginFixtureCLIReasons(t, wire, true)
		if result["run_manifest_uri"] != nil || result["review_artifact_uri"] != nil {
			t.Fatalf("diagnostic run claims publication: %#v", result)
		}
	} else if wire["outcome"] != "error" || wire["data"] != nil || result["class"] != "readiness" ||
		result["code"] != "provider_login_required" || result["stage"] != "execution" || result["retryable"] != false ||
		result["message"] != "Authenticate outside Mulgae, then rerun: zcode-security" {
		t.Fatalf("mixed MCP login = %#v", wire)
	}
	AssertRuntimeDiagnosticStatus(t, project, session, run, domain.RunFailed, "")
	if _, err := os.Stat(filepath.Join(project, ".mulgae", session, run)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mixed login installed a publication directory: %v", err)
	}
	log := ReadRuntimeDiagnosticLog(t, project, session, run)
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

func RequireFixtureLoginPanes(t *testing.T, log string, wantSecurityPane bool) {
	t.Helper()
	data, err := os.ReadFile(log + ".panes")
	if err != nil {
		t.Fatal(err)
	}
	started, removed := make(map[string]int), make(map[string]int)
	for line := range bytes.Lines(data) {
		var row FixturePaneEvent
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

func CheckQualificationIsolationReadback(t *testing.T, project, session, run string, partial bool) {
	t.Helper()
	path := filepath.Join(project, ".mulgae", session, run, "manifest.json")
	raw, err := os.ReadFile(path)
	if !partial {
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("diagnostic run has a manifest: %v", err)
		}
		AssertRuntimeDiagnosticStatus(t, project, session, run, domain.RunFailed, "")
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

func CheckQualificationCLIReadSurfaces(t *testing.T, binary, project string, env []string, run, admittedRole string) {
	t.Helper()
	page := LoginFixtureCLI(t, binary, project, env, 0, "inspect", "--run", run)
	if !strings.Contains(ReadReasonMessages(page), "Review attempts 0") {
		t.Fatalf("CLI inspect omitted qualification reason: %#v", page)
	}
	report := LoginFixtureCLI(t, binary, project, env, 0, "read-report", "--run", run, "--role", admittedRole)
	if len(report["reasons"].([]any)) != 0 {
		t.Fatal("successful read-report acquired unrelated review reasons")
	}
	LoginFixtureCLI(t, binary, project, env, 0, "report", "--run", run, "--output-path", "rendered.md")
	raw, err := os.ReadFile(filepath.Join(project, "rendered.md"))
	if err != nil || (!bytes.Contains(raw, []byte("login_required")) &&
		!bytes.Contains(raw, []byte("version_incompatible")) &&
		!bytes.Contains(raw, []byte("application_version_incompatible")) &&
		!bytes.Contains(raw, []byte("provider_unavailable"))) {
		t.Fatalf("rendered report lost typed qualification reason: %v", err)
	}
	if err := os.Remove(filepath.Join(project, "rendered.md")); err != nil {
		t.Fatal(err)
	}
}

func CheckQualificationDiagnosticStrictness(t *testing.T, binary, project string, env []string, session, run string) {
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
	for _, member := range []string{"context_refs", "parent_run_id", "scope", "base_oid", "head_oid", "head_state"} {
		delete(wire, member)
	}
	legacy, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	MustWriteTestFile(t, path, legacy)
	LoginFixtureCLI(t, binary, project, env, 0, "status", "--run", run)
	for _, injected := range []json.RawMessage{json.RawMessage("[]"), json.RawMessage("null"), rows} {
		wire["role_failures"] = injected
		invalid, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		MustWriteTestFile(t, path, invalid)
		for _, command := range []string{"status", "inspect"} {
			if parsed := RunMulgaeBinaryWithEnv(t, binary, project, env, command, "--run", run, "--output", "json"); parsed.ExitCode == 0 {
				t.Fatalf("CLI %s accepted role_failures in diagnostic v3", command)
			}
		}
	}
}

func RequireNoReviewDispatch(t *testing.T, project, session, run string) {
	t.Helper()
	events := ReadRuntimeDiagnosticLog(t, project, session, run)
	for _, event := range []string{"attempt_created", "provider_invocation_prepared", "publication_preparation_started"} {
		if bytes.Contains(events, []byte(`"event":"`+event+`"`)) {
			t.Fatalf("rejected qualification allowed %s", event)
		}
	}
}

func RequireQualificationDrainBeforeDispatch(t *testing.T, log string) {
	t.Helper()
	data, err := os.ReadFile(log + ".panes")
	if err != nil {
		t.Fatal(err)
	}
	removed, verified := map[string]bool{}, map[string]bool{}
	for line := range bytes.Lines(data) {
		var event FixturePaneEvent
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
