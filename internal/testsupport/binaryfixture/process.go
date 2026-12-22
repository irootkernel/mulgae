//go:build darwin && arm64

package binaryfixture

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	adaptercli "github.com/irootkernel/mulgae/internal/adapters/cli"
	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/adapters/herdr"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
	"github.com/irootkernel/mulgae/internal/testsupport/zcodefixture"
)

// FakeZCodeReportTemplate is the complete offline provider body returned
// through native assistant text.
const FakeZCodeReportTemplate = "# __ROLE__ role report\n\n" +
	"Native assistant transport carried this __ROLE__ body.\n\n" +
	"```json\n" +
	"{\"schema_version\":\"mulgae-provider-review-output.v1\",\"summary\":\"No __ROLE__ findings.\"," +
	"\"completeness\":\"complete\",\"limitations\":[],\"findings\":[]}\n" +
	"```\n"

func LiveEvidenceReport() string {
	return "# __ROLE__ role report\n\n```json\n" +
		`{"schema_version":"mulgae-provider-review-output.v1","summary":"Two retained evidence indices.","completeness":"complete","limitations":[],"findings":[{"severity":"low","title":"__ROLE__ fixture finding","description":"Preserve the complete original finding.","evidence":[{"current":{"path":"review.go","line_start":1,"line_end":1,"side":"worktree","quote":"package review\n"}},{"current":{"path":"review.go","line_start":3,"line_end":3,"side":"worktree","quote":"const state = \"after\"\n"}}],"recommendation":"Inspect both immutable excerpts.","confidence":"high"}]}` + "\n```\n"
}

type BinaryResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

type RunningBinary struct {
	Command *exec.Cmd
	Stdout  bytes.Buffer
	Stderr  bytes.Buffer
}

type CommandRoleReportURI struct {
	Role string `json:"role"`
	URI  string `json:"uri"`
}

type CommandEnvelope struct {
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
		RoleReportURIs      []CommandRoleReportURI `json:"role_report_uris"`
	} `json:"result"`
	Reasons []struct {
		Category    string  `json:"category"`
		Code        string  `json:"code"`
		Message     string  `json:"message"`
		Retryable   bool    `json:"retryable"`
		ArtifactURI *string `json:"artifact_uri"`
	} `json:"reasons"`
}

type ManifestRoleReport struct {
	Role             string `json:"role"`
	Path             string `json:"path"`
	SHA256           string `json:"sha256"`
	ByteLength       int    `json:"byte_length"`
	ProviderInstance string `json:"provider_instance"`
	AttemptID        string `json:"attempt_id"`
	ContentType      string `json:"content_type"`
	Transport        string `json:"transport"`
}

type PublishedRoleReport struct {
	Transport        string
	ProviderInstance string
	Content          string
}

type FakeZCodeObservation struct {
	Argv                   []string `json:"argv"`
	CWD                    string   `json:"cwd"`
	Prompt                 string   `json:"prompt"`
	Destination            string   `json:"destination"`
	ToolAllowlist          []string `json:"tool_allowlist"`
	Purpose                string   `json:"purpose,omitempty"`
	Namespace              string   `json:"namespace,omitempty"`
	AquariumContextPresent bool     `json:"aquarium_context_present"`
}

type FixturePaneEvent struct {
	Event, Namespace string
	Drain            *FixtureQualificationDrain
}

type FixtureQualificationDrain struct {
	Pane, NamespaceRoot, RuntimeRoot, Socket string
	PID                                      int
}

func CurrentCommandResultContractURI(t testing.TB) string {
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

func CommandEnvelopeHasReason(envelope CommandEnvelope, code string) bool {
	for _, reason := range envelope.Reasons {
		if reason.Code == code {
			return true
		}
	}
	return false
}

func SnapshotTestTreeMaterial(t testing.TB, root string) map[string]string {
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

func EnvironmentValue(t testing.TB, environment []string, name string) string {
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

func InitializeOfflineProviders(t testing.TB, binary, project string, environment []string, providers, zcodeAppBundle string) {
	InitializeOfflineProvidersForRoles(t, binary, project, environment, providers, "security", zcodeAppBundle)
}

func InitializeOfflineProvidersForRoles(t testing.TB, binary, project string, environment []string, providers, roles, zcodeAppBundle string) {
	t.Helper()
	arguments := []string{"init", "--providers", providers, "--roles", roles, "--zcode-app-bundle", zcodeAppBundle}
	initialized := RunMulgaeBinaryWithEnv(t, binary, project, environment, arguments...)
	if initialized.ExitCode != 0 {
		t.Fatalf("initialize offline providers: exit=%d stdout=%q stderr=%q", initialized.ExitCode, initialized.Stdout, initialized.Stderr)
	}
}

func DumpRuntimeDiagnostics(t testing.TB, project string, envelope CommandEnvelope) {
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

func ReadRuntimeDiagnosticLog(t testing.TB, project, session, run string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(project, ".mulgae", "diagnostics", session, run, "mulgae-runtime.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func AssertRuntimeDiagnosticStatus(t testing.TB, project, session, run string, wantState domain.RunState, wantP2 string) {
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

func ReadManifestRoleReports(t testing.TB, project string, envelope CommandEnvelope) []ManifestRoleReport {
	t.Helper()
	if envelope.Result.RunManifestURI == nil {
		t.Fatalf("command envelope lacks a committed run manifest: %#v", envelope.Result)
	}
	manifestBytes, err := os.ReadFile(filepath.Join(project, *envelope.Result.RunManifestURI))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		RoleReports []ManifestRoleReport `json:"role_reports"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatalf("decode manifest role reports: %v", err)
	}
	return manifest.RoleReports
}

func AssertPublishedRoleReports(t testing.TB, project string, envelope CommandEnvelope, want map[string]PublishedRoleReport) {
	t.Helper()
	reports := ReadManifestRoleReports(t, project, envelope)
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
		if report.Transport != expected.Transport || report.ProviderInstance != expected.ProviderInstance {
			t.Fatalf("role %q published transport/provider = %q/%q, want %q/%q",
				report.Role, report.Transport, report.ProviderInstance, expected.Transport, expected.ProviderInstance)
		}
		uri, ok := uris[report.Role]
		if !ok {
			t.Fatalf("role %q has no published report URI: %#v", report.Role, envelope.Result.RoleReportURIs)
		}
		content, err := os.ReadFile(filepath.Join(project, uri))
		if err != nil {
			t.Fatalf("read published role report %q: %v", uri, err)
		}
		if string(content) != expected.Content {
			t.Fatalf("role %q published report = %q, want %q", report.Role, content, expected.Content)
		}
		if bytes.Contains(content, []byte("Standard output is ignored under the staged file transport.")) {
			t.Fatalf("role %q published the ignored ZCode stdout envelope: %s", report.Role, content)
		}
	}
}

func AssertCommandRoleReportInventory(t testing.TB, project string, envelope CommandEnvelope) {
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
		RoleReports []ManifestRoleReport `json:"role_reports"`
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

func InitializeReviewGitRepository(t testing.TB, directory string) {
	t.Helper()
	MustWriteTestFile(t, filepath.Join(directory, "roadmap.md"), []byte("# Roadmap\nReview the linked design.\n"))
	MustWriteTestFile(t, filepath.Join(directory, "docs", "linked.md"), []byte("# Linked design\nThe review must preserve immutable inputs.\n"))
	MustWriteTestFile(t, filepath.Join(directory, "review.go"), []byte("package review\n\nconst state = \"before\"\n"))
	RunTestCommand(t, directory, "git", "init")
	RunTestCommand(t, directory, "git", "add", ".")
	RunTestCommand(t, directory, "git", "-c", "user.name=Mulgae E2E", "-c", "user.email=mulgae-e2e@example.invalid", "commit", "-m", "baseline")
	MustWriteTestFile(t, filepath.Join(directory, "review.go"), []byte("package review\n\nconst state = \"after\"\n"))
}

func FakeZCodeAppPaths(root string) (string, string, string) {
	return filepath.Join(root, "ZCode.app"), filepath.Join(root, "bin", "herdr-zcode"), filepath.Join(root, "bin", "hc")
}

func BuildFakeZCode(t testing.TB, root, binary, launcher, logPath, mode string) {
	t.Helper()
	BuildFakeZCodeWithReport(t, root, binary, launcher, logPath, mode, "", FakeZCodeReportTemplate)
}

func BuildFakeZCodeWithBarrier(t testing.TB, root, binary, launcher, logPath, barrier string) {
	t.Helper()
	BuildFakeZCodeWithReport(t, root, binary, launcher, logPath, "success", barrier, FakeZCodeReportTemplate)
}

func BuildFakeZCodeWithReport(t testing.TB, root, binary, launcher, logPath, mode, barrier, reportBody string) {
	t.Helper()
	BuildFakeZCodeFixture(t, root, binary, launcher, logPath, mode, barrier, reportBody, false)
}

func BuildFakeZCodeFixture(t testing.TB, root, binary, launcher, logPath, mode, barrier, reportBody string, journal bool) {
	t.Helper()
	StartFakeZCodeObserver(t, logPath, barrier)
	InstallFakeZCodeFixture(t, root, binary, launcher, logPath, mode, barrier, reportBody, journal)
}

func InstallFakeZCodeFixture(t testing.TB, root, binary, launcher, logPath, mode, barrier, reportBody string, journal bool) {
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
	BuildFakeHerdrCore(t, root, launcher, FakeZCodeObserverSocket(logPath), paneObservation)
	master, err := EnsureFakeZCodeMaster(root)
	if err != nil {
		t.Fatalf("build fake ZCode: %v", err)
	}
	if err := CopyExecutableFile(master, binary); err != nil {
		t.Fatalf("install fake ZCode copy: %v", err)
	}
	cfgPayload, err := json.Marshal(struct {
		BarrierDirectory string `json:"barrier_directory"`
		AppBundle        string `json:"app_bundle"`
		Mode             string `json:"mode"`
		Journal          bool   `json:"journal"`
		ObserverSocket   string `json:"observer_socket"`
		ReportBody       string `json:"report_body"`
	}{
		BarrierDirectory: barrier,
		AppBundle:        bundle,
		Mode:             mode,
		Journal:          journal,
		ObserverSocket:   FakeZCodeObserverSocket(logPath),
		ReportBody:       reportBody,
	})
	if err != nil {
		t.Fatalf("marshal fake ZCode fixture config: %v", err)
	}
	MustWriteTestFile(t, binary+".fixture.json", cfgPayload)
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

func BuildFakeHerdrCore(t testing.TB, root, path, socket, paneObservation string) {
	t.Helper()
	master, err := EnsureFakeHerdrCoreMaster(root)
	if err != nil {
		t.Fatalf("build fake herdr-core: %v", err)
	}
	if err := CopyExecutableFile(master, path); err != nil {
		t.Fatalf("install fake herdr-core copy: %v", err)
	}
	cfgPayload, err := json.Marshal(struct {
		ObserverSocket       string `json:"observer_socket"`
		ObservePaneLifecycle string `json:"observe_pane_lifecycle"`
	}{
		ObserverSocket:       socket,
		ObservePaneLifecycle: paneObservation,
	})
	if err != nil {
		t.Fatalf("marshal fake herdr-core fixture config: %v", err)
	}
	MustWriteTestFile(t, path+".fixture.json", cfgPayload)
}

func ReadFakeZCodeObservations(t testing.TB, path string) []FakeZCodeObservation {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fake ZCode observations: %v", err)
	}
	var observations []FakeZCodeObservation
	if len(data) == 0 {
		return observations
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var observation FakeZCodeObservation
		if err := json.Unmarshal([]byte(line), &observation); err != nil {
			t.Fatalf("decode fake ZCode observation %q: %v", line, err)
		}
		observations = append(observations, observation)
	}
	return observations
}

func FakeZCodeReviewObservations(t testing.TB, path string) []FakeZCodeObservation {
	t.Helper()
	reviews := make([]FakeZCodeObservation, 0, 2)
	for _, observation := range ReadFakeZCodeObservations(t, path) {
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

func MustWriteTestFile(t testing.TB, path string, contents []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("create test file directory %q: %v", path, err)
	}
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatalf("write test file %q: %v", path, err)
	}
}

func RunTestCommand(t testing.TB, directory, name string, arguments ...string) {
	t.Helper()
	command := exec.Command(name, arguments...)
	command.Dir = directory
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("run %s %q: %v\n%s", name, arguments, err, output)
	}
}

func AssertNullResultFields(t testing.TB, result map[string]json.RawMessage, fields []string) {
	t.Helper()
	for _, field := range fields {
		if got, present := result[field]; !present || !bytes.Equal(got, []byte("null")) {
			t.Fatalf("result.%s = %s, want exact null", field, got)
		}
	}
}

func ReadE2EConfig(t testing.TB, project string) adapterconfig.Config {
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

func RunMulgaeBinary(t *testing.T, binary, workingDirectory string, arguments ...string) BinaryResult {
	t.Helper()
	return RunMulgaeBinaryWithEnv(t, binary, workingDirectory, IsolatedMulgaeEnv(t), arguments...)
}

func RunMulgaeBinaryWithEnv(t testing.TB, binary, workingDirectory string, environment []string, arguments ...string) BinaryResult {
	t.Helper()
	command := exec.Command(binary, arguments...)
	command.Dir = workingDirectory
	command.Env = environment
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	result := BinaryResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if err == nil {
		return result
	}
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) {
		t.Fatalf("run Mulgae %q: %v", arguments, err)
	}
	result.ExitCode = exitError.ExitCode()
	return result
}

func StartMulgaeBinaryWithEnv(t testing.TB, ctx context.Context, binary, workingDirectory string, environment []string, arguments ...string) *RunningBinary {
	t.Helper()
	running := &RunningBinary{Command: exec.CommandContext(ctx, binary, arguments...)}
	running.Command.Dir = workingDirectory
	running.Command.Env = environment
	running.Command.Stdout = &running.Stdout
	running.Command.Stderr = &running.Stderr
	if err := running.Command.Start(); err != nil {
		t.Fatalf("start Mulgae %q: %v", arguments, err)
	}
	return running
}

func WaitMulgaeBinary(t testing.TB, running *RunningBinary) BinaryResult {
	t.Helper()
	if running == nil || running.Command == nil {
		t.Fatal("wait for nil Mulgae process")
	}
	err := running.Command.Wait()
	result := BinaryResult{Stdout: running.Stdout.Bytes(), Stderr: running.Stderr.Bytes()}
	if err == nil {
		return result
	}
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) {
		t.Fatalf("wait for Mulgae: %v", err)
	}
	result.ExitCode = exitError.ExitCode()
	return result
}

func AssertSuccessfulConcurrentReview(t testing.TB, project string, result BinaryResult) CommandEnvelope {
	t.Helper()
	if result.ExitCode != 0 || len(result.Stderr) != 0 {
		t.Fatalf("concurrent review = exit %d stdout %q stderr %q", result.ExitCode, result.Stdout, result.Stderr)
	}
	var envelope CommandEnvelope
	if err := json.Unmarshal(result.Stdout, &envelope); err != nil {
		t.Fatalf("decode concurrent review: %v: %q", err, result.Stdout)
	}
	if envelope.Exit.Code != 0 || envelope.Exit.Kind != "success" ||
		envelope.Result.SessionID == nil || envelope.Result.RunID == nil ||
		envelope.Result.RunManifestURI == nil || envelope.Result.ReviewArtifactURI == nil {
		t.Fatalf("concurrent review did not publish a successful result: %#v", envelope)
	}
	AssertCommandRoleReportInventory(t, project, envelope)
	return envelope
}

func IsolatedMulgaeEnv(t *testing.T) []string {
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

func IsolatedMulgaeEnvWith(t *testing.T, home, providerDirectory string) []string {
	t.Helper()
	return IsolatedMulgaeEnvWithController(t, home, providerDirectory, haeparifixture.New(t).Home)
}

func IsolatedMulgaeEnvWithController(t testing.TB, home, providerDirectory, controllerHome string) []string {
	t.Helper()
	return []string{
		"HAEPARI_HOME=" + controllerHome,
		"HOME=" + home,
		"TMPDIR=" + CanonicalTestTempDir(t),
		"XDG_CACHE_HOME=" + CanonicalTestTempDir(t),
		"XDG_CONFIG_HOME=" + CanonicalTestTempDir(t),
		"PATH=" + filepath.Join(providerDirectory, "bin") + ":" + providerDirectory + ":/usr/bin",
		"NO_PROXY=*",
		"GOPROXY=off",
		"GOSUMDB=off",
	}
}

func SharedMulgaeProcessEnv(t *testing.T, home, providerDirectory, runtimeRoot string, useXDG bool) []string {
	t.Helper()
	environment := []string{
		"HAEPARI_HOME=" + haeparifixture.New(t).Home,
		"HOME=" + home,
		"TMPDIR=" + runtimeRoot,
		"XDG_CACHE_HOME=" + CanonicalTestTempDir(t),
		"XDG_CONFIG_HOME=" + CanonicalTestTempDir(t),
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

func WithHaepariHome(environment []string, home string) []string {
	result := make([]string, 0, len(environment)+1)
	for _, value := range environment {
		if !strings.HasPrefix(value, "HAEPARI_HOME=") {
			result = append(result, value)
		}
	}
	return append(result, "HAEPARI_HOME="+home)
}

func UniqueStrings(values ...string) []string {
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

func ClearProviderBarrier(t testing.TB, barrier string) {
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

func WaitForBarrier(t testing.TB, barrier string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if markers, _ := filepath.Glob(filepath.Join(barrier, "*.ready")); len(markers) > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("provider never reached the barrier")
}

func ReleaseProviderBarrier(t testing.TB, barrier string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(barrier, "release.ready"), []byte("ready"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func CanonicalTestTempDir(t testing.TB) string {
	t.Helper()
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(path)
}

func AssertNoProjectProviderLocks(t testing.TB, project string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(project, "locks")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Mulgae created a provider-lock namespace in the review target: %v", err)
	}
}

func AssertNoGlobalProviderLockNamespace(t testing.TB, runtimeRoot string, useXDG bool) {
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

func FakeZCodeObserverSocket(log string) string {
	sum := sha256.Sum256([]byte(log))
	return filepath.Join(os.TempDir(), "zcode-observer-"+hex.EncodeToString(sum[:8])+".sock")
}

func StartFakeZCodeObserver(t testing.TB, logPath, barrierPath string) {
	t.Helper()
	listener, err := net.Listen("unix", FakeZCodeObserverSocket(logPath))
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
				defer func() { _ = connection.Close() }()
				var err error
				var request struct {
					Observation FakeZCodeObservation
					Barrier     bool
					PID         int
					PaneEvent   string                     `json:"pane_event"`
					Namespace   string                     `json:"namespace"`
					Drain       *FixtureQualificationDrain `json:"drain"`
				}
				if json.NewDecoder(connection).Decode(&request) != nil {
					return
				}
				mu.Lock()
				if request.PaneEvent != "" {
					var file *os.File
					file, err = os.OpenFile(logPath+".panes", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
					if err == nil {
						err = errors.Join(json.NewEncoder(file).Encode(FixturePaneEvent{Event: request.PaneEvent, Namespace: request.Namespace, Drain: request.Drain}), file.Close())
					}
				} else if request.Barrier {
					err = os.WriteFile(filepath.Join(barrierPath, strconv.Itoa(request.PID)+".ready"), []byte("ready"), 0o600)
				} else {
					var file *os.File
					file, err = os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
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

func LogFakeProviderPanic(t testing.TB, project string) {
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
