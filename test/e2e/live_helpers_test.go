//go:build darwin && arm64

package e2e

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
)

type liveE2EEnvironment struct {
	binary         string
	nativeHome     string
	zcodeAppBundle string
	zcodeCompanion string
}

type liveRoleReportURI struct {
	Role string `json:"role"`
	URI  string `json:"uri"`
}

type liveCommandEnvelope struct {
	Command string `json:"command"`
	Exit    struct {
		Code int    `json:"code"`
		Kind string `json:"kind"`
	} `json:"exit"`
	Result struct {
		Kind                       string              `json:"kind"`
		SessionID                  *string             `json:"session_id"`
		RunID                      *string             `json:"run_id"`
		RunManifestURI             *string             `json:"run_manifest_uri"`
		ReviewArtifactURI          *string             `json:"review_artifact_uri"`
		RoleReportURIs             []liveRoleReportURI `json:"role_report_uris"`
		StructuredExtractionStatus string              `json:"structured_extraction_status"`
		Policy                     json.RawMessage     `json:"policy"`
		Doctor                     json.RawMessage     `json:"doctor"`
		Heartbeat                  json.RawMessage     `json:"heartbeat"`
		Requirements               json.RawMessage     `json:"requirements"`
		Preflight                  json.RawMessage     `json:"preflight"`
		Content                    string              `json:"content"`
		Encoding                   string              `json:"encoding"`
		ContentSHA256              string              `json:"content_sha256"`
		NextOffset                 *int64              `json:"next_offset"`
		PublicationReceipt         string              `json:"publication_receipt"`
		Receipt                    struct {
			ProjectBinding string `json:"project_binding"`
		} `json:"receipt"`
	} `json:"result"`
	Reasons []liveReason `json:"reasons"`
}

type liveReason struct {
	Category    string  `json:"category"`
	Code        string  `json:"code"`
	Message     string  `json:"message"`
	Retryable   bool    `json:"retryable"`
	ArtifactURI *string `json:"artifact_uri"`
}

type liveLineage struct {
	ParentRunID      *string `json:"parent_run_id"`
	SourceRunID      *string `json:"source_run_id"`
	SourceReviewID   *string `json:"source_review_id"`
	SourceFindingRef *string `json:"source_finding_ref"`
	ReplayMode       *string `json:"replay_mode"`
}

type liveAttempt struct {
	AttemptID        string `json:"attempt_id"`
	Role             string `json:"role"`
	ProviderInstance string `json:"provider_instance"`
	SelectedAs       string `json:"selected_as"`
	State            string `json:"state"`
	InvocationCount  int    `json:"invocation_count"`
	ParseState       string `json:"parse_state"`
	ValidationState  string `json:"validation_state"`
}

type liveFailure struct {
	Class      string  `json:"class"`
	Stage      string  `json:"stage"`
	ReasonCode string  `json:"reason_code"`
	AttemptID  *string `json:"attempt_id"`
}

type liveRoleReport struct {
	Role             string `json:"role"`
	Path             string `json:"path"`
	SHA256           string `json:"sha256"`
	ByteLength       int    `json:"byte_length"`
	ProviderInstance string `json:"provider_instance"`
	AttemptID        string `json:"attempt_id"`
	ContentType      string `json:"content_type"`
	Transport        string `json:"transport"`
}

type liveManifest struct {
	SchemaVersion       string            `json:"schema_version"`
	QualificationBlocks []json.RawMessage `json:"qualification_blocks"`
	Target              struct {
		SourceIdentitySHA256 string `json:"source_identity_sha256"`
	} `json:"target"`
	SessionID                 string           `json:"session_id"`
	RunID                     string           `json:"run_id"`
	RunType                   string           `json:"run_type"`
	ContentVerdict            string           `json:"content_verdict"`
	CoverageStatus            string           `json:"coverage_status"`
	StructuredExtractionState string           `json:"structured_extraction_status"`
	CIDecision                string           `json:"ci_decision"`
	State                     string           `json:"state"`
	Sealed                    bool             `json:"sealed"`
	ImmutableLineage          liveLineage      `json:"immutable_lineage"`
	SelectedRoles             []string         `json:"selected_roles"`
	Attempts                  []liveAttempt    `json:"attempts"`
	Failures                  []liveFailure    `json:"failures"`
	PublicationStatus         string           `json:"publication_status"`
	PublicationAuthority      string           `json:"publication_authority"`
	ExitCode                  int              `json:"exit_code"`
	RoleReports               []liveRoleReport `json:"role_reports"`
	FinalReview               struct {
		Path string `json:"path"`
	} `json:"final_review"`
}

type liveRoleOutcome struct {
	Role             string   `json:"role"`
	Outcome          string   `json:"outcome"`
	AttemptID        *string  `json:"attempt_id"`
	ProviderInstance *string  `json:"provider_instance"`
	SelectedVia      *string  `json:"selected_via"`
	FailureReason    *string  `json:"failure_reason"`
	Limitations      []string `json:"limitations"`
}

type liveFinding struct {
	ID               string `json:"id"`
	Role             string `json:"role"`
	ProviderInstance string `json:"provider_instance"`
}

type liveValidationState struct {
	Status             string `json:"status"`
	SchemaValidation   string `json:"schema_validation"`
	SemanticValidation string `json:"semantic_validation"`
	EvidenceValidation string `json:"evidence_validation"`
}

type liveReview struct {
	SchemaVersion              string              `json:"schema_version"`
	RunID                      string              `json:"run_id"`
	ReviewID                   string              `json:"review_id"`
	RunType                    string              `json:"run_type"`
	ImmutableLineage           liveLineage         `json:"immutable_lineage"`
	Validation                 liveValidationState `json:"validation"`
	ContentVerdict             string              `json:"content_verdict"`
	CoverageStatus             string              `json:"coverage_status"`
	StructuredExtractionStatus string              `json:"structured_extraction_status"`
	PublicationStatus          string              `json:"publication_status"`
	CIDecision                 string              `json:"ci_decision"`
	RoleOutcomes               []liveRoleOutcome   `json:"role_outcomes"`
	Findings                   []liveFinding       `json:"findings"`
	Limitations                []string            `json:"limitations"`
}

type livePublishedRun struct {
	envelope liveCommandEnvelope
	manifest liveManifest
	review   liveReview
}

type liveInvocationProtocolStatus struct {
	Phase             string  `json:"phase"`
	Terminal          string  `json:"terminal"`
	ProviderErrorCode *string `json:"provider_error_code"`
}

type liveInvocationStatus struct {
	InvocationID          string                        `json:"invocation_id"`
	ExecutionInvocationID string                        `json:"execution_invocation_id"`
	Ordinal               int                           `json:"ordinal"`
	Purpose               string                        `json:"purpose"`
	ProcessState          string                        `json:"process_state"`
	ParseState            string                        `json:"parse_state"`
	ValidationState       string                        `json:"validation_state"`
	Termination           string                        `json:"termination"`
	StartedAt             string                        `json:"started_at"`
	CompletedAt           string                        `json:"completed_at"`
	ExitCode              *int                          `json:"exit_code"`
	Protocol              *liveInvocationProtocolStatus `json:"protocol"`
}

type liveRuntimeEvent struct {
	Event                 string `json:"event"`
	Component             string `json:"component"`
	Operation             string `json:"operation"`
	AttemptID             string `json:"attempt_id"`
	InvocationID          string `json:"invocation_id"`
	ExecutionInvocationID string `json:"execution_invocation_id"`
	Role                  string `json:"role"`
	Provider              string `json:"provider"`
	Cause                 string `json:"cause"`
	Failure               string `json:"failure"`
	State                 string `json:"state"`
	Outcome               string `json:"outcome"`
	Termination           string `json:"termination"`
	ProtocolPhase         string `json:"protocol_phase"`
	ProtocolTerminal      string `json:"protocol_terminal"`
	ExitCode              *int   `json:"exit_code"`
}

type liveRequirementItem struct {
	ID        string `json:"requirement_id"`
	OwnerRole string `json:"owner_role"`
	Verdict   string `json:"verdict"`
	Origin    string `json:"origin"`
	Reason    string `json:"reason"`
}

type liveRequirementsRead struct {
	Availability string                `json:"availability"`
	InputSHA256  string                `json:"input_sha256"`
	Selected     int                   `json:"selected_count"`
	Evaluated    int                   `json:"evaluated_count"`
	Items        []liveRequirementItem `json:"items"`
}

type liveZCodeLaunch struct {
	model, effort, tools, graph                 string
	modelSupplied, effortSupplied, projectBound bool
}

var (
	liveScenarioRootSeq      atomic.Uint64
	liveDiagnosticTokenRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,95}$`)
	liveDiagnosticExtraSecRe = regexp.MustCompile(`(?i)\b(?:passwd|passphrase)\s*[:=]|ASIA[0-9A-Z]{16}`)
)

func sanitizeLiveScenarioName(name string) string {
	var builder strings.Builder
	builder.Grow(len(name))
	lastDash := false
	for index := range len(name) {
		ch := name[index]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' {
			if ch == '-' {
				if lastDash {
					continue
				}
				lastDash = true
			} else {
				lastDash = false
			}
			builder.WriteByte(ch)
			continue
		}
		if !lastDash {
			builder.WriteByte('-')
			lastDash = true
		}
	}
	sanitized := strings.Trim(builder.String(), "-.")
	if len(sanitized) > 120 {
		sanitized = strings.Trim(sanitized[:120], "-.")
	}
	if sanitized == "" {
		return "scenario"
	}
	return sanitized
}

func allocateLiveScenarioProjectRoot(t *testing.T) string {
	t.Helper()
	return allocateLiveScenarioProjectRootWithHooks(t, t.Failed, t.Cleanup, t.Logf)
}

func allocateLiveScenarioProjectRootWithHooks(t *testing.T, failed func() bool, registerCleanup func(func()), logf func(string, ...any)) string {
	t.Helper()
	seq := liveScenarioRootSeq.Add(1)
	childName := fmt.Sprintf("%02d-%s", seq, sanitizeLiveScenarioName(t.Name()))

	if preserved := os.Getenv("MULGAE_E2E_PROJECT_ROOT"); preserved != "" {
		if !filepath.IsAbs(preserved) || filepath.Clean(preserved) != preserved {
			t.Fatalf("MULGAE_E2E_PROJECT_ROOT is not canonical absolute: %q", preserved)
		}
		info, err := os.Stat(preserved)
		if err != nil || !info.IsDir() {
			t.Fatalf("MULGAE_E2E_PROJECT_ROOT must be an existing directory: %q: %v", preserved, err)
		}
		parent, err := filepath.EvalSymlinks(preserved)
		if err != nil {
			t.Fatalf("canonicalize MULGAE_E2E_PROJECT_ROOT %q: %v", preserved, err)
		}
		project := filepath.Join(parent, childName)
		if err := os.Mkdir(project, 0o700); err != nil {
			t.Fatalf("create live scenario root %q: %v", project, err)
		}
		if err := os.Chmod(project, 0o700); err != nil {
			t.Fatalf("chmod live scenario root %q: %v", project, err)
		}
		project, err = filepath.EvalSymlinks(project)
		if err != nil {
			t.Fatalf("canonicalize live scenario root %q: %v", project, err)
		}
		logf("[test-e2e] preserving live E2E scenario project at %s", project)
		registerCleanup(func() {
			if failed() {
				logf("[test-e2e] preserved failed live E2E scenario project at %s", project)
			}
		})
		return project
	}

	base, err := os.MkdirTemp("", "mulgae-live-scenario-*")
	if err != nil {
		t.Fatalf("create temporary live scenario parent: %v", err)
	}
	if err := os.Chmod(base, 0o700); err != nil {
		_ = os.RemoveAll(base)
		t.Fatalf("chmod temporary live scenario parent %q: %v", base, err)
	}
	base, err = filepath.EvalSymlinks(base)
	if err != nil {
		_ = os.RemoveAll(base)
		t.Fatalf("canonicalize temporary live scenario parent %q: %v", base, err)
	}
	baseIdentity, err := os.Stat(base)
	if err != nil {
		_ = os.RemoveAll(base)
		t.Fatalf("stat temporary live scenario parent %q: %v", base, err)
	}
	project := filepath.Join(base, childName)
	if err := os.Mkdir(project, 0o700); err != nil {
		_ = os.RemoveAll(base)
		t.Fatalf("create temporary live scenario root %q: %v", project, err)
	}
	if err := os.Chmod(project, 0o700); err != nil {
		_ = os.RemoveAll(base)
		t.Fatalf("chmod temporary live scenario root %q: %v", project, err)
	}
	project, err = filepath.EvalSymlinks(project)
	if err != nil {
		_ = os.RemoveAll(base)
		t.Fatalf("canonicalize temporary live scenario root %q: %v", project, err)
	}
	registerCleanup(func() {
		if failed() {
			logf("[test-e2e] preserved failed live E2E scenario project at %s", project)
			return
		}
		current, statErr := os.Stat(base)
		if statErr != nil || !os.SameFile(current, baseIdentity) {
			t.Errorf("live scenario root changed; cleanup refused: %s", base)
			return
		}
		if removeErr := os.RemoveAll(base); removeErr != nil {
			t.Errorf("remove live scenario root %s: %v", base, removeErr)
		}
	})
	return project
}

func resolveLiveExecutable(environmentName, fallback string) (string, error) {
	path := envOrDefault(environmentName, "")
	if path == "" && fallback != "" {
		var err error
		path, err = exec.LookPath(fallback)
		if err != nil {
			return "", fmt.Errorf("required live provider launcher %q is unavailable: %w", fallback, err)
		}
	}
	if !filepath.IsAbs(path) {
		resolved, err := filepath.Abs(path)
		if err != nil {
			return "", fmt.Errorf("%s is not resolvable: %q: %w", environmentName, path, err)
		}
		path = resolved
	}
	path = filepath.Clean(path)
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("%s is not an executable file: %q: %w", environmentName, path, err)
	}
	if info.IsDir() || info.Mode()&0o111 == 0 {
		return "", fmt.Errorf("%s is not an executable file: %q", environmentName, path)
	}
	return path, nil
}

func resolveLiveDirectory(environmentName, fallback string) (string, error) {
	path := envOrDefault(environmentName, fallback)
	if !filepath.IsAbs(path) {
		resolved, err := filepath.Abs(path)
		if err != nil {
			return "", fmt.Errorf("%s is not resolvable: %q: %w", environmentName, path, err)
		}
		path = resolved
	}
	path = filepath.Clean(path)
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("%s is not a directory: %q: %w", environmentName, path, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s is not a directory: %q", environmentName, path)
	}
	return path, nil
}

func envOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func liveFixtureCommandEnvironment() []string {
	return append(os.Environ(), "PATH="+liveFixtureStartupPath(os.Getenv("PATH")))
}

func liveFixtureStartupPath(path string) string {
	// Mulgae freezes existing physical directories. Shell PATH entries can be
	// stale or alias the same directory, including GOROOT/bin added by go test.
	var startupPath []string
	for _, dir := range filepath.SplitList(path) {
		if !filepath.IsAbs(dir) {
			continue
		}
		physical, err := filepath.EvalSymlinks(dir)
		if err != nil || slices.Contains(startupPath, physical) {
			continue
		}
		info, err := os.Stat(physical)
		if err == nil && info.IsDir() {
			startupPath = append(startupPath, physical)
		}
	}
	return strings.Join(startupPath, string(os.PathListSeparator))
}

func liveReasonPresent(envelope liveCommandEnvelope, code string) bool {
	for _, reason := range envelope.Reasons {
		if reason.Code == code {
			return true
		}
	}
	return false
}

func liveRetryableReasonPresent(envelope liveCommandEnvelope, code string) bool {
	for _, reason := range envelope.Reasons {
		if reason.Code == code && reason.Retryable {
			return true
		}
	}
	return false
}

// liveFocusedAttemptRetryable grants a bounded second attempt only to the
// operational stop kinds. A transient qualification failure now surfaces as a
// retryable readiness stop, so a security-class stop never earns retry
// authority: it is a genuine transport, lifecycle, or frame-integrity violation.
func liveFocusedAttemptRetryable(envelope liveCommandEnvelope) bool {
	retryableProviderResult := liveReasonPresent(envelope, "provider_execution_failed") ||
		liveReasonPresent(envelope, "readiness_unverified") ||
		liveRetryableReasonPresent(envelope, "provider_qualification_failed")
	return retryableProviderResult && (envelope.Exit.Kind == "internal" || envelope.Exit.Kind == "readiness")
}

// liveHeartbeatRetryable grants a bounded second attempt to live heartbeat
// certification only when the CLI explicitly reports a retryable readiness stop
// for a transient provider outage or timeout. Authentication, security,
// malformed response, cleanup, and non-retryable failures never retry.
func liveHeartbeatRetryable(envelope liveCommandEnvelope) bool {
	if envelope.Exit.Kind != "readiness" {
		return false
	}
	return liveRetryableReasonPresent(envelope, "provider_failure") ||
		liveRetryableReasonPresent(envelope, "provider_timeout")
}

func liveArtifactSHA256(content []byte) string {
	sum := sha256.Sum256(content)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func validateLivePublishedEnvelope(envelope liveCommandEnvelope) error {
	if envelope.Result.SessionID == nil || envelope.Result.RunID == nil {
		return fmt.Errorf("committed P2 session or run identity is absent")
	}
	return nil
}

func normalizeLiveArtifactURI(project, uri string) (string, error) {
	if !filepath.IsAbs(uri) && filepath.Clean(uri) == uri && strings.HasPrefix(uri, ".mulgae/") {
		return filepath.ToSlash(uri), nil
	}
	parsed, err := url.Parse(uri)
	if err != nil || parsed.Scheme != "file" || parsed.Host != "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !filepath.IsAbs(parsed.Path) {
		return "", fmt.Errorf("URI is not a local artifact path")
	}
	projectPath, err := filepath.EvalSymlinks(project)
	if err != nil {
		return "", fmt.Errorf("resolve project: %w", err)
	}
	artifactPath, err := filepath.EvalSymlinks(parsed.Path)
	if err != nil {
		return "", fmt.Errorf("resolve artifact: %w", err)
	}
	relative, err := filepath.Rel(projectPath, artifactPath)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("artifact is outside the live project")
	}
	relative = filepath.ToSlash(relative)
	if !strings.HasPrefix(relative, ".mulgae/") {
		return "", fmt.Errorf("artifact is outside the private publication root")
	}
	return relative, nil
}

func readLiveRuntimeEvents(project string, run livePublishedRun) ([]liveRuntimeEvent, error) {
	if run.envelope.Result.SessionID == nil || run.envelope.Result.RunID == nil {
		return nil, fmt.Errorf("run has no diagnostic identity")
	}
	path := filepath.Join(project, ".mulgae", "diagnostics", *run.envelope.Result.SessionID, *run.envelope.Result.RunID, "mulgae-runtime.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read runtime diagnostic log: %w", err)
	}
	lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	events := make([]liveRuntimeEvent, 0, len(lines))
	for index, line := range lines {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var event liveRuntimeEvent
		if err := json.Unmarshal(line, &event); err != nil {
			return nil, fmt.Errorf("decode runtime diagnostic event %d: %w", index+1, err)
		}
		events = append(events, event)
	}
	return events, nil
}

func liveTerminalProcessState(state string) bool {
	return state == "succeeded" || state == "failed" || state == "timed_out"
}

func nativeLiveZCodeLaunch(argv []string, js, neutral, project, managedRoot string, priorGraphs map[string]bool) (liveZCodeLaunch, bool) {
	if len(argv) < 2 || argv[1] != js || liveArgumentValue(argv, "--cwd") != neutral ||
		!slices.Contains(argv, "--consume-auth-file") {
		return liveZCodeLaunch{}, false
	}
	authPath := liveArgumentValue(argv, "--auth-file")
	relative, ok := strings.CutPrefix(authPath, managedRoot+"/")
	parts := strings.Split(relative, "/")
	if !ok || len(parts) != 5 || !strings.HasPrefix(parts[0], "mulgae-review-namespaces-") ||
		priorGraphs[parts[0]] || !strings.HasPrefix(parts[1], "provider-zcode-") || parts[2] != "auth" ||
		!strings.HasPrefix(parts[3], "iso-") || parts[4] != "auth.json" {
		return liveZCodeLaunch{}, false
	}
	return liveZCodeLaunch{
		model: liveArgumentValue(argv, "--model"), effort: liveArgumentValue(argv, "--reasoning-effort"),
		tools: liveArgumentValue(argv, "--tool-allowlist"), graph: parts[0],
		modelSupplied: slices.Contains(argv, "--model"), effortSupplied: slices.Contains(argv, "--reasoning-effort"),
		projectBound: slices.Contains(argv, project),
	}, true
}

func liveProcessArguments(raw []byte) []string {
	if len(raw) < 5 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(raw[:4]))
	_, rest, found := bytes.Cut(raw[4:], []byte{0})
	if !found || count == 0 || count > len(rest) {
		return nil
	}
	rest = bytes.TrimLeft(rest, "\x00")
	args := make([]string, 0, count)
	for range count {
		arg, next, found := bytes.Cut(rest, []byte{0})
		if !found {
			return nil
		}
		args = append(args, string(arg))
		rest = next
	}
	return args
}

func liveArgumentValue(argv []string, option string) string {
	i := slices.Index(argv, option)
	if i >= 0 && i+1 < len(argv) {
		return argv[i+1]
	}
	return ""
}

func liveZCodeLaunchCountsMatch(counts, expected map[string]int, maxQualificationRetries int) bool {
	if len(counts) != len(expected) {
		return false
	}
	for tools, want := range expected {
		got, ok := counts[tools]
		if !ok {
			return false
		}
		if tools == "Read,Write" && maxQualificationRetries > 0 {
			if got < want || got > want+maxQualificationRetries {
				return false
			}
			continue
		}
		if got != want {
			return false
		}
	}
	return true
}

func recordLiveGateAttempt(t *testing.T, environment liveE2EEnvironment, scenario string, attempt, maximum int, arguments []string, phase string, envelope *liveCommandEnvelope, published *livePublishedRun) {
	t.Helper()
	directory := os.Getenv("MULGAE_E2E_FUNCTIONAL_EVIDENCE_DIR")
	if directory == "" {
		return
	}
	canonical, err := filepath.EvalSymlinks(directory)
	info, statErr := os.Lstat(directory)
	if err != nil || statErr != nil || !filepath.IsAbs(directory) || canonical != directory || !info.IsDir() || info.Mode().Perm() != 0o700 || strings.ContainsAny(scenario, "/\\") {
		t.Fatal("live gate evidence requires an existing canonical private directory")
	}
	binary, err := os.ReadFile(environment.binary)
	if err != nil {
		t.Fatal(err)
	}
	request, err := json.Marshal(arguments)
	if err != nil {
		t.Fatal(err)
	}
	evidence := map[string]any{"scenario": scenario, "attempt": attempt, "maximum_attempts": maximum, "phase": phase, "observed_at": time.Now().UTC().Format(time.RFC3339Nano), "binary_sha256": liveArtifactSHA256(binary), "arguments_sha256": liveArtifactSHA256(request)}
	if envelope != nil {
		evidence["exit_code"], evidence["exit_kind"] = envelope.Exit.Code, envelope.Exit.Kind
		evidence["session_id"], evidence["run_id"] = envelope.Result.SessionID, envelope.Result.RunID
		reasons := []map[string]any{}
		for _, reason := range envelope.Reasons {
			reasons = append(reasons, map[string]any{"category": reason.Category, "code": reason.Code, "retryable": reason.Retryable})
		}
		evidence["reasons"] = reasons
	}
	if published != nil {
		evidence["review_id"] = published.review.ReviewID
		evidence["source_identity_sha256"] = published.manifest.Target.SourceIdentitySHA256
		evidence["attempts"], evidence["failures"] = published.manifest.Attempts, published.manifest.Failures
		evidence["coverage_status"], evidence["structured_extraction_status"] = published.manifest.CoverageStatus, published.manifest.StructuredExtractionState
		evidence["publication_authority"], evidence["publication_status"] = published.manifest.PublicationAuthority, published.manifest.PublicationStatus
		evidence["role_report_count"], evidence["finding_count"] = len(published.manifest.RoleReports), len(published.review.Findings)
	}
	raw, err := json.MarshalIndent(evidence, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, fmt.Sprintf("%s-%d-%s.json", scenario, attempt, phase))
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.Write(append(raw, '\n'))
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		t.Fatal("live gate evidence write failed")
	}
}

func screenLiveDiagnosticToken(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "none"
	}
	if domain.SecretPattern.MatchString(trimmed) || liveDiagnosticExtraSecRe.MatchString(trimmed) {
		return "<redacted_secret>"
	}
	if domain.AbsolutePathPattern.MatchString(trimmed) || strings.ContainsAny(trimmed, "/\\\r\n\t ") {
		return "<redacted>"
	}
	if !liveDiagnosticTokenRe.MatchString(trimmed) {
		return "<redacted>"
	}
	return trimmed
}

func screenLiveDiagnosticLimitations(items []string) string {
	if len(items) == 0 {
		return "count=0 items=[]"
	}
	screened := make([]string, 0, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		switch {
		case trimmed == "":
			screened = append(screened, "empty")
		case domain.SecretPattern.MatchString(trimmed) || liveDiagnosticExtraSecRe.MatchString(trimmed):
			screened = append(screened, "<redacted_secret>")
		case domain.AbsolutePathPattern.MatchString(trimmed):
			screened = append(screened, "<redacted_path>")
		case liveDiagnosticTokenRe.MatchString(trimmed):
			screened = append(screened, trimmed)
		default:
			screened = append(screened, "<redacted_prose>")
		}
	}
	return fmt.Sprintf("count=%d items=[%s]", len(items), strings.Join(screened, ", "))
}

func screenLiveOptionalToken(value *string) string {
	if value == nil {
		return "none"
	}
	return screenLiveDiagnosticToken(*value)
}

// summarizeLiveFailureDiagnostics builds a compact, credential- and prose-screened
// summary of .mulgae/ artifacts for a failing live requirements scenario. It never
// reads or prints raw provider transcripts, private source files, or untrusted prose.
func summarizeLiveFailureDiagnostics(project string, run livePublishedRun, inspectExtractionStatus string, requirements liveRequirementsRead) string {
	var lines []string
	sessionID := run.manifest.SessionID
	if sessionID == "" && run.envelope.Result.SessionID != nil {
		sessionID = *run.envelope.Result.SessionID
	}
	runID := run.manifest.RunID
	if runID == "" && run.envelope.Result.RunID != nil {
		runID = *run.envelope.Result.RunID
	}
	lines = append(lines, fmt.Sprintf(
		"run session=%s run=%s verdict=%s coverage=%s manifest_extraction=%s review_extraction=%s inspect_extraction=%s",
		screenLiveDiagnosticToken(sessionID),
		screenLiveDiagnosticToken(runID),
		screenLiveDiagnosticToken(run.manifest.ContentVerdict),
		screenLiveDiagnosticToken(run.manifest.CoverageStatus),
		screenLiveDiagnosticToken(run.manifest.StructuredExtractionState),
		screenLiveDiagnosticToken(run.review.StructuredExtractionStatus),
		screenLiveDiagnosticToken(inspectExtractionStatus),
	))

	reqParts := make([]string, 0, len(requirements.Items))
	for _, item := range requirements.Items {
		reqParts = append(reqParts, fmt.Sprintf(
			"%s(owner=%s,verdict=%s,origin=%s,reason=%s)",
			screenLiveDiagnosticToken(item.ID),
			screenLiveDiagnosticToken(item.OwnerRole),
			screenLiveDiagnosticToken(item.Verdict),
			screenLiveDiagnosticToken(item.Origin),
			screenLiveDiagnosticToken(item.Reason),
		))
	}
	lines = append(lines, fmt.Sprintf(
		"requirements availability=%s evaluated=%d selected=%d items=[%s]",
		screenLiveDiagnosticToken(requirements.Availability),
		requirements.Evaluated,
		requirements.Selected,
		strings.Join(reqParts, ", "),
	))

	lines = append(lines, "review_limitations "+screenLiveDiagnosticLimitations(run.review.Limitations))
	for _, outcome := range run.review.RoleOutcomes {
		lines = append(lines, fmt.Sprintf(
			"role_outcome role=%s outcome=%s provider=%s selected_via=%s attempt=%s failure_reason=%s limitations=(%s)",
			screenLiveDiagnosticToken(outcome.Role),
			screenLiveDiagnosticToken(outcome.Outcome),
			screenLiveOptionalToken(outcome.ProviderInstance),
			screenLiveOptionalToken(outcome.SelectedVia),
			screenLiveOptionalToken(outcome.AttemptID),
			screenLiveOptionalToken(outcome.FailureReason),
			screenLiveDiagnosticLimitations(outcome.Limitations),
		))
	}

	validation := run.review.Validation
	lines = append(lines, fmt.Sprintf(
		"validation status=%s schema=%s semantic=%s evidence=%s",
		screenLiveDiagnosticToken(validation.Status),
		screenLiveDiagnosticToken(validation.SchemaValidation),
		screenLiveDiagnosticToken(validation.SemanticValidation),
		screenLiveDiagnosticToken(validation.EvidenceValidation),
	))

	slotByInvocationID := map[string]string{}
	for _, attempt := range run.manifest.Attempts {
		lines = append(lines, fmt.Sprintf(
			"attempt id=%s role=%s provider=%s state=%s invocations=%d parse=%s validation=%s",
			screenLiveDiagnosticToken(attempt.AttemptID),
			screenLiveDiagnosticToken(attempt.Role),
			screenLiveDiagnosticToken(attempt.ProviderInstance),
			screenLiveDiagnosticToken(attempt.State),
			attempt.InvocationCount,
			screenLiveDiagnosticToken(attempt.ParseState),
			screenLiveDiagnosticToken(attempt.ValidationState),
		))
		if sessionID == "" || runID == "" || attempt.AttemptID == "" {
			continue
		}
		for _, invName := range []string{"001-initial", "002-extract"} {
			statusPath := filepath.Join(project, ".mulgae", "diagnostics", sessionID, runID, "attempts", attempt.AttemptID, "invocations", invName, "status.json")
			raw, err := os.ReadFile(statusPath)
			if err != nil {
				continue
			}
			var status liveInvocationStatus
			if err := json.Unmarshal(raw, &status); err != nil {
				lines = append(lines, fmt.Sprintf("invocation attempt=%s slot=%s decode_error=invalid_json", screenLiveDiagnosticToken(attempt.AttemptID), invName))
				continue
			}
			if status.InvocationID != "" {
				slotByInvocationID[status.InvocationID] = invName
			}
			if status.ExecutionInvocationID != "" {
				slotByInvocationID[status.ExecutionInvocationID] = invName
			}
			exitText := "none"
			if status.ExitCode != nil {
				exitText = fmt.Sprintf("%d", *status.ExitCode)
			}
			protoPhase, protoTerminal, protoErr := "none", "none", "none"
			if status.Protocol != nil {
				protoPhase = screenLiveDiagnosticToken(status.Protocol.Phase)
				protoTerminal = screenLiveDiagnosticToken(status.Protocol.Terminal)
				protoErr = screenLiveOptionalToken(status.Protocol.ProviderErrorCode)
			}
			lines = append(lines, fmt.Sprintf(
				"invocation attempt=%s slot=%s inv_id=%s exec_inv_id=%s purpose=%s process_state=%s parse_state=%s validation_state=%s termination=%s exit_code=%s proto_phase=%s proto_terminal=%s proto_err=%s",
				screenLiveDiagnosticToken(attempt.AttemptID),
				invName,
				screenLiveDiagnosticToken(status.InvocationID),
				screenLiveDiagnosticToken(status.ExecutionInvocationID),
				screenLiveDiagnosticToken(status.Purpose),
				screenLiveDiagnosticToken(status.ProcessState),
				screenLiveDiagnosticToken(status.ParseState),
				screenLiveDiagnosticToken(status.ValidationState),
				screenLiveDiagnosticToken(status.Termination),
				exitText,
				protoPhase,
				protoTerminal,
				protoErr,
			))
		}
	}

	for _, failure := range run.manifest.Failures {
		lines = append(lines, fmt.Sprintf(
			"manifest_failure class=%s stage=%s reason=%s attempt=%s",
			screenLiveDiagnosticToken(failure.Class),
			screenLiveDiagnosticToken(failure.Stage),
			screenLiveDiagnosticToken(failure.ReasonCode),
			screenLiveOptionalToken(failure.AttemptID),
		))
	}

	events, err := readLiveRuntimeEvents(project, run)
	if err != nil {
		lines = append(lines, "runtime_events unavailable")
		return strings.Join(lines, "\n")
	}
	matched := 0
	for _, event := range events {
		slot := slotByInvocationID[event.InvocationID]
		if slot == "" {
			slot = slotByInvocationID[event.ExecutionInvocationID]
		}
		relevant := slot != "" || event.Cause != "" || event.Failure != ""
		if !relevant {
			continue
		}
		if slot == "" {
			slot = "other"
		}
		matched++
		exitText := "none"
		if event.ExitCode != nil {
			exitText = fmt.Sprintf("%d", *event.ExitCode)
		}
		lines = append(lines, fmt.Sprintf(
			"runtime_event slot=%s event=%s component=%s operation=%s role=%s attempt=%s inv=%s exec_inv=%s outcome=%s cause=%s failure=%s state=%s termination=%s exit_code=%s proto_phase=%s proto_terminal=%s",
			slot,
			screenLiveDiagnosticToken(event.Event),
			screenLiveDiagnosticToken(event.Component),
			screenLiveDiagnosticToken(event.Operation),
			screenLiveDiagnosticToken(event.Role),
			screenLiveDiagnosticToken(event.AttemptID),
			screenLiveDiagnosticToken(event.InvocationID),
			screenLiveDiagnosticToken(event.ExecutionInvocationID),
			screenLiveDiagnosticToken(event.Outcome),
			screenLiveDiagnosticToken(event.Cause),
			screenLiveDiagnosticToken(event.Failure),
			screenLiveDiagnosticToken(event.State),
			screenLiveDiagnosticToken(event.Termination),
			exitText,
			screenLiveDiagnosticToken(event.ProtocolPhase),
			screenLiveDiagnosticToken(event.ProtocolTerminal),
		))
	}
	if matched == 0 {
		lines = append(lines, "runtime_events matched=0")
	}
	return strings.Join(lines, "\n")
}

func TestLiveRetryableReasonRequiresMatchingCodeAndAuthority(t *testing.T) {
	envelope := liveCommandEnvelope{}
	envelope.Reasons = append(envelope.Reasons, liveReason{Code: "provider_qualification_failed", Retryable: true})
	if !liveRetryableReasonPresent(envelope, "provider_qualification_failed") ||
		liveRetryableReasonPresent(envelope, "readiness_unverified") {
		t.Fatal("retryable qualification reason authority was not matched exactly")
	}
	envelope.Reasons[0].Retryable = false
	if liveRetryableReasonPresent(envelope, "provider_qualification_failed") {
		t.Fatal("non-retryable qualification reason granted retry authority")
	}
}

func TestLiveHeartbeatRetryableRequiresRetryableProviderStop(t *testing.T) {
	for _, tc := range []struct {
		name     string
		exitKind string
		reason   liveReason
		want     bool
	}{
		{"retryable provider_failure readiness", "readiness", liveReason{Code: "provider_failure", Retryable: true}, true},
		{"retryable provider_timeout readiness", "readiness", liveReason{Code: "provider_timeout", Retryable: true}, true},
		{"non-retryable provider_failure", "readiness", liveReason{Code: "provider_failure", Retryable: false}, false},
		{"retryable provider_failure wrong exit kind", "security", liveReason{Code: "provider_failure", Retryable: true}, false},
		{"authentication_required never retries", "readiness", liveReason{Code: "authentication_required", Retryable: true}, false},
		{"malformed_response never retries", "readiness", liveReason{Code: "heartbeat_response_malformed", Retryable: true}, false},
		{"cleanup failure never retries", "readiness", liveReason{Code: "heartbeat_cleanup_failed", Retryable: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := liveCommandEnvelope{}
			env.Exit.Kind = tc.exitKind
			env.Reasons = []liveReason{tc.reason}
			if got := liveHeartbeatRetryable(env); got != tc.want {
				t.Fatalf("liveHeartbeatRetryable(%s) = %t, want %t", tc.name, got, tc.want)
			}
		})
	}
}

func TestLivePrerequisitePathsFailClosed(t *testing.T) {
	root := t.TempDir()
	executable := filepath.Join(root, "provider")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	nonExecutable := filepath.Join(root, "not-executable")
	if err := os.WriteFile(nonExecutable, []byte("provider\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Run("executable/override_without_path_launcher", func(t *testing.T) {
		t.Setenv("PATH", "")
		t.Setenv("MULGAE_E2E_TEST_EXECUTABLE", executable)
		path, err := resolveLiveExecutable("MULGAE_E2E_TEST_EXECUTABLE", "grok")
		if err != nil || path != executable {
			t.Fatalf("resolveLiveExecutable returned %q, %v; want %q", path, err, executable)
		}
	})
	for _, test := range []struct {
		name  string
		path  string
		valid bool
	}{
		{name: "executable", path: executable, valid: true},
		{name: "missing", path: filepath.Join(root, "missing")},
		{name: "directory", path: root},
		{name: "non-executable", path: nonExecutable},
	} {
		t.Run("executable/"+test.name, func(t *testing.T) {
			t.Setenv("MULGAE_E2E_TEST_EXECUTABLE", test.path)
			_, err := resolveLiveExecutable("MULGAE_E2E_TEST_EXECUTABLE", "")
			if (err == nil) != test.valid {
				t.Fatalf("resolveLiveExecutable(%q) error = %v, valid=%t", test.path, err, test.valid)
			}
		})
	}
	for _, test := range []struct {
		name  string
		path  string
		valid bool
	}{
		{name: "directory", path: root, valid: true},
		{name: "missing", path: filepath.Join(root, "missing")},
		{name: "file", path: executable},
	} {
		t.Run("directory/"+test.name, func(t *testing.T) {
			t.Setenv("MULGAE_E2E_TEST_DIRECTORY", test.path)
			_, err := resolveLiveDirectory("MULGAE_E2E_TEST_DIRECTORY", "")
			if (err == nil) != test.valid {
				t.Fatalf("resolveLiveDirectory(%q) error = %v, valid=%t", test.path, err, test.valid)
			}
		})
	}
}

func TestLiveFixtureCommandEnvironmentCanonicalizesStartupPath(t *testing.T) {
	root := binaryfixture.CanonicalTestTempDir(t)
	first, second := filepath.Join(root, "first"), filepath.Join(root, "second")
	for _, path := range []string{first, second} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(first, alias); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	separator := string(os.PathListSeparator)
	t.Setenv("PATH", strings.Join([]string{alias, "", filepath.Join(root, "missing"), "relative", file, second, first}, separator))

	command := exec.Cmd{Env: liveFixtureCommandEnvironment()}
	want := "PATH=" + strings.Join([]string{first, second}, separator)
	if !slices.Contains(command.Environ(), want) {
		t.Fatalf("child PATH does not contain the expected canonical directory list %q", want)
	}
}

func TestLiveUnavailableWorkflowStagesDoNotGainRetryAuthority(t *testing.T) {
	for _, test := range []struct {
		name     string
		exitKind string
		reason   liveReason
		retry    bool
	}{
		{name: "provider execution transient", exitKind: "internal", reason: liveReason{Code: "provider_execution_failed"}, retry: true},
		{name: "readiness transient", exitKind: "readiness", reason: liveReason{Code: "readiness_unverified"}, retry: true},
		{name: "qualified transient", exitKind: "readiness", reason: liveReason{Code: "provider_qualification_failed", Retryable: true}, retry: true},
		{name: "login required", exitKind: "readiness", reason: liveReason{Code: "provider_login_required"}},
		{name: "configuration unavailable", exitKind: "configuration", reason: liveReason{Code: "configuration_invalid"}},
		{name: "artifact unavailable", exitKind: "artifact", reason: liveReason{Code: "artifact_unavailable"}},
		{name: "security rejected", exitKind: "security", reason: liveReason{Category: "security", Code: "security_rejected"}},
		{name: "security qualification stop", exitKind: "security", reason: liveReason{Category: "security", Code: "provider_qualification_failed"}, retry: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			envelope := liveCommandEnvelope{Reasons: []liveReason{test.reason}}
			envelope.Exit.Kind = test.exitKind
			if got := liveFocusedAttemptRetryable(envelope); got != test.retry {
				t.Fatalf("liveFocusedAttemptRetryable() = %t, want %t for %#v", got, test.retry, envelope)
			}
		})
	}
}

func TestLiveChildWorkflowRequiresCommittedIdentity(t *testing.T) {
	sessionID := "s_019f5a09-5eec-7001-8001-000000000001"
	runID := "r_019f5a09-5eec-7001-8001-000000000001"
	complete := liveCommandEnvelope{}
	complete.Result.SessionID = &sessionID
	complete.Result.RunID = &runID
	if err := validateLivePublishedEnvelope(complete); err != nil {
		t.Fatalf("complete child identity rejected: %v", err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*liveCommandEnvelope)
	}{
		{name: "missing session", mutate: func(value *liveCommandEnvelope) { value.Result.SessionID = nil }},
		{name: "missing run", mutate: func(value *liveCommandEnvelope) { value.Result.RunID = nil }},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := complete
			test.mutate(&candidate)
			if err := validateLivePublishedEnvelope(candidate); err == nil {
				t.Fatal("incomplete child workflow envelope was accepted")
			}
		})
	}
}

func TestLiveArtifactURINormalizationIsProjectBound(t *testing.T) {
	project := t.TempDir()
	artifact := filepath.Join(project, ".mulgae", "session", "manifest.json")
	if err := os.MkdirAll(filepath.Dir(artifact), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artifact, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{
		".mulgae/session/manifest.json",
		(&url.URL{Scheme: "file", Path: artifact}).String(),
	} {
		got, err := normalizeLiveArtifactURI(project, value)
		if err != nil || got != ".mulgae/session/manifest.json" {
			t.Fatalf("normalizeLiveArtifactURI(%q) = %q, %v", value, got, err)
		}
	}
	for _, value := range []string{
		"../manifest.json",
		"file://remote.example/private/manifest.json",
		(&url.URL{Scheme: "file", Path: filepath.Join(filepath.Dir(project), "outside.json")}).String(),
	} {
		if _, err := normalizeLiveArtifactURI(project, value); err == nil {
			t.Fatalf("unsafe artifact URI %q was accepted", value)
		}
	}
}

func TestLiveTerminalProcessStateAcceptsCompletedProcesses(t *testing.T) {
	for _, state := range []string{"succeeded", "failed", "timed_out"} {
		if !liveTerminalProcessState(state) {
			t.Fatalf("terminal process state %q was rejected", state)
		}
	}
	for _, state := range []string{"", "pending", "running"} {
		if liveTerminalProcessState(state) {
			t.Fatalf("non-terminal process state %q was accepted", state)
		}
	}
}

func TestLiveZCodeLaunchCountMatching(t *testing.T) {
	cases := []struct {
		name                    string
		counts                  map[string]int
		expected                map[string]int
		maxQualificationRetries int
		want                    bool
	}{
		{
			name:                    "exact_match_zero_retries",
			counts:                  map[string]int{"Read,Write": 1, "Read,Bash,Write": 1},
			expected:                map[string]int{"Read,Write": 1, "Read,Bash,Write": 1},
			maxQualificationRetries: 0,
			want:                    true,
		},
		{
			name:                    "rejects_plus_one_with_zero_retries",
			counts:                  map[string]int{"Read,Write": 2},
			expected:                map[string]int{"Read,Write": 1},
			maxQualificationRetries: 0,
			want:                    false,
		},
		{
			name:                    "accepts_single_attempt_with_one_retry_budget",
			counts:                  map[string]int{"Read,Write": 1},
			expected:                map[string]int{"Read,Write": 1},
			maxQualificationRetries: 1,
			want:                    true,
		},
		{
			name:                    "accepts_bounded_retry_with_one_retry_budget",
			counts:                  map[string]int{"Read,Write": 2},
			expected:                map[string]int{"Read,Write": 1},
			maxQualificationRetries: 1,
			want:                    true,
		},
		{
			name:                    "rejects_zero_count_with_one_retry_budget",
			counts:                  map[string]int{"Read,Write": 0},
			expected:                map[string]int{"Read,Write": 1},
			maxQualificationRetries: 1,
			want:                    false,
		},
		{
			name:                    "rejects_exceeding_retry_budget",
			counts:                  map[string]int{"Read,Write": 3},
			expected:                map[string]int{"Read,Write": 1},
			maxQualificationRetries: 1,
			want:                    false,
		},
		{
			name:                    "rejects_extra_allowlist_key",
			counts:                  map[string]int{"Read,Write": 1, "Read,Bash,Write": 1},
			expected:                map[string]int{"Read,Write": 1},
			maxQualificationRetries: 1,
			want:                    false,
		},
		{
			name:                    "rejects_wrong_allowlist_key",
			counts:                  map[string]int{"Read,Grep,Glob,Write": 1},
			expected:                map[string]int{"Read,Write": 1},
			maxQualificationRetries: 1,
			want:                    false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := liveZCodeLaunchCountsMatch(tc.counts, tc.expected, tc.maxQualificationRetries); got != tc.want {
				t.Fatalf("liveZCodeLaunchCountsMatch(%v, %v, %d) = %t, want %t", tc.counts, tc.expected, tc.maxQualificationRetries, got, tc.want)
			}
		})
	}
}

// The live observer matches the production reviewer home and admission path.
// This check keeps private process environment outside the parsed arguments.
func TestLiveZCodeLaunchMetadataKeepsScenarioGraph(t *testing.T) {
	const js = "/operator/bin/herdr-zcode-app.mjs"
	const neutral = "/operator/.mulgae/home"
	const source = "/fixture/project"
	const managed = "/private/tmp/mulgae-provider-namespaces-501"
	const graph = "mulgae-review-namespaces-123"
	auth := managed + "/" + graph + "/provider-zcode-logic-abcd/auth/iso-term-abcd/auth.json"
	arguments := []string{"/usr/bin/node", js, "--cwd", neutral, "--auth-file", auth,
		"--consume-auth-file", "--additional-dir", source, "--tool-allowlist", "Read,Bash,Write"}
	var raw [4]byte
	binary.LittleEndian.PutUint32(raw[:], uint32(len(arguments)))
	data := append(raw[:], []byte("/usr/bin/node\x00\x00"+strings.Join(arguments, "\x00")+"\x00--model\x00private-env\x00")...)
	parsed := liveProcessArguments(data)
	launch, ok := nativeLiveZCodeLaunch(parsed, js, neutral, source, managed, nil)
	if !ok || launch.graph != graph || !launch.projectBound || launch.modelSupplied || launch.effortSupplied || launch.tools != "Read,Bash,Write" {
		t.Fatal("managed native process did not preserve the expected omitted-flag and project binding")
	}
	if _, ok := nativeLiveZCodeLaunch(parsed, js, neutral, source, managed, map[string]bool{graph: true}); ok {
		t.Fatal("admitted a pre-existing namespace graph")
	}
}

func TestLiveGateEvidenceKeepsFailedAttemptWithoutPrivateProse(t *testing.T) {
	t.Setenv("MULGAE_E2E_FUNCTIONAL_EVIDENCE_DIR", "")
	recordLiveGateAttempt(t, liveE2EEnvironment{binary: "not-an-executable"}, "disabled", 1, 2, nil, "started", nil, nil)
	directory := binaryfixture.CanonicalTestTempDir(t)
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MULGAE_E2E_FUNCTIONAL_EVIDENCE_DIR", directory)
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	environment := liveE2EEnvironment{binary: binary}
	arguments := []string{"review", "--objective", "PRIVATE_REQUEST_PROSE"}
	failed := liveCommandEnvelope{}
	failed.Exit.Code, failed.Exit.Kind = 7, "readiness"
	failed.Reasons = []liveReason{{Category: "readiness", Code: "provider_qualification_failed", Message: "PRIVATE_DIAGNOSTIC_PROSE", Retryable: true}}
	recordLiveGateAttempt(t, environment, "fixture", 1, 2, arguments, "started", nil, nil)
	recordLiveGateAttempt(t, environment, "fixture", 1, 2, arguments, "terminal", &failed, nil)
	recordLiveGateAttempt(t, environment, "fixture", 2, 2, arguments, "started", nil, nil)
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 3 {
		t.Fatal("failed first attempt was overwritten or omitted")
	}
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		if err != nil || strings.Contains(string(raw), "PRIVATE_") {
			t.Fatal("request or diagnostic prose entered compact gate evidence")
		}
	}
	raw, err := os.ReadFile(filepath.Join(directory, "fixture-1-terminal.json"))
	if err != nil {
		t.Fatal(err)
	}
	var terminal map[string]any
	if json.Unmarshal(raw, &terminal) != nil || terminal["exit_code"] != float64(7) || terminal["reasons"].([]any)[0].(map[string]any)["code"] != "provider_qualification_failed" {
		t.Fatal("real exit or typed failed-attempt outcome was lost")
	}
}

func TestLiveScenarioProjectRootAllocation(t *testing.T) {
	t.Run("sanitize_strips_slashes_spaces_and_unsafe_chars", func(t *testing.T) {
		got := sanitizeLiveScenarioName("TestFoo/sub bar/baz:qux *")
		if got != "TestFoo-sub-bar-baz-qux" || strings.ContainsAny(got, "/ :") {
			t.Fatalf("sanitizeLiveScenarioName = %q", got)
		}
		if empty := sanitizeLiveScenarioName("///   ..."); empty != "scenario" {
			t.Fatalf("sanitizeLiveScenarioName(empty) = %q, want scenario", empty)
		}
	})

	t.Run("preserved_root_sequential_and_sanitized", func(t *testing.T) {
		root := binaryfixture.CanonicalTestTempDir(t)
		t.Setenv("MULGAE_E2E_PROJECT_ROOT", root)
		var first, second string
		t.Run("child with spaces/and slashes", func(t *testing.T) {
			first = allocateLiveScenarioProjectRoot(t)
			second = allocateLiveScenarioProjectRoot(t)
		})
		if first == second || filepath.Dir(first) != root || filepath.Dir(second) != root {
			t.Fatalf("expected distinct children under %q, got %q and %q", root, first, second)
		}
		for _, dir := range []string{first, second} {
			base := filepath.Base(dir)
			if strings.ContainsAny(base, "/ ") {
				t.Fatalf("unsanitized scenario dir name: %q", base)
			}
			if !regexp.MustCompile(`^[0-9]{2,}-[A-Za-z0-9._-]+$`).MatchString(base) {
				t.Fatalf("scenario dir name lacks sequential prefix: %q", base)
			}
			info, err := os.Stat(dir)
			if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
				t.Fatalf("expected preserved mode-0700 directory %q: info=%v err=%v", dir, info, err)
			}
			resolved, err := filepath.EvalSymlinks(dir)
			if err != nil || resolved != dir {
				t.Fatalf("allocated root %q is not canonical (%q, %v)", dir, resolved, err)
			}
		}
	})

	t.Run("unset_root_cleans_on_pass", func(t *testing.T) {
		t.Setenv("MULGAE_E2E_PROJECT_ROOT", "")
		var created string
		t.Run("passing/sub test", func(t *testing.T) {
			created = allocateLiveScenarioProjectRoot(t)
			info, err := os.Stat(created)
			if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
				t.Fatalf("expected mode-0700 temp directory %q: info=%v err=%v", created, info, err)
			}
			if strings.ContainsAny(filepath.Base(created), "/ ") {
				t.Fatalf("unsanitized temp scenario dir name: %q", filepath.Base(created))
			}
		})
		if _, err := os.Stat(filepath.Dir(created)); !os.IsNotExist(err) {
			t.Fatalf("passing scenario root survived cleanup: %q (err=%v)", created, err)
		}
	})

	t.Run("unset_root_preserves_and_logs_on_fail", func(t *testing.T) {
		t.Setenv("MULGAE_E2E_PROJECT_ROOT", "")
		var cleanups []func()
		var logs []string
		created := allocateLiveScenarioProjectRootWithHooks(
			t,
			func() bool { return true },
			func(fn func()) { cleanups = append(cleanups, fn) },
			func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) },
		)
		defer func() { _ = os.RemoveAll(filepath.Dir(created)) }()

		sentinel := filepath.Join(created, ".mulgae", "sentinel.json")
		if err := os.MkdirAll(filepath.Dir(sentinel), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sentinel, []byte(`{"kept":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		for index := len(cleanups) - 1; index >= 0; index-- {
			cleanups[index]()
		}
		if _, err := os.Stat(sentinel); err != nil {
			t.Fatalf("failing scenario .mulgae/ artifact was deleted: %v", err)
		}
		if !slices.ContainsFunc(logs, func(line string) bool { return strings.Contains(line, created) }) {
			t.Fatalf("failing scenario cleanup did not log preserved path %q: logs=%v", created, logs)
		}
	})
}

func TestLiveFailureDiagnosticsSummarizer(t *testing.T) {
	project := binaryfixture.CanonicalTestTempDir(t)
	sessionID := "s_019f5a09-5eec-7001-8001-000000000010"
	runID := "r_019f5a09-5eec-7001-8001-000000000011"
	attemptID := "a_019f5a09-5eec-7001-8001-000000000012"
	initialInvID := "i_019f5a09-5eec-7001-8001-000000000101"
	extractInvID := "i_019f5a09-5eec-7001-8001-000000000102"
	provider := "zcode-logic"
	selectedVia := "primary"
	failureReason := "extraction_degraded"

	diagRunDir := filepath.Join(project, ".mulgae", "diagnostics", sessionID, runID)
	for _, spec := range []struct {
		dir    string
		status string
	}{
		{
			dir: "001-initial",
			status: fmt.Sprintf(
				`{"invocation_id":%q,"ordinal":1,"purpose":"initial","process_state":"completed","parse_state":"valid","validation_state":"valid","termination":"exited","started_at":"2026-12-21T00:00:00Z","completed_at":"2026-12-21T00:00:05Z","exit_code":0}`,
				initialInvID,
			),
		},
		{
			dir: "002-extract",
			status: fmt.Sprintf(
				`{"invocation_id":%q,"ordinal":2,"purpose":"extract","process_state":"completed","parse_state":"invalid","validation_state":"invalid","termination":"exited","started_at":"2026-12-21T00:00:06Z","completed_at":"2026-12-21T00:00:12Z","exit_code":0,"protocol":{"phase":"extract","terminal":"completed"}}`,
				extractInvID,
			),
		},
	} {
		invDir := filepath.Join(diagRunDir, "attempts", attemptID, "invocations", spec.dir)
		if err := os.MkdirAll(invDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(invDir, "status.json"), []byte(spec.status), 0o600); err != nil {
			t.Fatal(err)
		}
		// Write raw provider streams containing secrets/private source to prove they are never read or logged.
		if err := os.WriteFile(filepath.Join(invDir, "stdout.raw"), []byte("RAW_TRANSCRIPT_SECRET api_key=sk-proj-secret12345678901234567890"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(invDir, "stderr.raw"), []byte("RAW_STDERR_PRIVATE_SOURCE Authorization: Bearer topsecretvalue"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Production runtime events carry real i_<uuidv7> invocation IDs and may omit
	// cause (e.g. answer_omitted). Verify both 001-initial and 002-extract are
	// correlated through status.json invocation_id even when cause is empty.
	runtimeLog := strings.Join([]string{
		`{"event":"invocation_completed","component":"review","operation":"initial","role":"logic","attempt_id":"` + attemptID + `","invocation_id":"` + initialInvID + `","outcome":"succeeded","termination":"exited","exit_code":0,"msg":"PRIVATE_INITIAL_MSG Bearer secret_token_abc"}`,
		`{"event":"invocation_completed","component":"extraction","operation":"extract","role":"logic","attempt_id":"` + attemptID + `","invocation_id":"` + extractInvID + `","outcome":"completed","termination":"exited","exit_code":0,"protocol_phase":"extract","protocol_terminal":"completed","msg":"PRIVATE_EXTRACT_PROSE /Users/alice/private/file.go"}`,
		`{"event":"validation_failed","component":"extraction","operation":"validate","role":"logic","attempt_id":"` + attemptID + `","invocation_id":"` + extractInvID + `","outcome":"failed","cause":"invalid_assessment","failure":"password=hunter2"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(diagRunDir, "mulgae-runtime.jsonl"), []byte(runtimeLog), 0o600); err != nil {
		t.Fatal(err)
	}

	run := livePublishedRun{}
	run.envelope.Result.SessionID = &sessionID
	run.envelope.Result.RunID = &runID
	run.manifest.SessionID = sessionID
	run.manifest.RunID = runID
	run.manifest.ContentVerdict = "no_findings"
	run.manifest.CoverageStatus = "complete"
	run.manifest.StructuredExtractionState = "degraded"
	run.manifest.Attempts = []liveAttempt{{
		AttemptID: attemptID, Role: "logic", ProviderInstance: provider,
		SelectedAs: "primary", State: "succeeded", InvocationCount: 2,
		ParseState: "parsed", ValidationState: "degraded",
	}}
	run.manifest.Failures = []liveFailure{{
		Class: "invalid_output", Stage: "extraction", ReasonCode: "invalid_assessment", AttemptID: &attemptID,
	}}
	run.review.Validation = liveValidationState{
		Status:             "valid",
		SchemaValidation:   "passed",
		SemanticValidation: "passed",
		EvidenceValidation: "degraded",
	}
	run.review.StructuredExtractionStatus = "degraded"
	run.review.Limitations = []string{
		"extraction_degraded",
		"Private provider prose leaking api_key=sk-proj-123456789012345678901234",
		"Checked /Users/alice/secret/repo.go line 4",
		"Provider could not read the unstaged file because of sandbox",
	}
	run.review.RoleOutcomes = []liveRoleOutcome{{
		Role: "logic", Outcome: "degraded", AttemptID: &attemptID,
		ProviderInstance: &provider, SelectedVia: &selectedVia, FailureReason: &failureReason,
		Limitations: []string{"AKIAIOSFODNN7EXAMPLE", "-----BEGIN PRIVATE KEY-----", "answer_omitted"},
	}}
	requirements := liveRequirementsRead{
		Availability: "evaluated",
		Selected:     1,
		Evaluated:    0,
		Items: []liveRequirementItem{{
			ID: "INDEX-MARKER", OwnerRole: "logic", Verdict: "unverified",
			Origin: "mulgae_derived", Reason: "answer_omitted",
		}},
	}

	summary := summarizeLiveFailureDiagnostics(project, run, "degraded", requirements)

	for _, want := range []string{
		"INDEX-MARKER(owner=logic,verdict=unverified,origin=mulgae_derived,reason=answer_omitted)",
		"inspect_extraction=degraded",
		"evidence=degraded",
		"slot=001-initial inv_id=" + initialInvID,
		"slot=002-extract inv_id=" + extractInvID + " exec_inv_id=none purpose=extract process_state=completed parse_state=invalid validation_state=invalid termination=exited exit_code=0",
		"runtime_event slot=001-initial event=invocation_completed",
		"runtime_event slot=002-extract event=invocation_completed",
		"inv=" + initialInvID,
		"inv=" + extractInvID,
		"cause=invalid_assessment",
		"extraction_degraded",
		"answer_omitted",
		"<redacted_secret>",
		"<redacted_prose>",
		"<redacted_path>",
	} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary missing expected diagnostic token %q:\n%s", want, summary)
		}
	}
	for _, forbidden := range []string{
		"RAW_TRANSCRIPT_SECRET",
		"RAW_STDERR_PRIVATE_SOURCE",
		"PRIVATE_INITIAL_MSG",
		"PRIVATE_EXTRACT_PROSE",
		"sk-proj-",
		"topsecretvalue",
		"secret_token_abc",
		"hunter2",
		"AKIAIOSFODNN7EXAMPLE",
		"BEGIN PRIVATE KEY",
		"/Users/alice/",
		"Private provider prose",
		"Provider could not read",
	} {
		if strings.Contains(summary, forbidden) {
			t.Errorf("summary leaked forbidden secret or private prose %q:\n%s", forbidden, summary)
		}
	}
}
