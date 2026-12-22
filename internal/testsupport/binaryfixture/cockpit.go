//go:build darwin && arm64

package binaryfixture

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/strictjson"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
)

var RunsPathOnly = []string{"PATH=/usr/bin:/bin"}

type RunsFixture struct {
	T      *testing.T
	Source string
	Binary string
	Native string
}

type RunsResult struct {
	ProjectRef     *string          `json:"project_ref"`
	ProjectBinding *string          `json:"project_binding"`
	Runs           []map[string]any `json:"runs"`
	OmittedCount   *int             `json:"omitted_count"`
	NextCursor     *string          `json:"next_cursor"`
	Revision       *string          `json:"revision"`
}

type RunsEnvelope struct {
	Exit struct {
		Code int `json:"code"`
	} `json:"exit"`
	Reasons []struct {
		Code string `json:"code"`
	} `json:"reasons"`
	Result RunsResult `json:"result"`
}

func (result RunsResult) Row(id string) (map[string]any, bool) {
	for _, row := range result.Runs {
		if row["run_id"] == id {
			return row, true
		}
	}
	return nil, false
}

func (fixture RunsFixture) Provider(providers, mode, barrier string) ([]string, string) {
	t := fixture.T
	t.Helper()
	bundle, node, launcher := FakeZCodeAppPaths(providers)
	BuildFakeZCodeWithReport(t, fixture.Source, node, launcher, filepath.Join(CanonicalTestTempDir(t), "provider.jsonl"), mode, barrier, FakeZCodeReportTemplate)
	return IsolatedMulgaeEnvWith(t, fixture.Native, providers), bundle
}

func RunsTree(t testing.TB, root string) map[string]string {
	t.Helper()
	result := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && path == root {
			return filepath.SkipAll
		}
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		value := info.Mode().String() + " " + info.ModTime().UTC().Format(time.RFC3339Nano)
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(raw)
			value += " " + hex.EncodeToString(sum[:])
		}
		result[path] = value
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func DecodeRuns(t testing.TB, result BinaryResult) RunsEnvelope {
	t.Helper()
	var envelope RunsEnvelope
	if err := json.Unmarshal(result.Stdout, &envelope); err != nil {
		t.Fatalf("runs list output: %v %s %s", err, result.Stdout, result.Stderr)
	}
	return envelope
}

func (fixture RunsFixture) List(project string, arguments ...string) RunsEnvelope {
	t := fixture.T
	t.Helper()
	artifacts := filepath.Join(project, ".mulgae")
	before := RunsTree(t, artifacts)
	flagged := append(append([]string{"runs", "list", "--output", "json"}, arguments...), "--project-root", project)
	outside := RunMulgaeBinaryWithEnv(t, fixture.Binary, CanonicalTestTempDir(t), RunsPathOnly, flagged...)
	inside := RunMulgaeBinaryWithEnv(t, fixture.Binary, project, RunsPathOnly, append([]string{"runs", "list", "--output", "json"}, arguments...)...)
	if after := RunsTree(t, artifacts); !reflect.DeepEqual(before, after) {
		t.Fatalf("runs list %v changed the artifact tree", arguments)
	}
	outsideEnvelope, insideEnvelope := DecodeRuns(t, outside), DecodeRuns(t, inside)
	if outside.ExitCode != inside.ExitCode || !reflect.DeepEqual(outsideEnvelope.Result, insideEnvelope.Result) || len(outside.Stderr) != len(inside.Stderr) {
		t.Fatalf("runs list %v differs by cwd:\n out %d %s\n  in %d %s", arguments, outside.ExitCode, outside.Stdout, inside.ExitCode, inside.Stdout)
	}
	if outside.ExitCode == 0 {
		if strings.Contains(string(outside.Stdout), project) {
			t.Fatalf("runs list output names the project root: %s", outside.Stdout)
		}
	}
	return outsideEnvelope
}

func (fixture RunsFixture) Review(project string, environment []string, exit int, arguments ...string) string {
	t := fixture.T
	t.Helper()
	result := RunMulgaeBinaryWithEnv(t, fixture.Binary, project, environment, append(arguments, "--output", "json")...)
	var envelope struct {
		Result struct {
			RunID *string `json:"run_id"`
		} `json:"result"`
	}
	if err := json.Unmarshal(result.Stdout, &envelope); err != nil || result.ExitCode != exit || envelope.Result.RunID == nil {
		LogFakeProviderPanic(t, project)
		t.Fatalf("review %v: exit %d (want %d) stdout %s stderr %s", arguments, result.ExitCode, exit, result.Stdout, result.Stderr)
	}
	return *envelope.Result.RunID
}

func (fixture RunsFixture) Status(project, runID string) (int, map[string]any) {
	t := fixture.T
	t.Helper()
	result := RunMulgaeBinaryWithEnv(t, fixture.Binary, project, RunsPathOnly, "status", "--run", runID, "--output", "json")
	var envelope struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(result.Stdout, &envelope); err != nil {
		t.Fatalf("status %s: %v %s %s", runID, err, result.Stdout, result.Stderr)
	}
	return result.ExitCode, envelope.Result
}

func GitText(t testing.TB, directory string, arguments ...string) string {
	t.Helper()
	command := exec.Command("/usr/bin/git", arguments...)
	command.Dir = directory
	output, err := command.Output()
	if err != nil {
		t.Fatalf("git %v: %v", arguments, err)
	}
	return strings.TrimSpace(string(output))
}

func RunsProjectRefOracle(t testing.TB, directory string) string {
	t.Helper()
	common := GitText(t, directory, "rev-parse", "--path-format=absolute", "--git-common-dir")
	command := exec.Command("/bin/realpath", common)
	output, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(string(output))))
	return "aq:git:repo:" + hex.EncodeToString(sum[:])
}

func CommitReviewTarget(t testing.TB, project string) {
	t.Helper()
	RunTestCommand(t, project, "git", "add", "review.go")
	RunTestCommand(t, project, "git", "-c", "user.name=Mulgae E2E", "-c", "user.email=mulgae-e2e@example.invalid", "commit", "-m", "review target")
}

func NewDiagnosticRun(t testing.TB, project string, action func()) string {
	t.Helper()
	before := DiagnosticRunIDs(t, project)
	action()
	for id := range DiagnosticRunIDs(t, project) {
		if _, old := before[id]; !old {
			return id
		}
	}
	t.Fatal("the review left no diagnostic run")
	return ""
}

func DiagnosticRunIDs(t testing.TB, project string) map[string]string {
	t.Helper()
	runs := map[string]string{}
	sessions, _ := filepath.Glob(filepath.Join(project, ".mulgae", "diagnostics", "s_*", "r_*"))
	for _, path := range sessions {
		runs[filepath.Base(path)] = filepath.Base(filepath.Dir(path))
	}
	return runs
}

func InterruptQueuedReview(t *testing.T, binary, project string, environment []string, holderExit int, target ...string) string {
	t.Helper()
	controller := haeparifixture.New(t)
	unblock := controller.PauseNextRelease()
	defer unblock()
	queue := WithHaepariHome(environment, controller.Home)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	arguments := append(append([]string{"review"}, target...), "--roles", "logic", "--output", "json")
	holder := StartMulgaeBinaryWithEnv(t, ctx, binary, project, queue, arguments...)
	if err := controller.WaitFor(ctx, "release_pending:"); err != nil {
		t.Fatal(err)
	}
	run := NewDiagnosticRun(t, project, func() {
		waiting := StartMulgaeBinaryWithEnv(t, ctx, binary, project, queue, arguments...)
		if err := controller.WaitFor(ctx, "wait:request-2"); err != nil {
			t.Fatal(err)
		}
		if err := waiting.Command.Process.Signal(syscall.SIGINT); err != nil {
			t.Fatal(err)
		}
		WaitMulgaeBinary(t, waiting)
	})
	unblock()
	if result := WaitMulgaeBinary(t, holder); result.ExitCode != holderExit {
		t.Fatalf("lock holder review = %d (want %d) %s", result.ExitCode, holderExit, result.Stderr)
	}
	return run
}

func KillReviewAtBarrier(t *testing.T, binary, project string, environment []string, barrier string, target ...string) string {
	t.Helper()
	ClearProviderBarrier(t, barrier)
	own := WithHaepariHome(environment, haeparifixture.New(t).Home)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return NewDiagnosticRun(t, project, func() {
		running := StartMulgaeBinaryWithEnv(t, ctx, binary, project, own, append(append([]string{"review"}, target...), "--roles", "logic", "--output", "json")...)
		WaitForBarrier(t, barrier)
		if err := running.Command.Process.Signal(syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
		_ = running.Command.Wait()
		ReleaseProviderBarrier(t, barrier)
	})
}

// ContextRefsSentinel marks every ref recorded by context-ref tests. No native,
// human, export, or persisted surface outside the declared homes may contain it.
const ContextRefsSentinel = "zq7sent"

// ContextRefsReport gives each role one low finding on the committed head.
const ContextRefsReport = "# __ROLE__ role report\n\n```json\n" +
	`{"schema_version":"mulgae-provider-review-output.v1","summary":"One __ROLE__ finding.","completeness":"complete","limitations":[],"findings":[{"severity":"low","title":"__ROLE__ fixture finding","description":"The committed state is fixed.","evidence":[{"current":{"path":"review.go","line_start":3,"line_end":3,"side":"head","quote":"const state = \"after\"\n"}}],"recommendation":"Keep the state.","confidence":"high"}]}` + "\n```\n"

var contextRefsMask = regexp.MustCompile(`"(request_id|completed_at|started_at|created_at|updated_at)":"[^"]*"|[a-z]{1,3}_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{64}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z`)

func MaskContextRefsOutput(raw []byte) string {
	return string(contextRefsMask.ReplaceAll(raw, []byte("<masked>")))
}

func ContextRefsSequence(prefix string, count int) []string {
	values := make([]string, count)
	for index := range values {
		values[index] = fmt.Sprintf("aq:%s:%s:%02d", ContextRefsSentinel, prefix, index+1)
	}
	return values
}

func ContextRefsFlags(values []string) []string {
	flags := []string{}
	for _, value := range values {
		flags = append(flags, "--context-ref", value)
	}
	return flags
}

func AmbientDocument(refs []any) string {
	raw, _ := json.Marshal(map[string]any{"v": 1, "refs": refs})
	return string(raw)
}

func ScanSentinels(t testing.TB, label string, outputs ...[]byte) {
	t.Helper()
	for _, output := range outputs {
		if bytes.Contains(output, []byte(ContextRefsSentinel)) {
			t.Fatalf("%s output holds a context ref: %s", label, output)
		}
	}
}

func ExportMembers(t testing.TB, path string) map[string][]byte {
	t.Helper()
	reader, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Close() }()
	members := map[string][]byte{}
	for _, file := range reader.File {
		handle, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		var data bytes.Buffer
		if _, err := data.ReadFrom(handle); err != nil {
			t.Fatal(err)
		}
		_ = handle.Close()
		members[file.Name] = data.Bytes()
	}
	return members
}

type ObservationHandshake struct {
	Version     string `json:"version"`
	ReadSchemas []struct {
		Command string `json:"command"`
		Schema  string `json:"schema"`
	} `json:"read_schemas"`
	Errors []struct {
		Code     string `json:"code"`
		ExitCode int    `json:"exit_code"`
	} `json:"errors"`
}

type ObservationBinary struct {
	T         *testing.T
	Binary    string
	Validator *jsonschema.Validator
	Version   string
	Exits     map[string]int
}

type ObservedRead struct {
	BinaryResult
	Document map[string]any
}

func (read ObservedRead) Data() map[string]any {
	data, _ := read.Document["data"].(map[string]any)
	return data
}

func (read ObservedRead) Code() string {
	failure, _ := read.Document["error"].(map[string]any)
	code, _ := failure["code"].(string)
	return code
}

func (read ObservedRead) Cursor() any {
	page, _ := read.Document["page"].(map[string]any)
	return page["next_cursor"]
}

func NewObservationBinary(t *testing.T, binary string) ObservationBinary {
	t.Helper()
	validator, err := jsonschema.New(context.Background(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	versioned := RunMulgaeBinaryWithEnv(t, binary, CanonicalTestTempDir(t), RunsPathOnly, "version", "--json")
	var handshake ObservationHandshake
	if err := json.Unmarshal(versioned.Stdout, &handshake); err != nil || versioned.ExitCode != 0 || len(handshake.Errors) == 0 {
		t.Fatalf("version --json = %d %s: %v", versioned.ExitCode, versioned.Stdout, err)
	}
	o := ObservationBinary{T: t, Binary: binary, Validator: validator, Version: handshake.Version, Exits: map[string]int{}}
	for _, row := range handshake.Errors {
		o.Exits[row.Code] = row.ExitCode
	}
	return o
}

func (o ObservationBinary) Observe(root string, arguments ...string) ObservedRead {
	o.T.Helper()
	return o.Check(RunMulgaeBinaryWithEnv(o.T, o.Binary, CanonicalTestTempDir(o.T), RunsPathOnly, o.Argv(root, arguments...)...), arguments)
}

func (o ObservationBinary) Argv(root string, arguments ...string) []string {
	return append(slices.Clone(arguments), "--output", "aquarium-json", "--project-root", root)
}

func (o ObservationBinary) Check(result BinaryResult, arguments []string) ObservedRead {
	t := o.T
	t.Helper()
	read := ObservedRead{BinaryResult: result}
	if bytes.Count(result.Stdout, []byte("\n")) != 1 || !bytes.HasSuffix(result.Stdout, []byte("\n")) {
		t.Fatalf("%q: stdout is not one document: exit %d %q %q", arguments, result.ExitCode, result.Stdout, result.Stderr)
	}
	if err := strictjson.DecodeObject(result.Stdout, &read.Document); err != nil {
		t.Fatalf("%q: %v: %s", arguments, err, result.Stdout)
	}
	schema, _ := read.Document["schema"].(string)
	id, err := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-" + strings.TrimSuffix(strings.TrimPrefix(schema, "mulgae."), "/v1") + ".v1.schema.json")
	if err != nil {
		t.Fatalf("%q: schema %q: %v", arguments, schema, err)
	}
	if err := o.Validator.Validate(context.Background(), id, bytes.TrimSuffix(result.Stdout, []byte("\n"))); err != nil {
		t.Fatalf("%q: %s is invalid: %v\n%s", arguments, schema, err, result.Stdout)
	}
	if read.Document["tool_version"] != o.Version {
		t.Fatalf("%q: tool_version %v", arguments, read.Document["tool_version"])
	}
	if result.ExitCode == 0 {
		if schema == "mulgae.error/v1" {
			t.Fatalf("%q: exit 0 with an error document", arguments)
		}
		return read
	}
	code := read.Code()
	want := `{"schema":"mulgae.error/v1","tool_version":` + strconv.Quote(o.Version) + `,"error":{"code":"` + code + `","retryable":` + strconv.FormatBool(code == "request_cancelled") + "}}\n"
	if exit, ok := o.Exits[code]; !ok || exit != result.ExitCode || string(result.Stdout) != want {
		t.Fatalf("%q: exit %d with %s", arguments, result.ExitCode, result.Stdout)
	}
	return read
}

func (o ObservationBinary) RequireError(read ObservedRead, code string) {
	o.T.Helper()
	if read.Code() != code {
		o.T.Fatalf("error %q (exit %d), want %q", read.Code(), read.ExitCode, code)
	}
}

var observationCursorToken = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:+-]*$`)

func RequireObservationCursor(t testing.TB, cursor string) {
	t.Helper()
	if len(cursor) > 4096 || !observationCursorToken.MatchString(cursor) {
		t.Fatalf("cursor %q fails the token rule", cursor)
	}
	payload, digest, ok := strings.Cut(cursor, ".")
	if _, err := hex.DecodeString(digest); !ok || err != nil || digest == "" {
		t.Fatalf("cursor %q has no hex digest", cursor)
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		t.Fatalf("cursor %q payload: %v", cursor, err)
	}
	var object map[string]any
	if err := strictjson.DecodeObject(raw, &object); err != nil {
		t.Fatalf("cursor %q payload: %v", cursor, err)
	}
	var visit func(any)
	visit = func(value any) {
		switch typed := value.(type) {
		case string:
			if strings.HasPrefix(typed, "/") || strings.Contains(typed, "aq:") {
				t.Fatalf("cursor %q payload holds %q", cursor, typed)
			}
		case map[string]any:
			for _, child := range typed {
				visit(child)
			}
		case []any:
			for _, child := range typed {
				visit(child)
			}
		}
	}
	visit(object)
}

func HoldStoreLock(t testing.TB, path string) func() {
	t.Helper()
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("hold store lock: %v", err)
	}
	return func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	}
}

func WaitForOpenFile(t testing.TB, running *RunningBinary, path string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		output, _ := exec.Command("/usr/sbin/lsof", "-p", strconv.Itoa(running.Command.Process.Pid), "-Fn").Output()
		if slices.Contains(strings.Split(string(output), "\n"), "n"+path) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("process %d never opened %s", running.Command.Process.Pid, path)
}

const GulRunA, GulRunB = "r_0190f000-0000-7000-8000-00000000000a", "r_0190f000-0000-7000-8000-00000000000b"

var GulReceiptA, GulReceiptB = "sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("b", 64)

const GulRunsCursor = "eyJvZmZzZXQiOjMsInNjaGVtYV92ZXJzaW9uIjoxLCJzY29wZSI6eyJsaW1pdCI6MjAsInF1ZXJ5X2tpbmQiOiJydW5zIn19.6fd4e9f369df0b19560b25e2cf7d78cce1645a5a8599be39ab24425374d2b1b8"
const GulFindingsCursor = "eyJvZmZzZXQiOjMsInNjaGVtYV92ZXJzaW9uIjoxLCJzY29wZSI6eyJsaW1pdCI6MTAwLCJtaW5pbXVtX3NldmVyaXR5IjoibG93IiwicHJvamVjdF9iaW5kaW5nIjoic2hhMjU2OmNjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2MiLCJwdWJsaWNhdGlvbl9yZWNlaXB0Ijoic2hhMjU2OmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmIiLCJxdWVyeV9raW5kIjoiZmluZGluZ3MiLCJydW5faWQiOiJyXzAxOTBmMDAwLTAwMDAtNzAwMC04MDAwLTAwMDAwMDAwMDAwYiJ9fQ.461c3f119baecbe49c92fa3971fd8dbb09108478df3ee31eb6ff856192b703b1"

type GulReplayBody struct {
	Name      string
	Arguments []string
}

func GulReplayBodies(runA, runB, receiptA, receiptB, runsCursor, findingsCursor string) []GulReplayBody {
	return []GulReplayBody{
		{"runs-page-1", []string{"runs", "list", "--limit", "20"}},
		{"runs-page-2", []string{"runs", "list", "--limit", "20", "--cursor", runsCursor}},
		{"status-a", []string{"status", "--run", runA}},
		{"status-b", []string{"status", "--run", runB}},
		{"inspect-a", []string{"inspect", "--run", runA, "--expected-publication-receipt", receiptA, "--severity", "low", "--limit", "100"}},
		{"inspect-b", []string{"inspect", "--run", runB, "--expected-publication-receipt", receiptB, "--severity", "low", "--limit", "100"}},
		{"findings-b-page-2", []string{"findings", "--run", runB, "--expected-publication-receipt", receiptB, "--severity", "low", "--limit", "100", "--cursor", findingsCursor}},
		{"read-finding-f001", []string{"read-finding", "--run", runB, "--finding", "F001", "--expected-publication-receipt", receiptB}},
		{"read-finding-f001-continuation", []string{"read-finding", "--run", runB, "--finding", "F001", "--expected-publication-receipt", receiptB, "--offset", "64", "--expected-content-sha256", "sha256:" + strings.Repeat("f", 64)}},
		{"read-finding-f002", []string{"read-finding", "--run", runB, "--finding", "F002", "--expected-publication-receipt", receiptB}},
		{"read-report-role", []string{"read-report", "--run", runB, "--role", "security", "--expected-publication-receipt", receiptB}},
		{"read-report-requirement", []string{"read-report", "--run", runB, "--requirement", "REQ-1", "--expected-publication-receipt", receiptB}},
	}
}

func (o ObservationBinary) ReplayGul(root string, bodies []GulReplayBody, codes map[string]string) map[string]ObservedRead {
	t := o.T
	t.Helper()
	if len(codes) != len(bodies) {
		t.Fatalf("%d expected codes for %d bodies", len(codes), len(bodies))
	}
	reads := map[string]ObservedRead{}
	for _, body := range bodies {
		code, ok := codes[body.Name]
		if !ok {
			t.Fatalf("no expected code for %s", body.Name)
		}
		read := o.Observe(root, body.Arguments...)
		if code == "" {
			if read.ExitCode != 0 {
				t.Fatalf("%s = %d %s", body.Name, read.ExitCode, read.Stdout)
			}
		} else if read.Code() != code {
			t.Fatalf("%s = %d %s, want %s", body.Name, read.ExitCode, read.Stdout, code)
		}
		reads[body.Name] = read
	}
	return reads
}

const (
	ObservedCLIRef = "aq:example:task:T116-cli"
	ObservedMCPRef = "aq:example:task:T116-mcp"
)

type ObservedReviewSetup struct {
	Binary      string
	Source      string
	Environment func(providers string) []string
	LockStates  func(ctx context.Context) ([]string, []byte)
	OnHeld      func(document []byte)
	StatusFloor time.Duration
	RunsFloor   time.Duration
}

func ObservedReviewScenario(t *testing.T, setup ObservedReviewSetup) {
	o := NewObservationBinary(t, setup.Binary)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)

	newProject := func(mode string) (string, []string) {
		providers := CanonicalTestTempDir(t)
		bundle, node, launcher := FakeZCodeAppPaths(providers)
		BuildFakeZCodeWithReport(t, setup.Source, node, launcher, filepath.Join(CanonicalTestTempDir(t), "provider.jsonl"), mode, "", ContextRefsReport)
		environment := setup.Environment(providers)
		project := CanonicalTestTempDir(t)
		InitializeReviewGitRepository(t, project)
		CommitReviewTarget(t, project)
		InitializeOfflineProvidersForRoles(t, setup.Binary, project, environment, "zcode", "logic", bundle)
		return project, environment
	}
	project, environment := newProject("success")
	holderProject, holderEnvironment := newProject("wait_review")
	contextRead := o.Observe(project, "context")
	binding, _ := contextRead.Data()["project_binding"].(string)
	if contextRead.ExitCode != 0 || binding == "" {
		t.Fatalf("context = %d %s", contextRead.ExitCode, contextRead.Stdout)
	}

	waitLock := func(label string, ready func(granted, queued int) bool) []byte {
		t.Helper()
		for {
			states, document := setup.LockStates(ctx)
			if ready(countState(states, "granted"), countState(states, "queued")) {
				t.Logf("[observed] %s: %s", label, bytes.TrimSpace(document))
				return document
			}
			select {
			case <-ctx.Done():
				t.Fatalf("%s: %s", label, document)
			case <-time.After(25 * time.Millisecond):
			}
		}
	}
	hold := func() *RunningBinary {
		t.Helper()
		holder := StartMulgaeBinaryWithEnv(t, ctx, setup.Binary, holderProject, holderEnvironment, "review", "--head", "--roles", "logic", "--output", "json")
		document := waitLock("holder granted", func(granted, queued int) bool { return granted == 1 && queued == 0 })
		if setup.OnHeld != nil {
			setup.OnHeld(document)
		}
		return holder
	}
	release := func(holder *RunningBinary) {
		t.Helper()
		if err := holder.Command.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
		result := WaitMulgaeBinary(t, holder)
		t.Logf("[observed] holder interrupted: exit %d", result.ExitCode)
		if result.ExitCode == 0 {
			t.Fatalf("interrupted holder exited 0: %s", result.Stdout)
		}
	}
	rows := func(read ObservedRead) []map[string]any {
		t.Helper()
		if read.ExitCode != 0 {
			t.Fatalf("runs list = %d %s", read.ExitCode, read.Stdout)
		}
		listed, _ := read.Data()["runs"].([]any)
		out := make([]map[string]any, len(listed))
		for index, row := range listed {
			out[index] = row.(map[string]any)
		}
		return out
	}
	only := func(ref string) map[string]any {
		t.Helper()
		read := o.Observe(project, "runs", "list", "--limit", "20", "--context-ref", ref)
		listed := rows(read)
		if len(listed) != 1 {
			t.Fatalf("runs list --context-ref %s = %s", ref, read.Stdout)
		}
		if read.Data()["project_binding"] != binding || !strings.HasPrefix(fmt.Sprint(read.Data()["project_ref"]), "aq:git:repo:") {
			t.Fatalf("runs list project = %s", read.Stdout)
		}
		return listed[0]
	}
	requireRefs := func(label string, value any, ref string) {
		t.Helper()
		if refs, _ := value.([]any); len(refs) != 1 || refs[0] != ref {
			t.Fatalf("%s context_refs = %v, want [%s]", label, value, ref)
		}
	}
	requireQueuedRow := func(label string, row map[string]any, run, ref string) {
		t.Helper()
		if row["run_id"] != run || row["kind"] != "diagnostic_status_read" || row["diagnostic_only"] != true || row["run_state"] != "running" || row["last_seq"] != float64(0) {
			t.Fatalf("%s row = %v", label, row)
		}
		requireRefs(label+" row", row["context_refs"], ref)
	}
	requireQueuedStatus := func(label, run, ref string) {
		t.Helper()
		read := o.Observe(project, "status", "--run", run)
		data := read.Data()
		source, _ := read.Document["source"].(map[string]any)
		if read.ExitCode != 0 || data["kind"] != "diagnostic_status_read" || data["run_state"] != "running" || data["last_seq"] != float64(0) || source["sequence"] != float64(0) {
			t.Fatalf("%s status = %d %s", label, read.ExitCode, read.Stdout)
		}
		requireRefs(label+" status", data["context_refs"], ref)
		t.Logf("[observed] %s status: running, last_seq 0", label)
	}
	heldPhase := func(run, ref string, queuedAt time.Time) {
		t.Helper()
		requireQueuedStatus("queued t0", run, ref)
		if setup.StatusFloor > 0 {
			time.Sleep(setup.StatusFloor)
			requireQueuedStatus(fmt.Sprintf("queued t+%s", setup.StatusFloor), run, ref)
		}
		time.Sleep(time.Until(queuedAt.Add(setup.RunsFloor)))
		requireQueuedRow("queued after the runs floor", only(ref), run, ref)
		t.Logf("[observed] runs list after %s: still queued", time.Since(queuedAt).Round(time.Second))
	}
	follow := func(run, ref string) string {
		t.Helper()
		started := time.Now()
		for {
			read := o.Observe(project, "status", "--run", run)
			data := read.Data()
			state, _ := data["run_state"].(string)
			if read.ExitCode == 0 && data["kind"] == "status_read" && data["publication_status"] == "committed" && state != "pending" && state != "running" {
				inspected := o.Observe(project, "inspect", "--run", run, "--severity", "low", "--limit", "100")
				receipt, _ := inspected.Data()["publication_receipt"].(string)
				source, _ := read.Document["source"].(map[string]any)
				if inspected.ExitCode != 0 || receipt == "" || source["revision"] != receipt {
					t.Fatalf("terminal status %s with inspect %s", read.Stdout, inspected.Stdout)
				}
				requireRefs("terminal status", data["context_refs"], ref)
				requireRefs("inspect", inspected.Data()["context_refs"], ref)
				t.Logf("[observed] terminal after %s: run_state %s, source.revision equals the inspect receipt", time.Since(started).Round(100*time.Millisecond), state)
				return receipt
			}
			if read.ExitCode != 0 || time.Since(started) > 2*time.Minute {
				t.Fatalf("status never reached a committed terminal state: %d %s", read.ExitCode, read.Stdout)
			}
			time.Sleep(max(setup.StatusFloor, 200*time.Millisecond))
		}
	}

	holder := hold()
	observed := StartMulgaeBinaryWithEnv(t, ctx, setup.Binary, project, environment, "review", "--head", "--roles", "logic", "--context-ref", ObservedCLIRef, "--output", "json")
	waitLock("CLI review queued", func(_, queued int) bool { return queued == 1 })
	queuedAt := time.Now()
	queuedRow := only(ObservedCLIRef)
	run, _ := queuedRow["run_id"].(string)
	requireQueuedRow("CLI queued", queuedRow, run, ObservedCLIRef)
	if listed := rows(o.Observe(project, "runs", "list", "--limit", "20", "--context-ref", "aq:example:task:none")); len(listed) != 0 {
		t.Fatalf("non-matching filter = %v", listed)
	}
	heldPhase(run, ObservedCLIRef, queuedAt)
	release(holder)
	receipt := follow(run, ObservedCLIRef)
	result := WaitMulgaeBinary(t, observed)
	if result.ExitCode != 0 || bytes.Contains(result.Stdout, []byte(ObservedCLIRef)) || bytes.Contains(result.Stderr, []byte(ObservedCLIRef)) {
		t.Fatalf("observed review = %d %s %s", result.ExitCode, result.Stdout, result.Stderr)
	}
	time.Sleep(time.Until(queuedAt.Add(2 * setup.RunsFloor)))
	committed := only(ObservedCLIRef)
	if committed["run_id"] != run || committed["kind"] != "status_read" || committed["diagnostic_only"] != false || committed["publication_status"] != "committed" {
		t.Fatalf("committed row = %v", committed)
	}
	requireRefs("committed row", committed["context_refs"], ObservedCLIRef)
	found := o.Observe(project, "findings", "--run", run, "--expected-publication-receipt", receipt, "--severity", "low", "--limit", "100")
	findings, _ := found.Data()["findings"].([]any)
	if found.ExitCode != 0 || len(findings) != 1 {
		t.Fatalf("findings = %d %s", found.ExitCode, found.Stdout)
	}
	finding, _ := findings[0].(map[string]any)["id"].(string)
	t.Logf("[observed] CLI run committed with finding %s", finding)

	holder = hold()
	client := StartCoordinationMCP(t, ctx, setup.Binary, project, environment)
	listedTools, err := client.RPC("tools/list", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if !StartReviewTakesContextRefs(listedTools) {
		t.Fatalf("tools/list does not offer start_review context_refs: %s", listedTools)
	}
	started, err := client.RPC("tools/call", map[string]any{"name": "start_review", "arguments": map[string]any{"target": map[string]any{"kind": "head"}, "roles": []string{"logic"}, "context_refs": []string{ObservedMCPRef}}})
	if err != nil {
		t.Fatal(err)
	}
	var startedResult struct {
		Structured struct {
			Data map[string]any `json:"data"`
		} `json:"structuredContent"`
	}
	if err := json.Unmarshal(started, &startedResult); err != nil {
		t.Fatal(err)
	}
	if keys := slices.Sorted(maps.Keys(startedResult.Structured.Data)); !slices.Equal(keys, []string{"cancellation_requested", "invocation_id", "state"}) {
		t.Fatalf("start_review data = %s", started)
	}
	waitLock("MCP review queued", func(_, queued int) bool { return queued == 1 })
	queuedAt = time.Now()
	mcpRow := only(ObservedMCPRef)
	mcpRun, _ := mcpRow["run_id"].(string)
	requireQueuedRow("MCP queued", mcpRow, mcpRun, ObservedMCPRef)
	if cross := only(ObservedCLIRef); cross["run_id"] != run {
		t.Fatalf("CLI ref filter = %v", cross)
	}
	heldPhase(mcpRun, ObservedMCPRef, queuedAt)
	release(holder)
	follow(mcpRun, ObservedMCPRef)
	awaited, err := client.RPC("tools/call", map[string]any{"name": "await_review", "arguments": map[string]any{"invocation_id": startedResult.Structured.Data["invocation_id"]}})
	if err != nil {
		t.Fatal(err)
	}
	var awaitedResult struct {
		Structured map[string]any `json:"structuredContent"`
	}
	if err := json.Unmarshal(awaited, &awaitedResult); err != nil || awaitedResult.Structured["outcome"] != "success" || !bytes.Contains(awaited, []byte(mcpRun)) {
		t.Fatalf("await_review = %s: %v", awaited, err)
	}
	for _, frame := range [][]byte{listedTools, started, awaited} {
		if bytes.Contains(frame, []byte(ObservedCLIRef)) || bytes.Contains(frame, []byte(ObservedMCPRef)) {
			t.Fatalf("MCP result frame carries a context ref: %s", frame)
		}
	}
	t.Logf("[observed] MCP run committed; no result frame carries a ref")

	all := rows(o.Observe(project, "runs", "list", "--limit", "20"))
	if len(all) != 2 || all[0]["run_id"] != mcpRun || all[1]["run_id"] != run {
		t.Fatalf("runs = %v", all)
	}
	first := o.Observe(project, "runs", "list", "--limit", "1")
	cursor, _ := first.Cursor().(string)
	if len(rows(first)) != 1 || cursor == "" {
		t.Fatalf("runs list --limit 1 = %s", first.Stdout)
	}
	staleFinding := func(id string) string {
		if id == finding {
			return "publication_receipt_mismatch"
		}
		return "artifact_unavailable"
	}
	currentFinding := func(id string) string {
		if id == finding {
			return ""
		}
		return "artifact_unavailable"
	}
	o.ReplayGul(project, GulReplayBodies(GulRunA, run, GulReceiptA, GulReceiptB, GulRunsCursor, GulFindingsCursor), map[string]string{
		"runs-page-1":                    "",
		"runs-page-2":                    "cursor_invalid",
		"status-a":                       "artifact_unavailable",
		"status-b":                       "",
		"inspect-a":                      "artifact_unavailable",
		"inspect-b":                      "publication_receipt_mismatch",
		"findings-b-page-2":              "publication_receipt_mismatch",
		"read-finding-f001":              staleFinding("F001"),
		"read-finding-f001-continuation": staleFinding("F001"),
		"read-finding-f002":              staleFinding("F002"),
		"read-report-role":               "artifact_unavailable",
		"read-report-requirement":        "configuration_rejected",
	})
	t.Logf("[observed] Gul replay with run b = the CLI run and Gul's receipts: expected codes")
	current := GulReplayBodies(GulRunA, run, GulReceiptA, receipt, cursor, GulFindingsCursor)
	for _, body := range current {
		for index := 1; index < len(body.Arguments); index++ {
			switch {
			case body.Arguments[index-1] == "--role":
				body.Arguments[index] = "logic"
			case body.Arguments[index-1] == "--finding" && body.Arguments[index] == "F001":
				body.Arguments[index] = finding
			}
		}
	}
	replayed := o.ReplayGul(project, current, map[string]string{
		"runs-page-1":                    "",
		"runs-page-2":                    "",
		"status-a":                       "artifact_unavailable",
		"status-b":                       "",
		"inspect-a":                      "artifact_unavailable",
		"inspect-b":                      "",
		"findings-b-page-2":              "cursor_invalid",
		"read-finding-f001":              "",
		"read-finding-f001-continuation": "content_digest_mismatch",
		"read-finding-f002":              currentFinding("F002"),
		"read-report-role":               "",
		"read-report-requirement":        "configuration_rejected",
	})
	if page := rows(replayed["runs-page-2"]); len(page) != 1 || page[0]["run_id"] != run {
		t.Fatalf("runs page 2 = %v", page)
	}
	t.Logf("[observed] Gul replay with the committed receipt, role logic, finding %s and a real runs cursor: expected codes", finding)
}

func countState(states []string, want string) int {
	count := 0
	for _, state := range states {
		if state == want {
			count++
		}
	}
	return count
}

func StartReviewTakesContextRefs(listed []byte) bool {
	type branch struct {
		Properties map[string]any `json:"properties"`
	}
	var result struct {
		Tools []struct {
			Name        string `json:"name"`
			InputSchema struct {
				OneOf []branch `json:"oneOf"`
			} `json:"inputSchema"`
		} `json:"tools"`
	}
	if json.Unmarshal(listed, &result) != nil {
		return false
	}
	for _, tool := range result.Tools {
		if tool.Name != "start_review" || len(tool.InputSchema.OneOf) == 0 {
			continue
		}
		for _, input := range tool.InputSchema.OneOf {
			if _, ok := input.Properties["context_refs"]; !ok {
				return false
			}
		}
		return true
	}
	return false
}
