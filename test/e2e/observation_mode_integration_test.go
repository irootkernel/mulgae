//go:build darwin && arm64

package e2e

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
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
)

type observationHandshake struct {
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

type observationBinary struct {
	t         *testing.T
	binary    string
	validator *jsonschema.Validator
	version   string
	exits     map[string]int
}

type observedRead struct {
	binaryResult
	document map[string]any
}

func (read observedRead) data() map[string]any {
	data, _ := read.document["data"].(map[string]any)
	return data
}

func (read observedRead) code() string {
	failure, _ := read.document["error"].(map[string]any)
	code, _ := failure["code"].(string)
	return code
}

func (read observedRead) cursor() any {
	page, _ := read.document["page"].(map[string]any)
	return page["next_cursor"]
}

// observe runs one read as Gul does: env -i PATH=/usr/bin:/bin from a new
// directory, the read's argv, then --output aquarium-json --project-root.
func (o observationBinary) observe(root string, arguments ...string) observedRead {
	o.t.Helper()
	return o.check(runMulgaeBinaryWithEnv(o.t, o.binary, canonicalTestTempDir(o.t), runsPathOnly, o.argv(root, arguments...)...), arguments)
}

func (o observationBinary) argv(root string, arguments ...string) []string {
	return append(slices.Clone(arguments), "--output", "aquarium-json", "--project-root", root)
}

// check requires one schema-valid document: the read's document on success,
// otherwise the error document whose code's exit is the process exit.
func (o observationBinary) check(result binaryResult, arguments []string) observedRead {
	t := o.t
	t.Helper()
	read := observedRead{binaryResult: result}
	if bytes.Count(result.stdout, []byte("\n")) != 1 || !bytes.HasSuffix(result.stdout, []byte("\n")) {
		t.Fatalf("%q: stdout is not one document: exit %d %q %q", arguments, result.exitCode, result.stdout, result.stderr)
	}
	if err := strictjson.DecodeObject(result.stdout, &read.document); err != nil {
		t.Fatalf("%q: %v: %s", arguments, err, result.stdout)
	}
	schema, _ := read.document["schema"].(string)
	id, err := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-" + strings.TrimSuffix(strings.TrimPrefix(schema, "mulgae."), "/v1") + ".v1.schema.json")
	if err != nil {
		t.Fatalf("%q: schema %q: %v", arguments, schema, err)
	}
	if err := o.validator.Validate(context.Background(), id, bytes.TrimSuffix(result.stdout, []byte("\n"))); err != nil {
		t.Fatalf("%q: %s is invalid: %v\n%s", arguments, schema, err, result.stdout)
	}
	if read.document["tool_version"] != o.version {
		t.Fatalf("%q: tool_version %v", arguments, read.document["tool_version"])
	}
	if result.exitCode == 0 {
		if schema == "mulgae.error/v1" {
			t.Fatalf("%q: exit 0 with an error document", arguments)
		}
		return read
	}
	code := read.code()
	want := `{"schema":"mulgae.error/v1","tool_version":` + strconv.Quote(o.version) + `,"error":{"code":"` + code + `","retryable":` + strconv.FormatBool(code == "request_cancelled") + "}}\n"
	if exit, ok := o.exits[code]; !ok || exit != result.exitCode || string(result.stdout) != want {
		t.Fatalf("%q: exit %d with %s", arguments, result.exitCode, result.stdout)
	}
	return read
}

func (o observationBinary) requireError(read observedRead, code string) {
	o.t.Helper()
	if read.code() != code {
		o.t.Fatalf("error %q (exit %d), want %q", read.code(), read.exitCode, code)
	}
}

var observationCursorToken = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:+-]*$`)

// requireObservationCursor applies Gul's cursor predicate: a bounded token of
// the safe alphabet, split as <base64url>.<hex>, whose payload is strict JSON
// with no absolute path and no ref.
func requireObservationCursor(t *testing.T, cursor string) {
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

// holdStoreLock takes LOCK_EX on the publication store lock and returns its
// release.
func holdStoreLock(t *testing.T, path string) func() {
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

// waitForOpenFile polls lsof until the process has path open.
func waitForOpenFile(t *testing.T, running *runningBinary, path string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		output, _ := exec.Command("/usr/sbin/lsof", "-p", strconv.Itoa(running.command.Process.Pid), "-Fn").Output()
		if slices.Contains(strings.Split(string(output), "\n"), "n"+path) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("process %d never opened %s", running.command.Process.Pid, path)
}

// Gul's synthetic consumer values at 062c52b.
const gulRunA, gulRunB = "r_0190f000-0000-7000-8000-00000000000a", "r_0190f000-0000-7000-8000-00000000000b"

var gulReceiptA, gulReceiptB = "sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("b", 64)

const gulRunsCursor = "eyJvZmZzZXQiOjMsInNjaGVtYV92ZXJzaW9uIjoxLCJzY29wZSI6eyJsaW1pdCI6MjAsInF1ZXJ5X2tpbmQiOiJydW5zIn19.6fd4e9f369df0b19560b25e2cf7d78cce1645a5a8599be39ab24425374d2b1b8"
const gulFindingsCursor = "eyJvZmZzZXQiOjMsInNjaGVtYV92ZXJzaW9uIjoxLCJzY29wZSI6eyJsaW1pdCI6MTAwLCJtaW5pbXVtX3NldmVyaXR5IjoibG93IiwicHJvamVjdF9iaW5kaW5nIjoic2hhMjU2OmNjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2MiLCJwdWJsaWNhdGlvbl9yZWNlaXB0Ijoic2hhMjU2OmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmIiLCJxdWVyeV9raW5kIjoiZmluZGluZ3MiLCJydW5faWQiOiJyXzAxOTBmMDAwLTAwMDAtNzAwMC04MDAwLTAwMDAwMDAwMDAwYiJ9fQ.461c3f119baecbe49c92fa3971fd8dbb09108478df3ee31eb6ff856192b703b1"

type gulReplayBody struct {
	name      string
	arguments []string
}

// gulReplayBodies rebuilds Gul's 12 consumer bodies at 062c52b in the order
// its argv builder emits them.
func gulReplayBodies(runA, runB, receiptA, receiptB, runsCursor, findingsCursor string) []gulReplayBody {
	return []gulReplayBody{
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

// replayGul runs the bodies in order against root and requires each body's
// expected error code; an empty code requires success.
func (o observationBinary) replayGul(root string, bodies []gulReplayBody, codes map[string]string) map[string]observedRead {
	t := o.t
	t.Helper()
	if len(codes) != len(bodies) {
		t.Fatalf("%d expected codes for %d bodies", len(codes), len(bodies))
	}
	reads := map[string]observedRead{}
	for _, body := range bodies {
		code, ok := codes[body.name]
		if !ok {
			t.Fatalf("no expected code for %s", body.name)
		}
		read := o.observe(root, body.arguments...)
		if code == "" {
			if read.exitCode != 0 {
				t.Fatalf("%s = %d %s", body.name, read.exitCode, read.stdout)
			}
		} else if read.code() != code {
			t.Fatalf("%s = %d %s, want %s", body.name, read.exitCode, read.stdout, code)
		}
		reads[body.name] = read
	}
	return reads
}

// The release binary serves every observation read as Gul runs it, replays
// Gul's consumer requests, and keeps the error, cancellation and lock
// contracts.
func TestIntegrationIsolatedReleaseFixtureObservationMode(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	native := integrationNativeHome(t, binary)
	fixture := runsFixture{t: t, source: source, binary: binary, native: native}
	providers := canonicalTestTempDir(t)
	bundle, node, launcher := fakeZCodeAppPaths(providers)
	buildFakeZCodeWithReport(t, source, node, launcher, filepath.Join(canonicalTestTempDir(t), "provider.jsonl"), "success", "", liveEvidenceReport())
	environment := isolatedMulgaeEnvWith(t, native, providers)
	project := filepath.Join(canonicalTestTempDir(t), "project")
	initializeReviewGitRepository(t, project)
	initializeOfflineProvidersForRoles(t, binary, project, environment, "zcode", "logic,maintainability", bundle)
	run := fixture.review(project, environment, 0, "review", "--workspace", "--roles", "logic,maintainability")
	fixture.review(project, environment, 0, "review", "--workspace", "--roles", "logic")
	lockPath := filepath.Join(project, ".mulgae", "store", "locks", "store.lock")

	validator, err := jsonschema.New(context.Background(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	// version --json under env -i is the handshake Gul reads first.
	versioned := runMulgaeBinaryWithEnv(t, binary, canonicalTestTempDir(t), runsPathOnly, "version", "--json")
	handshakeID, _ := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-version-handshake.v1.schema.json")
	if versioned.exitCode != 0 || validator.Validate(context.Background(), handshakeID, bytes.TrimSuffix(versioned.stdout, []byte("\n"))) != nil {
		t.Fatalf("version --json = %d %s %s", versioned.exitCode, versioned.stdout, versioned.stderr)
	}
	var handshake observationHandshake
	if err := json.Unmarshal(versioned.stdout, &handshake); err != nil || len(handshake.ReadSchemas) != 7 || len(handshake.Errors) != 14 {
		t.Fatalf("handshake %s: %v", versioned.stdout, err)
	}
	o := observationBinary{t: t, binary: binary, validator: validator, version: handshake.Version, exits: map[string]int{}}
	for _, row := range handshake.Errors {
		o.exits[row.Code] = row.ExitCode
	}

	inspected := o.observe(project, "inspect", "--run", run)
	receipt, _ := inspected.data()["publication_receipt"].(string)
	listed := o.observe(project, "findings", "--run", run, "--severity", "low")
	findings, _ := listed.data()["findings"].([]any)
	if inspected.exitCode != 0 || listed.exitCode != 0 || receipt == "" || len(findings) != 2 {
		t.Fatalf("fixture run: inspect %s findings %s", inspected.stdout, listed.stdout)
	}
	finding := findings[0].(map[string]any)["id"].(string)
	contextRead := o.observe(project, "context")
	binding, _ := contextRead.data()["project_binding"].(string)

	t.Run("seven reads", func(t *testing.T) {
		o.t = t
		reads := [][]string{
			{"runs", "list"},
			{"status", "--run", run},
			{"inspect", "--run", run},
			{"findings", "--run", run, "--severity", "low"},
			{"read-finding", "--run", run, "--finding", finding, "--expected-publication-receipt", receipt},
			{"read-report", "--run", run, "--role", "logic", "--expected-publication-receipt", receipt},
			{"context"},
		}
		for index, arguments := range reads {
			outside := o.observe(project, arguments...)
			if outside.exitCode != 0 || outside.document["schema"] != handshake.ReadSchemas[index].Schema || strings.Join(arguments[:len(strings.Fields(handshake.ReadSchemas[index].Command))], " ") != handshake.ReadSchemas[index].Command {
				t.Fatalf("%q = %d %s", arguments, outside.exitCode, outside.stdout)
			}
			inside := runMulgaeBinaryWithEnv(t, binary, project, runsPathOnly, append(slices.Clone(arguments), "--output", "aquarium-json")...)
			if inside.exitCode != 0 || !bytes.Equal(inside.stdout, outside.stdout) {
				t.Fatalf("%q differs by cwd:\n out %s\n  in %d %s", arguments, outside.stdout, inside.exitCode, inside.stdout)
			}
			if bytes.Contains(outside.stdout, []byte(project)) {
				t.Fatalf("%q names the project root: %s", arguments, outside.stdout)
			}
		}
	})

	// A committed live composite: native status returns its result, and the
	// observation status revision is the receipt inspect reports.
	t.Run("live composite", func(t *testing.T) {
		o.t, fixture.t = t, t
		resume := filepath.Join(canonicalTestTempDir(t), "resume")
		initializeReviewGitRepository(t, resume)
		commitReviewTarget(t, resume)
		resumeProviders := canonicalTestTempDir(t)
		partial, partialBundle := fixture.provider(resumeProviders, "resume-mixed-parent", "")
		initializeOfflineProvidersForRoles(t, binary, resume, partial, "zcode", "logic,security", partialBundle)
		parent := fixture.review(resume, partial, 4, "review", "--head", "--roles", "logic,security")
		fixed, _ := fixture.provider(resumeProviders, "success", "")
		child := fixture.review(resume, fixed, 0, "review", "--resume-run", parent)
		native := runMulgaeBinaryWithEnv(t, binary, canonicalTestTempDir(t), runsPathOnly, "status", "--run", child, "--project-root", resume, "--output", "json")
		if native.exitCode != 0 || !bytes.Contains(native.stdout, []byte(`"composite_attempts"`)) {
			t.Fatalf("native live-composite status = %d %s", native.exitCode, native.stdout)
		}
		status := o.observe(resume, "status", "--run", child)
		inspect := o.observe(resume, "inspect", "--run", child)
		data := status.data()
		if status.exitCode != 0 || inspect.exitCode != 0 || data["kind"] != "status_read" || data["composite_attempts"] == nil {
			t.Fatalf("live composite: status %s inspect %s", status.stdout, inspect.stdout)
		}
		receipt := inspect.data()["publication_receipt"]
		if revision := status.document["source"].(map[string]any)["revision"]; receipt == "" || revision != receipt || inspect.document["source"].(map[string]any)["revision"] != receipt {
			t.Fatalf("live composite revision %v, inspect receipt %v", revision, receipt)
		}
		if data["parent_run_id"] != parent || data["parent_run_ref"] != "aq:mulgae:run:"+parent || data["run_ref"] != "aq:mulgae:run:"+child {
			t.Fatalf("live composite declared members = %v %v %v", data["run_ref"], data["parent_run_id"], data["parent_run_ref"])
		}
	})

	t.Run("real cursors", func(t *testing.T) {
		o.t = t
		walk := func(arguments ...string) int {
			t.Helper()
			var cursor any
			for pages := 1; pages <= 10; pages++ {
				page := slices.Clone(arguments)
				if cursor != nil {
					page = append(page, "--cursor", cursor.(string))
				}
				read := o.observe(project, page...)
				if read.exitCode != 0 || read.cursor() != read.data()["next_cursor"] {
					t.Fatalf("%q = %d %s", page, read.exitCode, read.stdout)
				}
				if cursor = read.cursor(); cursor == nil {
					return pages
				}
				requireObservationCursor(t, cursor.(string))
			}
			t.Fatalf("%q does not end", arguments)
			return 0
		}
		for _, arguments := range [][]string{
			{"runs", "list", "--limit", "1"},
			{"inspect", "--run", run, "--expected-publication-receipt", receipt, "--severity", "low", "--limit", "1"},
			{"findings", "--run", run, "--expected-publication-receipt", receipt, "--severity", "low", "--limit", "1"},
		} {
			if pages := walk(arguments...); pages != 2 {
				t.Fatalf("%q took %d pages", arguments, pages)
			}
		}
	})

	const runA, runB = gulRunA, gulRunB
	receiptA, receiptB := gulReceiptA, gulReceiptB
	const runsCursor, findingsCursor = gulRunsCursor, gulFindingsCursor

	// Gul's 12 consumer bodies at 062c52b, rebuilt as its argv builder
	// orders them. The synthetic runs are absent from the fixture root.
	t.Run("gul replay", func(t *testing.T) {
		o.t = t
		o.replayGul(project, gulReplayBodies(runA, runB, receiptA, receiptB, runsCursor, findingsCursor), map[string]string{
			"runs-page-1":                    "",
			"runs-page-2":                    "cursor_invalid",
			"status-a":                       "artifact_unavailable",
			"status-b":                       "artifact_unavailable",
			"inspect-a":                      "artifact_unavailable",
			"inspect-b":                      "artifact_unavailable",
			"findings-b-page-2":              "artifact_unavailable",
			"read-finding-f001":              "artifact_unavailable",
			"read-finding-f001-continuation": "artifact_unavailable",
			"read-finding-f002":              "artifact_unavailable",
			"read-report-role":               "artifact_unavailable",
			"read-report-requirement":        "artifact_unavailable",
		})
	})

	t.Run("verified-read check order", func(t *testing.T) {
		o.t = t
		long := strings.Repeat("A", 4097)
		otherBinding := "sha256:" + strings.Repeat("1", 64)
		if binding == "" || binding == otherBinding {
			t.Fatalf("binding %q", binding)
		}
		plain := canonicalTestTempDir(t)
		for _, command := range []string{"inspect", "findings"} {
			request := func(runID string, flags ...string) []string {
				return append([]string{command, "--run", runID, "--severity", "low"}, flags...)
			}
			for _, step := range []struct {
				name      string
				root      string
				arguments []string
				code      string
			}{
				{"1 parse bounds", project, request(runB, "--expected-project-binding", otherBinding, "--cursor", long), "cursor_invalid"},
				// The CLI parses every request-validation input (step 5):
				// a malformed digest, severity, or limit is a usage error
				// at step 1, so step 5 is reachable only by other callers.
				{"1 parse digests", plain, request(runB, "--expected-project-binding", otherBinding, "--expected-publication-receipt", "sha256:malformed"), "invalid_command_usage"},
				{"2 project lease", plain, request(runB, "--expected-project-binding", otherBinding), "security_rejected"},
				{"3 expected binding", project, request(runB, "--expected-project-binding", otherBinding), "project_binding_mismatch"},
				{"4 run resolution", project, request(runB, "--expected-project-binding", binding, "--expected-publication-receipt", receiptB, "--cursor", findingsCursor), "artifact_unavailable"},
				{"6 publication receipt", project, request(run, "--expected-project-binding", binding, "--expected-publication-receipt", receiptB, "--cursor", findingsCursor), "publication_receipt_mismatch"},
				{"7 cursor decode", project, request(run, "--expected-publication-receipt", receipt, "--cursor", findingsCursor), "cursor_invalid"},
			} {
				read := o.observe(step.root, step.arguments...)
				if read.code() != step.code {
					t.Fatalf("%s step %s = %d %s, want %s", command, step.name, read.exitCode, read.stdout, step.code)
				}
			}
		}
	})

	t.Run("usage and unavailable roots", func(t *testing.T) {
		o.t = t
		for _, arguments := range [][]string{
			{"review", "--workspace"},
			{"status"},
			{"status", "--run", run, "--unknown"},
			{"findings", "--run", run},
			{"inspect", "--run", run, "--severity", "info"},
			{"read-report", "--run", run, "--role", "logic", "--requirement", "REQ-1"},
		} {
			o.requireError(o.observe(project, arguments...), "invalid_command_usage")
		}

		// A working directory removed before startup.
		gone := filepath.Join(canonicalTestTempDir(t), "gone")
		if err := os.Mkdir(gone, 0o700); err != nil {
			t.Fatal(err)
		}
		removed := exec.Command("/bin/sh", append([]string{"-c", `cd "$1" && rmdir "$1" && shift && exec "$@"`, "sh", gone, binary}, o.argv(project, "status", "--run", run)...)...)
		removed.Env = runsPathOnly
		var stdout, stderr bytes.Buffer
		removed.Stdout, removed.Stderr = &stdout, &stderr
		result := binaryResult{}
		if err := removed.Run(); err != nil {
			var exitError *exec.ExitError
			if !errors.As(err, &exitError) {
				t.Fatal(err)
			}
			result.exitCode = exitError.ExitCode()
		}
		result.stdout, result.stderr = stdout.Bytes(), stderr.Bytes()
		o.requireError(o.check(result, []string{"status from a removed directory"}), "internal_failure")

		// runs list identity fallback at a root failing filesystem safety.
		unsafe := filepath.Join(canonicalTestTempDir(t), "unsafe")
		if err := os.Mkdir(unsafe, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(unsafe, 0o311); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(unsafe, 0o700) })
		o.requireError(o.observe(unsafe, "runs", "list"), "unsafe_source")
	})

	start := func(output string, arguments ...string) *runningBinary {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		t.Cleanup(cancel)
		flagged := append(slices.Clone(arguments), "--output", output, "--project-root", project)
		return startMulgaeBinaryWithEnv(t, ctx, binary, canonicalTestTempDir(t), runsPathOnly, flagged...)
	}

	t.Run("sigterm", func(t *testing.T) {
		o.t = t
		for _, arguments := range [][]string{
			{"status", "--run", run},
			{"inspect", "--run", run},
			{"findings", "--run", run, "--severity", "low"},
			{"runs", "list"},
		} {
			release := holdStoreLock(t, lockPath)
			running := start("aquarium-json", arguments...)
			waitForOpenFile(t, running, lockPath)
			sent := time.Now()
			if err := running.command.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			result := waitMulgaeBinary(t, running)
			elapsed := time.Since(sent)
			release()
			o.requireError(o.check(result, arguments), "request_cancelled")
			if elapsed > 3*time.Second {
				t.Fatalf("%q took %s after SIGTERM", arguments, elapsed)
			}
			t.Logf("%q: request_cancelled %s after SIGTERM", arguments, elapsed)
		}

		// The native mode keeps its classification under the same contention.
		release := holdStoreLock(t, lockPath)
		running := start("json", "status", "--run", run)
		waitForOpenFile(t, running, lockPath)
		if err := running.command.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		result := waitMulgaeBinary(t, running)
		release()
		if result.exitCode != 7 || !bytes.Contains(result.stdout, []byte(`"artifact_unavailable"`)) {
			t.Fatalf("native status under SIGTERM = %d %s", result.exitCode, result.stdout)
		}

		// A SIGTERM during setup without contention: each attempt is the
		// cancellation document, or a completed read when the signal came
		// late, or a death before the signal handler existed.
		cancelled := 0
		for _, delay := range []time.Duration{time.Millisecond, 3 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond} {
			running := start("aquarium-json", "status", "--run", run)
			time.Sleep(delay)
			if err := running.command.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			result := waitMulgaeBinary(t, running)
			switch {
			case result.exitCode == -1 && len(result.stdout) == 0:
			case result.exitCode == 0:
				o.check(result, []string{"status"})
			default:
				o.requireError(o.check(result, []string{"status"}), "request_cancelled")
				cancelled++
			}
		}
		if cancelled == 0 {
			t.Fatal("no setup-window SIGTERM produced the cancellation document")
		}
	})

	t.Run("local effects", func(t *testing.T) {
		o.t = t
		for _, arguments := range [][]string{
			{"runs", "list"},
			{"status", "--run", run},
			{"inspect", "--run", run},
			{"findings", "--run", run, "--severity", "low"},
			{"read-finding", "--run", run, "--finding", finding, "--expected-publication-receipt", receipt},
			{"read-report", "--run", run, "--role", "logic", "--expected-publication-receipt", receipt},
		} {
			release := holdStoreLock(t, lockPath)
			running := start("aquarium-json", arguments...)
			waitForOpenFile(t, running, lockPath)
			time.Sleep(300 * time.Millisecond)
			// Still holding the file open: blocked on the lock, not exited.
			waitForOpenFile(t, running, lockPath)
			release()
			if read := o.check(waitMulgaeBinary(t, running), arguments); read.exitCode != 0 {
				t.Fatalf("%q after release = %d %s", arguments, read.exitCode, read.stdout)
			}
		}
		release := holdStoreLock(t, lockPath)
		read := o.check(waitMulgaeBinary(t, start("aquarium-json", "context")), []string{"context"})
		release()
		if read.exitCode != 0 {
			t.Fatalf("context under the lock = %d %s", read.exitCode, read.stdout)
		}

		// Without store.lock, runs list leaves it absent and status creates
		// exactly that file.
		if err := os.Remove(lockPath); err != nil {
			t.Fatal(err)
		}
		artifacts := filepath.Join(project, ".mulgae")
		before := runsTree(t, artifacts)
		if read := o.observe(project, "runs", "list"); read.exitCode != 0 {
			t.Fatalf("runs list without store.lock = %d %s", read.exitCode, read.stdout)
		}
		if _, err := os.Lstat(lockPath); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("runs list created store.lock: %v", err)
		}
		if read := o.observe(project, "status", "--run", run); read.exitCode != 0 {
			t.Fatalf("status without store.lock = %d %s", read.exitCode, read.stdout)
		}
		after := runsTree(t, artifacts)
		var added []string
		for path, value := range after {
			if old, ok := before[path]; !ok {
				added = append(added, path)
			} else if old != value && path != filepath.Dir(lockPath) {
				t.Fatalf("status changed %s", path)
			}
		}
		if !reflect.DeepEqual(added, []string{lockPath}) || len(after) != len(before)+1 {
			t.Fatalf("status added %v", added)
		}
	})
}
