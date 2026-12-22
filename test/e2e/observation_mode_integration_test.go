//go:build darwin && arm64

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
)

type observationHandshake = binaryfixture.ObservationHandshake

type observationBinary struct {
	t         *testing.T
	binary    string
	validator *jsonschema.Validator
	version   string
	exits     map[string]int
}

func (o observationBinary) inner() binaryfixture.ObservationBinary {
	return binaryfixture.ObservationBinary{
		T:         o.t,
		Binary:    o.binary,
		Validator: o.validator,
		Version:   o.version,
		Exits:     o.exits,
	}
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

func (o observationBinary) observe(root string, arguments ...string) observedRead {
	o.t.Helper()
	got := o.inner().Observe(root, arguments...)
	return observedRead{binaryResult: binaryResult{stdout: got.Stdout, stderr: got.Stderr, exitCode: got.ExitCode}, document: got.Document}
}

func (o observationBinary) argv(root string, arguments ...string) []string {
	return o.inner().Argv(root, arguments...)
}

func (o observationBinary) check(result binaryResult, arguments []string) observedRead {
	o.t.Helper()
	got := o.inner().Check(binaryfixture.BinaryResult{Stdout: result.stdout, Stderr: result.stderr, ExitCode: result.exitCode}, arguments)
	return observedRead{binaryResult: binaryResult{stdout: got.Stdout, stderr: got.Stderr, exitCode: got.ExitCode}, document: got.Document}
}

func (o observationBinary) requireError(read observedRead, code string) {
	o.t.Helper()
	o.inner().RequireError(binaryfixture.ObservedRead{BinaryResult: binaryfixture.BinaryResult{Stdout: read.stdout, Stderr: read.stderr, ExitCode: read.exitCode}, Document: read.document}, code)
}

func requireObservationCursor(t *testing.T, cursor string) {
	t.Helper()
	binaryfixture.RequireObservationCursor(t, cursor)
}

func holdStoreLock(t *testing.T, path string) func() {
	t.Helper()
	return binaryfixture.HoldStoreLock(t, path)
}

func waitForOpenFile(t *testing.T, running *runningBinary, path string) {
	t.Helper()
	binaryfixture.WaitForOpenFile(t, &binaryfixture.RunningBinary{Command: running.command}, path)
}

const gulRunA, gulRunB = binaryfixture.GulRunA, binaryfixture.GulRunB

var gulReceiptA, gulReceiptB = binaryfixture.GulReceiptA, binaryfixture.GulReceiptB

const gulRunsCursor = binaryfixture.GulRunsCursor
const gulFindingsCursor = binaryfixture.GulFindingsCursor

type gulReplayBody struct {
	name      string
	arguments []string
}

func gulReplayBodies(runA, runB, receiptA, receiptB, runsCursor, findingsCursor string) []gulReplayBody {
	raw := binaryfixture.GulReplayBodies(runA, runB, receiptA, receiptB, runsCursor, findingsCursor)
	out := make([]gulReplayBody, len(raw))
	for i, body := range raw {
		out[i] = gulReplayBody{name: body.Name, arguments: body.Arguments}
	}
	return out
}

func (o observationBinary) replayGul(root string, bodies []gulReplayBody, codes map[string]string) map[string]observedRead {
	o.t.Helper()
	raw := make([]binaryfixture.GulReplayBody, len(bodies))
	for i, body := range bodies {
		raw[i] = binaryfixture.GulReplayBody{Name: body.name, Arguments: body.arguments}
	}
	reads := o.inner().ReplayGul(root, raw, codes)
	out := make(map[string]observedRead, len(reads))
	for name, read := range reads {
		out[name] = observedRead{binaryResult: binaryResult{stdout: read.Stdout, stderr: read.Stderr, exitCode: read.ExitCode}, document: read.Document}
	}
	return out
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
