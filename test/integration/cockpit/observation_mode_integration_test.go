//go:build darwin && arm64

package cockpit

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

// The release binary serves every observation read as Gul runs it, replays
// Gul's consumer requests, and keeps the error, cancellation and lock
// contracts.
func TestIntegrationIsolatedReleaseFixtureObservationMode(t *testing.T) {
	source := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	native := binaryfixture.IntegrationNativeHome(t, binary)
	fixture := binaryfixture.RunsFixture{T: t, Source: source, Binary: binary, Native: native}
	providers := binaryfixture.CanonicalTestTempDir(t)
	bundle, node, launcher := binaryfixture.FakeZCodeAppPaths(providers)
	binaryfixture.BuildFakeZCodeWithReport(t, source, node, launcher, filepath.Join(binaryfixture.CanonicalTestTempDir(t), "provider.jsonl"), "success", "", binaryfixture.LiveEvidenceReport())
	environment := binaryfixture.IsolatedMulgaeEnvWith(t, native, providers)
	project := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "project")
	binaryfixture.InitializeReviewGitRepository(t, project)
	binaryfixture.InitializeOfflineProvidersForRoles(t, binary, project, environment, "zcode", "logic,maintainability", bundle)
	run := fixture.Review(project, environment, 0, "review", "--workspace", "--roles", "logic,maintainability")
	fixture.Review(project, environment, 0, "review", "--workspace", "--roles", "logic")
	lockPath := filepath.Join(project, ".mulgae", "store", "locks", "store.lock")

	validator, err := jsonschema.New(context.Background(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	// version --json under env -i is the handshake Gul reads first.
	versioned := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, binaryfixture.CanonicalTestTempDir(t), binaryfixture.RunsPathOnly, "version", "--json")
	handshakeID, _ := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-version-handshake.v1.schema.json")
	if versioned.ExitCode != 0 || validator.Validate(context.Background(), handshakeID, bytes.TrimSuffix(versioned.Stdout, []byte("\n"))) != nil {
		t.Fatalf("version --json = %d %s %s", versioned.ExitCode, versioned.Stdout, versioned.Stderr)
	}
	var handshake binaryfixture.ObservationHandshake
	if err := json.Unmarshal(versioned.Stdout, &handshake); err != nil || len(handshake.ReadSchemas) != 7 || len(handshake.Errors) != 14 {
		t.Fatalf("handshake %s: %v", versioned.Stdout, err)
	}
	o := binaryfixture.ObservationBinary{T: t, Binary: binary, Validator: validator, Version: handshake.Version, Exits: map[string]int{}}
	for _, row := range handshake.Errors {
		o.Exits[row.Code] = row.ExitCode
	}

	inspected := o.Observe(project, "inspect", "--run", run)
	receipt, _ := inspected.Data()["publication_receipt"].(string)
	listed := o.Observe(project, "findings", "--run", run, "--severity", "low")
	findings, _ := listed.Data()["findings"].([]any)
	if inspected.ExitCode != 0 || listed.ExitCode != 0 || receipt == "" || len(findings) != 2 {
		t.Fatalf("fixture run: inspect %s findings %s", inspected.Stdout, listed.Stdout)
	}
	finding := findings[0].(map[string]any)["id"].(string)
	contextRead := o.Observe(project, "context")
	binding, _ := contextRead.Data()["project_binding"].(string)

	t.Run("seven reads", func(t *testing.T) {
		o.T = t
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
			outside := o.Observe(project, arguments...)
			if outside.ExitCode != 0 || outside.Document["schema"] != handshake.ReadSchemas[index].Schema || strings.Join(arguments[:len(strings.Fields(handshake.ReadSchemas[index].Command))], " ") != handshake.ReadSchemas[index].Command {
				t.Fatalf("%q = %d %s", arguments, outside.ExitCode, outside.Stdout)
			}
			inside := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, binaryfixture.RunsPathOnly, append(slices.Clone(arguments), "--output", "aquarium-json")...)
			if inside.ExitCode != 0 || !bytes.Equal(inside.Stdout, outside.Stdout) {
				t.Fatalf("%q differs by cwd:\n out %s\n  in %d %s", arguments, outside.Stdout, inside.ExitCode, inside.Stdout)
			}
			if bytes.Contains(outside.Stdout, []byte(project)) {
				t.Fatalf("%q names the project root: %s", arguments, outside.Stdout)
			}
		}
	})

	// A committed live composite: native status returns its result, and the
	// observation status revision is the receipt inspect reports.
	t.Run("live composite", func(t *testing.T) {
		o.T, fixture.T = t, t
		resume := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "resume")
		binaryfixture.InitializeReviewGitRepository(t, resume)
		binaryfixture.CommitReviewTarget(t, resume)
		resumeProviders := binaryfixture.CanonicalTestTempDir(t)
		partial, partialBundle := fixture.Provider(resumeProviders, "resume-mixed-parent", "")
		binaryfixture.InitializeOfflineProvidersForRoles(t, binary, resume, partial, "zcode", "logic,security", partialBundle)
		parent := fixture.Review(resume, partial, 4, "review", "--head", "--roles", "logic,security")
		fixed, _ := fixture.Provider(resumeProviders, "success", "")
		child := fixture.Review(resume, fixed, 0, "review", "--resume-run", parent)
		native := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, binaryfixture.CanonicalTestTempDir(t), binaryfixture.RunsPathOnly, "status", "--run", child, "--project-root", resume, "--output", "json")
		if native.ExitCode != 0 || !bytes.Contains(native.Stdout, []byte(`"composite_attempts"`)) {
			t.Fatalf("native live-composite status = %d %s", native.ExitCode, native.Stdout)
		}
		status := o.Observe(resume, "status", "--run", child)
		inspect := o.Observe(resume, "inspect", "--run", child)
		data := status.Data()
		if status.ExitCode != 0 || inspect.ExitCode != 0 || data["kind"] != "status_read" || data["composite_attempts"] == nil {
			t.Fatalf("live composite: status %s inspect %s", status.Stdout, inspect.Stdout)
		}
		receipt := inspect.Data()["publication_receipt"]
		if revision := status.Document["source"].(map[string]any)["revision"]; receipt == "" || revision != receipt || inspect.Document["source"].(map[string]any)["revision"] != receipt {
			t.Fatalf("live composite revision %v, inspect receipt %v", revision, receipt)
		}
		if data["parent_run_id"] != parent || data["parent_run_ref"] != "aq:mulgae:run:"+parent || data["run_ref"] != "aq:mulgae:run:"+child {
			t.Fatalf("live composite declared members = %v %v %v", data["run_ref"], data["parent_run_id"], data["parent_run_ref"])
		}
	})

	t.Run("real cursors", func(t *testing.T) {
		o.T = t
		walk := func(arguments ...string) int {
			t.Helper()
			var cursor any
			for pages := 1; pages <= 10; pages++ {
				page := slices.Clone(arguments)
				if cursor != nil {
					page = append(page, "--cursor", cursor.(string))
				}
				read := o.Observe(project, page...)
				if read.ExitCode != 0 || read.Cursor() != read.Data()["next_cursor"] {
					t.Fatalf("%q = %d %s", page, read.ExitCode, read.Stdout)
				}
				if cursor = read.Cursor(); cursor == nil {
					return pages
				}
				binaryfixture.RequireObservationCursor(t, cursor.(string))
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

	const runA, runB = binaryfixture.GulRunA, binaryfixture.GulRunB
	receiptA, receiptB := binaryfixture.GulReceiptA, binaryfixture.GulReceiptB
	const runsCursor, findingsCursor = binaryfixture.GulRunsCursor, binaryfixture.GulFindingsCursor

	// Gul's 12 consumer bodies at 062c52b, rebuilt as its argv builder
	// orders them. The synthetic runs are absent from the fixture root.
	t.Run("gul replay", func(t *testing.T) {
		o.T = t
		o.ReplayGul(project, binaryfixture.GulReplayBodies(runA, runB, receiptA, receiptB, runsCursor, findingsCursor), map[string]string{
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
		o.T = t
		long := strings.Repeat("A", 4097)
		otherBinding := "sha256:" + strings.Repeat("1", 64)
		if binding == "" || binding == otherBinding {
			t.Fatalf("binding %q", binding)
		}
		plain := binaryfixture.CanonicalTestTempDir(t)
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
				read := o.Observe(step.root, step.arguments...)
				if read.Code() != step.code {
					t.Fatalf("%s step %s = %d %s, want %s", command, step.name, read.ExitCode, read.Stdout, step.code)
				}
			}
		}
	})

	t.Run("usage and unavailable roots", func(t *testing.T) {
		o.T = t
		for _, arguments := range [][]string{
			{"review", "--workspace"},
			{"status"},
			{"status", "--run", run, "--unknown"},
			{"findings", "--run", run},
			{"inspect", "--run", run, "--severity", "info"},
			{"read-report", "--run", run, "--role", "logic", "--requirement", "REQ-1"},
		} {
			o.RequireError(o.Observe(project, arguments...), "invalid_command_usage")
		}

		// A working directory removed before startup.
		gone := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "gone")
		if err := os.Mkdir(gone, 0o700); err != nil {
			t.Fatal(err)
		}
		removed := exec.Command("/bin/sh", append([]string{"-c", `cd "$1" && rmdir "$1" && shift && exec "$@"`, "sh", gone, binary}, o.Argv(project, "status", "--run", run)...)...)
		removed.Env = binaryfixture.RunsPathOnly
		var stdout, stderr bytes.Buffer
		removed.Stdout, removed.Stderr = &stdout, &stderr
		result := binaryfixture.BinaryResult{}
		if err := removed.Run(); err != nil {
			var exitError *exec.ExitError
			if !errors.As(err, &exitError) {
				t.Fatal(err)
			}
			result.ExitCode = exitError.ExitCode()
		}
		result.Stdout, result.Stderr = stdout.Bytes(), stderr.Bytes()
		o.RequireError(o.Check(result, []string{"status from a removed directory"}), "internal_failure")

		// runs list identity fallback at a root failing filesystem safety.
		unsafe := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "unsafe")
		if err := os.Mkdir(unsafe, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(unsafe, 0o311); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(unsafe, 0o700) })
		o.RequireError(o.Observe(unsafe, "runs", "list"), "unsafe_source")
	})

	start := func(output string, arguments ...string) *binaryfixture.RunningBinary {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		t.Cleanup(cancel)
		flagged := append(slices.Clone(arguments), "--output", output, "--project-root", project)
		return binaryfixture.StartMulgaeBinaryWithEnv(t, ctx, binary, binaryfixture.CanonicalTestTempDir(t), binaryfixture.RunsPathOnly, flagged...)
	}

	t.Run("sigterm", func(t *testing.T) {
		o.T = t
		for _, arguments := range [][]string{
			{"status", "--run", run},
			{"inspect", "--run", run},
			{"findings", "--run", run, "--severity", "low"},
			{"runs", "list"},
		} {
			release := binaryfixture.HoldStoreLock(t, lockPath)
			running := start("aquarium-json", arguments...)
			binaryfixture.WaitForOpenFile(t, running, lockPath)
			sent := time.Now()
			if err := running.Command.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			result := binaryfixture.WaitMulgaeBinary(t, running)
			elapsed := time.Since(sent)
			release()
			o.RequireError(o.Check(result, arguments), "request_cancelled")
			if elapsed > 3*time.Second {
				t.Fatalf("%q took %s after SIGTERM", arguments, elapsed)
			}
			t.Logf("%q: request_cancelled %s after SIGTERM", arguments, elapsed)
		}

		// The native mode keeps its classification under the same contention.
		release := binaryfixture.HoldStoreLock(t, lockPath)
		running := start("json", "status", "--run", run)
		binaryfixture.WaitForOpenFile(t, running, lockPath)
		if err := running.Command.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		result := binaryfixture.WaitMulgaeBinary(t, running)
		release()
		if result.ExitCode != 7 || !bytes.Contains(result.Stdout, []byte(`"artifact_unavailable"`)) {
			t.Fatalf("native status under SIGTERM = %d %s", result.ExitCode, result.Stdout)
		}

		// A SIGTERM during setup without contention: each attempt is the
		// cancellation document, or a completed read when the signal came
		// late, or a death before the signal handler existed.
		cancelled := 0
		for _, delay := range []time.Duration{time.Millisecond, 3 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond} {
			running := start("aquarium-json", "status", "--run", run)
			time.Sleep(delay)
			if err := running.Command.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			result := binaryfixture.WaitMulgaeBinary(t, running)
			switch {
			case result.ExitCode == -1 && len(result.Stdout) == 0:
			case result.ExitCode == 0:
				o.Check(result, []string{"status"})
			default:
				o.RequireError(o.Check(result, []string{"status"}), "request_cancelled")
				cancelled++
			}
		}
		if cancelled == 0 {
			t.Fatal("no setup-window SIGTERM produced the cancellation document")
		}
	})

	t.Run("local effects", func(t *testing.T) {
		o.T = t
		for _, arguments := range [][]string{
			{"runs", "list"},
			{"status", "--run", run},
			{"inspect", "--run", run},
			{"findings", "--run", run, "--severity", "low"},
			{"read-finding", "--run", run, "--finding", finding, "--expected-publication-receipt", receipt},
			{"read-report", "--run", run, "--role", "logic", "--expected-publication-receipt", receipt},
		} {
			release := binaryfixture.HoldStoreLock(t, lockPath)
			running := start("aquarium-json", arguments...)
			binaryfixture.WaitForOpenFile(t, running, lockPath)
			time.Sleep(300 * time.Millisecond)
			// Still holding the file open: blocked on the lock, not exited.
			binaryfixture.WaitForOpenFile(t, running, lockPath)
			release()
			if read := o.Check(binaryfixture.WaitMulgaeBinary(t, running), arguments); read.ExitCode != 0 {
				t.Fatalf("%q after release = %d %s", arguments, read.ExitCode, read.Stdout)
			}
		}
		release := binaryfixture.HoldStoreLock(t, lockPath)
		read := o.Check(binaryfixture.WaitMulgaeBinary(t, start("aquarium-json", "context")), []string{"context"})
		release()
		if read.ExitCode != 0 {
			t.Fatalf("context under the lock = %d %s", read.ExitCode, read.Stdout)
		}

		// Without store.lock, runs list leaves it absent and status creates
		// exactly that file.
		if err := os.Remove(lockPath); err != nil {
			t.Fatal(err)
		}
		artifacts := filepath.Join(project, ".mulgae")
		before := binaryfixture.RunsTree(t, artifacts)
		if read := o.Observe(project, "runs", "list"); read.ExitCode != 0 {
			t.Fatalf("runs list without store.lock = %d %s", read.ExitCode, read.Stdout)
		}
		if _, err := os.Lstat(lockPath); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("runs list created store.lock: %v", err)
		}
		if read := o.Observe(project, "status", "--run", run); read.ExitCode != 0 {
			t.Fatalf("status without store.lock = %d %s", read.ExitCode, read.Stdout)
		}
		after := binaryfixture.RunsTree(t, artifacts)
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
