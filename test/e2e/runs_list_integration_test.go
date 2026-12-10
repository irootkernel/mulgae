//go:build darwin && arm64

package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
)

var runsPathOnly = []string{"PATH=/usr/bin:/bin"}

type runsFixture struct {
	t      *testing.T
	source string
	binary string
	native string
}

type runsResult struct {
	ProjectRef     *string          `json:"project_ref"`
	ProjectBinding *string          `json:"project_binding"`
	Runs           []map[string]any `json:"runs"`
	OmittedCount   *int             `json:"omitted_count"`
	NextCursor     *string          `json:"next_cursor"`
	Revision       *string          `json:"revision"`
}

type runsEnvelope struct {
	Exit struct {
		Code int `json:"code"`
	} `json:"exit"`
	Reasons []struct {
		Code string `json:"code"`
	} `json:"reasons"`
	Result runsResult `json:"result"`
}

func (result runsResult) row(id string) (map[string]any, bool) {
	for _, row := range result.Runs {
		if row["run_id"] == id {
			return row, true
		}
	}
	return nil, false
}

// provider builds the offline ZCode fixture in providers, replacing any
// earlier build there, and returns the isolated review env and bundle.
func (fixture runsFixture) provider(providers, mode, barrier string) ([]string, string) {
	t := fixture.t
	t.Helper()
	bundle, node, launcher := fakeZCodeAppPaths(providers)
	buildFakeZCodeWithReport(t, fixture.source, node, launcher, filepath.Join(canonicalTestTempDir(t), "provider.jsonl"), mode, barrier, fakeZCodeReportTemplate)
	return isolatedMulgaeEnvWith(t, fixture.native, providers), bundle
}

func runsTree(t *testing.T, root string) map[string]string {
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

func decodeRuns(t *testing.T, result binaryResult) runsEnvelope {
	t.Helper()
	var envelope runsEnvelope
	if err := json.Unmarshal(result.stdout, &envelope); err != nil {
		t.Fatalf("runs list output: %v %s %s", err, result.stdout, result.stderr)
	}
	return envelope
}

// list runs runs list under env -i PATH=/usr/bin:/bin from a new directory
// with --project-root, checks that the in-root run gives the same result and
// that the artifact tree is byte-identical around both calls (D52, §4.15).
func (fixture runsFixture) list(project string, arguments ...string) runsEnvelope {
	t := fixture.t
	t.Helper()
	artifacts := filepath.Join(project, ".mulgae")
	before := runsTree(t, artifacts)
	flagged := append(append([]string{"runs", "list", "--output", "json"}, arguments...), "--project-root", project)
	outside := runMulgaeBinaryWithEnv(t, fixture.binary, canonicalTestTempDir(t), runsPathOnly, flagged...)
	inside := runMulgaeBinaryWithEnv(t, fixture.binary, project, runsPathOnly, append([]string{"runs", "list", "--output", "json"}, arguments...)...)
	if after := runsTree(t, artifacts); !reflect.DeepEqual(before, after) {
		t.Fatalf("runs list %v changed the artifact tree", arguments)
	}
	outsideEnvelope, insideEnvelope := decodeRuns(t, outside), decodeRuns(t, inside)
	if outside.exitCode != inside.exitCode || !reflect.DeepEqual(outsideEnvelope.Result, insideEnvelope.Result) || len(outside.stderr) != len(inside.stderr) {
		t.Fatalf("runs list %v differs by cwd:\n out %d %s\n  in %d %s", arguments, outside.exitCode, outside.stdout, inside.exitCode, inside.stdout)
	}
	if outside.exitCode == 0 {
		if strings.Contains(string(outside.stdout), project) {
			t.Fatalf("runs list output names the project root: %s", outside.stdout)
		}
	}
	return outsideEnvelope
}

func (fixture runsFixture) review(project string, environment []string, exit int, arguments ...string) string {
	t := fixture.t
	t.Helper()
	result := runMulgaeBinaryWithEnv(t, fixture.binary, project, environment, append(arguments, "--output", "json")...)
	var envelope struct {
		Result struct {
			RunID *string `json:"run_id"`
		} `json:"result"`
	}
	if err := json.Unmarshal(result.stdout, &envelope); err != nil || result.exitCode != exit || envelope.Result.RunID == nil {
		logFakeProviderPanic(t, project)
		t.Fatalf("review %v: exit %d (want %d) stdout %s stderr %s", arguments, result.exitCode, exit, result.stdout, result.stderr)
	}
	return *envelope.Result.RunID
}

func (fixture runsFixture) status(project, runID string) (int, map[string]any) {
	t := fixture.t
	t.Helper()
	result := runMulgaeBinaryWithEnv(t, fixture.binary, project, runsPathOnly, "status", "--run", runID, "--output", "json")
	var envelope struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(result.stdout, &envelope); err != nil {
		t.Fatalf("status %s: %v %s %s", runID, err, result.stdout, result.stderr)
	}
	return result.exitCode, envelope.Result
}

func gitText(t *testing.T, directory string, arguments ...string) string {
	t.Helper()
	command := exec.Command("/usr/bin/git", arguments...)
	command.Dir = directory
	output, err := command.Output()
	if err != nil {
		t.Fatalf("git %v: %v", arguments, err)
	}
	return strings.TrimSpace(string(output))
}

func runsProjectRefOracle(t *testing.T, directory string) string {
	t.Helper()
	common := gitText(t, directory, "rev-parse", "--path-format=absolute", "--git-common-dir")
	command := exec.Command("/bin/realpath", common)
	output, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(string(output))))
	return "aq:git:repo:" + hex.EncodeToString(sum[:])
}

func commitReviewTarget(t *testing.T, project string) {
	t.Helper()
	runTestCommand(t, project, "git", "add", "review.go")
	runTestCommand(t, project, "git", "-c", "user.name=Mulgae E2E", "-c", "user.email=mulgae-e2e@example.invalid", "commit", "-m", "review target")
}

func waitForBarrier(t *testing.T, barrier string) {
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

// newDiagnosticRun returns the one run the action adds to the project's
// runtime diagnostics.
func newDiagnosticRun(t *testing.T, project string, action func()) string {
	t.Helper()
	before := diagnosticRunIDs(t, project)
	action()
	for id := range diagnosticRunIDs(t, project) {
		if _, old := before[id]; !old {
			return id
		}
	}
	t.Fatal("the review left no diagnostic run")
	return ""
}

func releaseProviderBarrier(t *testing.T, barrier string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(barrier, "release.ready"), []byte("ready"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// interruptQueuedReview pauses the lock release of one review so that it
// keeps the review lock, interrupts a second review while it waits in the lock
// queue, and then lets the holder finish with holderExit. The interrupted run
// records cancelled; a review interrupted at its provider records failed
// instead.
func interruptQueuedReview(t *testing.T, binary, project string, environment []string, holderExit int, target ...string) string {
	t.Helper()
	controller := haeparifixture.New(t)
	unblock := controller.PauseNextRelease()
	defer unblock()
	queue := withHaepariHome(environment, controller.Home)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	arguments := append(append([]string{"review"}, target...), "--roles", "logic", "--output", "json")
	holder := startMulgaeBinaryWithEnv(t, ctx, binary, project, queue, arguments...)
	if err := controller.WaitFor(ctx, "release_pending:"); err != nil {
		t.Fatal(err)
	}
	run := newDiagnosticRun(t, project, func() {
		waiting := startMulgaeBinaryWithEnv(t, ctx, binary, project, queue, arguments...)
		if err := controller.WaitFor(ctx, "wait:request-2"); err != nil {
			t.Fatal(err)
		}
		if err := waiting.command.Process.Signal(syscall.SIGINT); err != nil {
			t.Fatal(err)
		}
		waitMulgaeBinary(t, waiting)
	})
	unblock()
	if result := waitMulgaeBinary(t, holder); result.exitCode != holderExit {
		t.Fatalf("lock holder review = %d (want %d) %s", result.exitCode, holderExit, result.stderr)
	}
	return run
}

// killReviewAtBarrier SIGKILLs a review while its provider waits at the
// barrier and then releases the orphaned provider. The run stays running. A
// killed review never releases its grant, so it gets its own controller.
func killReviewAtBarrier(t *testing.T, binary, project string, environment []string, barrier string, target ...string) string {
	t.Helper()
	clearProviderBarrier(t, barrier)
	own := withHaepariHome(environment, haeparifixture.New(t).Home)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return newDiagnosticRun(t, project, func() {
		running := startMulgaeBinaryWithEnv(t, ctx, binary, project, own, append(append([]string{"review"}, target...), "--roles", "logic", "--output", "json")...)
		waitForBarrier(t, barrier)
		if err := running.command.Process.Signal(syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
		_ = running.command.Wait()
		releaseProviderBarrier(t, barrier)
	})
}

func diagnosticRunIDs(t *testing.T, project string) map[string]string {
	t.Helper()
	runs := map[string]string{}
	sessions, _ := filepath.Glob(filepath.Join(project, ".mulgae", "diagnostics", "s_*", "r_*"))
	for _, path := range sessions {
		runs[filepath.Base(path)] = filepath.Base(filepath.Dir(path))
	}
	return runs
}

func TestIntegrationIsolatedReleaseFixtureRunsList(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	fixture := runsFixture{t: t, source: source, binary: binary, native: integrationNativeHome(t, binary)}
	success, bundle := fixture.provider(canonicalTestTempDir(t), "success", "")

	// A mixed-case NFC name gives the project ref subtest real upper-case and
	// NFD aliases of the same directory.
	project := filepath.Join(canonicalTestTempDir(t), "Proj-Caf\u00e9")
	initializeReviewGitRepository(t, project)
	commitReviewTarget(t, project)
	initializeOfflineProvidersForRoles(t, binary, project, success, "zcode", "logic", bundle)
	root := gitText(t, project, "rev-list", "--max-parents=0", "HEAD")
	head := gitText(t, project, "rev-parse", "HEAD")
	parent := gitText(t, project, "rev-parse", "HEAD~1")
	mergeBase := gitText(t, project, "merge-base", "HEAD~1", "HEAD")

	t.Run("target kinds", func(t *testing.T) {
		fixture.t = t
		expected := map[string][4]any{}
		expected[fixture.review(project, success, 0, "review", "--head", "--roles", "logic")] = [4]any{"head", nil, head, "resolved"}
		expected[fixture.review(project, success, 0, "review", "--commit", head, "--roles", "logic")] = [4]any{"commit", parent, head, "resolved"}
		expected[fixture.review(project, success, 0, "review", "--commit", root, "--roles", "logic")] = [4]any{"commit", nil, root, "resolved"}
		expected[fixture.review(project, success, 0, "review", "--diff", "HEAD~1..HEAD", "--roles", "logic")] = [4]any{"diff", parent, head, "resolved"}
		expected[fixture.review(project, success, 0, "review", "--diff", "HEAD~1...HEAD", "--roles", "logic")] = [4]any{"diff", mergeBase, head, "resolved"}
		mustWriteTestFile(t, filepath.Join(project, "review.go"), []byte("package review\n\nconst state = \"workspace\"\n"))
		expected[fixture.review(project, success, 0, "review", "--workspace", "--roles", "logic")] = [4]any{"workspace", nil, nil, "not_applicable"}
		runTestCommand(t, project, "git", "add", "review.go")
		expected[fixture.review(project, success, 0, "review", "--stage", "--roles", "logic")] = [4]any{"stage", nil, head, "resolved"}

		unborn := canonicalTestTempDir(t)
		mustWriteTestFile(t, filepath.Join(unborn, "review.go"), []byte("package review\n"))
		runTestCommand(t, unborn, "git", "init")
		runTestCommand(t, unborn, "git", "add", "review.go")
		initializeOfflineProvidersForRoles(t, binary, unborn, success, "zcode", "logic", bundle)
		unbornRun := fixture.review(unborn, success, 0, "review", "--stage", "--roles", "logic")

		page := fixture.list(project, "--limit", "100")
		for id, want := range expected {
			row, ok := page.Result.row(id)
			if !ok {
				t.Fatalf("run %s is not a row", id)
			}
			got := [4]any{row["scope"], row["base_oid"], row["head_oid"], row["head_state"]}
			if got != want {
				t.Fatalf("run %s anchors = %v, want %v", id, got, want)
			}
			if row["publication_status"] != "committed" || row["diagnostic_only"] != false || row["run_ref"] != "aq:mulgae:run:"+id {
				t.Fatalf("run %s row = %v", id, row)
			}
		}
		row, ok := fixture.list(unborn).Result.row(unbornRun)
		if !ok || row["scope"] != "stage" || row["head_state"] != "unborn" || row["head_oid"] != nil || row["base_oid"] != nil {
			t.Fatalf("unborn stage row = %v", row)
		}
		runTestCommand(t, project, "git", "reset", "-q", "--hard", "HEAD")
	})

	t.Run("diagnostic-only rows", func(t *testing.T) {
		fixture.t = t
		diagnosticProject := canonicalTestTempDir(t)
		initializeReviewGitRepository(t, diagnosticProject)
		commitReviewTarget(t, diagnosticProject)
		providers := canonicalTestTempDir(t)
		blocked, blockedBundle := fixture.provider(providers, "exec-login-all", "")
		initializeOfflineProvidersForRoles(t, binary, diagnosticProject, blocked, "zcode", "logic", blockedBundle)
		failed := fixture.review(diagnosticProject, blocked, 4, "review", "--head", "--roles", "logic")
		barrier := canonicalTestTempDir(t)
		held, heldBundle := fixture.provider(canonicalTestTempDir(t), "success", barrier)
		project := canonicalTestTempDir(t)
		initializeReviewGitRepository(t, project)
		commitReviewTarget(t, project)
		initializeOfflineProvidersForRoles(t, binary, project, held, "zcode", "logic", heldBundle)
		cancelled := interruptQueuedReview(t, binary, diagnosticProject, blocked, 4, "--head")
		stale := killReviewAtBarrier(t, binary, project, held, barrier, "--head")
		// Let the released provider of the killed review exit and the tree
		// settle before any byte-identical comparison.
		settled := runsTree(t, filepath.Join(project, ".mulgae"))
		for range 40 {
			time.Sleep(250 * time.Millisecond)
			current := runsTree(t, filepath.Join(project, ".mulgae"))
			if reflect.DeepEqual(current, settled) {
				break
			}
			settled = current
		}
		pages := map[string]runsEnvelope{diagnosticProject: fixture.list(diagnosticProject, "--limit", "100"), project: fixture.list(project, "--limit", "100")}
		for id, state := range map[string]string{failed: "failed", stale: "running", cancelled: "cancelled"} {
			owner := diagnosticProject
			if id == stale {
				owner = project
			}
			row, ok := pages[owner].Result.row(id)
			if !ok || row["diagnostic_only"] != true || row["kind"] != "diagnostic_status_read" || row["run_state"] != state || row["publication_status"] != nil {
				t.Fatalf("run %s row = %v, want diagnostic %s", id, row, state)
			}
			exit, status := fixture.status(owner, id)
			for _, member := range []string{"kind", "run_state", "selected_roles", "role_path_total", "role_path_completed", "role_path_failed", "last_seq", "started_at", "updated_at", "completed_at"} {
				if exit != 0 || !reflect.DeepEqual(row[member], status[member]) {
					t.Fatalf("run %s member %s: row %v, status %v (exit %d)", id, member, row[member], status[member], exit)
				}
			}
		}

		t.Run("publication window", func(t *testing.T) {
			session := diagnosticRunIDs(t, project)[stale]
			window := filepath.Join(project, ".mulgae", session, stale)
			if _, err := os.Lstat(filepath.Join(window, "manifest.json")); err == nil {
				t.Fatal("the killed run published a manifest")
			}
			mustWriteTestFile(t, filepath.Join(window, "validation", "final-candidate.json"), []byte("{}"))
			page := fixture.list(project, "--limit", "100")
			row, ok := page.Result.row(stale)
			_, status := fixture.status(project, stale)
			if !ok || row["kind"] != "diagnostic_status_read" || row["run_state"] != status["run_state"] || row["last_seq"] != status["last_seq"] {
				t.Fatalf("manifestless window row = %v, status %v", row, status)
			}
		})
	})

	t.Run("resume composite", func(t *testing.T) {
		fixture.t = t
		resumeProject := canonicalTestTempDir(t)
		initializeReviewGitRepository(t, resumeProject)
		commitReviewTarget(t, resumeProject)
		providers := canonicalTestTempDir(t)
		partial, partialBundle := fixture.provider(providers, "resume-mixed-parent", "")
		initializeOfflineProvidersForRoles(t, binary, resumeProject, partial, "zcode", "logic,security", partialBundle)
		parentRun := fixture.review(resumeProject, partial, 4, "review", "--head", "--roles", "logic,security")
		unchanged := runMulgaeBinaryWithEnv(t, binary, resumeProject, partial, "review", "--resume-run", parentRun, "--output", "json")
		fixed, _ := fixture.provider(providers, "success", "")
		childRun := fixture.review(resumeProject, fixed, 0, "review", "--resume-run", parentRun)
		page := fixture.list(resumeProject, "--limit", "100")
		parentRow, parentOK := page.Result.row(parentRun)
		childRow, childOK := page.Result.row(childRun)
		if !parentOK || !childOK || childRow["parent_run_id"] != parentRun || childRow["parent_run_ref"] != parentRow["run_ref"] || childRow["run_type"] != "composite" {
			t.Fatalf("resume rows: parent %v, child %v", parentRow, childRow)
		}
		if unchanged.exitCode != 0 {
			var envelope struct {
				Result struct {
					RunID *string `json:"run_id"`
				} `json:"result"`
			}
			if json.Unmarshal(unchanged.stdout, &envelope) == nil && envelope.Result.RunID != nil {
				row, ok := page.Result.row(*envelope.Result.RunID)
				if ok && row["diagnostic_only"] != true {
					t.Fatalf("a resume with no newly accepted role is not diagnostic-only: %v", row)
				}
				t.Logf("resume with no newly accepted role: exit %d, row %v", unchanged.exitCode, row)
			}
		}
	})

	t.Run("merge edges", func(t *testing.T) {
		fixture.t = t
		page := fixture.list(project, "--limit", "100")
		seen := map[string]bool{}
		for _, row := range page.Result.Runs {
			id := row["run_id"].(string)
			if seen[id] {
				t.Fatalf("run %s appears twice", id)
			}
			seen[id] = true
		}
		baseline := *page.Result.OmittedCount
		artifacts := filepath.Join(project, ".mulgae")
		planted := []string{
			filepath.Join(artifacts, "s_not-a-session"),
			filepath.Join(artifacts, "s_019f5a10-0000-7000-8000-0000000000e1", "r_not-a-run"),
		}
		for _, path := range planted {
			if err := os.MkdirAll(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		unsafe := filepath.Join(artifacts, "s_019f5a10-0000-7000-8000-0000000000e2")
		if err := os.Mkdir(unsafe, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(unsafe, 0o777); err != nil {
			t.Fatal(err)
		}
		edged := fixture.list(project, "--limit", "100")
		if !reflect.DeepEqual(edged.Result.Runs, page.Result.Runs) || *edged.Result.OmittedCount <= baseline {
			t.Fatalf("planted entries: omitted %d (baseline %d)", *edged.Result.OmittedCount, baseline)
		}
		for _, path := range append(planted, unsafe) {
			if err := os.RemoveAll(path); err != nil {
				t.Fatal(err)
			}
		}
		_ = os.Remove(filepath.Join(artifacts, "s_019f5a10-0000-7000-8000-0000000000e1"))

		initialized := canonicalTestTempDir(t)
		initializeReviewGitRepository(t, initialized)
		initializeOfflineProvidersForRoles(t, binary, initialized, success, "zcode", "logic", bundle)
		if empty := fixture.list(initialized); len(empty.Result.Runs) != 0 || *empty.Result.OmittedCount != 0 {
			t.Fatalf("initialized project page = %+v", empty.Result)
		}
		bare := canonicalTestTempDir(t)
		initializeReviewGitRepository(t, bare)
		if empty := fixture.list(bare); empty.Exit.Code != 0 || len(empty.Result.Runs) != 0 || *empty.Result.OmittedCount != 0 {
			t.Fatalf("missing artifact root page = %+v", empty.Result)
		}
		if _, err := os.Lstat(filepath.Join(bare, ".mulgae")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("runs list created .mulgae: %v", err)
		}
	})

	t.Run("paging", func(t *testing.T) {
		fixture.t = t
		full := fixture.list(project, "--limit", "100")
		if len(full.Result.Runs) < 5 {
			t.Fatalf("paging needs five rows, have %d", len(full.Result.Runs))
		}
		first := fixture.list(project, "--limit", "2")
		if first.Result.NextCursor == nil || !reflect.DeepEqual(first.Result.Runs, full.Result.Runs[:2]) {
			t.Fatalf("page 1 = %+v", first.Result)
		}
		cursor := *first.Result.NextCursor
		added := fixture.review(project, success, 0, "review", "--head", "--roles", "logic")
		second := fixture.list(project, "--limit", "2", "--cursor", cursor)
		if !reflect.DeepEqual(second.Result.Runs, full.Result.Runs[2:4]) {
			t.Fatalf("page 2 changed after a concurrent commit: %v", second.Result.Runs)
		}
		fresh := fixture.list(project, "--limit", "2")
		if fresh.Result.Runs[0]["run_id"] != added || *fresh.Result.Revision == *first.Result.Revision {
			t.Fatalf("fresh page 1 = %+v", fresh.Result)
		}
		if replay := fixture.list(project, "--limit", "3", "--cursor", cursor); !reflect.DeepEqual(replay.Result.Runs, full.Result.Runs[2:5]) {
			t.Fatalf("cursor replay with --limit 3 = %v", replay.Result.Runs)
		}
		if filtered := fixture.list(project, "--limit", "2", "--cursor", cursor, "--context-ref", "aq:test:ref:none"); filtered.Exit.Code != 0 || len(filtered.Result.Runs) != 0 {
			t.Fatalf("filtered cursor replay = %+v", filtered.Result)
		}
		other := canonicalTestTempDir(t)
		initializeReviewGitRepository(t, other)
		if foreign := fixture.list(other, "--cursor", cursor); foreign.Exit.Code != 2 || len(foreign.Reasons) != 1 || foreign.Reasons[0].Code != "cursor_mismatch" {
			t.Fatalf("foreign cursor = %+v", foreign)
		}
		if empty := fixture.list(project, "--cursor", ""); empty.Exit.Code != 2 || empty.Reasons[0].Code != "cursor_invalid" {
			t.Fatalf("empty cursor = %+v", empty)
		}
	})

	t.Run("project ref", func(t *testing.T) {
		fixture.t = t
		oracle := runsProjectRefOracle(t, project)
		page := fixture.list(project)
		if page.Result.ProjectRef == nil || *page.Result.ProjectRef != oracle || page.Result.ProjectBinding == nil {
			t.Fatalf("git root ref = %v, want %s", page.Result.ProjectRef, oracle)
		}
		plain := canonicalTestTempDir(t)
		if page := fixture.list(plain); page.Result.ProjectRef != nil || page.Result.ProjectBinding != nil {
			t.Fatalf("non-Git root refs = %+v", page.Result)
		}
		fromCwd := func(cwd string, environment []string) runsEnvelope {
			t.Helper()
			result := runMulgaeBinaryWithEnv(t, binary, cwd, environment, "runs", "list", "--output", "json")
			return decodeRuns(t, result)
		}
		stored := filepath.Base(project)
		storedInfo, err := os.Stat(project)
		if err != nil {
			t.Fatal(err)
		}
		const pcCaseSensitive = 11 // _PC_CASE_SENSITIVE in <sys/unistd.h>
		caseSensitive, err := unix.Pathconf(project, pcCaseSensitive)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("volume case-sensitive: %v (pathconf _PC_CASE_SENSITIVE = %d)", caseSensitive != 0, caseSensitive)
		outer := t
		// alias lists the project through another spelling of its name, from
		// that cwd and with --project-root, and requires the stored spelling's
		// project_ref and an identical result.
		alias := func(t *testing.T, name string) {
			t.Helper()
			fixture.t = t
			defer func() { fixture.t = outer }()
			spelling := filepath.Join(filepath.Dir(project), name)
			if name == stored {
				t.Fatalf("alias %+q is the stored spelling", name)
			}
			if info, err := os.Stat(spelling); err != nil || !os.SameFile(info, storedInfo) {
				t.Fatalf("alias %+q does not resolve to the project %+q: %v", name, stored, err)
			}
			got := fixture.list(spelling)
			if got.Result.ProjectRef == nil || *got.Result.ProjectRef != oracle || !reflect.DeepEqual(got.Result, page.Result) {
				t.Fatalf("alias %+q result = %+v, want %+v", name, got.Result, page.Result)
			}
			t.Logf("alias %+q (cwd and --project-root): project_ref %s equals the stored spelling %+q; result identical", name, *got.Result.ProjectRef, stored)
		}
		t.Run("upper-case alias", func(t *testing.T) {
			upper := strings.ToUpper(stored)
			if caseSensitive != 0 {
				t.Skipf("the volume is case-sensitive, so %+q names a different directory", upper)
			}
			alias(t, upper)
		})
		t.Run("NFD alias", func(t *testing.T) {
			alias(t, strings.Replace(stored, "\u00e9", "e\u0301", 1))
		})
		linkedParent := filepath.Join(canonicalTestTempDir(t), "linked-parent")
		if err := os.Symlink(filepath.Dir(project), linkedParent); err != nil {
			t.Fatal(err)
		}
		linked := filepath.Join(linkedParent, filepath.Base(project))
		for _, environment := range [][]string{runsPathOnly, append(append([]string{}, runsPathOnly...), "PWD="+linked)} {
			got := fromCwd(linked, environment)
			if got.Result.ProjectRef == nil || *got.Result.ProjectRef != oracle || *got.Result.ProjectBinding != *page.Result.ProjectBinding {
				t.Fatalf("symlinked cwd refs = %+v", got.Result)
			}
		}
		worktree := filepath.Join(canonicalTestTempDir(t), "linked-worktree")
		runTestCommand(t, project, "git", "worktree", "add", "--detach", worktree)
		if got := fixture.list(worktree); got.Result.ProjectRef == nil || *got.Result.ProjectRef != oracle || *got.Result.ProjectBinding == *page.Result.ProjectBinding {
			t.Fatalf("linked worktree refs = %+v", got.Result)
		}
		sub := filepath.Join(project, "sub")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		if got := fromCwd(sub, runsPathOnly); got.Exit.Code != 0 || got.Result.ProjectRef == nil || *got.Result.ProjectRef != runsProjectRefOracle(t, sub) || got.Result.ProjectBinding != nil {
			t.Fatalf("nested root refs = %+v", got)
		}
	})
}

// TestIntegrationIsolatedReleaseFixtureRunsListHaepariQueue shows a review
// queued on the review lock as a diagnostic row before its grant, and joins it
// to its Haepari request by holder while queued, after a controller restart,
// and after the grant (§5.1).
func TestIntegrationIsolatedReleaseFixtureRunsListHaepariQueue(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	fixture := runsFixture{t: t, source: source, binary: binary, native: integrationNativeHome(t, binary)}
	success, bundle := fixture.provider(canonicalTestTempDir(t), "success", "")
	controller := haeparifixture.New(t)
	unblock := controller.PauseNextRelease()
	defer unblock()
	queued := canonicalTestTempDir(t)
	initializeReviewGitRepository(t, queued)
	commitReviewTarget(t, queued)
	environment := withHaepariHome(success, controller.Home)
	initializeOfflineProvidersForRoles(t, binary, queued, environment, "zcode", "logic", bundle)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	first := startMulgaeBinaryWithEnv(t, ctx, binary, queued, environment, "review", "--head", "--roles", "logic", "--output", "json")
	if err := controller.WaitFor(ctx, "release_pending:"); err != nil {
		t.Fatal(err)
	}
	second := startMulgaeBinaryWithEnv(t, ctx, binary, queued, environment, "review", "--head", "--roles", "logic", "--output", "json")
	if err := controller.WaitFor(ctx, "wait:request-2"); err != nil {
		t.Fatal(err)
	}
	page := fixture.list(queued, "--limit", "100")
	requests := controller.Requests()
	if len(requests) != 2 || requests[1].State != "queued" {
		t.Fatalf("lock requests = %+v", requests)
	}
	var queuedRow map[string]any
	for _, row := range page.Result.Runs {
		if requests[1].Holder == "mulgae:"+row["session_id"].(string)+":"+row["run_id"].(string) {
			queuedRow = row
		}
	}
	if queuedRow == nil {
		t.Fatalf("no row joins the queued holder %q: %v", requests[1].Holder, page.Result.Runs)
	}
	if queuedRow["kind"] != "diagnostic_status_read" || queuedRow["run_state"] != "running" ||
		queuedRow["role_path_total"] != float64(0) || queuedRow["role_path_completed"] != float64(0) || queuedRow["role_path_failed"] != float64(0) ||
		queuedRow["last_seq"] != float64(0) || queuedRow["publication_status"] != nil {
		t.Fatalf("queued row = %v", queuedRow)
	}
	t.Logf("queued row: kind=%v run_state=%v role_path_total=%v role_path_completed=%v role_path_failed=%v last_seq=%v publication_status=%v",
		queuedRow["kind"], queuedRow["run_state"], queuedRow["role_path_total"], queuedRow["role_path_completed"], queuedRow["role_path_failed"], queuedRow["last_seq"], queuedRow["publication_status"])
	holder := "mulgae:" + queuedRow["session_id"].(string) + ":" + queuedRow["run_id"].(string)
	holderOf := func(label string) {
		t.Helper()
		for _, request := range controller.Requests() {
			if request.RequestKey == "mulgae-"+queuedRow["run_id"].(string) {
				if request.Holder != holder {
					t.Fatalf("%s: holder %q, want %q", label, request.Holder, holder)
				}
				return
			}
		}
		t.Fatalf("%s: the queued request is gone", label)
	}
	holderOf("queued")
	unblock()
	if result := waitMulgaeBinary(t, first); result.exitCode != 0 {
		t.Fatalf("first review = %d %s", result.exitCode, result.stderr)
	}
	if result := waitMulgaeBinary(t, second); result.exitCode != 0 {
		t.Fatalf("queued review = %d %s", result.exitCode, result.stderr)
	}
	holderOf("after the grant")
	// The restart keeps persisted lock rows; it comes after the reviews
	// finish, because a restart under a pending release fails that release.
	controller.Disconnect()
	controller.Restart(t)
	holderOf("after restart")
	after := fixture.list(queued, "--limit", "100")
	if row, ok := after.Result.row(queuedRow["run_id"].(string)); !ok || row["publication_status"] != "committed" {
		t.Fatalf("queued run after completion = %v", row)
	}
}
