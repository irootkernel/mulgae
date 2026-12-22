//go:build darwin && arm64

package cockpit

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
)

func TestIntegrationIsolatedReleaseFixtureRunsList(t *testing.T) {
	source := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	fixture := binaryfixture.RunsFixture{T: t, Source: source, Binary: binary, Native: binaryfixture.IntegrationNativeHome(t, binary)}
	success, bundle := fixture.Provider(binaryfixture.CanonicalTestTempDir(t), "success", "")

	// A mixed-case NFC name gives the project ref subtest real upper-case and
	// NFD aliases of the same directory.
	project := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "Proj-Caf\u00e9")
	binaryfixture.InitializeReviewGitRepository(t, project)
	binaryfixture.CommitReviewTarget(t, project)
	binaryfixture.InitializeOfflineProvidersForRoles(t, binary, project, success, "zcode", "logic", bundle)
	root := binaryfixture.GitText(t, project, "rev-list", "--max-parents=0", "HEAD")
	head := binaryfixture.GitText(t, project, "rev-parse", "HEAD")
	parent := binaryfixture.GitText(t, project, "rev-parse", "HEAD~1")
	mergeBase := binaryfixture.GitText(t, project, "merge-base", "HEAD~1", "HEAD")

	t.Run("target kinds", func(t *testing.T) {
		fixture.T = t
		expected := map[string][4]any{}
		expected[fixture.Review(project, success, 0, "review", "--head", "--roles", "logic")] = [4]any{"head", nil, head, "resolved"}
		expected[fixture.Review(project, success, 0, "review", "--commit", head, "--roles", "logic")] = [4]any{"commit", parent, head, "resolved"}
		expected[fixture.Review(project, success, 0, "review", "--commit", root, "--roles", "logic")] = [4]any{"commit", nil, root, "resolved"}
		expected[fixture.Review(project, success, 0, "review", "--diff", "HEAD~1..HEAD", "--roles", "logic")] = [4]any{"diff", parent, head, "resolved"}
		expected[fixture.Review(project, success, 0, "review", "--diff", "HEAD~1...HEAD", "--roles", "logic")] = [4]any{"diff", mergeBase, head, "resolved"}
		binaryfixture.MustWriteTestFile(t, filepath.Join(project, "review.go"), []byte("package review\n\nconst state = \"workspace\"\n"))
		expected[fixture.Review(project, success, 0, "review", "--workspace", "--roles", "logic")] = [4]any{"workspace", nil, nil, "not_applicable"}
		binaryfixture.RunTestCommand(t, project, "git", "add", "review.go")
		expected[fixture.Review(project, success, 0, "review", "--stage", "--roles", "logic")] = [4]any{"stage", nil, head, "resolved"}

		unborn := binaryfixture.CanonicalTestTempDir(t)
		binaryfixture.MustWriteTestFile(t, filepath.Join(unborn, "review.go"), []byte("package review\n"))
		binaryfixture.RunTestCommand(t, unborn, "git", "init")
		binaryfixture.RunTestCommand(t, unborn, "git", "add", "review.go")
		binaryfixture.InitializeOfflineProvidersForRoles(t, binary, unborn, success, "zcode", "logic", bundle)
		unbornRun := fixture.Review(unborn, success, 0, "review", "--stage", "--roles", "logic")

		page := fixture.List(project, "--limit", "100")
		for id, want := range expected {
			row, ok := page.Result.Row(id)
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
		row, ok := fixture.List(unborn).Result.Row(unbornRun)
		if !ok || row["scope"] != "stage" || row["head_state"] != "unborn" || row["head_oid"] != nil || row["base_oid"] != nil {
			t.Fatalf("unborn stage row = %v", row)
		}
		binaryfixture.RunTestCommand(t, project, "git", "reset", "-q", "--hard", "HEAD")
	})

	t.Run("diagnostic-only rows", func(t *testing.T) {
		fixture.T = t
		diagnosticProject := binaryfixture.CanonicalTestTempDir(t)
		binaryfixture.InitializeReviewGitRepository(t, diagnosticProject)
		binaryfixture.CommitReviewTarget(t, diagnosticProject)
		providers := binaryfixture.CanonicalTestTempDir(t)
		blocked, blockedBundle := fixture.Provider(providers, "exec-login-all", "")
		binaryfixture.InitializeOfflineProvidersForRoles(t, binary, diagnosticProject, blocked, "zcode", "logic", blockedBundle)
		failed := fixture.Review(diagnosticProject, blocked, 4, "review", "--head", "--roles", "logic")
		barrier := binaryfixture.CanonicalTestTempDir(t)
		held, heldBundle := fixture.Provider(binaryfixture.CanonicalTestTempDir(t), "success", barrier)
		project := binaryfixture.CanonicalTestTempDir(t)
		binaryfixture.InitializeReviewGitRepository(t, project)
		binaryfixture.CommitReviewTarget(t, project)
		binaryfixture.InitializeOfflineProvidersForRoles(t, binary, project, held, "zcode", "logic", heldBundle)
		cancelled := binaryfixture.InterruptQueuedReview(t, binary, diagnosticProject, blocked, 4, "--head")
		stale := binaryfixture.KillReviewAtBarrier(t, binary, project, held, barrier, "--head")
		// Let the released provider of the killed review exit and the tree
		// settle before any byte-identical comparison.
		settled := binaryfixture.RunsTree(t, filepath.Join(project, ".mulgae"))
		for range 40 {
			time.Sleep(250 * time.Millisecond)
			current := binaryfixture.RunsTree(t, filepath.Join(project, ".mulgae"))
			if reflect.DeepEqual(current, settled) {
				break
			}
			settled = current
		}
		pages := map[string]binaryfixture.RunsEnvelope{diagnosticProject: fixture.List(diagnosticProject, "--limit", "100"), project: fixture.List(project, "--limit", "100")}
		for id, state := range map[string]string{failed: "failed", stale: "running", cancelled: "cancelled"} {
			owner := diagnosticProject
			if id == stale {
				owner = project
			}
			row, ok := pages[owner].Result.Row(id)
			if !ok || row["diagnostic_only"] != true || row["kind"] != "diagnostic_status_read" || row["run_state"] != state || row["publication_status"] != nil {
				t.Fatalf("run %s row = %v, want diagnostic %s", id, row, state)
			}
			exit, status := fixture.Status(owner, id)
			for _, member := range []string{"kind", "run_state", "selected_roles", "role_path_total", "role_path_completed", "role_path_failed", "last_seq", "started_at", "updated_at", "completed_at"} {
				if exit != 0 || !reflect.DeepEqual(row[member], status[member]) {
					t.Fatalf("run %s member %s: row %v, status %v (exit %d)", id, member, row[member], status[member], exit)
				}
			}
		}

		t.Run("publication window", func(t *testing.T) {
			session := binaryfixture.DiagnosticRunIDs(t, project)[stale]
			window := filepath.Join(project, ".mulgae", session, stale)
			if _, err := os.Lstat(filepath.Join(window, "manifest.json")); err == nil {
				t.Fatal("the killed run published a manifest")
			}
			binaryfixture.MustWriteTestFile(t, filepath.Join(window, "validation", "final-candidate.json"), []byte("{}"))
			page := fixture.List(project, "--limit", "100")
			row, ok := page.Result.Row(stale)
			_, status := fixture.Status(project, stale)
			if !ok || row["kind"] != "diagnostic_status_read" || row["run_state"] != status["run_state"] || row["last_seq"] != status["last_seq"] {
				t.Fatalf("manifestless window row = %v, status %v", row, status)
			}
		})
	})

	t.Run("resume composite", func(t *testing.T) {
		fixture.T = t
		resumeProject := binaryfixture.CanonicalTestTempDir(t)
		binaryfixture.InitializeReviewGitRepository(t, resumeProject)
		binaryfixture.CommitReviewTarget(t, resumeProject)
		providers := binaryfixture.CanonicalTestTempDir(t)
		partial, partialBundle := fixture.Provider(providers, "resume-mixed-parent", "")
		binaryfixture.InitializeOfflineProvidersForRoles(t, binary, resumeProject, partial, "zcode", "logic,security", partialBundle)
		parentRun := fixture.Review(resumeProject, partial, 4, "review", "--head", "--roles", "logic,security")
		unchanged := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, resumeProject, partial, "review", "--resume-run", parentRun, "--output", "json")
		fixed, _ := fixture.Provider(providers, "success", "")
		childRun := fixture.Review(resumeProject, fixed, 0, "review", "--resume-run", parentRun)
		page := fixture.List(resumeProject, "--limit", "100")
		parentRow, parentOK := page.Result.Row(parentRun)
		childRow, childOK := page.Result.Row(childRun)
		if !parentOK || !childOK || childRow["parent_run_id"] != parentRun || childRow["parent_run_ref"] != parentRow["run_ref"] || childRow["run_type"] != "composite" {
			t.Fatalf("resume rows: parent %v, child %v", parentRow, childRow)
		}
		if unchanged.ExitCode != 0 {
			var envelope struct {
				Result struct {
					RunID *string `json:"run_id"`
				} `json:"result"`
			}
			if json.Unmarshal(unchanged.Stdout, &envelope) == nil && envelope.Result.RunID != nil {
				row, ok := page.Result.Row(*envelope.Result.RunID)
				if ok && row["diagnostic_only"] != true {
					t.Fatalf("a resume with no newly accepted role is not diagnostic-only: %v", row)
				}
				t.Logf("resume with no newly accepted role: exit %d, row %v", unchanged.ExitCode, row)
			}
		}
	})

	t.Run("merge edges", func(t *testing.T) {
		fixture.T = t
		page := fixture.List(project, "--limit", "100")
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
		edged := fixture.List(project, "--limit", "100")
		if !reflect.DeepEqual(edged.Result.Runs, page.Result.Runs) || *edged.Result.OmittedCount <= baseline {
			t.Fatalf("planted entries: omitted %d (baseline %d)", *edged.Result.OmittedCount, baseline)
		}
		for _, path := range append(planted, unsafe) {
			if err := os.RemoveAll(path); err != nil {
				t.Fatal(err)
			}
		}
		_ = os.Remove(filepath.Join(artifacts, "s_019f5a10-0000-7000-8000-0000000000e1"))

		initialized := binaryfixture.CanonicalTestTempDir(t)
		binaryfixture.InitializeReviewGitRepository(t, initialized)
		binaryfixture.InitializeOfflineProvidersForRoles(t, binary, initialized, success, "zcode", "logic", bundle)
		if empty := fixture.List(initialized); len(empty.Result.Runs) != 0 || *empty.Result.OmittedCount != 0 {
			t.Fatalf("initialized project page = %+v", empty.Result)
		}
		bare := binaryfixture.CanonicalTestTempDir(t)
		binaryfixture.InitializeReviewGitRepository(t, bare)
		if empty := fixture.List(bare); empty.Exit.Code != 0 || len(empty.Result.Runs) != 0 || *empty.Result.OmittedCount != 0 {
			t.Fatalf("missing artifact root page = %+v", empty.Result)
		}
		if _, err := os.Lstat(filepath.Join(bare, ".mulgae")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("runs list created .mulgae: %v", err)
		}
	})

	t.Run("paging", func(t *testing.T) {
		fixture.T = t
		full := fixture.List(project, "--limit", "100")
		if len(full.Result.Runs) < 5 {
			t.Fatalf("paging needs five rows, have %d", len(full.Result.Runs))
		}
		first := fixture.List(project, "--limit", "2")
		if first.Result.NextCursor == nil || !reflect.DeepEqual(first.Result.Runs, full.Result.Runs[:2]) {
			t.Fatalf("page 1 = %+v", first.Result)
		}
		cursor := *first.Result.NextCursor
		added := fixture.Review(project, success, 0, "review", "--head", "--roles", "logic")
		second := fixture.List(project, "--limit", "2", "--cursor", cursor)
		if !reflect.DeepEqual(second.Result.Runs, full.Result.Runs[2:4]) {
			t.Fatalf("page 2 changed after a concurrent commit: %v", second.Result.Runs)
		}
		fresh := fixture.List(project, "--limit", "2")
		if fresh.Result.Runs[0]["run_id"] != added || *fresh.Result.Revision == *first.Result.Revision {
			t.Fatalf("fresh page 1 = %+v", fresh.Result)
		}
		if replay := fixture.List(project, "--limit", "3", "--cursor", cursor); !reflect.DeepEqual(replay.Result.Runs, full.Result.Runs[2:5]) {
			t.Fatalf("cursor replay with --limit 3 = %v", replay.Result.Runs)
		}
		if filtered := fixture.List(project, "--limit", "2", "--cursor", cursor, "--context-ref", "aq:test:ref:none"); filtered.Exit.Code != 0 || len(filtered.Result.Runs) != 0 {
			t.Fatalf("filtered cursor replay = %+v", filtered.Result)
		}
		other := binaryfixture.CanonicalTestTempDir(t)
		binaryfixture.InitializeReviewGitRepository(t, other)
		if foreign := fixture.List(other, "--cursor", cursor); foreign.Exit.Code != 2 || len(foreign.Reasons) != 1 || foreign.Reasons[0].Code != "cursor_mismatch" {
			t.Fatalf("foreign cursor = %+v", foreign)
		}
		if empty := fixture.List(project, "--cursor", ""); empty.Exit.Code != 2 || empty.Reasons[0].Code != "cursor_invalid" {
			t.Fatalf("empty cursor = %+v", empty)
		}
	})

	t.Run("project ref", func(t *testing.T) {
		fixture.T = t
		oracle := binaryfixture.RunsProjectRefOracle(t, project)
		page := fixture.List(project)
		if page.Result.ProjectRef == nil || *page.Result.ProjectRef != oracle || page.Result.ProjectBinding == nil {
			t.Fatalf("git root ref = %v, want %s", page.Result.ProjectRef, oracle)
		}
		plain := binaryfixture.CanonicalTestTempDir(t)
		if page := fixture.List(plain); page.Result.ProjectRef != nil || page.Result.ProjectBinding != nil {
			t.Fatalf("non-Git root refs = %+v", page.Result)
		}
		fromCwd := func(cwd string, environment []string) binaryfixture.RunsEnvelope {
			t.Helper()
			result := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, cwd, environment, "runs", "list", "--output", "json")
			return binaryfixture.DecodeRuns(t, result)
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
			fixture.T = t
			defer func() { fixture.T = outer }()
			spelling := filepath.Join(filepath.Dir(project), name)
			if name == stored {
				t.Fatalf("alias %+q is the stored spelling", name)
			}
			if info, err := os.Stat(spelling); err != nil || !os.SameFile(info, storedInfo) {
				t.Fatalf("alias %+q does not resolve to the project %+q: %v", name, stored, err)
			}
			got := fixture.List(spelling)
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
		linkedParent := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "linked-parent")
		if err := os.Symlink(filepath.Dir(project), linkedParent); err != nil {
			t.Fatal(err)
		}
		linked := filepath.Join(linkedParent, filepath.Base(project))
		for _, environment := range [][]string{binaryfixture.RunsPathOnly, append(append([]string{}, binaryfixture.RunsPathOnly...), "PWD="+linked)} {
			got := fromCwd(linked, environment)
			if got.Result.ProjectRef == nil || *got.Result.ProjectRef != oracle || *got.Result.ProjectBinding != *page.Result.ProjectBinding {
				t.Fatalf("symlinked cwd refs = %+v", got.Result)
			}
		}
		worktree := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "linked-worktree")
		binaryfixture.RunTestCommand(t, project, "git", "worktree", "add", "--detach", worktree)
		if got := fixture.List(worktree); got.Result.ProjectRef == nil || *got.Result.ProjectRef != oracle || *got.Result.ProjectBinding == *page.Result.ProjectBinding {
			t.Fatalf("linked worktree refs = %+v", got.Result)
		}
		sub := filepath.Join(project, "sub")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		if got := fromCwd(sub, binaryfixture.RunsPathOnly); got.Exit.Code != 0 || got.Result.ProjectRef == nil || *got.Result.ProjectRef != binaryfixture.RunsProjectRefOracle(t, sub) || got.Result.ProjectBinding != nil {
			t.Fatalf("nested root refs = %+v", got)
		}
	})
}

// TestIntegrationIsolatedReleaseFixtureRunsListHaepariQueue shows a review
// queued on the review lock as a diagnostic row before its grant, and joins it
// to its Haepari request by holder while queued, after a controller restart,
// and after the grant (§5.1).
func TestIntegrationIsolatedReleaseFixtureRunsListHaepariQueue(t *testing.T) {
	t.Parallel()
	source := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	fixture := binaryfixture.RunsFixture{T: t, Source: source, Binary: binary, Native: binaryfixture.IntegrationNativeHome(t, binary)}
	success, bundle := fixture.Provider(binaryfixture.CanonicalTestTempDir(t), "success", "")
	controller := haeparifixture.New(t)
	unblock := controller.PauseNextRelease()
	defer unblock()
	queued := binaryfixture.CanonicalTestTempDir(t)
	binaryfixture.InitializeReviewGitRepository(t, queued)
	binaryfixture.CommitReviewTarget(t, queued)
	environment := binaryfixture.WithHaepariHome(success, controller.Home)
	binaryfixture.InitializeOfflineProvidersForRoles(t, binary, queued, environment, "zcode", "logic", bundle)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	first := binaryfixture.StartMulgaeBinaryWithEnv(t, ctx, binary, queued, environment, "review", "--head", "--roles", "logic", "--output", "json")
	if err := controller.WaitFor(ctx, "release_pending:"); err != nil {
		t.Fatal(err)
	}
	second := binaryfixture.StartMulgaeBinaryWithEnv(t, ctx, binary, queued, environment, "review", "--head", "--roles", "logic", "--output", "json")
	if err := controller.WaitFor(ctx, "wait:request-2"); err != nil {
		t.Fatal(err)
	}
	page := fixture.List(queued, "--limit", "100")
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
	if result := binaryfixture.WaitMulgaeBinary(t, first); result.ExitCode != 0 {
		t.Fatalf("first review = %d %s", result.ExitCode, result.Stderr)
	}
	if result := binaryfixture.WaitMulgaeBinary(t, second); result.ExitCode != 0 {
		t.Fatalf("queued review = %d %s", result.ExitCode, result.Stderr)
	}
	holderOf("after the grant")
	// The restart keeps persisted lock rows; it comes after the reviews
	// finish, because a restart under a pending release fails that release.
	controller.Disconnect()
	controller.Restart(t)
	holderOf("after restart")
	after := fixture.List(queued, "--limit", "100")
	if row, ok := after.Result.Row(queuedRow["run_id"].(string)); !ok || row["publication_status"] != "committed" {
		t.Fatalf("queued run after completion = %v", row)
	}
}
