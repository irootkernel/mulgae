//go:build darwin && arm64

package filesystem

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/app/clean"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/livefixture"
)

type cleanupTestClock struct{ now time.Time }

func (clock cleanupTestClock) Now() time.Time { return clock.now }

const cleanupP2CompletedAt = "2026-07-18T12:34:56.123456789Z"

func TestCleanupStoreRejectsMissingPublicationAuthority(t *testing.T) {
	root, err := ports.NewAnchoredRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCleanupStore(root, nil, cleanupTestClock{}); err == nil {
		t.Fatal("cleanup store accepted missing publication authority")
	}
}

func TestCleanupStoreObserveDoesNotCreatePrivateState(t *testing.T) {
	root, err := ports.NewAnchoredRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := newCleanupStoreForTest(t, root)
	if _, err := store.Observe(context.Background()); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root.String())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("read-only cleanup observation created state: %#v", entries)
	}
}

func TestCleanupSupportHashStreamsLargeArtifacts(t *testing.T) {
	root, _ := ports.NewAnchoredRoot(t.TempDir())
	path, _ := ports.NewSafeRelativePath("report.md")
	file, err := os.OpenFile(filepath.Join(root.String(), path.String()), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	chunk := bytes.Repeat([]byte("a"), 1<<20)
	hash := sha256.New()
	for written := int64(0); written <= cleanupMaximumBytes; written += int64(len(chunk)) {
		if _, err := file.Write(chunk); err != nil {
			t.Fatal(err)
		}
		_, _ = hash.Write(chunk)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + hex.EncodeToString(hash.Sum(nil))
	if err := verifyCleanupSupportHash(root, path, digest); err != nil {
		t.Fatalf("large retained content rejected: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root.String(), path.String()), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyCleanupSupportHash(root, path, digest); err == nil {
		t.Fatal("changed large artifact accepted")
	}
}

func TestCleanupStoreRejectsUnsafeRunWithoutFollowingIt(t *testing.T) {
	root, err := ports.NewAnchoredRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := newCleanupStoreForTest(t, root)
	session := "s_019f596a-cf80-7c67-b265-f37053d51ccf"
	run := "r_019f596a-cfe4-7c9c-b82e-7149158243ba"
	if err := os.MkdirAll(filepath.Join(root.String(), session), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(root.String(), session, run)); err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Runs) != 1 || !snapshot.Runs[0].Corrupt || snapshot.Runs[0].RegularFileBytes != 0 {
		t.Fatalf("unsafe run observation = %#v", snapshot.Runs)
	}
}

func TestCleanupStoreRetainsMalformedSelfHashedComposite(t *testing.T) {
	root, err := ports.NewAnchoredRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := newCleanupStoreForTest(t, root)
	session := "s_019f596a-cf80-7c67-b265-f37053d51ccf"
	child := "r_019f596a-cfe4-7c9c-b82e-7149158243bb"
	_ = writeCleanupP2Fixture(t, root.String(), session, "r_019f596a-cfe4-7c9c-b82e-7149158243ba", child, "completed", cleanupP2CompletedAt)
	if err := os.WriteFile(filepath.Join(root.String(), session, child, "manifest.json"), []byte(`{"schema_version":"tampered"}`), 0600); err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Runs) != 1 || !snapshot.Runs[0].Corrupt || snapshot.Runs[0].Committed {
		t.Fatalf("counterfeit composite was accepted: %#v", snapshot.Runs)
	}
}
func TestCleanupStoreFailsClosedForPublicationLockSymlinks(t *testing.T) {
	for _, path := range []string{"store", "store/locks"} {
		t.Run(path, func(t *testing.T) {
			root, err := ports.NewAnchoredRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(filepath.Join(root.String(), path)), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(t.TempDir(), filepath.Join(root.String(), path)); err != nil {
				t.Fatal(err)
			}
			if _, err := newCleanupStoreForTest(t, root).Snapshot(context.Background()); err == nil {
				t.Fatalf("cleanup accepted publication lock symlink %q", path)
			}
		})
	}
}

func TestCleanupStoreUsesPublicationLockIdentity(t *testing.T) {
	root, err := ports.NewAnchoredRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := newCleanupStoreForTest(t, root)
	if err := store.WithCleanupTransaction(context.Background(), func(clean.CleanupTransaction) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root.String(), "store", "locks", "store.lock")); err != nil {
		t.Fatalf("publication lock identity was not created: %v", err)
	}
}
func TestCleanupStoreRejectsCleanupWriteSymlinkAncestors(t *testing.T) {
	plan := cleanupPlanForTest(t)
	tombstone := clean.Tombstone{
		RunID:    "r_019f596a-cfe4-7c9c-b82e-7149158243ba",
		PlanHash: plan.PlanHash,
	}
	cases := []struct {
		name  string
		path  string
		write func(*CleanupStore) error
	}{
		{
			name: "clean dry run",
			path: "store/clean",
			write: func(store *CleanupStore) error {
				return store.PersistDryRunPlan(context.Background(), plan)
			},
		},
		{
			name: "plans dry run",
			path: "store/clean/plans",
			write: func(store *CleanupStore) error {
				return store.PersistDryRunPlan(context.Background(), plan)
			},
		},
		{
			name: "tombstones apply",
			path: "store/clean/tombstones",
			write: func(store *CleanupStore) error {
				return store.Tombstone(context.Background(), tombstone)
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			root, err := ports.NewAnchoredRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			outside := t.TempDir()
			if err := os.MkdirAll(filepath.Dir(filepath.Join(root.String(), testCase.path)), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(root.String(), testCase.path)); err != nil {
				t.Fatal(err)
			}
			if err := testCase.write(newCleanupStoreForTest(t, root)); err == nil {
				t.Fatalf("cleanup write accepted symlinked %q", testCase.path)
			}
			entries, err := os.ReadDir(outside)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("cleanup write created files outside root through %q: %#v", testCase.path, entries)
			}
		})
	}
}

func TestCleanupStoreRecoveryRejectsTombstoneSymlinkWithoutFollowingIt(t *testing.T) {
	root, err := ports.NewAnchoredRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root.String(), "store", "clean"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root.String(), "store", "clean", "tombstones")); err != nil {
		t.Fatal(err)
	}
	store := newCleanupStoreForTest(t, root)
	if _, err := store.Tombstones(context.Background()); err == nil {
		t.Fatal("cleanup recovery accepted symlinked tombstone directory")
	}
	if err := store.DeleteTombstoned(context.Background(), clean.Tombstone{
		RunID:    "r_019f596a-cfe4-7c9c-b82e-7149158243ba",
		PlanHash: cleanupPlanForTest(t).PlanHash,
	}); err == nil {
		t.Fatal("cleanup deletion accepted symlinked tombstone directory")
	}
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("cleanup recovery touched files outside root: %#v", entries)
	}
}
func TestCleanupStoreRejectsForgedTombstoneFilename(t *testing.T) {
	root, err := ports.NewAnchoredRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := newCleanupStoreForTest(t, root)
	tombstone := clean.Tombstone{
		RunID:    "r_019f596a-cfe4-7c9c-b82e-7149158243ba",
		PlanHash: cleanupPlanForTest(t).PlanHash,
	}
	data, err := json.Marshal(tombstone)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root.String(), cleanupTombDirectory), 0700); err != nil {
		t.Fatal(err)
	}
	forgedName := "r_019f596a-cfe4-7c9c-b82e-7149158243bb." + strings.TrimPrefix(tombstone.PlanHash, "sha256:") + ".json"
	if err := os.WriteFile(filepath.Join(root.String(), cleanupTombDirectory, forgedName), data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Tombstones(context.Background()); err == nil {
		t.Fatal("tombstone recovery accepted a filename bound to a different run")
	}
}
func TestCleanupStoreObservesTerminalP2States(t *testing.T) {
	for _, state := range []string{"completed", "degraded", "failed"} {
		t.Run(state, func(t *testing.T) {
			root, err := ports.NewAnchoredRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			session := "s_019f596a-cf80-7c67-b265-f37053d51ccf"
			child := "r_019f596a-cfe4-7c9c-b82e-7149158243bb"
			writeCleanupP2Fixture(t, root.String(), session, "r_019f596a-cfe4-7c9c-b82e-7149158243ba", child, state, cleanupP2CompletedAt)
			snapshot, err := newCleanupStoreForTest(t, root).Snapshot(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(snapshot.Runs) != 1 || snapshot.Runs[0].Corrupt || !snapshot.Runs[0].Committed || !snapshot.Runs[0].Completed || snapshot.Runs[0].CompletedAt == nil || snapshot.Runs[0].CompletedAt.Format(time.RFC3339Nano) != cleanupP2CompletedAt {
				t.Fatalf("terminal P2 observation = %#v", snapshot.Runs)
			}
		})
	}
}

func TestCleanupStoreObservesAndDeletesTerminalDiagnosticOnlyRun(t *testing.T) {
	root, err := ports.NewAnchoredRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	session := "s_019f596a-cf80-7c67-b265-f37053d51ccf"
	run := "r_019f596a-cfe4-7c9c-b82e-7149158243bb"
	writeCleanupDiagnosticFixture(t, root.String(), session, run, domain.RunFailed, cleanupP2CompletedAt, "")
	store := newCleanupStoreForTest(t, root)
	snapshot, err := store.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Runs) != 1 || snapshot.Runs[0].Kind != clean.RunKindDiagnosticOnly || snapshot.Runs[0].Committed || snapshot.Runs[0].Corrupt || snapshot.Runs[0].Active || !snapshot.Runs[0].Completed || snapshot.Runs[0].RegularFileBytes == 0 {
		t.Fatalf("diagnostic-only observation = %#v", snapshot.Runs)
	}
	tombstone := clean.Tombstone{RunID: run, PlanHash: cleanupPlanForTest(t).PlanHash}
	if err := store.Tombstone(context.Background(), tombstone); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteTombstoned(context.Background(), tombstone); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root.String(), "diagnostics", session, run)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("diagnostic-only run still exists: %v", err)
	}
}

func TestCleanupStoreRejectsDiagnosticOnlyTargetChangedToP2AfterTombstone(t *testing.T) {
	for _, testCase := range []struct {
		name  string
		p2URI func(string, string) string
	}{
		{name: "canonical link", p2URI: func(session, run string) string { return ".mulgae/" + session + "/" + run + "/manifest.json" }},
		{name: "mismatched link", p2URI: func(session, run string) string { return ".mulgae/" + session + "/" + run + "/other.json" }},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			root, err := ports.NewAnchoredRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			session := "s_019f596a-cf80-7c67-b265-f37053d51ccf"
			run := "r_019f596a-cfe4-7c9c-b82e-7149158243bb"
			diagnosticPath := writeCleanupDiagnosticFixture(t, root.String(), session, run, domain.RunFailed, cleanupP2CompletedAt, "")
			store := newCleanupStoreForTest(t, root)
			snapshot, err := store.Snapshot(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(snapshot.Runs) != 1 || snapshot.Runs[0].Kind != clean.RunKindDiagnosticOnly || snapshot.Runs[0].DiagnosticProtected {
				t.Fatalf("initial diagnostic-only observation = %#v", snapshot.Runs)
			}
			tombstone := clean.Tombstone{RunID: run, PlanHash: cleanupPlanForTest(t).PlanHash}
			if err := store.Tombstone(context.Background(), tombstone); err != nil {
				t.Fatal(err)
			}
			writeCleanupDiagnosticFixture(t, root.String(), session, run, domain.RunFailed, cleanupP2CompletedAt, testCase.p2URI(session, run))

			if err := store.DeleteTombstoned(context.Background(), tombstone); err == nil {
				t.Fatal("cleanup deleted or accepted a diagnostic-only target that gained a P2 link")
			}
			if _, err := os.Lstat(diagnosticPath); err != nil {
				t.Fatalf("changed diagnostic-only target was not retained: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(root.String(), cleanupTombDirectory, cleanupTombstoneName(tombstone))); err != nil {
				t.Fatalf("tombstone was not retained after fail-closed rejection: %v", err)
			}
		})
	}
}

func TestCleanupStoreDeletesOnlyExactlyLinkedDiagnosticWithP2(t *testing.T) {
	for _, testCase := range []struct {
		name       string
		p2URI      func(string, string) string
		wantDelete bool
	}{
		{name: "linked", p2URI: func(session, run string) string { return ".mulgae/" + session + "/" + run + "/manifest.json" }, wantDelete: true},
		{name: "mismatched", p2URI: func(session, run string) string { return ".mulgae/" + session + "/" + run + "/other.json" }, wantDelete: false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			root, err := ports.NewAnchoredRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			session := "s_019f596a-cf80-7c67-b265-f37053d51ccf"
			run := "r_019f596a-cfe4-7c9c-b82e-7149158243bb"
			writeCleanupP2Fixture(t, root.String(), session, "r_019f596a-cfe4-7c9c-b82e-7149158243ba", run, "completed", cleanupP2CompletedAt)
			writeCleanupDiagnosticFixture(t, root.String(), session, run, domain.RunCompleted, cleanupP2CompletedAt, testCase.p2URI(session, run))
			store := newCleanupStoreForTest(t, root)
			snapshot, err := store.Snapshot(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(snapshot.Runs) != 1 || snapshot.Runs[0].Kind != clean.RunKindPublication || snapshot.Runs[0].Corrupt {
				t.Fatalf("P2 observation changed by diagnostic link: %#v", snapshot.Runs)
			}
			if testCase.wantDelete && snapshot.ProtectedRegularFileBytes != 0 || !testCase.wantDelete && snapshot.ProtectedRegularFileBytes == 0 {
				t.Fatalf("protected bytes = %d", snapshot.ProtectedRegularFileBytes)
			}
			tombstone := clean.Tombstone{RunID: run, PlanHash: cleanupPlanForTest(t).PlanHash}
			if err := store.Tombstone(context.Background(), tombstone); err != nil {
				t.Fatal(err)
			}
			if err := store.DeleteTombstoned(context.Background(), tombstone); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(filepath.Join(root.String(), session, run)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("P2 run still exists: %v", err)
			}
			_, err = os.Lstat(filepath.Join(root.String(), "diagnostics", session, run))
			if testCase.wantDelete && !errors.Is(err, os.ErrNotExist) || !testCase.wantDelete && err != nil {
				t.Fatalf("diagnostic existence error = %v, want delete %t", err, testCase.wantDelete)
			}
		})
	}
}

func TestCleanupStoreKeepsMalformedLinkedDiagnosticSeparateFromHealthyP2(t *testing.T) {
	root, err := ports.NewAnchoredRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	session := "s_019f596a-cf80-7c67-b265-f37053d51ccf"
	run := "r_019f596a-cfe4-7c9c-b82e-7149158243bb"
	writeCleanupP2Fixture(t, root.String(), session, "r_019f596a-cfe4-7c9c-b82e-7149158243ba", run, "completed", cleanupP2CompletedAt)
	diagnosticPath := writeCleanupDiagnosticFixture(t, root.String(), session, run, domain.RunCompleted, cleanupP2CompletedAt, ".mulgae/"+session+"/"+run+"/manifest.json")
	if err := os.WriteFile(filepath.Join(diagnosticPath, "status.json"), []byte(`{"schema_version":"tampered"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot, err := newCleanupStoreForTest(t, root).Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Runs) != 1 || snapshot.Runs[0].Corrupt || !snapshot.Runs[0].Committed || snapshot.ProtectedRegularFileBytes == 0 {
		t.Fatalf("malformed diagnostic contaminated P2 observation: %#v protected=%d", snapshot.Runs, snapshot.ProtectedRegularFileBytes)
	}
}

func TestCleanupStoreRetainsMalformedTerminalCompletion(t *testing.T) {
	root, err := ports.NewAnchoredRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	session := "s_019f596a-cf80-7c67-b265-f37053d51ccf"
	child := "r_019f596a-cfe4-7c9c-b82e-7149158243bb"
	writeCleanupP2Fixture(t, root.String(), session, "r_019f596a-cfe4-7c9c-b82e-7149158243ba", child, "completed", "not-a-time")
	snapshot, err := newCleanupStoreForTest(t, root).Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Runs) != 1 || !snapshot.Runs[0].Corrupt || snapshot.Runs[0].Committed || snapshot.Runs[0].Completed {
		t.Fatalf("malformed terminal completion was accepted: %#v", snapshot.Runs)
	}
}

func TestAuthoritativeCompletionRejectsNonterminalOrNoncanonicalValues(t *testing.T) {
	for _, manifest := range []string{
		`{"state":"collecting","completed_at":"2026-07-18T12:34:56Z"}`,
		`{"state":"completed"}`,
		`{"state":"completed","completed_at":"2026-07-18T12:34:56+00:00"}`,
		`{"state":"failed","completed_at":"not-a-time"}`,
	} {
		if completedAt, ok := authoritativeCompletion([]byte(manifest)); ok || completedAt != nil {
			t.Fatalf("malformed completion accepted: %s", manifest)
		}
	}
}

func cleanupPlanForTest(t *testing.T) clean.CleanPlan {
	t.Helper()
	plan, err := clean.Plan(clean.RetentionSnapshot{
		Now:               time.Date(2026, time.July, 18, 0, 0, 0, 0, time.UTC),
		StoreEpoch:        clean.StoreEpoch{Value: 1, SHA256: cleanupTestHash("epoch")},
		InputPolicySHA256: cleanupTestHash("policy"),
		Policy:            clean.Policy{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func newCleanupStoreForTest(t *testing.T, root ports.AnchoredRoot) *CleanupStore {
	t.Helper()
	if err := os.Chmod(root.String(), 0o700); err != nil {
		t.Fatal(err)
	}
	publication, err := NewPublicationStore(publicationStoreTestValidator{}, cleanupTestClock{}, publicationStoreTestIDs{}, NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewCleanupStore(root, publication, cleanupTestClock{})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

type cleanupP2Paths struct{ edge string }

func writeCleanupP2Fixture(t *testing.T, root, session, parent, child, state, completedAt string) cleanupP2Paths {
	t.Helper()
	review := "019f596a-cfe4-7c9c-b82e-7149158243bc"
	livefixture.MustMaterializeOrdinary(
		t,
		root,
		livefixture.WithIDs(session, child, review),
		livefixture.WithNoChange(),
		livefixture.WithParentRunID(parent),
		livefixture.WithState(state, completedAt),
	)
	return cleanupP2Paths{edge: "store/lineage-edges/e_" + review + ".json"}
}

func writeCleanupDiagnosticFixture(t *testing.T, root, session, run string, state domain.RunState, completedAt, p2URI string) string {
	t.Helper()
	status := runtimeDiagnosticRunStatusWire{
		SchemaVersion:        ports.RuntimeDiagnosticRunStatusSchema,
		RoleFailures:         json.RawMessage("[]"),
		SessionID:            session,
		RunID:                run,
		State:                state,
		StartedAt:            completedAt,
		UpdatedAt:            completedAt,
		SelectedRoles:        []domain.Role{},
		LastSequence:         1,
		P2URI:                p2URI,
		DiagnosticOnly:       true,
		PublicationAuthority: false,
	}
	switch state {
	case domain.RunCompleted, domain.RunDegraded, domain.RunFailed, domain.RunCancelled:
		status.CompletedAt = completedAt
		status.TerminalCause = domain.DiagnosticCauseProviderExecutionFailed
	}
	// The writer version records the admission; a fixture run was never
	// admitted, so it records the unknown admission.
	if err := encodeRunStatusAdmission(&status, ports.UnknownRunAdmission()); err != nil {
		t.Fatal(err)
	}
	runPath := filepath.Join(root, "diagnostics", session, run)
	if err := os.MkdirAll(runPath, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"status.json":          cleanupJSON(t, status),
		"mulgae-runtime.jsonl": []byte("{}\n"),
	} {
		if err := os.WriteFile(filepath.Join(runPath, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return runPath
}

func TestCleanupDiagnosticStatusReadsV2(t *testing.T) {
	session, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	run, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	now := time.Date(2026, time.July, 23, 6, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)
	wire := runtimeDiagnosticRunStatusWire{
		SchemaVersion: "mulgae-runtime-run-status.v2", SessionID: session.String(), RunID: run.String(), State: domain.RunFailed,
		StartedAt: now, UpdatedAt: now, CompletedAt: now, SelectedRoles: []domain.Role{}, LastSequence: 1,
		TerminalCause: domain.DiagnosticCauseProviderExecutionFailed, DiagnosticOnly: true,
	}
	data, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeCleanupDiagnosticStatus(data, session, run); err != nil {
		t.Fatalf("cleanup rejected v2 status: %v", err)
	}
}

// TestCleanupDiagnosticStatusReadsV4 keeps the previous writer version
// readable by cleanup: no admission members, read as the unknown admission.
func TestCleanupDiagnosticStatusReadsV4(t *testing.T) {
	session, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	run, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	now := time.Date(2026, time.July, 23, 6, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)
	wire := runtimeDiagnosticRunStatusWire{
		SchemaVersion: "mulgae-runtime-run-status.v4", RoleFailures: json.RawMessage("[]"), SessionID: session.String(), RunID: run.String(),
		State: domain.RunFailed, StartedAt: now, UpdatedAt: now, CompletedAt: now, SelectedRoles: []domain.Role{}, LastSequence: 1,
		TerminalCause: domain.DiagnosticCauseProviderExecutionFailed, DiagnosticOnly: true,
	}
	data, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	status, err := decodeCleanupDiagnosticStatus(data, session, run)
	if err != nil {
		t.Fatalf("cleanup rejected v4 status: %v", err)
	}
	if !status.Admission().Equal(ports.UnknownRunAdmission()) {
		t.Fatal("v4 status did not read as the unknown admission")
	}
}

func cleanupJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func cleanupTestHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestCleanupStoreExistingImmutableRetryIsIdempotent(t *testing.T) {
	root, err := ports.NewAnchoredRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := newCleanupStoreForTest(t, root)
	relative := "store/clean/plans/retry.json"
	data := []byte(`{"receipt":"same"}`)
	if err := store.writeImmutable(relative, data); err != nil {
		t.Fatal(err)
	}
	if err := store.writeImmutable(relative, data); err != nil {
		t.Fatalf("equal immutable retry: %v", err)
	}
	if err := store.writeImmutable(relative, []byte(`{"receipt":"different"}`)); err == nil {
		t.Fatal("mismatched immutable retry was accepted")
	}
}

func TestCleanupStoreTreatsManifestlessInactiveRunAsCleanable(t *testing.T) {
	root, err := ports.NewAnchoredRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	session := "s_019f596a-cf80-7c67-b265-f37053d51ccf"
	run := "r_019f596a-cfe4-7c9c-b82e-7149158243ba"
	runDir := filepath.Join(root.String(), session, run)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "leftover.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store := newCleanupStoreForTest(t, root)
	snapshot, err := store.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Runs) != 1 || snapshot.Runs[0].Corrupt || snapshot.Runs[0].Committed || snapshot.Runs[0].Active || !snapshot.Runs[0].Completed {
		t.Fatalf("manifestless inactive run observation = %#v", snapshot.Runs)
	}
}
