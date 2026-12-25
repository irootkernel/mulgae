//go:build darwin && arm64

package filesystem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"os"
	"path/filepath"

	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

func TestPublicationStoreWithNextPublicationEpochReusesTransactionLock(t *testing.T) {
	fixture := newPublicationStoreFixture(t)
	root := fixture.run.Root()
	var first uint64
	if err := fixture.store.WithNextPublicationEpoch(context.Background(), root, func(ctx context.Context, epoch uint64) error {
		first = epoch
		if err := writeStoreEpochCounter(root, epoch); err != nil {
			return err
		}
		return fixture.store.withLock(ctx, root, func() error { return nil })
	}); err != nil {
		t.Fatal(err)
	}
	if first != 1 {
		t.Fatalf("first epoch = %d, want 1", first)
	}

	var second uint64
	if err := fixture.store.WithNextPublicationEpoch(context.Background(), root, func(_ context.Context, epoch uint64) error {
		second = epoch
		return errors.New("callback failure")
	}); err == nil {
		t.Fatal("callback failure was accepted")
	}
	if second != 2 {
		t.Fatalf("epoch after committed 1 = %d, want 2", second)
	}
	var third uint64
	if err := fixture.store.WithNextPublicationEpoch(context.Background(), root, func(_ context.Context, epoch uint64) error {
		third = epoch
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if third != 2 {
		t.Fatalf("failed callback advanced store/epoch counter to %d, want 2", third)
	}
}

func TestPublicationStoreWithNextPublicationEpochAcceptsAnchoredProjectRoot(t *testing.T) {
	fixture := newPublicationStoreFixture(t)
	if err := os.Chmod(fixture.root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fixture.store.WithNextPublicationEpoch(context.Background(), fixture.run.Root(), func(context.Context, uint64) error {
		return nil
	}); err != nil {
		t.Fatalf("ordinary anchored project root rejected: %v", err)
	}
	assertPrivateDirectory(t, filepath.Join(fixture.root, publicationLockDirectory))
}

func TestPublicationStoreLockWaitHonorsDeadlineWithoutCorruptingState(t *testing.T) {
	fixture := newPublicationStoreFixture(t)
	root := fixture.run.Root()
	if err := fixture.store.WithNextPublicationEpoch(context.Background(), root, func(context.Context, uint64) error {
		return nil
	}); err != nil {
		t.Fatalf("initialize publication lock: %v", err)
	}

	lockFile, err := os.OpenFile(filepath.Join(fixture.root, publicationLockDirectory, publicationLockFile), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lockFile.Close()
	if err := unix.Flock(int(lockFile.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("hold publication lock: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	called := false
	err = fixture.store.WithNextPublicationEpoch(ctx, root, func(context.Context, uint64) error {
		called = true
		return nil
	})
	if !errors.Is(err, context.DeadlineExceeded) || called {
		t.Fatalf("publication lock contention = called %t, error %v; want deadline before callback", called, err)
	}

	if err := unix.Flock(int(lockFile.Fd()), unix.LOCK_UN); err != nil {
		t.Fatalf("release held publication lock: %v", err)
	}
	if err := fixture.store.WithNextPublicationEpoch(context.Background(), root, func(context.Context, uint64) error {
		return nil
	}); err != nil {
		t.Fatalf("publication store did not recover after contention: %v", err)
	}
}

func TestPublicationStoreAllowsDifferentRootsToPublishConcurrently(t *testing.T) {
	first := newPublicationStoreFixture(t)
	second := newPublicationStoreFixture(t)
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- first.store.WithNextPublicationEpoch(context.Background(), first.run.Root(), func(context.Context, uint64) error {
			close(firstEntered)
			<-releaseFirst
			return nil
		})
	}()
	<-firstEntered

	secondEntered := make(chan struct{})
	secondDone := make(chan error, 1)
	go func() {
		secondDone <- second.store.WithNextPublicationEpoch(context.Background(), second.run.Root(), func(context.Context, uint64) error {
			close(secondEntered)
			return nil
		})
	}()
	overlapped := false
	select {
	case <-secondEntered:
		overlapped = true
	case <-time.After(time.Second):
	}
	close(releaseFirst)
	if err := <-firstDone; err != nil {
		t.Fatalf("first project publication failed: %v", err)
	}
	if err := <-secondDone; err != nil {
		t.Fatalf("second project publication failed: %v", err)
	}
	if !overlapped {
		t.Fatal("different project roots were serialized by process-global publication state")
	}
}

func TestPublicationStoreSameRootWaitHonorsDeadlineBehindInProcessTransaction(t *testing.T) {
	fixture := newPublicationStoreFixture(t)
	root := fixture.run.Root()
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- fixture.store.WithNextPublicationEpoch(context.Background(), root, func(context.Context, uint64) error {
			close(firstEntered)
			<-releaseFirst
			return nil
		})
	}()
	<-firstEntered

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	called := false
	waiterDone := make(chan error, 1)
	go func() {
		waiterDone <- fixture.store.WithNextPublicationEpoch(ctx, root, func(context.Context, uint64) error {
			called = true
			return nil
		})
	}()
	waiterReturned := false
	var waiterErr error
	select {
	case waiterErr = <-waiterDone:
		waiterReturned = true
	case <-time.After(time.Second):
	}
	close(releaseFirst)
	if err := <-firstDone; err != nil {
		t.Fatalf("first same-root publication failed: %v", err)
	}
	if !waiterReturned {
		waiterErr = <-waiterDone
		t.Fatalf("same-root waiter ignored its deadline until the active transaction ended: %v", waiterErr)
	}
	if !errors.Is(waiterErr, context.DeadlineExceeded) || called {
		t.Fatalf("same-root waiter = called %t, error %v; want deadline before callback", called, waiterErr)
	}
}

func TestParsePublicationEpochFilenameRejectsMalformedMembers(t *testing.T) {
	for _, name := range []string{
		"epoch_00000000000000000000.json",
		"epoch_00000000000000000001.tmp",
		"epoch_0000000000000000000a.json",
		"epoch_000000000000000000001.json",
		"epoch_010000000000000000001.json",
		"epoch_18446744073709551616.json",
		"other_00000000000000000001.json",
	} {
		if _, err := parsePublicationEpochFilename(name); err == nil {
			t.Fatalf("malformed epoch name accepted: %q", name)
		}
	}
	for _, test := range []struct {
		name  string
		epoch uint64
	}{
		{name: "epoch_00000000000000000001.json", epoch: 1},
		{name: "epoch_18446744073709551615.json", epoch: ^uint64(0)},
	} {
		if epoch, err := parsePublicationEpochFilename(test.name); err != nil || epoch != test.epoch {
			t.Fatalf("canonical epoch parse %q = (%d, %v), want (%d, nil)", test.name, epoch, err, test.epoch)
		}
	}
}

type publicationStoreTestFixture struct {
	root         string
	run          ports.PublicationRun
	store        *PublicationStore
	writer       *SecureWriter
	final        ports.FinalReviewArtifact
	composite    ports.CommitCompositeRequest
	stagedPath   ports.SafeRelativePath
	supportPath  ports.SafeRelativePath
	supportBytes []byte
}

func newPublicationStoreFixture(t *testing.T) publicationStoreTestFixture {
	t.Helper()
	root := privateTempRoot(t)
	writer := NewSecureWriter()
	store, err := NewPublicationStore(publicationStoreTestValidator{}, publicationStoreTestClock{}, publicationStoreTestIDs{}, writer)
	if err != nil {
		t.Fatal(err)
	}
	session, err := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	if err != nil {
		t.Fatal(err)
	}
	runID, err := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	if err != nil {
		t.Fatal(err)
	}
	reviewID, err := domain.ParseReviewID("019f596a-d174-7321-b920-c2d312c82cc2")
	if err != nil {
		t.Fatal(err)
	}
	run, err := ports.NewPublicationRun(mustRoot(t, root), session, runID)
	if err != nil {
		t.Fatal(err)
	}
	prefix := session.String() + "/" + runID.String()
	finalPath := mustRelativePath(t, prefix+"/review_"+reviewID.String()+".json")
	finalBytes := []byte(fmt.Sprintf(`{"schema_version":"mulgae-review-artifact.v6","session_id":%q,"run_id":%q,"review_id":%q,"qualification_blocks":[],"role_outcomes":[],"recovery_support":null,"provenance":{"recovery_source_comparison":null}}`, session.String(), runID.String(), reviewID.String()))
	finalIdentity, err := ports.NewFinalReviewIdentity(reviewID, finalPath, publicationSHA256(finalBytes))
	if err != nil {
		t.Fatal(err)
	}
	final, err := ports.NewFinalReviewArtifact(finalIdentity, finalBytes)
	if err != nil {
		t.Fatal(err)
	}
	lineagePath := mustRelativePath(t, "store/lineage-edges/e_"+reviewID.String()+".json")
	lineageBytes, err := marshalCanonicalPublicationJSON(artifactwire.LineageEdge{
		SchemaVersion: artifactwire.LineageEdgeV1,
		EdgeID:        "e_" + reviewID.String(),
		Child:         artifactwire.LineageChild{SessionID: session.String(), RunID: runID.String(), ReviewID: reviewID.String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	lineage, err := ports.NewImmutablePublicationArtifact(lineagePath, publicationSHA256(lineageBytes), lineageBytes)
	if err != nil {
		t.Fatal(err)
	}
	supportPath := mustRelativePath(t, prefix+"/support/index.json")
	supportBytes := []byte(`{"schema_version":"mulgae-run-support-index.v5","artifacts":[]}`)
	manifestPath := publicationManifestPath(run)
	epochPath := mustRelativePath(t, "store/epochs/epoch_00000000000000000007.json")
	manifestBytes := []byte(fmt.Sprintf(`{"schema_version":"mulgae-run-manifest.v7","run_type":"initial","context_refs":[],"qualification_blocks":[],"selected_roles":[],"required_roles":[],"attempts":[],"recovery_support":null,"session_id":%q,"run_id":%q,"publication_status":"committed","durable_observation_class":"P2_COMMITTED","derived_publication_status":"committed","publication_authority":"P2","final_review":{"review_id":%q,"path":%q,"sha256":%q},"immutable_lineage":{"lineage_edge_path":%q,"lineage_edge_sha256":%q},"composite_identity":{"manifest":{"path":%q},"lineage_edge":{"path":%q,"sha256":%q},"epoch":{"path":%q},"support_index":{"path":%q,"sha256":%q}},"exit_code":0}`,
		session.String(), runID.String(), reviewID.String(), finalPath.String(), finalIdentity.SHA256(), lineagePath.String(), lineage.SHA256(), manifestPath.String(), lineagePath.String(), lineage.SHA256(), epochPath.String(), supportPath.String(), publicationSHA256(supportBytes)))
	manifest, err := ports.NewImmutablePublicationArtifact(manifestPath, publicationSHA256(manifestBytes), manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	epochBytes := []byte(fmt.Sprintf(`{"schema_version":"mulgae-publication-epoch.v1","store_epoch":7,"manifest":{"path":%q,"sha256":%q},"lineage_edge":{"path":%q,"sha256":%q},"final_review":{"path":%q,"sha256":%q}}`,
		manifestPath.String(), manifest.SHA256(), lineagePath.String(), lineage.SHA256(), finalPath.String(), finalIdentity.SHA256()))
	epochRecord, err := ports.NewImmutablePublicationArtifact(epochPath, publicationSHA256(epochBytes), epochBytes)
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := ports.NewPublicationEpoch(7, epochRecord)
	if err != nil {
		t.Fatal(err)
	}
	composite, err := ports.NewCommitCompositeRequest(run, finalIdentity, manifest, lineage, epoch)
	if err != nil {
		t.Fatal(err)
	}
	return publicationStoreTestFixture{
		root: root, run: run, store: store, writer: writer, final: final, composite: composite,
		stagedPath:   mustRelativePath(t, prefix+"/publication/staged/review_"+reviewID.String()+".json.tmp"),
		supportPath:  supportPath,
		supportBytes: supportBytes,
	}
}

func (fixture publicationStoreTestFixture) observe(t *testing.T) ports.PublicationObservation {
	t.Helper()
	request, err := ports.NewObserveRunRequest(fixture.run, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	observation, err := fixture.store.ObserveRun(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	return observation
}

func installPublicationFinal(t *testing.T, fixture publicationStoreTestFixture) {
	t.Helper()
	if fixture.supportPath.Valid() && len(fixture.supportBytes) != 0 {
		if _, err := os.Lstat(filepath.Join(fixture.root, fixture.supportPath.String())); errors.Is(err, os.ErrNotExist) {
			writePrivatePublicationTestFile(t, fixture.writer, fixture.run.Root(), fixture.supportPath, fixture.supportBytes)
		}
	}
	if _, err := fixture.store.InstallFinalReview(context.Background(), fixture.run, fixture.final); err != nil {
		t.Fatal(err)
	}
}

func commitPublicationFixture(t *testing.T, fixture publicationStoreTestFixture) {
	t.Helper()
	installPublicationFinal(t, fixture)
	if _, err := fixture.store.CommitPublication(context.Background(), fixture.composite); err != nil {
		t.Fatal(err)
	}
}

func writePrivatePublicationTestFile(t *testing.T, writer *SecureWriter, root ports.AnchoredRoot, path ports.SafeRelativePath, data []byte) {
	t.Helper()
	parts, _, err := splitDestination(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != 0 {
		if err := writer.EnsurePrivateDir(root, parentPath(parts)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root.String(), path.String()), data, privateFileMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root.String(), path.String()), privateFileMode); err != nil {
		t.Fatal(err)
	}
}

type publicationStoreTestValidator struct{}

func (publicationStoreTestValidator) Validate(context.Context, ports.AssetID, []byte) error {
	return nil
}

type publicationStoreErrorValidator struct {
	err error
}

func (validator publicationStoreErrorValidator) Validate(context.Context, ports.AssetID, []byte) error {
	return validator.err
}

type publicationStoreDocumentValidator struct{}

func (publicationStoreDocumentValidator) Validate(context.Context, ports.AssetID, []byte) error {
	return publicationStoreDocumentViolation{}
}

type publicationStoreDocumentViolation struct{}

func (publicationStoreDocumentViolation) Error() string { return "document rejected" }

func (publicationStoreDocumentViolation) DocumentViolation() bool { return true }

type publicationStoreTestClock struct{}

func (publicationStoreTestClock) Now() time.Time { return time.Unix(0, 0).UTC() }

type publicationStoreTestIDs struct{}

func (publicationStoreTestIDs) NewReviewID(time.Time) (domain.ReviewID, error) {
	return domain.ParseReviewID("019f596a-d174-7321-b920-c2d312c82cc2")
}

func synthesizeTestLineageEdge(t *testing.T, run ports.PublicationRun, reviewID domain.ReviewID, rawLineage any) ports.ImmutablePublicationArtifact {
	t.Helper()
	encoded, err := json.Marshal(rawLineage)
	if err != nil {
		t.Fatal(err)
	}
	var imm artifactwire.ImmutableLineage
	if err := json.Unmarshal(encoded, &imm); err != nil {
		t.Fatal(err)
	}
	edgeBytes, err := marshalCanonicalPublicationJSON(artifactwire.LineageEdge{
		SchemaVersion:    artifactwire.LineageEdgeV1,
		EdgeID:           "e_" + reviewID.String(),
		Child:            artifactwire.LineageChild{SessionID: run.SessionID().String(), RunID: run.RunID().String(), ReviewID: reviewID.String()},
		ParentRunID:      imm.ParentRunID,
		SourceRunID:      imm.SourceRunID,
		SourceReviewID:   imm.SourceReviewID,
		SourceAttemptID:  imm.SourceAttemptID,
		SourceFindingRef: imm.SourceFindingRef,
		ReplayMode:       imm.ReplayMode,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := mustRelativePath(t, artifactwire.LineageEdgePath(reviewID.String()))
	edge, err := ports.NewImmutablePublicationArtifact(path, publicationSHA256(edgeBytes), edgeBytes)
	if err != nil {
		t.Fatal(err)
	}
	return edge
}
