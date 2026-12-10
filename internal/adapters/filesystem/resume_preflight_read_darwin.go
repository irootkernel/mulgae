//go:build darwin && arm64

package filesystem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

// errPublicationLockAppeared reports that a writer created the store lock
// during a lockless read, so the read must be repeated under that lock.
var errPublicationLockAppeared = errors.New("publication lock appeared during preflight")

// ResumePreflightStore exposes only verified reads under one existing lock or
// a confirmed lockless observation. It never invokes publication repair.
type ResumePreflightStore struct {
	store *PublicationStore
	root  ports.AnchoredRoot
}

func (store *PublicationStore) WithResumePreflightStore(ctx context.Context, root ports.AnchoredRoot, read func(ResumePreflightStore) error) error {
	if ctx == nil || read == nil {
		return errors.New("read-only publication view: missing context or reader")
	}
	if err := store.valid(); err != nil {
		return err
	}
	if _, held := ctx.Value(publicationTransactionContextKey{}).(*publicationTransaction); held {
		return store.withLockContext(ctx, root, func(context.Context) error {
			return read(ResumePreflightStore{store, root})
		})
	}
	rootFD, err := openAnchoredRoot(root)
	if err != nil {
		return err
	}
	defer closeFD(rootFD)
	identity, err := privateDirectoryIdentityForFD(rootFD)
	if err != nil {
		return err
	}
	lock, err := openExistingResumeLock(ctx, root)
	if err != nil {
		return err
	}
	if lock != nil {
		readErr := read(ResumePreflightStore{store, root})
		if err := errors.Join(lock.validate(), lock.Release()); err != nil {
			return err
		}
		return readErr
	}
	readErr := read(ResumePreflightStore{store, root})
	if err := revalidatePrivateDirectory(root, nil, identity, defaultSecureWriterOperations()); err != nil {
		return err
	}
	appeared, err := openExistingResumeLock(ctx, root)
	if appeared != nil {
		return errors.Join(appeared.Release(), errPublicationLockAppeared)
	}
	if err != nil {
		return err
	}
	return readErr
}

func openExistingResumeLock(ctx context.Context, root ports.AnchoredRoot) (*publicationStoreLock, error) {
	rootFD, err := openAnchoredRoot(root)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			closeFD(rootFD)
		}
	}()
	rootID, err := privateDirectoryIdentityForFD(rootFD)
	if err != nil {
		return nil, err
	}
	dir, err := walkPrivateDirectory(root, strings.Split(publicationLockDirectory, "/"), false)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if !keep {
			closeFD(dir)
		}
	}()
	dirID, err := privateDirectoryIdentityForFD(dir)
	if err != nil {
		return nil, err
	}
	file, err := unix.Openat(dir, publicationLockFile, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if !keep {
			closeFD(file)
		}
	}()
	fileID, err := publicationFileIdentityForFD(file)
	if err != nil {
		return nil, err
	}
	lock := &publicationStoreLock{root: root, rootFD: rootFD, rootIdentity: rootID, directory: dir, file: file, identity: dirID, fileID: fileID}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		err := unix.Flock(file, unix.LOCK_SH|unix.LOCK_NB)
		if err == nil {
			if err := lock.validate(); err != nil {
				return nil, err
			}
			keep = true
			return lock, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (view ResumePreflightStore) ResolveRun(ctx context.Context, req ports.ResolvePublicationRunRequest) (ports.PublicationRun, error) {
	if err := view.check(ctx, req.Root()); err != nil {
		return ports.PublicationRun{}, err
	}
	return view.store.resolveRunLocked(ctx, req)
}

func (view ResumePreflightStore) ObserveRun(ctx context.Context, req ports.ObserveRunRequest) (ports.PublicationObservation, error) {
	observation, _, err := view.observe(ctx, req)
	return observation, err
}

func (view ResumePreflightStore) ReadCommittedSnapshot(ctx context.Context, req ports.ReadCommittedSnapshotRequest) (ports.CommittedPublicationSnapshot, error) {
	observe, err := ports.NewObserveRunRequest(req.Run(), req.MaxReadBytes())
	if err != nil {
		return ports.CommittedPublicationSnapshot{}, err
	}
	if req.ExactInspection() {
		observe = observe.ForExactInspection()
	}
	_, snapshot, err := view.observe(ctx, observe)
	if err == nil && snapshot != nil {
		return *snapshot, nil
	}
	return ports.CommittedPublicationSnapshot{}, err
}

func (view ResumePreflightStore) ReadAuxiliaryArtifact(ctx context.Context, req ports.ReadAuxiliaryArtifactRequest) (ports.ImmutablePublicationArtifact, error) {
	if err := view.check(ctx, req.Run().Root()); err != nil {
		return ports.ImmutablePublicationArtifact{}, err
	}
	digest, _ := req.ExpectedSHA256()
	if _, err := ports.NewReadRunSupportArtifactRequest(req.Run(), req.Path(), digest, req.MaxReadBytes()); err != nil {
		return ports.ImmutablePublicationArtifact{}, err
	}
	if req.ExactInspection() {
		if err := inspectExactRunNamespace(req.Run()); err != nil {
			return ports.ImmutablePublicationArtifact{}, err
		}
	}
	return readPublicationAuxiliary(req)
}

func (view ResumePreflightStore) check(ctx context.Context, root ports.AnchoredRoot) error {
	if view.store == nil || root != view.root {
		return fmt.Errorf("invalid preflight store scope")
	}
	return ctx.Err()
}

func (view ResumePreflightStore) observe(ctx context.Context, req ports.ObserveRunRequest) (ports.PublicationObservation, *ports.CommittedPublicationSnapshot, error) {
	if err := view.check(ctx, req.Run().Root()); err != nil {
		return ports.PublicationObservation{}, nil, err
	}
	if req.ExactInspection() {
		if err := inspectExactRunNamespace(req.Run()); err != nil {
			return ports.PublicationObservation{}, nil, err
		}
	}
	observation, snapshot, _, complete, err := view.store.discoverImmutableP2(ctx, req, inspectPublicationForResume)
	if err != nil {
		return ports.PublicationObservation{}, nil, err
	}
	if !complete || snapshot == nil {
		return ports.PublicationObservation{}, nil, errors.New("resume preflight requires committed P2")
	}
	return observation, snapshot, nil
}

func inspectExactRunNamespace(run ports.PublicationRun) error {
	components := []string{run.SessionID().String(), run.RunID().String()}
	fd, err := walkPrivateDirectory(run.Root(), components, false)
	if errors.Is(err, unix.ENOENT) {
		return ports.ErrExactPublicationRunAbsent
	}
	if err != nil {
		return fmt.Errorf("inspect exact run namespace: %w", err)
	}
	defer closeFD(fd)
	identity, err := privateDirectoryIdentityForFD(fd)
	if err != nil {
		return err
	}
	return revalidatePrivateDirectory(run.Root(), components, identity, defaultSecureWriterOperations())
}

func confirmPublicationDurabilityProof(req ports.ObserveRunRequest, immutable publicationJournalFacts, snapshot ports.CommittedPublicationSnapshot, live bool) error {
	if live {
		// A visible journal can precede its directory sync. An active pin
		// leaves proof to settlement under the store transaction.
		pin, active, err := readActiveResumePin(req.Run())
		if err != nil {
			return err
		}
		if active && (pin.Outcome != resumePublicationCommitted || !resumeReservationMatchesSnapshot(pin.Reservation, snapshot)) {
			return errors.New("live publication durability is pending resume settlement")
		}
	}
	_, err := readPublicationDurabilityWitness(req, immutable, snapshot.Manifest().Bytes())
	return err
}

func readPublicationDurabilityWitness(req ports.ObserveRunRequest, immutable publicationJournalFacts, manifest []byte) (publicationFile, error) {
	path := publicationJournalPath(req.Run())
	file, err := readPublicationFile(req.Run().Root(), path, req.MaxReadBytes())
	if err != nil {
		return publicationFile{}, fmt.Errorf("committed epoch durability proof is unavailable: %w", err)
	}
	_, witness, err := parsePublicationJournal(req.Run(), path, file.bytes)
	if err != nil {
		return publicationFile{}, err
	}
	var binding struct {
		RecoveryJournal struct {
			ValidatedCandidateSHA256 string `json:"validated_candidate_sha256"`
		} `json:"recovery_journal"`
	}
	if err := json.Unmarshal(manifest, &binding); err != nil {
		return publicationFile{}, err
	}
	if witness.state != domain.JournalManifestCommitted && witness.state != domain.JournalCompleted ||
		witness.sessionID != immutable.sessionID || witness.runID != immutable.runID || witness.reviewID != immutable.reviewID ||
		witness.finalPath != immutable.finalPath || witness.finalSHA256 != immutable.finalSHA256 ||
		witness.manifest != immutable.manifest || witness.lineageEdge != immutable.lineageEdge || witness.epoch != immutable.epoch ||
		witness.storeEpoch != immutable.storeEpoch || witness.normalExit != immutable.normalExit ||
		witness.validatedCandidateSHA256 != binding.RecoveryJournal.ValidatedCandidateSHA256 {
		return publicationFile{}, errors.New("publication epoch durability is unproven")
	}
	return file, nil
}
