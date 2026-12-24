//go:build darwin && arm64

package filesystem

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

const (
	publicationLockDirectory     = "store/locks"
	publicationLockFile          = "store.lock"
	publicationEpochFile         = "store/epoch"
	publicationReadBuffer        = 32 * 1024
	publicationMaximumReadBytes  = ports.PublicationStoreMaxReadBytes
	publicationDirectoryEntryCap = 4096
)

var (
	errPublicationAbsent = errors.New("publication file absent")
	errPublicationCap    = errors.New("publication file exceeds read cap")
)

var _ ports.PublicationStore = (*PublicationStore)(nil)
var _ ports.PublicationEpochCommitStore = (*PublicationStore)(nil)

type publicationFileIdentity struct {
	device uint64
	inode  uint64
}

type publicationSchemaValidationError struct {
	cause             error
	documentViolation bool
}

func (err *publicationSchemaValidationError) Error() string { return err.cause.Error() }

func (err *publicationSchemaValidationError) Unwrap() error { return err.cause }

type publicationStoreLock struct {
	root         ports.AnchoredRoot
	rootFD       int
	rootIdentity privateDirectoryIdentity
	directory    int
	file         int
	identity     privateDirectoryIdentity
	fileID       publicationFileIdentity
}

type publicationTransactionContextKey struct{}

type publicationTransaction struct {
	store *PublicationStore
	root  ports.AnchoredRoot
	lock  *publicationStoreLock
}

type publicationStoreClassifiedError struct {
	class domain.FailureClass
	cause error
}

func (err *publicationStoreClassifiedError) Error() string { return err.cause.Error() }

func (err *publicationStoreClassifiedError) Unwrap() error { return err.cause }

func (err *publicationStoreClassifiedError) PublicationFailureClass() domain.FailureClass {
	return err.class
}

func classifiedPublicationStoreError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrSecretDetected) {
		return &publicationStoreClassifiedError{class: domain.FailureSecurityPolicy, cause: err}
	}
	return err
}

// IssueReviewID has no filesystem effect. Construction of the request proves
// the candidate's canonical SHA-256 before this method asks the generator.
func (store *PublicationStore) IssueReviewID(ctx context.Context, request ports.IssueReviewIDRequest) (ports.IssuedReviewID, error) {
	if ctx == nil {
		return ports.IssuedReviewID{}, fmt.Errorf("issue review ID: nil context")
	}
	if err := ctx.Err(); err != nil {
		return ports.IssuedReviewID{}, err
	}
	if err := store.valid(); err != nil {
		return ports.IssuedReviewID{}, err
	}
	if !request.Run().Valid() || !validPublicationSHA256(request.ValidatedCandidateSHA256()) {
		return ports.IssuedReviewID{}, fmt.Errorf("issue review ID: invalid request")
	}
	issued, err := store.ids.NewReviewID(store.clock.Now())
	if err != nil {
		return ports.IssuedReviewID{}, fmt.Errorf("issue review ID: generate: %w", err)
	}
	result, err := ports.NewIssuedReviewID(issued, request.ValidatedCandidateSHA256())
	if err != nil {
		return ports.IssuedReviewID{}, fmt.Errorf("issue review ID: generated invalid ID: %w", err)
	}
	return result, nil
}

// ResolveRun locates exactly one manifest-backed run without trusting directory
// ordering, names alone, or modification times.
func (store *PublicationStore) ResolveRun(ctx context.Context, request ports.ResolvePublicationRunRequest) (ports.PublicationRun, error) {
	if ctx == nil {
		return ports.PublicationRun{}, fmt.Errorf("resolve publication run: nil context")
	}
	if err := ctx.Err(); err != nil {
		return ports.PublicationRun{}, err
	}
	if err := store.valid(); err != nil {
		return ports.PublicationRun{}, err
	}
	if !request.Root().Valid() || request.MaxReadBytes() <= 0 {
		return ports.PublicationRun{}, fmt.Errorf("resolve publication run: invalid request")
	}

	var resolved ports.PublicationRun
	err := store.withLock(ctx, request.Root(), func() error {
		var err error
		resolved, err = store.resolveRunLocked(ctx, request)
		return err
	})
	if err != nil {
		return ports.PublicationRun{}, err
	}
	return resolved, nil
}

func (store *PublicationStore) resolveRunLocked(ctx context.Context, request ports.ResolvePublicationRunRequest) (ports.PublicationRun, error) {
	sessionNames, err := listPublicationRoot(request.Root())
	if err != nil {
		return ports.PublicationRun{}, fmt.Errorf("resolve publication run: scan root: %w", err)
	}
	var matches []ports.PublicationRun
	for _, sessionName := range sessionNames {
		if !strings.HasPrefix(sessionName, "s_") {
			continue
		}
		sessionID, err := domain.ParseSessionID(sessionName)
		if err != nil {
			continue
		}
		runNames, present, err := listPublicationDirectory(request.Root(), mustPublicationSafePath(sessionName))
		if err != nil || !present {
			return ports.PublicationRun{}, fmt.Errorf("resolve publication run: session namespace %q: %w", sessionName, err)
		}
		for _, runName := range runNames {
			if runName != request.RunID().String() {
				continue
			}
			run, err := ports.NewPublicationRun(request.Root(), sessionID, request.RunID())
			if err != nil {
				return ports.PublicationRun{}, fmt.Errorf("resolve publication run: scope: %w", err)
			}
			present, err := store.publicationRunPresence(ctx, run, request.MaxReadBytes())
			if err != nil {
				return ports.PublicationRun{}, err
			}
			if present {
				matches = append(matches, run)
			}
		}
	}
	if len(matches) == 0 {
		return ports.PublicationRun{}, fmt.Errorf("resolve publication run: %w", ports.ErrPublicationRunNotFound)
	}
	if len(matches) != 1 {
		return ports.PublicationRun{}, errors.New("resolve publication run: multiple matching runs")
	}
	return matches[0], nil
}

func (store *PublicationStore) publicationRunPresence(ctx context.Context, run ports.PublicationRun, maxReadBytes int64) (bool, error) {
	sessionName, runName := run.SessionID().String(), run.RunID().String()
	manifest, err := readPublicationFile(run.Root(), publicationManifestPath(run), maxReadBytes)
	if errors.Is(err, errPublicationAbsent) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("resolve publication run: manifest: %w", err)
	}
	if err := store.validatePublicationSchema(ctx, store.manifestSchema, manifest.bytes); err != nil {
		return false, fmt.Errorf("resolve publication run: manifest schema: %w", err)
	}
	facts, err := parsePublicationManifestFacts(manifest.bytes)
	if err != nil {
		return false, fmt.Errorf("resolve publication run: manifest wire: %w", err)
	}
	if facts.sessionID != sessionName || facts.runID != runName {
		return false, errors.New("resolve publication run: manifest identity mismatch")
	}
	return true, nil
}

func (store *PublicationStore) ObserveRun(ctx context.Context, request ports.ObserveRunRequest) (ports.PublicationObservation, error) {
	if ctx == nil {
		return ports.PublicationObservation{}, fmt.Errorf("observe publication: nil context")
	}
	if err := ctx.Err(); err != nil {
		return ports.PublicationObservation{}, err
	}
	if err := store.valid(); err != nil {
		return ports.PublicationObservation{}, err
	}
	if !request.Run().Valid() || request.MaxReadBytes() <= 0 {
		return ports.PublicationObservation{}, fmt.Errorf("observe publication: invalid request")
	}

	var result ports.PublicationObservation
	if request.ExactInspection() {
		err := store.WithResumePreflightStore(ctx, request.Run().Root(), func(view ResumePreflightStore) error {
			var readErr error
			result, readErr = view.ObserveRun(ctx, request)
			return readErr
		})
		return result, err
	}
	err := store.withLockContext(ctx, request.Run().Root(), func(tx context.Context) error {
		observation, _, observeErr := store.observeLocked(tx, request)
		result = observation
		return observeErr
	})
	if err != nil {
		return ports.PublicationObservation{}, err
	}
	return result, nil
}

func (store *PublicationStore) PersistAuxiliaryArtifact(ctx context.Context, request ports.PersistAuxiliaryArtifactRequest) (ports.PersistAuxiliaryArtifactResult, error) {
	if ctx == nil {
		return ports.PersistAuxiliaryArtifactResult{}, fmt.Errorf("persist auxiliary artifact: nil context")
	}
	if err := ctx.Err(); err != nil {
		return ports.PersistAuxiliaryArtifactResult{}, err
	}
	if err := store.valid(); err != nil {
		return ports.PersistAuxiliaryArtifactResult{}, err
	}
	artifact := request.Artifact()
	canonical, err := ports.NewPersistRunSupportArtifactRequest(request.Run(), artifact)
	if err != nil || canonical.Kind() != request.Kind() {
		return ports.PersistAuxiliaryArtifactResult{}, fmt.Errorf("persist auxiliary artifact: invalid request")
	}

	var result ports.PersistAuxiliaryArtifactResult
	err = store.withLock(ctx, request.Run().Root(), func() error {
		write := publicationWriteOperation(store.writer.Write)
		if authorizedUnscannedRunSupportKind(canonical.Kind()) {
			write = store.writeAuthorizedRunSupport
		}
		receipt, writeErr := store.writeImmutableUsing(ctx, request.Run(), artifact, "publication_auxiliary_artifact", write)
		if writeErr != nil {
			return fmt.Errorf("persist auxiliary artifact: secure write: %w", writeErr)
		}
		built, err := ports.NewPersistAuxiliaryArtifactResult(
			artifact,
			receipt,
			ports.AuxiliaryArtifactDurable,
		)
		if err != nil {
			return fmt.Errorf("persist auxiliary artifact: result: %w", err)
		}
		result = built
		return nil
	})
	if err != nil {
		return ports.PersistAuxiliaryArtifactResult{}, err
	}
	return result, nil
}

func authorizedUnscannedRunSupportKind(kind ports.RunSupportArtifactKind) bool {
	switch kind {
	case ports.RunSupportArtifactRequirementsInput, ports.RunSupportArtifactRequirementsContent, ports.RunSupportArtifactRecoveryBlob, ports.RunSupportArtifactRecoveryManifest, ports.RunSupportArtifactExcerpt,
		ports.RunSupportArtifactTargetBytes,
		ports.RunSupportArtifactTargetManifest,
		ports.RunSupportArtifactCapturedArchive,
		ports.RunSupportArtifactCapturedBlob,
		ports.RunSupportArtifactArtistBrief,
		ports.RunSupportArtifactArtistVisuals,
		ports.RunSupportArtifactPromptStdin,
		ports.RunSupportArtifactPromptManifest,
		ports.RunSupportArtifactSupportIndex,
		ports.RunSupportArtifactRoleReport:
		return true
	default:
		return false
	}
}

func variableSizedRunSupportKind(kind ports.RunSupportArtifactKind) bool {
	return kind.IsVariableSized() || kind == ports.RunSupportArtifactRoleReport
}

func (store *PublicationStore) ReadAuxiliaryArtifact(ctx context.Context, request ports.ReadAuxiliaryArtifactRequest) (ports.ImmutablePublicationArtifact, error) {
	if ctx == nil {
		return ports.ImmutablePublicationArtifact{}, fmt.Errorf("read auxiliary artifact: nil context")
	}
	if err := ctx.Err(); err != nil {
		return ports.ImmutablePublicationArtifact{}, err
	}
	if err := store.valid(); err != nil {
		return ports.ImmutablePublicationArtifact{}, err
	}
	expectedSHA256, _ := request.ExpectedSHA256()
	if _, err := ports.NewReadRunSupportArtifactRequest(request.Run(), request.Path(), expectedSHA256, request.MaxReadBytes()); err != nil {
		return ports.ImmutablePublicationArtifact{}, fmt.Errorf("read auxiliary artifact: invalid request")
	}

	var result ports.ImmutablePublicationArtifact
	if request.ExactInspection() {
		err := store.WithResumePreflightStore(ctx, request.Run().Root(), func(view ResumePreflightStore) error {
			var readErr error
			result, readErr = view.ReadAuxiliaryArtifact(ctx, request)
			return readErr
		})
		return result, err
	}
	err := store.withLock(ctx, request.Run().Root(), func() error {
		var err error
		result, err = readPublicationAuxiliary(request)
		return err
	})
	if err != nil {
		return ports.ImmutablePublicationArtifact{}, err
	}
	return result, nil
}

func readPublicationAuxiliary(request ports.ReadAuxiliaryArtifactRequest) (ports.ImmutablePublicationArtifact, error) {
	file, err := readPublicationFile(request.Run().Root(), request.Path(), request.MaxReadBytes())
	if errors.Is(err, errPublicationAbsent) {
		return ports.ImmutablePublicationArtifact{}, fmt.Errorf("read auxiliary artifact: file: %w", fs.ErrNotExist)
	}
	if err != nil {
		return ports.ImmutablePublicationArtifact{}, fmt.Errorf("read auxiliary artifact: file: %w", err)
	}
	if digest, present := request.ExpectedSHA256(); present && file.sha256 != digest {
		return ports.ImmutablePublicationArtifact{}, errors.New("read auxiliary artifact: hash mismatch")
	}
	return ports.NewImmutablePublicationArtifact(request.Path(), file.sha256, file.bytes)
}

// InstallFinalReview atomically writes the schema-validated final review
// artifact to its canonical immutable destination before manifest commit.
func (store *PublicationStore) InstallFinalReview(ctx context.Context, run ports.PublicationRun, final ports.FinalReviewArtifact) (ports.SecureWriteReceipt, error) {
	if ctx == nil {
		return ports.SecureWriteReceipt{}, fmt.Errorf("install final review: nil context")
	}
	if err := ctx.Err(); err != nil {
		return ports.SecureWriteReceipt{}, err
	}
	if err := store.valid(); err != nil {
		return ports.SecureWriteReceipt{}, err
	}
	if !run.Valid() || !final.Valid() || int64(final.ByteLength()) > publicationMaximumReadBytes {
		return ports.SecureWriteReceipt{}, fmt.Errorf("install final review: invalid request")
	}

	var receipt ports.SecureWriteReceipt
	err := store.withLock(ctx, run.Root(), func() error {
		if _, manifestErr := readPublicationFile(run.Root(), publicationManifestPath(run), publicationMaximumReadBytes); !errors.Is(manifestErr, errPublicationAbsent) {
			return fmt.Errorf("install final review: manifest already present or unsafe: %w", manifestErr)
		}
		finals, err := publicationFinalNames(run)
		if err != nil {
			return fmt.Errorf("install final review: inspect run directory: %w", err)
		}
		if len(finals) > 1 || (len(finals) == 1 && finals[0] != safeBasename(final.Identity().Path())) {
			return errors.New("install final review: conflicting final review already present in run")
		}
		if err := store.validateFinalArtifact(ctx, run, final); err != nil {
			return fmt.Errorf("install final review: validate final: %w", err)
		}
		if len(finals) == 1 {
			file, err := readPublicationFile(run.Root(), final.Identity().Path(), int64(final.ByteLength()))
			if err != nil {
				return fmt.Errorf("install final review: inspect existing final: %w", err)
			}
			if err := store.validateFinalFile(ctx, run, final.Identity(), file); err != nil {
				return fmt.Errorf("install final review: existing final mismatch: %w", err)
			}
			written, err := ports.NewSecureWriteReceipt(run.Root(), final.Identity().Path(), final.Identity().SHA256(), int64(final.ByteLength()), "publication_final_install", []string{"publication_final_install"})
			if err != nil {
				return err
			}
			receipt = written
			return nil
		}
		written, err := store.writeValidatedFinalArtifact(ctx, run, final, final.Identity().Path(), "publication_final_install")
		if err != nil {
			return fmt.Errorf("install final review: write final: %w", err)
		}
		file, err := readPublicationFile(run.Root(), final.Identity().Path(), int64(final.ByteLength()))
		if err != nil {
			return fmt.Errorf("install final review: re-read final: %w", err)
		}
		if err := store.validateFinalFile(ctx, run, final.Identity(), file); err != nil {
			return fmt.Errorf("install final review: verify installed final: %w", err)
		}
		receipt = written
		return nil
	})
	if err != nil {
		return ports.SecureWriteReceipt{}, err
	}
	return receipt, nil
}

// CommitPublication establishes P2 authority in one atomic rename of
// manifest.json after verifying the installed final review, support inventory,
// resume-pin invariants, and monotonic store/epoch counter.
func (store *PublicationStore) CommitPublication(ctx context.Context, request ports.CommitCompositeRequest) (ports.SecureWriteReceipt, error) {
	if ctx == nil {
		return ports.SecureWriteReceipt{}, fmt.Errorf("commit publication: nil context")
	}
	if err := ctx.Err(); err != nil {
		return ports.SecureWriteReceipt{}, err
	}
	if err := store.valid(); err != nil {
		return ports.SecureWriteReceipt{}, err
	}
	canonical, err := ports.NewCommitCompositeRequest(
		request.Run(),
		request.Final(),
		request.Manifest(),
		request.LineageEdge(),
		request.Epoch(),
	)
	if err != nil ||
		canonical.Manifest().Path() != request.Manifest().Path() ||
		int64(request.Manifest().ByteLength()) > publicationMaximumReadBytes ||
		int64(request.LineageEdge().ByteLength()) > publicationMaximumReadBytes ||
		int64(request.Epoch().Record().ByteLength()) > publicationMaximumReadBytes {
		return ports.SecureWriteReceipt{}, fmt.Errorf("commit publication: invalid request")
	}

	var receipt ports.SecureWriteReceipt
	err = store.withLockContext(ctx, request.Run().Root(), func(tx context.Context) error {
		run := request.Run()
		if _, manifestErr := readPublicationFile(run.Root(), publicationManifestPath(run), publicationMaximumReadBytes); !errors.Is(manifestErr, errPublicationAbsent) {
			if manifestErr == nil {
				return errors.New("commit publication: manifest is already committed")
			}
			return fmt.Errorf("commit publication: manifest namespace is unsafe: %w", manifestErr)
		}
		finals, err := publicationFinalNames(run)
		if err != nil {
			return fmt.Errorf("commit publication: inspect final namespace: %w", err)
		}
		if len(finals) != 1 || finals[0] != safeBasename(request.Final().Path()) {
			return errors.New("commit publication: final review is absent or ambiguous")
		}
		finalFile, err := readPublicationFile(run.Root(), request.Final().Path(), publicationMaximumReadBytes)
		if err != nil {
			return fmt.Errorf("commit publication: read final: %w", err)
		}
		if err := store.validateFinalFile(ctx, run, request.Final(), finalFile); err != nil {
			return fmt.Errorf("commit publication: final: %w", err)
		}
		if err := store.validateCompositePayload(ctx, request, finalFile.bytes); err != nil {
			return err
		}
		if err := store.checkLiveResumeCommit(
			tx,
			run,
			request.Manifest(),
			request.LineageEdge(),
			request.Epoch().Record(),
			finalFile.bytes,
			request.Epoch().Value(),
			true,
		); err != nil {
			return errors.Join(err, abortActiveResumePublication(run))
		}
		if err := writeStoreEpochCounter(run.Root(), request.Epoch().Value()); err != nil {
			return errors.Join(fmt.Errorf("commit publication: advance epoch: %w", err), abortActiveResumePublication(run))
		}
		written, err := store.writeImmutable(ctx, run, request.Manifest(), "publication_manifest")
		if err != nil {
			return errors.Join(fmt.Errorf("commit publication: write manifest: %w", err), abortActiveResumePublication(run))
		}
		if err := recordCommittedResumeManifest(run, request); err != nil {
			return fmt.Errorf("commit publication: record resume commit: %w", err)
		}
		receipt = written
		return nil
	})
	if err != nil {
		return ports.SecureWriteReceipt{}, err
	}
	return receipt, nil
}

func (store *PublicationStore) ReadCommittedSnapshot(ctx context.Context, request ports.ReadCommittedSnapshotRequest) (ports.CommittedPublicationSnapshot, error) {
	if ctx == nil {
		return ports.CommittedPublicationSnapshot{}, fmt.Errorf("read committed snapshot: nil context")
	}
	if err := ctx.Err(); err != nil {
		return ports.CommittedPublicationSnapshot{}, err
	}
	if err := store.valid(); err != nil {
		return ports.CommittedPublicationSnapshot{}, err
	}
	if !request.Run().Valid() || request.MaxReadBytes() <= 0 {
		return ports.CommittedPublicationSnapshot{}, fmt.Errorf("read committed snapshot: invalid request")
	}

	var result ports.CommittedPublicationSnapshot
	if request.ExactInspection() {
		err := store.WithResumePreflightStore(ctx, request.Run().Root(), func(view ResumePreflightStore) error {
			var readErr error
			result, readErr = view.ReadCommittedSnapshot(ctx, request)
			return readErr
		})
		return result, err
	}
	err := store.withLockContext(ctx, request.Run().Root(), func(tx context.Context) error {
		observe, err := ports.NewObserveRunRequest(request.Run(), request.MaxReadBytes())
		if err != nil {
			return fmt.Errorf("read committed snapshot: observation request: %w", err)
		}
		observation, snapshot, err := store.observeLocked(tx, observe)
		if err != nil {
			return err
		}
		if observation.ClassifierInput().Observation() != domain.DurableObservationP2Committed || snapshot == nil {
			return fmt.Errorf("read committed snapshot: P2 composite is absent")
		}
		result = *snapshot
		return nil
	})
	if err != nil {
		return ports.CommittedPublicationSnapshot{}, err
	}
	return result, nil
}

func (store *PublicationStore) valid() error {
	if store == nil || nilInterface(store.validator) || nilInterface(store.clock) || nilInterface(store.ids) || nilInterface(store.writer) || !store.finalSchema.Valid() || !store.manifestSchema.Valid() || !store.compositeFinalSchema.Valid() || !store.compositeManifestSchema.Valid() {
		return errors.New("publication store: invalid store")
	}
	return nil
}

// WithNextPublicationEpoch serializes epoch selection and publication for one
// root. Store operations called by publish reuse this transaction's lock.
func (store *PublicationStore) WithNextPublicationEpoch(
	ctx context.Context,
	root ports.AnchoredRoot,
	publish func(context.Context, uint64) error,
) error {
	if ctx == nil {
		return errors.New("next publication epoch: nil context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := store.valid(); err != nil {
		return err
	}
	if publish == nil {
		return errors.New("next publication epoch: nil callback")
	}
	return store.withLockContext(ctx, root, func(commitCtx context.Context) error {
		pins, err := observeResumePins(root)
		if err != nil {
			return err
		}
		var reserved uint64
		seen := make(map[uint64]bool, len(pins))
		for _, pin := range pins {
			if pin.Reservation != nil {
				epoch := pin.Reservation.Epoch
				if seen[epoch] {
					return errors.New("duplicate resume epoch reservation")
				}
				seen[epoch] = true
				reserved = max(reserved, epoch)
			}
		}
		epoch, err := nextPublicationEpoch(root, reserved)
		if err != nil {
			return fmt.Errorf("next publication epoch: scan: %w", err)
		}
		return publish(commitCtx, epoch)
	})
}

func (store *PublicationStore) withLock(ctx context.Context, root ports.AnchoredRoot, callback func() error) error {
	return store.withLockContext(ctx, root, func(context.Context) error {
		return callback()
	})
}

func (store *PublicationStore) withLockContext(ctx context.Context, root ports.AnchoredRoot, callback func(context.Context) error) error {
	if ctx == nil {
		return errors.New("publication store: nil context")
	}
	if transaction, ok := ctx.Value(publicationTransactionContextKey{}).(*publicationTransaction); ok {
		if transaction == nil || transaction.store != store || transaction.root != root {
			return errors.New("publication store: transaction lock store or root mismatch")
		}
		if err := transaction.lock.validate(); err != nil {
			return fmt.Errorf("publication store: transaction lock namespace changed: %w", err)
		}
		return callback(ctx)
	}
	if !root.Valid() {
		return errors.New("publication store: invalid root")
	}
	lock, err := store.acquireLock(ctx, root)
	if err != nil {
		return err
	}
	transactionCtx := context.WithValue(ctx, publicationTransactionContextKey{}, &publicationTransaction{
		store: store,
		root:  root,
		lock:  lock,
	})
	callbackErr := callback(transactionCtx)
	teardownErr := errors.Join(lock.validate(), lock.Release())
	if callbackErr != nil {
		return errors.Join(callbackErr, teardownErr)
	}
	return teardownErr
}

func readStoreEpochCounter(root ports.AnchoredRoot) (uint64, error) {
	file, err := readPublicationFile(root, mustPublicationSafePath(publicationEpochFile), 64)
	if errors.Is(err, errPublicationAbsent) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read store epoch counter: %w", err)
	}
	text := strings.TrimSuffix(string(file.bytes), "\n")
	if text == "" {
		return 0, errors.New("empty store epoch counter")
	}
	for _, ch := range text {
		if ch < '0' || ch > '9' {
			return 0, fmt.Errorf("malformed store epoch counter %q", text)
		}
	}
	value, err := strconv.ParseUint(text, 10, 64)
	if err != nil || value == 0 {
		return 0, fmt.Errorf("malformed store epoch counter %q", text)
	}
	return value, nil
}

func writeStoreEpochCounter(root ports.AnchoredRoot, epoch uint64) error {
	if epoch == 0 {
		return errors.New("store epoch must be positive")
	}
	current, err := readStoreEpochCounter(root)
	if err != nil {
		return err
	}
	if epoch <= current {
		return fmt.Errorf("store epoch %d is not greater than current %d", epoch, current)
	}
	directory, err := walkPrivateDirectory(root, []string{"store"}, true)
	if err != nil {
		return fmt.Errorf("open store directory: %w", err)
	}
	defer closeFD(directory)
	payload := []byte(strconv.FormatUint(epoch, 10) + "\n")
	identity, err := atomicWritePrivateFile(directory, "epoch", payload, true)
	if err != nil {
		return fmt.Errorf("write store epoch counter: %w", err)
	}
	return validateSecureFileAt(directory, "epoch", identity)
}

func scanCommittedManifestEpochs(root ports.AnchoredRoot) uint64 {
	var highest uint64
	sessionNames, err := listPublicationRoot(root)
	if err != nil {
		return 0
	}
	for _, sessionName := range sessionNames {
		if !strings.HasPrefix(sessionName, "s_") {
			continue
		}
		if _, err := domain.ParseSessionID(sessionName); err != nil {
			continue
		}
		runNames, present, err := listPublicationDirectory(root, mustPublicationSafePath(sessionName))
		if err != nil || !present {
			continue
		}
		for _, runName := range runNames {
			if !strings.HasPrefix(runName, "r_") {
				continue
			}
			if _, err := domain.ParseRunID(runName); err != nil {
				continue
			}
			manifestPath := mustPublicationSafePath(artifactwire.RunPath(sessionName, runName, artifactwire.ManifestPath))
			file, err := readPublicationFile(root, manifestPath, publicationMaximumReadBytes)
			if err != nil {
				continue
			}
			var envelope struct {
				CompositeIdentity struct {
					Epoch struct {
						Path string `json:"path"`
					} `json:"epoch"`
				} `json:"composite_identity"`
			}
			if err := json.Unmarshal(file.bytes, &envelope); err != nil {
				continue
			}
			epochPath, err := ports.NewSafeRelativePath(envelope.CompositeIdentity.Epoch.Path)
			if err != nil {
				continue
			}
			if parsed, err := parsePublicationEpochFilename(safeBasename(epochPath)); err == nil && parsed > highest {
				highest = parsed
			}
		}
	}
	return highest
}

func nextPublicationEpoch(root ports.AnchoredRoot, reserved uint64) (uint64, error) {
	counter, err := readStoreEpochCounter(root)
	if err != nil {
		return 0, err
	}
	highest := max(counter, reserved, scanCommittedManifestEpochs(root))
	if highest == ^uint64(0) {
		return 0, errors.New("epoch overflow")
	}
	return highest + 1, nil
}

func parsePublicationEpochFilename(name string) (uint64, error) {
	const prefix = "epoch_"
	const suffix = ".json"
	if len(name) != len(prefix)+20+len(suffix) ||
		!strings.HasPrefix(name, prefix) ||
		!strings.HasSuffix(name, suffix) {
		return 0, fmt.Errorf("malformed epoch member %q", name)
	}
	digits := name[len(prefix) : len(name)-len(suffix)]
	for _, digit := range digits {
		if digit < '0' || digit > '9' {
			return 0, fmt.Errorf("malformed epoch member %q", name)
		}
	}
	epoch, err := strconv.ParseUint(digits, 10, 64)
	if err != nil || epoch == 0 {
		return 0, fmt.Errorf("malformed epoch member %q", name)
	}
	return epoch, nil
}

func (store *PublicationStore) acquireLock(ctx context.Context, root ports.AnchoredRoot) (*publicationStoreLock, error) {
	rootFD, err := openAnchoredRoot(root)
	if err != nil {
		return nil, fmt.Errorf("acquire publication lock: open root: %w", err)
	}
	retainRootFD := false
	defer func() {
		if !retainRootFD {
			closeFD(rootFD)
		}
	}()
	rootIdentity, err := privateDirectoryIdentityForFD(rootFD)
	if err != nil {
		return nil, fmt.Errorf("acquire publication lock: root identity: %w", err)
	}
	lockPath, err := ports.NewSafeRelativePath(publicationLockDirectory)
	if err != nil {
		return nil, fmt.Errorf("acquire publication lock: lock path: %w", err)
	}
	if err := store.writer.EnsurePrivateDir(root, lockPath); err != nil {
		return nil, fmt.Errorf("acquire publication lock: ensure directory: %w", err)
	}
	directory, err := walkPrivateDirectory(root, strings.Split(publicationLockDirectory, "/"), false)
	if err != nil {
		return nil, fmt.Errorf("acquire publication lock: open directory: %w", err)
	}
	identity, err := privateDirectoryIdentityForFD(directory)
	if err != nil {
		closeFD(directory)
		return nil, fmt.Errorf("acquire publication lock: directory identity: %w", err)
	}
	file, err := unix.Openat(directory, publicationLockFile, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, privateFileMode)
	created := err == nil
	if errors.Is(err, unix.EEXIST) {
		file, err = unix.Openat(directory, publicationLockFile, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		closeFD(directory)
		return nil, fmt.Errorf("acquire publication lock: open lock file: %w", err)
	}
	if created {
		if err := unix.Fsync(directory); err != nil {
			closeFD(file)
			closeFD(directory)
			return nil, fmt.Errorf("acquire publication lock: sync created lock file: %w", err)
		}
	}
	fileID, err := publicationFileIdentityForFD(file)
	if err != nil {
		closeFD(file)
		closeFD(directory)
		return nil, fmt.Errorf("acquire publication lock: validate lock file: %w", err)
	}
	lock := &publicationStoreLock{root: root, rootFD: rootFD, rootIdentity: rootIdentity, directory: directory, file: file, identity: identity, fileID: fileID}
	retainRootFD = true
	if err := lock.validate(); err != nil {
		_ = lock.Release()
		return nil, fmt.Errorf("acquire publication lock: namespace changed: %w", err)
	}
	contended := false
	interrupted := func(cause error) error {
		releaseErr := lock.Release()
		if !contended && releaseErr == nil {
			return cause
		}
		return &publicationStoreClassifiedError{
			class: domain.FailureArtifact,
			cause: errors.Join(cause, releaseErr),
		}
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, interrupted(err)
		}
		err := unix.Flock(file, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		busy := errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN)
		if !busy && !errors.Is(err, unix.EINTR) {
			_ = lock.Release()
			return nil, fmt.Errorf("acquire publication lock: flock: %w", err)
		}
		contended = contended || busy
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, interrupted(ctx.Err())
		case <-timer.C:
		}
		if err := lock.validate(); err != nil {
			_ = lock.Release()
			return nil, fmt.Errorf("acquire publication lock: namespace changed while waiting: %w", err)
		}
	}
	if err := lock.validate(); err != nil {
		_ = lock.Release()
		return nil, fmt.Errorf("acquire publication lock: namespace changed after flock: %w", err)
	}
	return lock, nil
}

func (lock *publicationStoreLock) validate() error {
	if lock == nil || lock.rootFD < 0 || lock.directory < 0 || lock.file < 0 {
		return errors.New("invalid publication lock")
	}
	rootIdentity, err := privateDirectoryIdentityForFD(lock.rootFD)
	if err != nil {
		return fmt.Errorf("validate retained root: %w", err)
	}
	if rootIdentity != lock.rootIdentity {
		return errors.New("retained root identity changed")
	}
	if err := revalidatePrivateDirectoryPath(lock.root, nil, lock.rootIdentity); err != nil {
		return err
	}
	if err := revalidatePrivateDirectoryPath(lock.root, strings.Split(publicationLockDirectory, "/"), lock.identity); err != nil {
		return err
	}
	return validatePublicationFileAt(lock.directory, publicationLockFile, lock.fileID)
}

func (lock *publicationStoreLock) Release() error {
	if lock == nil {
		return nil
	}
	var releaseErr error
	if lock.file >= 0 {
		releaseErr = errors.Join(releaseErr, unix.Flock(lock.file, unix.LOCK_UN), unix.Close(lock.file))
		lock.file = -1
	}
	if lock.directory >= 0 {
		releaseErr = errors.Join(releaseErr, unix.Close(lock.directory))
		lock.directory = -1
	}
	if lock.rootFD >= 0 {
		releaseErr = errors.Join(releaseErr, unix.Close(lock.rootFD))
		lock.rootFD = -1
	}
	return releaseErr
}

func parentPath(parts []string) ports.SafeRelativePath {
	path, err := ports.NewSafeRelativePath(strings.Join(parts, "/"))
	if err != nil {
		panic(fmt.Sprintf("publication parent path invariant: %v", err))
	}
	return path
}

func publicationFileIdentityForFD(fd int) (publicationFileIdentity, error) {
	return publicationFileIdentityForFDWithUID(fd, uint32(os.Geteuid()))
}

func publicationFileIdentityForFDWithUID(fd int, expectedUID uint32) (publicationFileIdentity, error) {
	if err := verifyPrivateRegularFileWithUID(fd, expectedUID); err != nil {
		return publicationFileIdentity{}, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return publicationFileIdentity{}, fmt.Errorf("stat private file: %w", err)
	}
	return publicationFileIdentity{device: uint64(stat.Dev), inode: uint64(stat.Ino)}, nil
}

func validatePublicationFileAt(directory int, name string, expected publicationFileIdentity) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(directory, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("stat private file: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("private file is not regular")
	}
	if stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o7777 != privateFileMode {
		return errors.New("private file owner or mode changed")
	}
	actual := publicationFileIdentity{device: uint64(stat.Dev), inode: uint64(stat.Ino)}
	if actual != expected {
		return errors.New("private file namespace changed")
	}
	return nil
}

type publicationFile struct {
	bytes    []byte
	sha256   string
	length   int64
	identity publicationFileIdentity
}

func readPublicationFile(root ports.AnchoredRoot, path ports.SafeRelativePath, maximum int64) (publicationFile, error) {
	if !root.Valid() || !path.Valid() || maximum <= 0 || maximum == int64(^uint64(0)>>1) {
		return publicationFile{}, errors.New("invalid publication file read")
	}
	parts, name, err := splitDestination(path)
	if err != nil {
		return publicationFile{}, err
	}
	directory, err := walkPrivateDirectory(root, parts, false)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return publicationFile{}, errPublicationAbsent
		}
		return publicationFile{}, fmt.Errorf("open private directory: %w", err)
	}
	defer closeFD(directory)
	directoryID, err := privateDirectoryIdentityForFD(directory)
	if err != nil {
		return publicationFile{}, err
	}
	fd, err := unix.Openat(directory, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return publicationFile{}, errPublicationAbsent
		}
		return publicationFile{}, fmt.Errorf("open private file: %w", err)
	}
	identity, err := publicationFileIdentityForFD(fd)
	if err != nil {
		closeFD(fd)
		return publicationFile{}, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		closeFD(fd)
		return publicationFile{}, fmt.Errorf("stat private file: %w", err)
	}
	if stat.Size < 0 || stat.Size > maximum {
		closeFD(fd)
		return publicationFile{}, errPublicationCap
	}
	file := os.NewFile(uintptr(fd), name)
	reader := io.LimitReader(file, maximum+1)
	data, readErr := io.ReadAll(reader)
	closeErr := file.Close()
	if readErr != nil {
		return publicationFile{}, fmt.Errorf("read private file: %w", readErr)
	}
	if closeErr != nil {
		return publicationFile{}, fmt.Errorf("close private file: %w", closeErr)
	}
	if int64(len(data)) > maximum {
		return publicationFile{}, errPublicationCap
	}
	if err := validatePublicationFileAt(directory, name, identity); err != nil {
		return publicationFile{}, err
	}
	if err := revalidatePrivateDirectoryPath(root, parts, directoryID); err != nil {
		return publicationFile{}, err
	}
	return publicationFile{bytes: data, sha256: publicationSHA256(data), length: int64(len(data)), identity: identity}, nil
}

func listPublicationDirectory(root ports.AnchoredRoot, path ports.SafeRelativePath) ([]string, bool, error) {
	if !root.Valid() || !path.Valid() {
		return nil, false, errors.New("invalid publication directory")
	}
	components := strings.Split(path.String(), "/")
	directory, err := walkPrivateDirectory(root, components, false)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, false, nil
		}
		return nil, false, err
	}
	identity, err := privateDirectoryIdentityForFD(directory)
	if err != nil {
		closeFD(directory)
		return nil, false, err
	}
	file := os.NewFile(uintptr(directory), path.String())
	entries, readErr := readPublicationDirectoryEntries(file)
	closeErr := file.Close()
	if readErr != nil {
		return nil, false, fmt.Errorf("read private directory: %w", readErr)
	}
	if closeErr != nil {
		return nil, false, fmt.Errorf("close private directory: %w", closeErr)
	}
	if err := revalidatePrivateDirectoryPath(root, components, identity); err != nil {
		return nil, false, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.Name() != "." && entry.Name() != ".." {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	return names, true, nil
}

func listPublicationRoot(root ports.AnchoredRoot) ([]string, error) {
	directory, err := openAnchoredRoot(root)
	if err != nil {
		return nil, err
	}
	var before unix.Stat_t
	if err := unix.Fstat(directory, &before); err != nil {
		closeFD(directory)
		return nil, fmt.Errorf("stat anchored root: %w", err)
	}
	file := os.NewFile(uintptr(directory), root.String())
	entries, readErr := readPublicationDirectoryEntries(file)
	closeErr := file.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read anchored root: %w", readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close anchored root: %w", closeErr)
	}
	reopened, err := openAnchoredRoot(root)
	if err != nil {
		return nil, fmt.Errorf("reopen anchored root: %w", err)
	}
	var after unix.Stat_t
	statErr := unix.Fstat(reopened, &after)
	closeFD(reopened)
	if statErr != nil {
		return nil, fmt.Errorf("restat anchored root: %w", statErr)
	}
	if before.Dev != after.Dev || before.Ino != after.Ino {
		return nil, errors.New("anchored root namespace changed")
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.Name() != "." && entry.Name() != ".." {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

func readPublicationDirectoryEntries(directory *os.File) ([]os.DirEntry, error) {
	entries, err := directory.ReadDir(publicationDirectoryEntryCap + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > publicationDirectoryEntryCap {
		return nil, fmt.Errorf("publication directory exceeds entry cap %d", publicationDirectoryEntryCap)
	}
	return entries, nil
}

func publicationSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func validPublicationSHA256(value string) bool {
	if len(value) != len("sha256:")+64 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	for _, character := range value[len("sha256:"):] {
		if character < '0' || character > '9' && character < 'a' || character > 'f' {
			return false
		}
	}
	return true
}

type publicationMutableFile struct {
	identity publicationFileIdentity
	sha256   string
}

func observePublicationFileHash(directory int, name string, maximum int64) (publicationMutableFile, bool, error) {
	fd, err := unix.Openat(directory, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return publicationMutableFile{}, false, nil
	}
	if err != nil {
		return publicationMutableFile{}, false, fmt.Errorf("open file for hash: %w", err)
	}
	identity, verifyErr := publicationFileIdentityForFD(fd)
	if verifyErr != nil {
		closeFD(fd)
		return publicationMutableFile{}, false, fmt.Errorf("validate file for hash: %w", verifyErr)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		closeFD(fd)
		return publicationMutableFile{}, false, fmt.Errorf("stat file for hash: %w", err)
	}
	if stat.Size < 0 || stat.Size > maximum {
		closeFD(fd)
		return publicationMutableFile{}, false, errPublicationCap
	}
	file := os.NewFile(uintptr(fd), name)
	hash := sha256.New()
	read, copyErr := io.CopyBuffer(
		hash,
		io.LimitReader(file, maximum+1),
		make([]byte, publicationReadBuffer),
	)
	closeErr := file.Close()
	if read > maximum {
		return publicationMutableFile{}, false, errPublicationCap
	}
	if copyErr != nil {
		return publicationMutableFile{}, false, fmt.Errorf("hash file: %w", copyErr)
	}
	if closeErr != nil {
		return publicationMutableFile{}, false, fmt.Errorf("close hashed file: %w", closeErr)
	}
	if err := validatePublicationFileAt(directory, name, identity); err != nil {
		return publicationMutableFile{}, false, fmt.Errorf("hashed file changed: %w", err)
	}
	return publicationMutableFile{
		identity: identity,
		sha256:   "sha256:" + hex.EncodeToString(hash.Sum(nil)),
	}, true, nil
}

func (store *PublicationStore) validateFinal(ctx context.Context, document []byte) error {
	if len(document) == 0 {
		return errors.New("empty final review")
	}
	return store.validatePublicationSchema(ctx, store.finalSchema, document)
}

func (store *PublicationStore) validatePublicationSchema(
	ctx context.Context,
	schema ports.AssetID,
	document []byte,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var envelope struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(document, &envelope); err == nil {
		manifestFamily := schema == store.manifestSchema || schema == store.compositeManifestSchema
		finalFamily := schema == store.finalSchema || schema == store.compositeFinalSchema
		switch envelope.SchemaVersion {
		case artifactwire.RunManifestV7:
			if manifestFamily {
				schema = store.manifestSchema
			}
		case artifactwire.CompositeRunManifestV4:
			if manifestFamily {
				schema = store.compositeManifestSchema
			}
		case artifactwire.ReviewArtifactV6:
			if finalFamily {
				schema = store.finalSchema
			}
		case artifactwire.CompositeReviewArtifactV3:
			if finalFamily {
				schema = store.compositeFinalSchema
			}
		}
	}
	if err := store.validator.Validate(ctx, schema, append([]byte(nil), document...)); err != nil {
		var violation interface {
			DocumentViolation() bool
		}
		return &publicationSchemaValidationError{
			cause:             err,
			documentViolation: errors.As(err, &violation) && violation.DocumentViolation(),
		}
	}
	return nil
}

func publicationImmutableValidationOperational(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var validation *publicationSchemaValidationError
	return errors.As(err, &validation) && !validation.documentViolation
}

func (store *PublicationStore) validateFinalArtifact(ctx context.Context, run ports.PublicationRun, artifact ports.FinalReviewArtifact) error {
	if !artifact.Valid() {
		return errors.New("invalid final artifact")
	}
	expectedPath := mustPublicationSafePath(artifactwire.FinalPath(run.SessionID().String(), run.RunID().String(), artifact.Identity().ReviewID().String()))
	if artifact.Identity().Path() != expectedPath {
		return fmt.Errorf("final path %q is not canonical", artifact.Identity().Path().String())
	}
	if err := store.validateFinal(ctx, artifact.Bytes()); err != nil {
		return err
	}
	facts, err := parsePublicationFinalFacts(artifact.Bytes())
	if err != nil {
		return fmt.Errorf("final wire: %w", err)
	}
	if facts.sessionID != run.SessionID().String() || facts.runID != run.RunID().String() || facts.reviewID != artifact.Identity().ReviewID().String() {
		return errors.New("final IDs do not match artifact identity")
	}
	return nil
}

func (store *PublicationStore) validateFinalFile(
	ctx context.Context,
	run ports.PublicationRun,
	identity ports.FinalReviewIdentity,
	file publicationFile,
) error {
	if file.sha256 != identity.SHA256() || file.length == 0 {
		return errors.New("final hash mismatch")
	}
	artifact, err := ports.NewFinalReviewArtifact(identity, file.bytes)
	if err != nil {
		return err
	}
	return store.validateFinalArtifact(ctx, run, artifact)
}

func unboundedRunSupportArtifact(run ports.PublicationRun, path ports.SafeRelativePath, channel string) bool {
	if channel != "publication_auxiliary_artifact" {
		return false
	}
	kind, err := ports.ClassifyRunSupportArtifactPath(run.SessionID(), run.RunID(), path)
	return err == nil && variableSizedRunSupportKind(kind)
}

func (store *PublicationStore) writeImmutable(ctx context.Context, run ports.PublicationRun, artifact ports.ImmutablePublicationArtifact, channel string) (ports.SecureWriteReceipt, error) {
	return store.writeImmutableUsing(ctx, run, artifact, channel, store.writer.Write)
}

func (store *PublicationStore) writeValidatedFinalArtifact(
	ctx context.Context,
	run ports.PublicationRun,
	artifact ports.FinalReviewArtifact,
	destination ports.SafeRelativePath,
	channel string,
) (ports.SecureWriteReceipt, error) {
	if err := store.validateFinalArtifact(ctx, run, artifact); err != nil {
		return ports.SecureWriteReceipt{}, err
	}
	immutable, err := ports.NewImmutablePublicationArtifact(destination, artifact.Identity().SHA256(), artifact.Bytes())
	if err != nil {
		return ports.SecureWriteReceipt{}, err
	}
	return store.writeImmutableUsing(ctx, run, immutable, channel, store.writeValidatedFinal)
}

type publicationWriteOperation func(context.Context, ports.SecureWriteRequest) (ports.SecureWriteReceipt, *ports.DropMetadata, error)

func (store *PublicationStore) writeImmutableUsing(ctx context.Context, run ports.PublicationRun, artifact ports.ImmutablePublicationArtifact, channel string, write publicationWriteOperation) (ports.SecureWriteReceipt, error) {
	if !artifact.Valid() {
		return ports.SecureWriteReceipt{}, errors.New("invalid immutable artifact")
	}
	if write == nil {
		return ports.SecureWriteReceipt{}, errors.New("immutable writer is unavailable")
	}
	payload := artifact.Bytes()
	if int64(len(payload)) > publicationMaximumReadBytes && !unboundedRunSupportArtifact(run, artifact.Path(), channel) {
		return ports.SecureWriteReceipt{}, errPublicationCap
	}
	parts, _, err := splitDestination(artifact.Path())
	if err != nil {
		return ports.SecureWriteReceipt{}, err
	}
	if len(parts) > 0 {
		if err := store.writer.EnsurePrivateDir(run.Root(), parentPath(parts)); err != nil {
			return ports.SecureWriteReceipt{}, fmt.Errorf("ensure immutable directory: %w", err)
		}
	}
	request, err := ports.NewSecureWriteRequest(run.Root(), artifact.Path(), channel, bytes.NewReader(payload), int64(len(payload)), []string{channel}, func(error) {})
	if err != nil {
		return ports.SecureWriteReceipt{}, err
	}
	receipt, _, writeErr := write(ctx, request)
	writeErr = classifiedPublicationStoreError(writeErr)
	if writeErr != nil {
		return ports.SecureWriteReceipt{}, writeErr
	}
	if receipt.Root() != run.Root() || receipt.Destination() != artifact.Path() || receipt.SHA256() != artifact.SHA256() || receipt.ByteLength() != int64(len(payload)) {
		return ports.SecureWriteReceipt{}, errors.New("immutable receipt does not match artifact")
	}
	file, err := readPublicationFile(run.Root(), artifact.Path(), int64(len(payload)))
	if err != nil {
		return ports.SecureWriteReceipt{}, fmt.Errorf("re-read immutable artifact: %w", err)
	}
	if file.sha256 != artifact.SHA256() || !bytes.Equal(file.bytes, payload) {
		return ports.SecureWriteReceipt{}, errors.New("immutable artifact changed after installation")
	}
	return receipt, nil
}

func (store *PublicationStore) writeValidatedFinal(ctx context.Context, request ports.SecureWriteRequest) (ports.SecureWriteReceipt, *ports.DropMetadata, error) {
	writer, ok := store.writer.(validatedFinalSecureWriter)
	if !ok {
		return store.writer.Write(ctx, request)
	}
	return writer.writeValidatedFinal(ctx, request)
}

func (store *PublicationStore) writeAuthorizedRunSupport(ctx context.Context, request ports.SecureWriteRequest) (ports.SecureWriteReceipt, *ports.DropMetadata, error) {
	writer, ok := store.writer.(authorizedRunSupportSecureWriter)
	if !ok {
		return store.writer.Write(ctx, request)
	}
	return writer.writeAuthorizedRunSupport(ctx, request)
}

type immutableP2Mode uint8

const (
	adoptPublication immutableP2Mode = iota
	inspectPublicationForCleanup
	inspectPublicationForResume
	inspectPublicationForSettlement
)

func (store *PublicationStore) discoverImmutableP2(
	ctx context.Context,
	request ports.ObserveRunRequest,
	mode immutableP2Mode,
) (
	ports.PublicationObservation,
	*ports.CommittedPublicationSnapshot,
	uint64,
	bool,
	error,
) {
	run := request.Run()
	manifestPath := publicationManifestPath(run)
	manifestFile, err := readPublicationFile(run.Root(), manifestPath, request.MaxReadBytes())
	if errors.Is(err, errPublicationAbsent) {
		return ports.PublicationObservation{}, nil, 1, false, nil
	}
	if err != nil {
		return ports.PublicationObservation{}, nil, 1, true, err
	}
	manifestFacts, err := parsePublicationManifestFacts(manifestFile.bytes)
	if err != nil {
		return ports.PublicationObservation{}, nil, 1, true, err
	}
	edgeArtifact, epochValue, reviewID, finalPath, normalExit, err := synthesizeCommittedLineageAndEpoch(
		run,
		manifestFacts,
		manifestFile.sha256,
	)
	if err != nil {
		return ports.PublicationObservation{}, nil, 1, true, err
	}
	storeEpoch := epochValue.Value()

	finalNames, finalErr := publicationFinalNames(run)
	if finalErr != nil || len(finalNames) != 1 || finalNames[0] != safeBasename(finalPath) {
		return ports.PublicationObservation{}, nil, storeEpoch, true, errors.New("committed final namespace is ambiguous")
	}
	finalFile, err := readPublicationFile(run.Root(), finalPath, request.MaxReadBytes())
	if err != nil {
		return ports.PublicationObservation{}, nil, storeEpoch, true, err
	}

	snapshot, err := store.validateCommittedSnapshot(
		ctx,
		run,
		reviewID,
		finalPath,
		manifestFacts,
		normalExit,
		finalFile,
		manifestFile,
		edgeArtifact,
		epochValue,
	)
	if err != nil {
		return ports.PublicationObservation{}, nil, storeEpoch, true, err
	}
	if _, err := ports.NewCommitCompositeRequest(
		run,
		snapshot.Final().Identity(),
		snapshot.Manifest(),
		snapshot.LineageEdge(),
		snapshot.Epoch(),
	); err != nil {
		return ports.PublicationObservation{}, nil, storeEpoch, true, err
	}

	if artifactwire.CompositeManifestFormat(manifestFacts.schemaVersion) {
		switch mode {
		case inspectPublicationForResume, inspectPublicationForCleanup:
			if err := confirmLiveResumeReadOnly(run, snapshot); err != nil {
				return ports.PublicationObservation{}, nil, storeEpoch, true, err
			}
		case adoptPublication, inspectPublicationForSettlement:
			if err := store.confirmLiveResumeTransaction(ctx, run, snapshot); err != nil {
				return ports.PublicationObservation{}, nil, storeEpoch, true, err
			}
		}
	}

	observation, err := ports.NewCommittedPublicationObservation(
		domain.JournalCompleted,
		normalExit,
		storeEpoch,
		snapshot,
	)
	if err != nil {
		return ports.PublicationObservation{}, nil, storeEpoch, true, err
	}
	return observation, &snapshot, storeEpoch, true, nil
}

func (store *PublicationStore) observeLocked(ctx context.Context, request ports.ObserveRunRequest) (ports.PublicationObservation, *ports.CommittedPublicationSnapshot, error) {
	return store.observePublication(ctx, request, false)
}

func (store *PublicationStore) observePublication(ctx context.Context, request ports.ObserveRunRequest, readOnly bool) (ports.PublicationObservation, *ports.CommittedPublicationSnapshot, error) {
	mode := adoptPublication
	if readOnly {
		mode = inspectPublicationForCleanup
	}
	observation, snapshot, storeEpoch, complete, immutableErr := store.discoverImmutableP2(ctx, request, mode)
	if complete {
		if immutableErr != nil {
			if publicationImmutableValidationOperational(immutableErr) {
				return ports.PublicationObservation{}, nil, immutableErr
			}
			return publicationAmbiguity(storeEpoch, []string{"composite_mismatch"})
		}
		return observation, snapshot, nil
	}
	if _, _, err := listPublicationDirectory(request.Run().Root(), publicationRunDirectory(request.Run())); err != nil {
		return publicationAmbiguity(1, []string{"artifact_namespace_unsafe"})
	}
	noneObservation, err := ports.NewPublicationObservation(domain.JournalCollecting, domain.DurableObservationP0None, nil, nil, 1)
	if err != nil {
		return ports.PublicationObservation{}, nil, fmt.Errorf("observe publication: P0 none: %w", err)
	}
	return noneObservation, nil, nil
}

func publicationAmbiguity(epoch uint64, reasons []string) (ports.PublicationObservation, *ports.CommittedPublicationSnapshot, error) {
	if epoch == 0 {
		epoch = 1
	}
	observation, err := ports.NewPublicationObservation(domain.JournalCollecting, domain.DurableObservationAmbiguousOrMismatch, nil, publicationReasonSet(reasons), epoch)
	if err != nil {
		return ports.PublicationObservation{}, nil, fmt.Errorf("observe publication: ambiguity: %w", err)
	}
	return observation, nil, nil
}

func publicationReasonSet(reasons []string) []string {
	seen := make(map[string]struct{}, len(reasons))
	result := make([]string, 0, len(reasons))
	for _, reason := range reasons {
		if _, exists := seen[reason]; !exists {
			seen[reason] = struct{}{}
			result = append(result, reason)
		}
	}
	sort.Strings(result)
	return result
}

func publicationFinalNames(run ports.PublicationRun) ([]string, error) {
	names, present, err := listPublicationDirectory(run.Root(), publicationRunDirectory(run))
	if err != nil || !present {
		return nil, err
	}
	results := make([]string, 0)
	for _, name := range names {
		if strings.HasPrefix(name, "review_") && strings.HasSuffix(name, ".json") {
			results = append(results, name)
		}
	}
	return results, nil
}

func publicationRunDirectory(run ports.PublicationRun) ports.SafeRelativePath {
	return mustPublicationSafePath(run.SessionID().String() + "/" + run.RunID().String())
}

func publicationJournalPath(run ports.PublicationRun) ports.SafeRelativePath {
	return mustPublicationSafePath(artifactwire.RunPath(run.SessionID().String(), run.RunID().String(), artifactwire.JournalPath))
}

func publicationStatusPath(run ports.PublicationRun) ports.SafeRelativePath {
	return mustPublicationSafePath(artifactwire.RunPath(run.SessionID().String(), run.RunID().String(), artifactwire.StatusPath))
}

func publicationManifestPath(run ports.PublicationRun) ports.SafeRelativePath {
	return mustPublicationSafePath(artifactwire.RunPath(run.SessionID().String(), run.RunID().String(), artifactwire.ManifestPath))
}

func mustPublicationSafePath(value string) ports.SafeRelativePath {
	path, err := ports.NewSafeRelativePath(value)
	if err != nil {
		panic(fmt.Sprintf("publication path invariant: %v", err))
	}
	return path
}

func safeBasename(path ports.SafeRelativePath) string {
	parts := strings.Split(path.String(), "/")
	return parts[len(parts)-1]
}

func (store *PublicationStore) validateCommittedSnapshot(
	ctx context.Context,
	run ports.PublicationRun,
	reviewID domain.ReviewID,
	finalPath ports.SafeRelativePath,
	manifestFacts publicationManifestFacts,
	normalExit domain.OperationalExitCode,
	finalFile publicationFile,
	manifestFile publicationFile,
	edgeArtifact ports.ImmutablePublicationArtifact,
	epochValue ports.PublicationEpoch,
) (ports.CommittedPublicationSnapshot, error) {
	if finalFile.sha256 != manifestFacts.finalSHA256 {
		return ports.CommittedPublicationSnapshot{}, errors.New("final digest does not match manifest")
	}
	if err := store.validateFinal(ctx, finalFile.bytes); err != nil {
		return ports.CommittedPublicationSnapshot{}, err
	}
	if err := store.validatePublicationSchema(ctx, store.manifestSchema, manifestFile.bytes); err != nil {
		return ports.CommittedPublicationSnapshot{}, fmt.Errorf("manifest schema: %w", err)
	}
	finalFacts, err := parsePublicationFinalFacts(finalFile.bytes)
	if err != nil {
		return ports.CommittedPublicationSnapshot{}, err
	}
	if !artifactwire.QualificationPairCompatible(finalFacts.schemaVersion, manifestFacts.schemaVersion) {
		return ports.CommittedPublicationSnapshot{}, errors.New("committed review and manifest schema versions do not match")
	}
	if err := validatePublicationQualificationBindings(finalFacts.schemaVersion, finalFile.bytes, manifestFile.bytes); err != nil {
		return ports.CommittedPublicationSnapshot{}, err
	}
	if err := store.validateLiveRecovery(ctx, run, finalFacts.schemaVersion, manifestFile.bytes, finalFile.bytes); err != nil {
		return ports.CommittedPublicationSnapshot{}, err
	}
	lineage, err := parsePublicationLineage(edgeArtifact.Bytes())
	if err != nil {
		return ports.CommittedPublicationSnapshot{}, err
	}
	if err := validateLiveCompositeLineage(finalFacts.schemaVersion, finalFile.bytes, lineage); err != nil {
		return ports.CommittedPublicationSnapshot{}, err
	}
	if finalFacts.sessionID != run.SessionID().String() ||
		finalFacts.runID != run.RunID().String() ||
		finalFacts.reviewID != reviewID.String() ||
		!manifestFacts.committed ||
		manifestFacts.exitCode != int(normalExit) {
		return ports.CommittedPublicationSnapshot{}, errors.New("committed cross-hashes or identities do not agree")
	}
	finalIdentity, err := ports.NewFinalReviewIdentity(reviewID, finalPath, finalFile.sha256)
	if err != nil {
		return ports.CommittedPublicationSnapshot{}, err
	}
	final, err := ports.NewFinalReviewArtifact(finalIdentity, finalFile.bytes)
	if err != nil {
		return ports.CommittedPublicationSnapshot{}, err
	}
	manifest, err := ports.NewImmutablePublicationArtifact(publicationManifestPath(run), manifestFile.sha256, manifestFile.bytes)
	if err != nil {
		return ports.CommittedPublicationSnapshot{}, err
	}
	return ports.NewCommittedPublicationSnapshot(final, manifest, edgeArtifact, epochValue)
}

func (store *PublicationStore) validateCompositePayload(ctx context.Context, request ports.CommitCompositeRequest, finalBytes []byte) error {
	if err := store.validatePublicationSchema(ctx, store.manifestSchema, request.Manifest().Bytes()); err != nil {
		return fmt.Errorf("commit publication: manifest schema: %w", err)
	}
	finalFacts, err := parsePublicationFinalFacts(finalBytes)
	if err != nil {
		return fmt.Errorf("commit publication: final wire: %w", err)
	}
	manifestFacts, err := parsePublicationManifestFacts(request.Manifest().Bytes())
	if err != nil {
		return fmt.Errorf("commit publication: manifest wire: %w", err)
	}
	if !artifactwire.QualificationPairCompatible(finalFacts.schemaVersion, manifestFacts.schemaVersion) {
		return errors.New("commit publication: review and manifest schema versions do not match")
	}
	if err := validatePublicationQualificationBindings(finalFacts.schemaVersion, finalBytes, request.Manifest().Bytes()); err != nil {
		return fmt.Errorf("commit publication: %w", err)
	}
	if err := store.validateLiveRecovery(ctx, request.Run(), finalFacts.schemaVersion, request.Manifest().Bytes(), finalBytes); err != nil {
		return err
	}
	lineage, err := parsePublicationLineage(request.LineageEdge().Bytes())
	if err != nil {
		return fmt.Errorf("commit publication: lineage wire: %w", err)
	}
	if err := validateLiveCompositeLineage(finalFacts.schemaVersion, finalBytes, lineage); err != nil {
		return err
	}
	epoch, err := parsePublicationEpoch(request.Epoch().Record().Bytes())
	if err != nil {
		return fmt.Errorf("commit publication: epoch wire: %w", err)
	}
	synthesizedEdge, synthesizedEpoch, _, _, _, err := synthesizeCommittedLineageAndEpoch(
		request.Run(),
		manifestFacts,
		request.Manifest().SHA256(),
	)
	if err != nil {
		return fmt.Errorf("commit publication: synthesize composite identity: %w", err)
	}
	if synthesizedEdge.Path() != request.LineageEdge().Path() ||
		synthesizedEdge.SHA256() != request.LineageEdge().SHA256() ||
		synthesizedEpoch.Value() != request.Epoch().Value() ||
		synthesizedEpoch.Record().Path() != request.Epoch().Record().Path() {
		return errors.New("commit publication: manifest lineage or epoch identity differs from composite request")
	}
	if !manifestFacts.committed ||
		finalFacts.sessionID != request.Run().SessionID().String() ||
		finalFacts.runID != request.Run().RunID().String() ||
		finalFacts.reviewID != request.Final().ReviewID().String() ||
		manifestFacts.sessionID != request.Run().SessionID().String() ||
		manifestFacts.runID != request.Run().RunID().String() ||
		manifestFacts.finalReviewID != request.Final().ReviewID().String() ||
		manifestFacts.finalPath != request.Final().Path().String() ||
		manifestFacts.finalSHA256 != request.Final().SHA256() ||
		manifestFacts.lineage.LineageEdgePath != request.LineageEdge().Path().String() ||
		manifestFacts.lineage.LineageEdgeSHA256 != request.LineageEdge().SHA256() ||
		manifestFacts.manifestPath != request.Manifest().Path().String() ||
		manifestFacts.epochPath != request.Epoch().Record().Path().String() ||
		lineage.Child.SessionID != request.Run().SessionID().String() ||
		lineage.Child.RunID != request.Run().RunID().String() ||
		lineage.Child.ReviewID != request.Final().ReviewID().String() ||
		epoch.StoreEpoch != request.Epoch().Value() ||
		epoch.Manifest.Path != request.Manifest().Path().String() ||
		epoch.Manifest.SHA256 != request.Manifest().SHA256() ||
		epoch.LineageEdge.Path != request.LineageEdge().Path().String() ||
		epoch.LineageEdge.SHA256 != request.LineageEdge().SHA256() ||
		epoch.FinalReview.Path != request.Final().Path().String() ||
		epoch.FinalReview.SHA256 != request.Final().SHA256() {
		return errors.New("commit publication: cross-hashes or IDs do not agree")
	}
	return nil
}
