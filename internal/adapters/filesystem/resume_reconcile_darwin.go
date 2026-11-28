//go:build darwin && arm64

package filesystem

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

// ResumePublicationRecovery runs the existing provider-free publication
// recovery while the store transaction continues to own the guarded state.
type ResumePublicationRecovery func(context.Context, ports.PublicationRun) error

const retiredResumePinsDir = "store/retired-resume-pins"

func (store *PublicationStore) reconcileResumePins(ctx context.Context, root ports.AnchoredRoot, recover ResumePublicationRecovery) error {
	if err := store.reapSettledResumePins(root); err != nil {
		return err
	}
	pins, err := observeResumePins(root)
	if err != nil {
		return err
	}
	for _, pin := range pins {
		session, err := domain.ParseSessionID(pin.SessionID)
		if err != nil {
			return err
		}
		id, err := domain.ParseRunID(pin.RunID)
		if err != nil {
			return err
		}
		run, err := ports.NewPublicationRun(root, session, id)
		if err != nil {
			return err
		}
		if err := store.reconcileResumePin(ctx, run, pin, recover); err != nil {
			return fmt.Errorf("resume reconciliation for %s: %w", id.String(), err)
		}
	}
	return store.reapSettledResumePins(root)
}

func (store *PublicationStore) reconcileResumePin(ctx context.Context, run ports.PublicationRun, pin resumePinRecord, recover ResumePublicationRecovery) error {
	// Only the store transaction can acquire an existing child's lock.
	// Probe without keeping it held so the same transaction can adopt P2.
	held, err := resumeOwnerHeld(run, resumePinPath(run), pin)
	if err != nil || held {
		return err
	}
	if pin.Phase == resumePinDispatched {
		proof, err := observeResumeDrain(ctx, run)
		if err != nil {
			return nil // No verified native termination, so the protection remains.
		}
		pin.Phase, pin.DrainProof = resumePinDrained, proof
		if err := replaceResumePinRecord(run, pin); err != nil {
			return err
		}
	}
	if pin.Reservation == nil && pin.Phase == resumePinDrained {
		// With the owner gone, verified drain and the absent publication
		// boundary are sufficient to discard unreserved candidate writes.
		return store.abandonResumePreparation(ctx, run, pin)
	}
	terminal, err := nonPublishableResumeTerminal(run, pin)
	if err != nil {
		return err
	}
	if pin.Reservation == nil || terminal && pin.Outcome == resumePublicationAborted {
		if !terminal {
			return nil
		}
		return store.settleAbortedResume(ctx, run, pin)
	}
	if recover == nil {
		return nil
	}
	if err := verifyResumeDrain(ctx, run, pin); err != nil {
		return err
	}
	request, err := ports.NewObserveRunRequest(run, publicationMaximumReadBytes)
	if err != nil {
		return err
	}
	// Inspect first. A terminal child can settle an already committed P2, but
	// cannot recreate a journal or acquire P2 from merely installed bytes.
	_, snapshot, _, _, proofErr := store.discoverImmutableP2(ctx, request, inspectPublicationForSettlement)
	if errors.Is(proofErr, errResumeJournalNotDurable) {
		return proofErr
	}
	if terminal && snapshot == nil {
		if proofErr != nil {
			return proofErr
		}
		return store.abandonResumePreparation(ctx, run, pin)
	}
	if snapshot == nil {
		if _, err := store.checkLiveResumeParent(ctx, run, pin); err != nil {
			return err
		}
		files, reasons := store.readPublicationJournal(request)
		if len(reasons) != 0 {
			return fmt.Errorf("resume publication journal is ambiguous: %v", reasons)
		}
		if files.facts == nil && proofErr == nil {
			count, err := publicationPreparedMemberCount(run, request.MaxReadBytes())
			if err != nil {
				return err
			}
			if count < len(publicationPreparedPaths(run)) {
				return store.abandonResumePreparation(ctx, run, pin)
			}
		}
		ready, err := store.restoreResumePreparationJournal(ctx, request, pin)
		if err != nil || !ready {
			return err
		}
	}
	if err := recover(ctx, run); err != nil {
		return err
	}
	return store.settleResumePin(ctx, run, pin)
}

func nonPublishableResumeTerminal(run ports.PublicationRun, pin resumePinRecord) (bool, error) {
	switch pin.Outcome {
	case resumePublicationAborted:
		return true, nil
	case resumePublicationCommitted:
		return false, nil
	}
	status, err := readSessionDiagnosticRunStatus(run.Root(), run.SessionID(), run.RunID())
	if errors.Is(err, ports.ErrRuntimeDiagnosticRunNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, committed := status.P2URI()
	return !committed && (status.State() == domain.RunCancelled || status.State() == domain.RunFailed), nil
}

// Once the owner is drained, an unpublishable preparation can leave the active
// namespace. Move it as one unit so a failed cleanup cannot restore its journal.
func (store *PublicationStore) abandonResumePreparation(ctx context.Context, run ports.PublicationRun, pin resumePinRecord) error {
	if err := verifyResumeDrain(ctx, run, pin); err != nil {
		return err
	}
	if err := store.verifyAbandonedResumePreparation(run, pin); err != nil {
		return err
	}
	if err := updateResumePublication(run, pin, resumePublicationAborted); err != nil {
		return err
	}
	pin.Outcome = resumePublicationAborted
	session, err := walkPrivateDirectory(run.Root(), []string{run.SessionID().String()}, false)
	if errors.Is(err, unix.ENOENT) {
		return store.retireResumePin(run, pin)
	}
	if err != nil {
		return err
	}
	defer closeFD(session)
	target, err := walkPrivateDirectory(run.Root(), resumePinPath(run), false)
	if err != nil {
		return err
	}
	defer closeFD(target)
	if err := store.moveAbandonedResumeRun(run, session, target, pin.Directory); err != nil {
		return err
	}
	return store.retireResumePin(run, pin)
}

func (store *PublicationStore) verifyAbandonedResumePreparation(run ports.PublicationRun, pin resumePinRecord) error {
	request, err := ports.NewObserveRunRequest(run, publicationMaximumReadBytes)
	if err != nil {
		return err
	}
	files, reasons := store.readPublicationJournal(request)
	if len(reasons) != 0 {
		return fmt.Errorf("cannot abandon ambiguous resume journal: %v", reasons)
	}
	count, err := publicationPreparedMemberCount(run, request.MaxReadBytes())
	if err != nil {
		return err
	}
	reservation := pin.Reservation
	if reservation == nil {
		if files.facts != nil || count != 0 {
			return errors.New("unreserved resume has a journal or prepared members")
		}
		if _, err := readPublicationFile(run.Root(), publicationManifestPath(run), request.MaxReadBytes()); !errors.Is(err, errPublicationAbsent) {
			return errors.Join(errors.New("unreserved resume has a visible or unsafe manifest"), err)
		}
		return nil
	}
	epoch := mustPublicationSafePath(artifactwire.EpochPath(reservation.Epoch))
	if _, err := readPublicationFile(run.Root(), epoch, request.MaxReadBytes()); !errors.Is(err, errPublicationAbsent) {
		return errors.Join(errors.New("cannot abandon a visible or unsafe resume epoch"), err)
	}
	if files.facts != nil {
		facts := files.facts
		if facts.storeEpoch != reservation.Epoch || facts.finalSHA256 != reservation.CandidateSHA256 ||
			facts.state == domain.JournalManifestCommitted || facts.state == domain.JournalCompleted {
			return errors.New("cannot abandon a mismatched or committed resume journal")
		}
		if _, err := readPublicationFile(run.Root(), facts.lineageEdge, request.MaxReadBytes()); !errors.Is(err, errPublicationAbsent) {
			return errors.Join(errors.New("cannot abandon a visible or unsafe resume lineage edge"), err)
		}
	}
	digests := []string{reservation.ManifestSHA256, reservation.LineageEdgeSHA256, reservation.EpochSHA256}
	for i, path := range publicationPreparedPaths(run) {
		file, err := readPublicationFile(run.Root(), path, request.MaxReadBytes())
		if errors.Is(err, errPublicationAbsent) {
			continue
		}
		if err != nil || file.sha256 != digests[i] {
			return errors.Join(errors.New("cannot abandon a mismatched resume preparation"), err)
		}
	}
	return nil
}

func (store *PublicationStore) moveAbandonedResumeRun(run ports.PublicationRun, session, target int, expected resumePinIdentity) error {
	targetIdentity, err := privateDirectoryIdentityForFD(target)
	if err != nil || expected != (resumePinIdentity{targetIdentity.device, targetIdentity.inode}) {
		return errors.Join(errors.New("abandoned preparation pin directory changed"), err)
	}
	operations := defaultSecureWriterOperations()
	if err := revalidatePrivateDirectory(run.Root(), resumePinPath(run), targetIdentity, operations); err != nil {
		return err
	}
	sessionIdentity, err := privateDirectoryIdentityForFD(session)
	if err != nil {
		return err
	}
	if err := revalidatePrivateDirectory(run.Root(), []string{run.SessionID().String()}, sessionIdentity, operations); err != nil {
		return err
	}
	name := run.RunID().String()
	source, err := walkPrivateDirectory(run.Root(), []string{run.SessionID().String(), name}, false)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	publicationOps := store.publicationOperations()
	if err == nil {
		defer closeFD(source)
		identity, err := privateDirectoryIdentityForFD(source)
		if err != nil {
			return err
		}
		if err := revalidatePrivateDirectory(run.Root(), []string{run.SessionID().String(), name}, identity, defaultSecureWriterOperations()); err != nil {
			return err
		}
		if err := publicationOps.renameatxNp(session, name, target, "abandoned-publication", unix.RENAME_EXCL); err != nil {
			return err
		}
	}
	// Repeat both synchronizations if a prior process moved the directory
	// but did not reach durable pin retirement.
	return errors.Join(publicationOps.fsync(session), publicationOps.fsync(target))
}

func (store *PublicationStore) reapSettledResumePins(root ports.AnchoredRoot) error {
	if err := verifyRetiredResumePins(root); err != nil {
		return err
	}
	sessions, _, err := listPublicationDirectory(root, mustPublicationSafePath(resumePinsDir))
	if err != nil {
		return err
	}
	for _, session := range sessions {
		if _, err := domain.ParseSessionID(session); err != nil {
			return err
		}
		if err := store.reapSettledResumeSession(root, session); err != nil {
			return err
		}
	}
	return visitRetiredResumePins(root, store.discardRetiredResumePin)
}

func retiredResumePinPath(run ports.PublicationRun) []string {
	return []string{"store", "retired-resume-pins", run.SessionID().String(), run.RunID().String()}
}

func verifyRetiredResumePins(root ports.AnchoredRoot) error {
	return visitRetiredResumePins(root, nil)
}

func visitRetiredResumePins(root ports.AnchoredRoot, visit func(ports.PublicationRun, resumePinRecord) error) error {
	sessions, _, err := listPublicationDirectory(root, mustPublicationSafePath(retiredResumePinsDir))
	if err != nil {
		return err
	}
	for _, session := range sessions {
		sessionID, err := domain.ParseSessionID(session)
		if err != nil {
			return err
		}
		runs, present, err := listPublicationDirectory(root, mustPublicationSafePath(retiredResumePinsDir+"/"+session))
		if err != nil || !present {
			return errors.Join(errors.New("retired resume pin session changed"), err)
		}
		for _, name := range runs {
			id, err := domain.ParseRunID(name)
			if err != nil {
				return err
			}
			run, err := ports.NewPublicationRun(root, sessionID, id)
			if err != nil {
				return err
			}
			record, err := verifySettledResumePinAt(run, retiredResumePinPath(run))
			if err != nil {
				return err
			}
			if visit != nil {
				if err := visit(run, record); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (store *PublicationStore) discardRetiredResumePin(run ports.PublicationRun, record resumePinRecord) error {
	root := run.Root()
	parts := retiredResumePinPath(run)
	pinDir, err := walkPrivateDirectory(root, parts, false)
	if err != nil {
		return err
	}
	defer closeFD(pinDir)
	owner, err := openResumeOwner(pinDir, record, unix.O_RDONLY)
	if err != nil {
		return err
	}
	defer closeFD(owner)
	if err := unix.Flock(owner, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("retired resume pin acquired an owner before removal: %w", err)
	}
	parent, err := walkPrivateDirectory(root, parts[:len(parts)-1], false)
	if err != nil {
		return err
	}
	defer closeFD(parent)
	session, err := walkPrivateDirectory(root, []string{"store", "resume-pins", run.SessionID().String()}, false)
	if err != nil {
		return err
	}
	defer closeFD(session)
	storeDir, err := walkPrivateDirectory(root, []string{"store"}, false)
	if err != nil {
		return err
	}
	defer closeFD(storeDir)
	ops := store.publicationOperations()
	// The previous retirement rename may have been interrupted. Establish
	// both sides before detaching the verified directory for deletion.
	if err := errors.Join(ops.fsync(session), ops.fsync(parent)); err != nil {
		return err
	}
	name := run.RunID().String()
	var stat unix.Stat_t
	if err := unix.Fstatat(parent, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
		stat.Mode&unix.S_IFMT != unix.S_IFDIR || record.Directory != (resumePinIdentity{uint64(stat.Dev), stat.Ino}) {
		return errors.Join(errors.New("retired resume pin changed before removal"), err)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	// After detachment, recursive unlink can never leave a pin with a
	// missing proof in a scanned namespace.
	detached := fmt.Sprintf(".resume-pin-discard-%x", nonce)
	if err := ops.renameatxNp(parent, name, storeDir, detached, unix.RENAME_EXCL); err != nil {
		return err
	}
	if err := errors.Join(ops.fsync(parent), ops.fsync(storeDir)); err != nil {
		return err
	}
	if err := cleanupRemoveTreeAtGuarded(storeDir, detached, func(fd int) error {
		identity, err := privateDirectoryIdentityForFD(fd)
		if err != nil || record.Directory != (resumePinIdentity{identity.device, identity.inode}) {
			return errors.Join(errors.New("detached resume pin changed before removal"), err)
		}
		return nil
	}); err != nil {
		return err
	}
	return ops.fsync(storeDir)
}

func (store *PublicationStore) reapSettledResumeSession(root ports.AnchoredRoot, session string) error {
	parts := []string{"store", "resume-pins", session}
	parent, err := walkPrivateDirectory(root, parts, false)
	if err != nil {
		return err
	}
	defer closeFD(parent)
	names, err := cleanupDirNames(parent)
	if err != nil {
		return err
	}
	for _, name := range names {
		if !isSettledResumePinName(name) {
			continue
		}
		sessionID, _ := domain.ParseSessionID(session)
		id, _ := domain.ParseRunID(strings.TrimPrefix(name, settledResumePinPrefix))
		run, err := ports.NewPublicationRun(root, sessionID, id)
		if err != nil {
			return err
		}
		if err := verifySettledResumePin(run, name); err != nil {
			return err
		}
		if err := store.removeSettledResumePin(run, parent, name); err != nil {
			return err
		}
	}
	return nil
}

func (store *PublicationStore) removeSettledResumePin(run ports.PublicationRun, parent int, name string) error {
	// Keep the complete proof together until the retired entry is reaped.
	trash, err := walkPrivateDirectory(run.Root(), []string{"store", "retired-resume-pins", run.SessionID().String()}, true)
	if err != nil {
		return err
	}
	defer closeFD(trash)
	operations := store.publicationOperations()
	id := run.RunID().String()
	if err := operations.renameatxNp(parent, name, trash, id, unix.RENAME_EXCL); err != nil {
		return err
	}
	return errors.Join(operations.fsync(trash), operations.fsync(parent))
}

func (store *PublicationStore) restoreResumePreparationJournal(ctx context.Context, request ports.ObserveRunRequest, pin resumePinRecord) (bool, error) {
	run := request.Run()
	files, reasons := store.readPublicationJournal(request)
	if len(reasons) != 0 {
		return false, fmt.Errorf("resume publication journal is ambiguous: %v", reasons)
	}
	if files.facts != nil {
		return true, nil
	}
	count, err := publicationPreparedMemberCount(run, request.MaxReadBytes())
	if err != nil || count != len(publicationPreparedPaths(run)) {
		return false, err
	}
	file, err := readPublicationFile(run.Root(), publicationPreparedPaths(run)[0], request.MaxReadBytes())
	if err != nil {
		return false, err
	}
	facts, err := parsePublicationManifestFacts(file.bytes)
	if err != nil || facts.schemaVersion != artifactwire.CompositeRunManifestV3 || facts.finalSHA256 != pin.Reservation.CandidateSHA256 ||
		file.sha256 != pin.Reservation.ManifestSHA256 {
		return false, errors.Join(errors.New("resume prepared manifest differs from reservation"), err)
	}
	var manifest struct {
		Recovery struct {
			Staged    artifactwire.ArtifactIdentity `json:"expected_staged"`
			Candidate string                        `json:"validated_candidate_sha256"`
		} `json:"recovery_journal"`
	}
	if err := json.Unmarshal(file.bytes, &manifest); err != nil {
		return false, err
	}
	journal := artifactwire.PublicationJournal{SchemaVersion: artifactwire.PublicationJournalV1, RestartState: artifactwire.RestartState{
		SessionID: run.SessionID().String(), RunID: run.RunID().String(), PersistedJournalState: string(domain.JournalContentValidated),
		ExpectedStaged: manifest.Recovery.Staged, ExpectedFinal: artifactwire.ArtifactIdentity{Path: facts.finalPath, SHA256: facts.finalSHA256},
		ValidatedCandidateSHA256: manifest.Recovery.Candidate, StoreEpoch: pin.Reservation.Epoch, NormalExit: facts.exitCode,
		ManifestPath: facts.manifestPath, LineageEdgePath: facts.lineagePath, EpochPath: facts.epochPath,
	}}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(journal); err != nil {
		return false, err
	}
	data := buffer.Bytes()
	journalPath := publicationJournalPath(run)
	_, recoveryFacts, err := parsePublicationJournal(run, journalPath, data)
	if err != nil {
		return false, err
	}
	candidatePath, err := ports.ValidatedCandidatePath(run)
	if err != nil {
		return false, err
	}
	candidate, err := readPublicationFile(run.Root(), candidatePath, request.MaxReadBytes())
	if err != nil {
		return false, err
	}
	identity, err := ports.NewFinalReviewIdentity(recoveryFacts.reviewID, recoveryFacts.finalPath, candidate.sha256)
	if err != nil {
		return false, err
	}
	final, err := ports.NewFinalReviewArtifact(identity, candidate.bytes)
	if err != nil {
		return false, err
	}
	prepared, err := store.readPreparedComposite(ctx, run, recoveryFacts, final, request.MaxReadBytes())
	if err != nil {
		return false, err
	}
	composite := prepared.Composite()
	if err := store.checkLiveResumeCommit(ctx, run, composite.Manifest(), composite.LineageEdge(), composite.Epoch().Record(), candidate.bytes, pin.Reservation.Epoch, false); err != nil {
		return false, err
	}
	replace, err := ports.NewMutableReplaceRequest(run, ports.MutablePublicationJournal, journalPath, ports.ExpectMutableAbsent(), data, publicationSHA256(data))
	if err != nil {
		return false, err
	}
	_, err = store.ReplaceMutable(ctx, replace)
	return err == nil, err
}
