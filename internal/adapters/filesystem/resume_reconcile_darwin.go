//go:build darwin && arm64

package filesystem

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

// ResumePublicationRecovery runs provider-free publication observation while
// the store transaction continues to own the guarded state.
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
	held, err := resumeOwnerHeld(run, resumePinPath(run), pin)
	if err != nil || held {
		return err
	}
	if pin.Phase == resumePinDispatched {
		proof, err := observeResumeDrain(ctx, run)
		if err != nil {
			return nil
		}
		pin.Phase, pin.DrainProof = resumePinDrained, proof
		if err := replaceResumePinRecord(run, pin); err != nil {
			return err
		}
	}
	if pin.Reservation == nil && pin.Phase == resumePinDrained {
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
	_, snapshot, _, complete, proofErr := store.discoverImmutableP2(ctx, request, inspectPublicationForSettlement)
	if complete && proofErr != nil {
		return proofErr
	}
	if snapshot == nil {
		return store.abandonResumePreparation(ctx, run, pin)
	}
	if err := recover(ctx, run); err != nil {
		return err
	}
	reloaded, err := loadResumePin(run)
	if err != nil {
		return err
	}
	return store.settleResumePin(ctx, run, reloaded)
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
	if pin.Outcome == resumePublicationCommitted {
		return errors.New("cannot abandon a committed resume pin")
	}
	if _, err := readPublicationFile(run.Root(), publicationManifestPath(run), publicationMaximumReadBytes); !errors.Is(err, errPublicationAbsent) {
		return errors.Join(errors.New("cannot abandon a visible or unsafe resume manifest"), err)
	}
	return nil
}

func (store *PublicationStore) moveAbandonedResumeRun(run ports.PublicationRun, session, target int, expected resumePinIdentity) error {
	targetIdentity, err := privateDirectoryIdentityForFD(target)
	if err != nil || expected != (resumePinIdentity{targetIdentity.device, targetIdentity.inode}) {
		return errors.Join(errors.New("abandoned preparation pin directory changed"), err)
	}
	if err := revalidatePrivateDirectoryPath(run.Root(), resumePinPath(run), targetIdentity); err != nil {
		return err
	}
	sessionIdentity, err := privateDirectoryIdentityForFD(session)
	if err != nil {
		return err
	}
	if err := revalidatePrivateDirectoryPath(run.Root(), []string{run.SessionID().String()}, sessionIdentity); err != nil {
		return err
	}
	name := run.RunID().String()
	source, err := walkPrivateDirectory(run.Root(), []string{run.SessionID().String(), name}, false)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	if err == nil {
		defer closeFD(source)
		identity, err := privateDirectoryIdentityForFD(source)
		if err != nil {
			return err
		}
		if err := revalidatePrivateDirectoryPath(run.Root(), []string{run.SessionID().String(), name}, identity); err != nil {
			return err
		}
		if err := unix.RenameatxNp(session, name, target, "abandoned-publication", unix.RENAME_EXCL); err != nil {
			return err
		}
	}
	return errors.Join(unix.Fsync(session), unix.Fsync(target))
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
	if err := errors.Join(unix.Fsync(session), unix.Fsync(parent)); err != nil {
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
	detached := fmt.Sprintf(".resume-pin-discard-%x", nonce)
	if err := unix.RenameatxNp(parent, name, storeDir, detached, unix.RENAME_EXCL); err != nil {
		return err
	}
	if err := errors.Join(unix.Fsync(parent), unix.Fsync(storeDir)); err != nil {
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
	return unix.Fsync(storeDir)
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
	trash, err := walkPrivateDirectory(run.Root(), []string{"store", "retired-resume-pins", run.SessionID().String()}, true)
	if err != nil {
		return err
	}
	defer closeFD(trash)
	id := run.RunID().String()
	if err := unix.RenameatxNp(parent, name, trash, id, unix.RENAME_EXCL); err != nil {
		return err
	}
	return errors.Join(unix.Fsync(trash), unix.Fsync(parent))
}
