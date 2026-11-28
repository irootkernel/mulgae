//go:build darwin && arm64

package filesystem

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/strictjson"
	"golang.org/x/sys/unix"
)

const (
	resumePinSchema        = "mulgae-resume-pin.v1"
	resumePinsDir          = "store/resume-pins"
	resumePinState         = "state.json"
	resumePinLock          = "owner.lock"
	resumePinAbortMark     = 'a'
	resumePinLimit         = int64(16 << 10)
	settledResumePinPrefix = ".settled-"
)

type resumePinPhase string

const (
	resumePinAdmitted   resumePinPhase = "admitted"
	resumePinDispatched resumePinPhase = "dispatched"
	resumePinDrained    resumePinPhase = "drained"
)

type resumePublicationOutcome string

const (
	resumePublicationAborted   resumePublicationOutcome = "aborted"
	resumePublicationCommitted resumePublicationOutcome = "committed"
)

type resumePinIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

type resumeReservation struct {
	Epoch             uint64 `json:"epoch"`
	CandidateSHA256   string `json:"candidate_sha256"`
	ManifestSHA256    string `json:"manifest_sha256"`
	LineageEdgeSHA256 string `json:"lineage_edge_sha256"`
	EpochSHA256       string `json:"epoch_sha256"`
}

type resumePinRecord struct {
	SchemaVersion  string                           `json:"schema_version"`
	SessionID      string                           `json:"session_id"`
	RunID          string                           `json:"run_id"`
	Parent         artifactwire.LiveCompositeParent `json:"parent"`
	ProjectBinding string                           `json:"project_binding"`
	Directory      resumePinIdentity                `json:"directory"`
	Owner          resumePinIdentity                `json:"owner"`
	Phase          resumePinPhase                   `json:"phase"`
	DrainProof     string                           `json:"drain_proof,omitempty"`
	Outcome        resumePublicationOutcome         `json:"publication_outcome,omitempty"`
	Settled        bool                             `json:"settled,omitempty"`
	Reservation    *resumeReservation               `json:"reservation,omitempty"`
	abortMarked    bool
}

func resumePinPath(run ports.PublicationRun) []string {
	return []string{"store", "resume-pins", run.SessionID().String(), run.RunID().String()}
}

func (record resumePinRecord) validFor(run ports.PublicationRun) error {
	if record.SchemaVersion != resumePinSchema || record.SessionID != run.SessionID().String() ||
		record.RunID != run.RunID().String() || record.Parent.RunID == record.RunID ||
		record.Owner.Inode == 0 || record.Directory.Inode == 0 {
		return errors.New("invalid resume pin identity or version")
	}
	if _, err := domain.ParseSessionID(record.Parent.SessionID); err != nil {
		return err
	}
	if _, err := domain.ParseRunID(record.Parent.RunID); err != nil {
		return err
	}
	if _, err := domain.ParseReviewID(record.Parent.ReviewID); err != nil {
		return err
	}
	if _, err := domain.ParsePublicationReceipt(record.Parent.Receipt); err != nil {
		return err
	}
	if _, err := domain.ParseProjectBinding(record.ProjectBinding); err != nil {
		return err
	}
	switch record.Phase {
	case resumePinAdmitted, resumePinDispatched, resumePinDrained:
	default:
		return errors.New("invalid resume pin phase")
	}
	if record.Phase == resumePinDrained && !validPublicationSHA256(record.DrainProof) ||
		record.Phase != resumePinDrained && record.DrainProof != "" {
		return errors.New("invalid resume pin local drain proof")
	}
	if reservation := record.Reservation; reservation != nil {
		if record.Phase != resumePinDrained || reservation.Epoch == 0 {
			return errors.New("invalid resume epoch reservation")
		}
		for _, digest := range []string{reservation.CandidateSHA256, reservation.ManifestSHA256, reservation.LineageEdgeSHA256, reservation.EpochSHA256} {
			if !validPublicationSHA256(digest) {
				return errors.New("invalid resume reservation digest")
			}
		}
	}
	switch record.Outcome {
	case "", resumePublicationAborted:
	case resumePublicationCommitted:
		if record.Reservation == nil {
			return errors.New("committed resume pin has no epoch reservation")
		}
	default:
		return errors.New("invalid resume publication outcome")
	}
	if record.Settled && (record.Outcome == "" || record.Phase == resumePinDispatched) {
		return errors.New("resume pin settlement lacks a terminal disposition")
	}
	return nil
}

func loadResumePin(run ports.PublicationRun) (resumePinRecord, error) {
	return loadResumePinAt(run, resumePinPath(run))
}

func loadResumePinAt(run ports.PublicationRun, parts []string) (resumePinRecord, error) {
	directory, err := walkPrivateDirectory(run.Root(), parts, false)
	if err != nil {
		return resumePinRecord{}, err
	}
	defer closeFD(directory)
	data, err := readPrivateCoordinationIntentFile(directory, resumePinState, resumePinLimit)
	if err != nil {
		return resumePinRecord{}, fmt.Errorf("resume pin state: %w", err)
	}
	var record resumePinRecord
	if err := strictjson.DecodeObject(data, &record); err != nil {
		return resumePinRecord{}, err
	}
	if err := record.validFor(run); err != nil {
		return resumePinRecord{}, err
	}
	identity, err := privateDirectoryIdentityForFD(directory)
	if err != nil {
		return resumePinRecord{}, err
	}
	if record.Directory != (resumePinIdentity{identity.device, identity.inode}) {
		return resumePinRecord{}, errors.New("resume pin directory replaced")
	}
	owner, err := openResumeOwner(directory, record, unix.O_RDONLY)
	if err != nil {
		return resumePinRecord{}, err
	}
	defer closeFD(owner)
	var mark [2]byte
	n, err := unix.Pread(owner, mark[:], 0)
	if err != nil || n != 0 && (n != 1 || mark[0] != resumePinAbortMark) {
		return resumePinRecord{}, errors.Join(errors.New("invalid resume pin abort mark"), err)
	}
	if n == 1 {
		if record.Outcome == resumePublicationCommitted {
			return resumePinRecord{}, errors.New("resume pin has conflicting publication outcomes")
		}
		record.Outcome, record.abortMarked = resumePublicationAborted, true
	}
	if err := revalidatePrivateDirectory(run.Root(), parts, identity, defaultSecureWriterOperations()); err != nil {
		return resumePinRecord{}, err
	}
	return record, nil
}

func openResumeOwner(directory int, record resumePinRecord, mode int) (int, error) {
	fd, err := unix.Openat(directory, resumePinLock, mode|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, err
	}
	identity, err := publicationFileIdentityForFD(fd)
	if err != nil || record.Owner != (resumePinIdentity{identity.device, identity.inode}) {
		closeFD(fd)
		return -1, errors.Join(errors.New("resume pin owner inode changed"), err)
	}
	return fd, nil
}

func observeResumePins(root ports.AnchoredRoot) ([]resumePinRecord, error) {
	if err := verifyRetiredResumePins(root); err != nil {
		return nil, err
	}
	sessions, _, err := listPublicationDirectory(root, mustPublicationSafePath(resumePinsDir))
	if err != nil {
		return nil, err
	}
	sort.Strings(sessions)
	var pins []resumePinRecord
	for _, name := range sessions {
		session, err := domain.ParseSessionID(name)
		if err != nil {
			return nil, fmt.Errorf("resume pin session: %w", err)
		}
		runs, present, err := listPublicationDirectory(root, mustPublicationSafePath(resumePinsDir+"/"+name))
		if err != nil || !present {
			return nil, errors.Join(errors.New("resume pin session namespace changed"), err)
		}
		sort.Strings(runs)
		for _, name := range runs {
			id, err := domain.ParseRunID(strings.TrimPrefix(name, settledResumePinPrefix))
			if err != nil {
				return nil, fmt.Errorf("resume pin run: %w", err)
			}
			run, err := ports.NewPublicationRun(root, session, id)
			if err != nil {
				return nil, err
			}
			if isSettledResumePinName(name) {
				if err := verifySettledResumePin(run, name); err != nil {
					return nil, err
				}
				continue
			}
			pin, err := loadResumePin(run)
			if err != nil {
				return nil, fmt.Errorf("resume pin unreadable: %w", err)
			}
			pins = append(pins, pin)
		}
	}
	return pins, nil
}

// ResumePin owns the stable lock descriptor for one allocated child.
// Releasing the descriptor does not retire the durable protection.
type ResumePin struct {
	store       *PublicationStore
	run         ports.PublicationRun
	owner       int
	abortFailed bool
}

func (store *PublicationStore) SetResumeParentVerifier(verify ResumeParentVerifier) {
	store.resumeParentVerifier = verify
}

func (store *PublicationStore) PinResume(
	ctx context.Context,
	child ports.PublicationRun,
	parent artifactwire.LiveCompositeParent,
	binding domain.ProjectBinding,
	verify func(context.Context, ResumePreflightStore) error,
) (*ResumePin, error) {
	if !child.Valid() || verify == nil || !binding.Valid() {
		return nil, errors.New("invalid resume pin request")
	}
	var pin *ResumePin
	err := store.withLockContext(ctx, child.Root(), func(tx context.Context) error {
		if _, err := observeResumePins(child.Root()); err != nil {
			return err
		}
		cleanup := CleanupStore{root: child.Root()}
		tombstones, err := cleanup.Tombstones(tx)
		if err != nil {
			return err
		}
		for _, tombstone := range tombstones {
			if tombstone.RunID == parent.RunID || tombstone.RunID == child.RunID().String() {
				return errors.New("resume pin run is tombstoned")
			}
		}
		if err := verify(tx, ResumePreflightStore{store, child.Root()}); err != nil {
			return err
		}
		parts := resumePinPath(child)
		directory, err := walkPrivateDirectory(child.Root(), parts, true)
		if err != nil {
			return err
		}
		defer closeFD(directory)
		directoryIdentity, err := privateDirectoryIdentityForFD(directory)
		if err != nil {
			return err
		}
		owner, err := unix.Openat(directory, resumePinLock, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err != nil {
			return err
		}
		pin = &ResumePin{store: store, run: child, owner: owner}
		if err := unix.Flock(owner, unix.LOCK_EX|unix.LOCK_NB); err != nil {
			return err
		}
		identity, err := publicationFileIdentityForFD(owner)
		if err != nil {
			return err
		}
		if err := unix.Fsync(owner); err != nil {
			return err
		}
		record := resumePinRecord{
			SchemaVersion: resumePinSchema, SessionID: child.SessionID().String(), RunID: child.RunID().String(),
			Parent: parent, ProjectBinding: binding.String(),
			Directory: resumePinIdentity{directoryIdentity.device, directoryIdentity.inode},
			Owner:     resumePinIdentity{identity.device, identity.inode}, Phase: resumePinAdmitted,
		}
		return writeResumePinState(child, directory, record, false)
	})
	if err != nil {
		if pin != nil {
			err = errors.Join(err, pin.Close())
		}
		return nil, err
	}
	return pin, nil
}

func (pin *ResumePin) Close() error {
	if pin.abortFailed {
		return errors.Join(ports.ErrResumePinIntegrity, errors.New("resume pin owner retained after abort persistence failure"))
	}
	if pin.owner < 0 {
		return nil
	}
	fd := pin.owner
	pin.owner = -1
	return unix.Close(fd)
}

func (pin *ResumePin) MarkDispatched(ctx context.Context) error {
	return pin.changePhase(ctx, resumePinAdmitted, resumePinDispatched)
}

func (pin *ResumePin) MarkDrained(ctx context.Context) error {
	return pin.changePhase(ctx, resumePinDispatched, resumePinDrained)
}

func (pin *ResumePin) changePhase(ctx context.Context, before, after resumePinPhase) error {
	return pin.store.withLockContext(ctx, pin.run.Root(), func(tx context.Context) error {
		if after == resumePinDispatched {
			if _, err := observeResumePins(pin.run.Root()); err != nil {
				return err
			}
		}
		record, err := loadResumePin(pin.run)
		if err != nil {
			return err
		}
		identity, err := publicationFileIdentityForFD(pin.owner)
		if err != nil || record.Owner != (resumePinIdentity{identity.device, identity.inode}) || record.Phase != before {
			return errors.Join(errors.New("resume pin ownership or phase changed"), err)
		}
		if after == resumePinDispatched {
			if _, err := pin.store.checkLiveResumeParent(tx, pin.run, record); err != nil {
				return err
			}
		}
		if after == resumePinDrained {
			record.DrainProof, err = observeResumeDrain(tx, pin.run)
			if err != nil {
				return err
			}
		}
		directory, err := walkPrivateDirectory(pin.run.Root(), resumePinPath(pin.run), false)
		if err != nil {
			return err
		}
		defer closeFD(directory)
		record.Phase = after
		return writeResumePinState(pin.run, directory, record, true)
	})
}

func (pin *ResumePin) Abort(ctx context.Context) error {
	err := pin.store.withLockContext(ctx, pin.run.Root(), func(context.Context) error {
		record, err := pin.ownedRecord()
		if err != nil {
			return err
		}
		return recordResumeAbort(pin.run, record)
	})
	pin.abortFailed = err != nil
	return err
}

func (pin *ResumePin) ownedRecord() (resumePinRecord, error) {
	record, err := loadResumePin(pin.run)
	if err != nil {
		return record, errors.Join(ports.ErrResumePinIntegrity, err)
	}
	owner, err := publicationFileIdentityForFD(pin.owner)
	if err != nil || record.Owner != (resumePinIdentity{owner.device, owner.inode}) {
		return record, errors.Join(ports.ErrResumePinIntegrity, errors.New("resume pin owner changed"), err)
	}
	return record, nil
}

func (pin *ResumePin) Settle(ctx context.Context) error {
	return pin.store.withLockContext(ctx, pin.run.Root(), func(tx context.Context) error {
		record, err := pin.ownedRecord()
		if err != nil {
			return err
		}
		if err := pin.store.settleResumePin(tx, pin.run, record); err != nil {
			return err
		}
		if err := pin.Close(); err != nil {
			return err
		}
		return pin.store.reapSettledResumePins(pin.run.Root())
	})
}

func readActiveResumePin(run ports.PublicationRun) (resumePinRecord, bool, error) {
	active, err := activeResumePinNamespace(run)
	if err != nil {
		return resumePinRecord{}, false, err
	}
	if !active {
		parts := resumePinPath(run)
		parts[len(parts)-1] = settledResumePinPrefix + run.RunID().String()
		if err := verifySettledResumePinIfPresent(run, parts); err != nil {
			return resumePinRecord{}, false, err
		}
		return resumePinRecord{}, false, verifySettledResumePinIfPresent(run, retiredResumePinPath(run))
	}
	record, err := loadResumePin(run)
	return record, true, err
}

// AbortResumePublication records a returned publication failure before the
// epoch transaction releases its lock and before terminal diagnostics run.
func (store *PublicationStore) AbortResumePublication(ctx context.Context, run ports.PublicationRun) error {
	return store.withLockContext(ctx, run.Root(), func(context.Context) error {
		return abortActiveResumePublication(run)
	})
}

func abortActiveResumePublication(run ports.PublicationRun) error {
	pin, active, err := readActiveResumePin(run)
	if err != nil || !active {
		return err
	}
	return recordResumeAbort(run, pin)
}

// The owner inode is already durable. Its abort byte is independent of the
// mutable state rename and still denies adoption if that rename fails.
func recordResumeAbort(run ports.PublicationRun, record resumePinRecord) error {
	if record.Outcome == resumePublicationCommitted {
		return nil
	}
	var stateErr error
	if !record.abortMarked {
		// A prior attempt may have renamed this state and then failed
		// its directory sync. Establish durability on every retry.
		record.Outcome = resumePublicationAborted
		stateErr = replaceResumePinRecord(run, record)
		if stateErr == nil {
			return nil
		}
	}
	if err := syncResumeAbortMark(run, record); err != nil {
		return errors.Join(ports.ErrResumePinIntegrity, stateErr, err)
	}
	return nil
}

func syncResumeAbortMark(run ports.PublicationRun, record resumePinRecord) error {
	parts := resumePinPath(run)
	dir, err := walkPrivateDirectory(run.Root(), parts, false)
	if err != nil {
		return err
	}
	defer closeFD(dir)
	identity, err := privateDirectoryIdentityForFD(dir)
	if err != nil || record.Directory != (resumePinIdentity{identity.device, identity.inode}) {
		return errors.Join(errors.New("resume pin directory changed during abort"), err)
	}
	fd, err := openResumeOwner(dir, record, unix.O_RDWR)
	if err != nil {
		return err
	}
	defer closeFD(fd)
	if !record.abortMarked {
		if n, err := unix.Pwrite(fd, []byte{resumePinAbortMark}, 0); err != nil || n != 1 {
			return errors.Join(errors.New("could not mark the resume owner aborted"), err)
		}
	}
	return errors.Join(
		unix.Fsync(fd),
		validatePublicationFileAt(dir, resumePinLock, publicationFileIdentity{record.Owner.Device, record.Owner.Inode}),
		revalidatePrivateDirectory(run.Root(), parts, identity, defaultSecureWriterOperations()),
	)
}

func recordCommittedResumeJournal(request ports.MutableReplaceRequest) error {
	run := request.Run()
	pin, active, err := readActiveResumePin(run)
	if err != nil || !active {
		return err
	}
	_, facts, err := parsePublicationJournal(run, request.Path(), request.Replacement())
	if err != nil {
		return err
	}
	if facts.state != domain.JournalManifestCommitted && facts.state != domain.JournalCompleted {
		return nil
	}
	if pin.Reservation == nil || pin.Reservation.Epoch != facts.storeEpoch || pin.Reservation.CandidateSHA256 != facts.finalSHA256 {
		return errors.New("resume committed journal differs from the reserved publication")
	}
	return updateResumePublication(run, pin, resumePublicationCommitted)
}

func updateResumePublication(run ports.PublicationRun, record resumePinRecord, outcome resumePublicationOutcome) error {
	if record.Outcome == outcome || record.Outcome == resumePublicationCommitted && outcome == resumePublicationAborted {
		return nil
	}
	if record.Outcome != "" || record.Settled {
		return errors.New("aborted resume cannot acquire P2 authority")
	}
	record.Outcome = outcome
	return replaceResumePinRecord(run, record)
}

func replaceResumePinRecord(run ports.PublicationRun, record resumePinRecord) error {
	directory, err := walkPrivateDirectory(run.Root(), resumePinPath(run), false)
	if err != nil {
		return err
	}
	defer closeFD(directory)
	return writeResumePinState(run, directory, record, true)
}

func (store *PublicationStore) settleResumePin(ctx context.Context, run ports.PublicationRun, record resumePinRecord) error {
	if record.Phase == resumePinDispatched {
		return errors.New("resume pin retains protection pending native drain")
	}
	if record.Outcome == resumePublicationAborted || record.Reservation == nil {
		return store.settleAbortedResume(ctx, run, record)
	}
	observe, err := ports.NewObserveRunRequest(run, publicationMaximumReadBytes)
	if err != nil {
		return err
	}
	_, snapshot, _, _, err := store.discoverImmutableP2(ctx, observe, inspectPublicationForSettlement)
	if err != nil {
		return err
	}
	if snapshot == nil {
		return errors.New("resume pin retains unresolved publication reservation")
	}
	record, err = loadResumePin(run)
	if err != nil || record.Outcome != resumePublicationCommitted {
		return errors.Join(errors.New("resume pin lacks a durable P2 outcome"), err)
	}
	return store.retireResumePin(run, record)
}

func (store *PublicationStore) settleAbortedResume(ctx context.Context, run ports.PublicationRun, record resumePinRecord) error {
	terminal, err := nonPublishableResumeTerminal(run, record)
	if err != nil || !terminal {
		return errors.Join(errors.New("resume terminal outcome is unverified"), err)
	}
	if record.Phase == resumePinAdmitted {
		cleanup := CleanupStore{root: run.Root()}
		proof, _, err := cleanup.readCoordinationProof(run.SessionID(), run.RunID())
		if err != nil || proof.protected {
			return errors.Join(errors.New("resume pre-dispatch coordination is unsettled"), err)
		}
		if _, present, err := listPublicationDirectory(run.Root(), publicationRunDirectory(run)); err != nil || present {
			return errors.Join(errors.New("undispatched resume has publication files"), err)
		}
		record.Outcome = resumePublicationAborted
		return store.retireResumePin(run, record)
	}
	return store.abandonResumePreparation(ctx, run, record)
}

func isSettledResumePinName(name string) bool {
	id, marked := strings.CutPrefix(name, settledResumePinPrefix)
	if !marked {
		return false
	}
	_, err := domain.ParseRunID(id)
	return err == nil
}

func (store *PublicationStore) retireResumePin(run ports.PublicationRun, record resumePinRecord) error {
	current, err := loadResumePin(run)
	if err != nil || current.Directory != record.Directory || current.Owner != record.Owner {
		return errors.Join(ports.ErrResumePinIntegrity, err)
	}
	record.Settled = true
	if err := replaceResumePinRecord(run, record); err != nil {
		return err
	}
	parts := resumePinPath(run)
	parent, err := walkPrivateDirectory(run.Root(), parts[:len(parts)-1], false)
	if err != nil {
		return err
	}
	defer closeFD(parent)
	operations := store.publicationOperations()
	name := run.RunID().String()
	settled := settledResumePinPrefix + name
	var st unix.Stat_t
	if err := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
		st.Mode&unix.S_IFMT != unix.S_IFDIR || record.Directory != (resumePinIdentity{uint64(st.Dev), uint64(st.Ino)}) {
		return errors.Join(ports.ErrResumePinIntegrity, err)
	}
	if err := operations.renameatxNp(parent, name, parent, settled, unix.RENAME_EXCL); err != nil {
		return err
	}
	// The reaper can remove this directory only after the owner unlocks.
	return operations.fsync(parent)
}

func resumeOwnerHeld(run ports.PublicationRun, parts []string, record resumePinRecord) (bool, error) {
	directory, err := walkPrivateDirectory(run.Root(), parts, false)
	if err != nil {
		return false, err
	}
	defer closeFD(directory)
	fd, err := openResumeOwner(directory, record, unix.O_RDONLY)
	if err != nil {
		return false, err
	}
	defer closeFD(fd)
	dirIdentity, err := privateDirectoryIdentityForFD(directory)
	if err != nil || record.Directory != (resumePinIdentity{dirIdentity.device, dirIdentity.inode}) {
		return false, errors.Join(errors.New("resume pin directory changed"), err)
	}
	if err := revalidatePrivateDirectory(run.Root(), parts, dirIdentity, defaultSecureWriterOperations()); err != nil {
		return false, err
	}
	err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return true, nil
	}
	return false, err
}

func verifySettledResumePin(run ports.PublicationRun, name string) error {
	parts := resumePinPath(run)
	parts[len(parts)-1] = name
	_, err := verifySettledResumePinAt(run, parts)
	return err
}

func verifySettledResumePinIfPresent(run ports.PublicationRun, parts []string) error {
	fd, err := walkPrivateDirectory(run.Root(), parts, false)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	closeFD(fd)
	_, err = verifySettledResumePinAt(run, parts)
	return err
}

func verifySettledResumePinAt(run ports.PublicationRun, parts []string) (resumePinRecord, error) {
	record, err := loadResumePinAt(run, parts)
	if err != nil || !record.Settled {
		return record, errors.Join(errors.New("retired resume pin lacks verified settlement"), err)
	}
	held, err := resumeOwnerHeld(run, parts, record)
	if err != nil || held {
		return record, errors.Join(errors.New("retired resume pin has an unsettled owner"), err)
	}
	if active, err := activeResumePinNamespace(run); err != nil || active {
		return record, errors.Join(errors.New("retired resume pin conflicts with the active namespace"), err)
	}
	if record.Outcome == resumePublicationAborted {
		_, present, err := listPublicationDirectory(run.Root(), publicationRunDirectory(run))
		if err != nil || present {
			return record, errors.Join(errors.New("retired aborted resume still has a publication namespace"), err)
		}
		return record, nil
	}
	// The pin was marked settled only after verifying this exact committed
	// publication. Confirm the durable witness still binds its reservation.
	request, err := ports.NewObserveRunRequest(run, publicationMaximumReadBytes)
	if err != nil {
		return record, err
	}
	journal, err := readPublicationFile(run.Root(), publicationJournalPath(run), request.MaxReadBytes())
	if err != nil {
		return record, err
	}
	_, facts, err := parsePublicationJournal(run, publicationJournalPath(run), journal.bytes)
	if err != nil {
		return record, err
	}
	reserved := record.Reservation
	if facts.storeEpoch != reserved.Epoch || facts.finalSHA256 != reserved.CandidateSHA256 {
		return record, errors.New("retired resume journal differs from its reservation")
	}
	manifest, err := readPublicationFile(run.Root(), facts.manifest, request.MaxReadBytes())
	if err != nil || manifest.sha256 != reserved.ManifestSHA256 {
		return record, errors.Join(errors.New("retired resume manifest differs from its reservation"), err)
	}
	epoch, err := readPublicationFile(run.Root(), facts.epoch, request.MaxReadBytes())
	if err != nil || epoch.sha256 != reserved.EpochSHA256 {
		return record, errors.Join(errors.New("retired resume epoch differs from its reservation"), err)
	}
	_, err = readPublicationDurabilityWitness(request, facts, manifest.bytes)
	return record, err
}

func (store *PublicationStore) checkLiveResumeParent(ctx context.Context, child ports.PublicationRun, pin resumePinRecord) (*coreapp.LiveCompositeParentMaterial, error) {
	if store.resumeParentVerifier == nil {
		return nil, errors.New("protected resume parent verification is unavailable")
	}
	id, err := domain.ParseRunID(pin.Parent.RunID)
	if err != nil {
		return nil, err
	}
	parent, err := store.resumeParentVerifier(ctx, child.Root(), id)
	if err != nil {
		return nil, err
	}
	if parent == nil || parent.Parent != pin.Parent || parent.Recovery.ProjectBinding == nil || *parent.Recovery.ProjectBinding != pin.ProjectBinding {
		return nil, errors.New("protected resume parent changed")
	}
	return parent, nil
}

func (store *PublicationStore) checkLiveResumeCommit(
	ctx context.Context, child ports.PublicationRun, manifest, edge, epoch ports.ImmutablePublicationArtifact, final []byte,
	epochNumber uint64, reserve bool,
) error {
	var envelope struct {
		SchemaVersion string                       `json:"schema_version"`
		Composition   artifactwire.LiveComposition `json:"live_composition"`
	}
	if err := json.Unmarshal(manifest.Bytes(), &envelope); err != nil {
		return err
	}
	if envelope.SchemaVersion != artifactwire.CompositeRunManifestV3 {
		return nil
	}
	tx, ok := ctx.Value(publicationTransactionContextKey{}).(*publicationTransaction)
	if !ok || tx == nil || tx.store != store || tx.root != child.Root() {
		return errors.New("live composite publication requires the store transaction")
	}
	if err := tx.lock.validate(); err != nil {
		return err
	}
	pins, err := observeResumePins(child.Root())
	if err != nil {
		return err
	}
	pin, err := loadResumePin(child)
	if err != nil {
		return fmt.Errorf("live composite lacks a valid resume pin: %w", err)
	}
	if pin.Phase != resumePinDrained || pin.Parent != envelope.Composition.Parent {
		return errors.New("live composite pin lacks verified drain or names a different parent")
	}
	if err := verifyResumeDrain(ctx, child, pin); err != nil {
		return err
	}
	if terminal, err := nonPublishableResumeTerminal(child, pin); err != nil || terminal {
		return errors.Join(errors.New("resume cannot publish after a non-publishable terminal outcome"), err)
	}
	parent, err := store.checkLiveResumeParent(ctx, child, pin)
	if err != nil {
		return err
	}
	if err := coreapp.CompareLiveCompositeCopies(parent, final, manifest.Bytes(), func(relative string) ([]byte, error) {
		path, err := ports.NewSafeRelativePath(artifactwire.RunPath(child.SessionID().String(), child.RunID().String(), relative))
		if err != nil {
			return nil, err
		}
		kind, err := ports.ClassifyRunSupportArtifactPath(child.SessionID(), child.RunID(), path)
		if err != nil {
			return nil, err
		}
		limit := ordinarySupportReadLimit(kind)
		if kind == ports.RunSupportArtifactRoleReport {
			limit = math.MaxInt64 - 1
		}
		file, err := readPublicationFile(child.Root(), path, limit)
		return file.bytes, err
	}); err != nil {
		return err
	}
	finalSHA256 := publicationSHA256(final)
	reservation := resumeReservation{Epoch: epochNumber, CandidateSHA256: finalSHA256, ManifestSHA256: manifest.SHA256(), LineageEdgeSHA256: edge.SHA256(), EpochSHA256: epoch.SHA256()}
	if pin.Reservation != nil {
		if *pin.Reservation != reservation {
			return errors.New("live composite differs from reserved publication")
		}
		return nil
	}
	if !reserve {
		return errors.New("live composite publication reservation is absent")
	}
	for _, other := range pins {
		if other.Reservation != nil && other.Reservation.Epoch == epochNumber {
			return errors.New("live composite publication epoch already reserved")
		}
	}
	directory, err := walkPrivateDirectory(child.Root(), resumePinPath(child), false)
	if err != nil {
		return err
	}
	defer closeFD(directory)
	pin.Reservation = &reservation
	return writeResumePinState(child, directory, pin, true)
}

func observeResumeDrain(ctx context.Context, run ports.PublicationRun) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	cleanup := CleanupStore{root: run.Root()}
	proof, found, err := cleanup.readCoordinationProof(run.SessionID(), run.RunID())
	if err != nil || !found || !proof.ownedDrainVerified {
		return "", errors.Join(errors.New("verified native local drain changed"), err)
	}
	return publicationSHA256([]byte(proof.material)), nil
}

func verifyResumeDrain(ctx context.Context, run ports.PublicationRun, pin resumePinRecord) error {
	digest, err := observeResumeDrain(ctx, run)
	if err != nil || digest != pin.DrainProof {
		return errors.Join(errors.New("resume pin local drain proof differs from native record"), err)
	}
	return nil
}

func (store *PublicationStore) checkLiveResumeSnapshot(ctx context.Context, run ports.PublicationRun, snapshot ports.CommittedPublicationSnapshot) error {
	return store.checkLiveResumeCommit(ctx, run, snapshot.Manifest(), snapshot.LineageEdge(), snapshot.Epoch().Record(),
		snapshot.Final().Bytes(), snapshot.Epoch().Value(), false)
}

func (store *PublicationStore) checkLiveResumeAdoption(ctx context.Context, request ports.ObserveRunRequest, facts publicationJournalFacts, snapshot ports.CommittedPublicationSnapshot) error {
	run := request.Run()
	witness, proofErr := readPublicationDurabilityWitness(request, facts, snapshot.Manifest().Bytes())
	if proofErr == nil {
		return store.confirmResumePublicationDurability(ctx, run, snapshot, witness)
	}
	pin, active, err := readActiveResumePin(run)
	if err != nil {
		return err
	}
	if !active || pin.Outcome == resumePublicationCommitted {
		return proofErr
	}
	held, err := resumeOwnerHeld(run, resumePinPath(run), pin)
	if err != nil || held {
		return errors.Join(errors.New("unproven live publication is still owned"), err)
	}
	return store.checkLiveResumeSnapshot(ctx, run, snapshot)
}

var errResumeJournalNotDurable = errors.New("resume journal durability could not be established")

func (store *PublicationStore) confirmResumePublicationDurability(ctx context.Context, run ports.PublicationRun, snapshot ports.CommittedPublicationSnapshot, witness publicationFile) error {
	tx, ok := ctx.Value(publicationTransactionContextKey{}).(*publicationTransaction)
	if !ok || tx == nil || tx.store != store || tx.root != run.Root() {
		return errors.New("resume journal durability requires the store transaction")
	}
	if err := tx.lock.validate(); err != nil {
		return err
	}
	if _, err := observeResumePins(run.Root()); err != nil {
		return err
	}
	pin, active, err := readActiveResumePin(run)
	if err != nil {
		return err
	}
	if !active {
		return store.syncResumeJournal(run, witness)
	}
	if pin.Outcome == resumePublicationCommitted {
		if !resumeReservationMatchesSnapshot(pin.Reservation, snapshot) {
			return errors.New("durable resume journal differs from its reservation")
		}
		return store.syncResumeJournal(run, witness)
	}
	held, err := resumeOwnerHeld(run, resumePinPath(run), pin)
	if err != nil || held {
		return errors.Join(errors.New("unproven live publication is still owned"), err)
	}
	if err := store.checkLiveResumeSnapshot(ctx, run, snapshot); err != nil {
		return err
	}
	if err := store.adoptCommittedSnapshot(run, snapshot); err != nil {
		return err
	}
	if err := store.syncResumeJournal(run, witness); err != nil {
		return err
	}
	return updateResumePublication(run, pin, resumePublicationCommitted)
}

func resumeReservationMatchesSnapshot(reservation *resumeReservation, snapshot ports.CommittedPublicationSnapshot) bool {
	return reservation != nil && reservation.Epoch == snapshot.Epoch().Value() &&
		reservation.CandidateSHA256 == snapshot.Final().Identity().SHA256() &&
		reservation.ManifestSHA256 == snapshot.Manifest().SHA256() &&
		reservation.LineageEdgeSHA256 == snapshot.LineageEdge().SHA256() &&
		reservation.EpochSHA256 == snapshot.Epoch().Record().SHA256()
}

func activeResumePinNamespace(run ports.PublicationRun) (bool, error) {
	fd, err := walkPrivateDirectory(run.Root(), resumePinPath(run), false)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	closeFD(fd)
	return true, nil
}

func (store *PublicationStore) syncResumeJournal(run ports.PublicationRun, witness publicationFile) error {
	artifact, err := ports.NewImmutablePublicationArtifact(publicationJournalPath(run), witness.sha256, witness.bytes)
	if err != nil {
		return err
	}
	if _, exists, err := store.durableExistingImmutable(run, artifact, "publication_journal"); err != nil || !exists {
		return errors.Join(errResumeJournalNotDurable, err)
	}
	current, err := readPublicationFile(run.Root(), artifact.Path(), publicationMaximumReadBytes)
	if err != nil || current.identity != witness.identity || current.sha256 != witness.sha256 {
		return errors.Join(errResumeJournalNotDurable, errors.New("resume journal changed during durability confirmation"), err)
	}
	return nil
}

func writeResumePinState(run ports.PublicationRun, directory int, record resumePinRecord, replace bool) (err error) {
	if err := record.validFor(run); err != nil {
		return err
	}
	dirIdentity, err := privateDirectoryIdentityForFD(directory)
	if err != nil || record.Directory != (resumePinIdentity{dirIdentity.device, dirIdentity.inode}) {
		return errors.Join(errors.New("resume pin directory changed"), err)
	}
	if err := validatePublicationFileAt(directory, resumePinLock, publicationFileIdentity{record.Owner.Device, record.Owner.Inode}); err != nil {
		return err
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	ops := defaultSecureWriterOperations()
	fd, name, err := createPrivateTempFile(ops, directory)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, purgeTemporaryFile(ops, directory, &fd, &name))
	}()
	if err := writeAllWith(fd, data, ops.write); err != nil {
		return err
	}
	if err := ops.fsync(fd); err != nil {
		return err
	}
	identity, err := secureFileIdentityForFD(fd)
	if err != nil {
		return err
	}
	if err := revalidatePrivateDirectory(run.Root(), resumePinPath(run), dirIdentity, ops); err != nil {
		return err
	}
	if err := validateSecureFileAt(directory, name, identity); err != nil {
		return err
	}
	flags := uint32(unix.RENAME_EXCL)
	var displaced secureFileIdentity
	if replace {
		oldFD, err := unix.Openat(directory, resumePinState, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer closeFD(oldFD)
		displaced, err = secureFileIdentityForFD(oldFD)
		if err != nil {
			return err
		}
		if err := validateSecureFileAt(directory, resumePinState, displaced); err != nil {
			return err
		}
		flags = unix.RENAME_SWAP
	}
	if err := ops.renameatxNp(directory, name, directory, resumePinState, flags); err != nil {
		return err
	}
	if !replace {
		name = ""
	}
	digest := sha256.Sum256(data)
	if err := verifyInstalledFileAt(directory, resumePinState, identity, digest[:], int64(len(data))); err != nil {
		return err
	}
	if replace {
		if err := validateSecureFileAt(directory, name, displaced); err != nil {
			return err
		}
		if err := ops.unlinkat(directory, name, 0); err != nil {
			return err
		}
		name = ""
	}
	if err := revalidatePrivateDirectory(run.Root(), resumePinPath(run), dirIdentity, ops); err != nil {
		return err
	}
	return ops.fsync(directory)
}
