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
	"sync"
	"time"

	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/strictjson"
	"golang.org/x/sys/unix"
)

type CoordinationIntentStore struct {
	mu         sync.Mutex
	operations secureWriterOperations
}

var _ ports.ReviewCoordinationIntentStore = (*CoordinationIntentStore)(nil)

func NewCoordinationIntentStore() *CoordinationIntentStore {
	return &CoordinationIntentStore{
		operations: defaultSecureWriterOperations(),
	}
}

func (store *CoordinationIntentStore) operationSet() secureWriterOperations {
	if store == nil {
		return defaultSecureWriterOperations()
	}
	return store.operations.withDefaults()
}

func (store *CoordinationIntentStore) LoadIntent(
	ctx context.Context,
	root ports.AnchoredRoot,
	sessionID domain.SessionID,
	runID domain.RunID,
) (ports.ReviewLockRecord, bool, error) {
	if ctx == nil {
		return ports.ReviewLockRecord{}, false, fmt.Errorf("coordination intent load: nil context")
	}
	if err := ctx.Err(); err != nil {
		return ports.ReviewLockRecord{}, false, err
	}
	if !root.Valid() {
		return ports.ReviewLockRecord{}, false, fmt.Errorf("coordination intent load: invalid root")
	}
	if _, err := domain.ParseSessionID(sessionID.String()); err != nil {
		return ports.ReviewLockRecord{}, false, fmt.Errorf("coordination intent load: %w", err)
	}
	if _, err := domain.ParseRunID(runID.String()); err != nil {
		return ports.ReviewLockRecord{}, false, fmt.Errorf("coordination intent load: %w", err)
	}
	if _, err := readSessionDiagnosticRunStatus(root, sessionID, runID); err != nil {
		return ports.ReviewLockRecord{}, false, fmt.Errorf("coordination intent load: require valid diagnostic run status: %w", err)
	}

	components := []string{"diagnostics", sessionID.String(), runID.String()}
	dirFD, err := walkPrivateDirectoryWithOperations(root, components, false, store.operationSet())
	if err != nil {
		return ports.ReviewLockRecord{}, false, fmt.Errorf("coordination intent load: open diagnostic directory: %w", err)
	}
	defer closeFD(dirFD)

	var stat unix.Stat_t
	if err := unix.Fstatat(dirFD, artifactwire.HaepariLockIntentFilename, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return ports.ReviewLockRecord{}, false, nil
		}
		return ports.ReviewLockRecord{}, false, fmt.Errorf("coordination intent load: stat intent file: %w", err)
	}

	data, err := readPrivateCoordinationIntentFile(dirFD, artifactwire.HaepariLockIntentFilename, ports.RuntimeDiagnosticStatusMaxBytes)
	if err != nil {
		return ports.ReviewLockRecord{}, false, fmt.Errorf("coordination intent load: read intent file: %w", err)
	}
	record, err := decodeCoordinationIntentWire(data, sessionID, runID)
	if err != nil {
		return ports.ReviewLockRecord{}, false, fmt.Errorf("coordination intent load: %w", err)
	}
	return record, true, nil
}

func (store *CoordinationIntentStore) PersistIntent(
	ctx context.Context,
	root ports.AnchoredRoot,
	record ports.ReviewLockRecord,
) (ports.ReviewLockRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if ctx == nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent persist: nil context")
	}
	if err := ctx.Err(); err != nil {
		return ports.ReviewLockRecord{}, err
	}
	if !root.Valid() {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent persist: invalid root")
	}
	if record.SchemaVersion == artifactwire.HaepariLockIntentSchemaV3 {
		if record.ObservedReceipt != nil || record.ObservedRequest == nil || record.BorrowedGrant == nil {
			return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent persist: initial borrowed intent requires borrowed_grant and observed_request without receipt")
		}
		if record.LocalDrainState != ports.ReviewLocalDrainNotStarted {
			return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent persist: initial local drain state must be not_started")
		}
	} else {
		if record.ObservedReceipt != nil || record.ObservedRequest != nil {
			return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent persist: initial intent must not carry post-acquire observation")
		}
		if (record.SchemaVersion == artifactwire.HaepariLockIntentSchemaV2 || record.SchemaVersion == artifactwire.HaepariLockIntentSchemaV4) && record.LocalDrainState != ports.ReviewLocalDrainNotStarted {
			return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent persist: initial local drain state must be not_started")
		}
	}
	if err := record.Validate(); err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent persist: %w", err)
	}
	if _, err := readSessionDiagnosticRunStatus(root, record.SessionID, record.RunID); err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent persist: require valid diagnostic run status: %w", err)
	}

	data, err := encodeCoordinationIntentWire(record)
	if err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent persist: %w", err)
	}
	if err := store.installExclusiveIntentFile(root, record.SessionID, record.RunID, data); err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent persist: %w", err)
	}
	loaded, found, err := store.LoadIntent(ctx, root, record.SessionID, record.RunID)
	if err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent persist verify: %w", err)
	}
	if !found {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent persist verify: installed intent not found")
	}
	return loaded, nil
}

func (store *CoordinationIntentStore) UpdateObservation(
	ctx context.Context,
	root ports.AnchoredRoot,
	sessionID domain.SessionID,
	runID domain.RunID,
	reply ports.ReviewLockReply,
	updatedAt time.Time,
) (ports.ReviewLockRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if ctx == nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent update: nil context")
	}
	if err := ctx.Err(); err != nil {
		return ports.ReviewLockRecord{}, err
	}
	if !root.Valid() {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent update: invalid root")
	}
	if err := reply.Validate(""); err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent update: invalid reply: %w", err)
	}
	if updatedAt.IsZero() {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent update: missing updated_at")
	}

	existing, found, err := store.LoadIntent(ctx, root, sessionID, runID)
	if err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent update: %w", err)
	}
	if !found {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent update: existing intent absent")
	}
	if existing.SchemaVersion == artifactwire.HaepariLockIntentSchemaV3 || existing.BorrowedGrant != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent update: borrowed intent does not accept mutation observations")
	}
	if existing.ObservedRequest != nil && existing.ObservedRequest.RequestID != reply.Current.RequestID {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent update: observed request_id %q does not match existing %q", reply.Current.RequestID, existing.ObservedRequest.RequestID)
	}
	updatedUTC := updatedAt.UTC()
	if updatedUTC.Before(existing.UpdatedAt) {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent update: updated_at moved backwards")
	}

	receiptCopy := reply.Receipt
	currentCopy := cloneReviewLockRequest(reply.Current)
	updated := existing
	updated.UpdatedAt = updatedUTC
	updated.ObservedReceipt = &receiptCopy
	updated.ObservedRequest = &currentCopy
	if err := updated.Validate(); err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent update: %w", err)
	}

	data, err := encodeCoordinationIntentWire(updated)
	if err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent update: %w", err)
	}
	if err := store.replaceExistingIntentFile(root, sessionID, runID, data); err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent update: %w", err)
	}
	loaded, found, err := store.LoadIntent(ctx, root, sessionID, runID)
	if err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent update verify: %w", err)
	}
	if !found {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination intent update verify: updated intent absent")
	}
	return loaded, nil
}

func (store *CoordinationIntentStore) UpdateLocalDrain(ctx context.Context, root ports.AnchoredRoot, sessionID domain.SessionID, runID domain.RunID, state ports.ReviewLocalDrainState, updatedAt time.Time) (ports.ReviewLockRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if ctx == nil || !state.Valid() || updatedAt.IsZero() {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination local drain: invalid input")
	}
	existing, found, err := store.LoadIntent(ctx, root, sessionID, runID)
	if err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination local drain: intent unavailable: %w", err)
	}
	if !found {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination local drain: intent absent")
	}
	if (existing.SchemaVersion != artifactwire.HaepariLockIntentSchemaV2 && existing.SchemaVersion != artifactwire.HaepariLockIntentSchemaV3 && existing.SchemaVersion != artifactwire.HaepariLockIntentSchemaV4) || updatedAt.Before(existing.UpdatedAt) {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination local drain: unsupported proof or stale update")
	}
	if existing.LocalDrainState == ports.ReviewLocalDrainNotStarted && state == ports.ReviewLocalDrainUnverified && (existing.ObservedRequest == nil || existing.ObservedRequest.State != ports.ReviewLockStateGranted) {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination local drain: local effects require an observed grant")
	}
	if state != existing.LocalDrainState && !(existing.LocalDrainState == ports.ReviewLocalDrainNotStarted && state == ports.ReviewLocalDrainUnverified) && !(existing.LocalDrainState == ports.ReviewLocalDrainUnverified && state == ports.ReviewLocalDrainVerified) {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination local drain: invalid transition")
	}
	updated := existing
	updated.LocalDrainState, updated.UpdatedAt = state, updatedAt.UTC()
	data, err := encodeCoordinationIntentWire(updated)
	if err != nil {
		return ports.ReviewLockRecord{}, err
	}
	if err := store.replaceExistingIntentFile(root, sessionID, runID, data); err != nil {
		return ports.ReviewLockRecord{}, err
	}
	loaded, found, err := store.LoadIntent(ctx, root, sessionID, runID)
	if err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination local drain: installed intent unavailable: %w", err)
	}
	if !found {
		return ports.ReviewLockRecord{}, fmt.Errorf("coordination local drain: installed intent absent")
	}
	return loaded, nil
}

func (store *CoordinationIntentStore) installExclusiveIntentFile(
	root ports.AnchoredRoot,
	sessionID domain.SessionID,
	runID domain.RunID,
	data []byte,
) error {
	operations := store.operationSet()
	components := []string{"diagnostics", sessionID.String(), runID.String()}
	dirFD, err := walkPrivateDirectoryWithOperations(root, components, false, operations)
	if err != nil {
		return err
	}
	defer closeFD(dirFD)

	dirIdentity, err := privateDirectoryIdentityForFD(dirFD)
	if err != nil {
		return err
	}
	tempFD, tempName, err := createPrivateTempFile(operations, dirFD)
	if err != nil {
		return err
	}
	cleanup := func(cause error) error {
		return errors.Join(cause, purgeTemporaryFile(operations, dirFD, &tempFD, &tempName))
	}
	if err := writeAllWith(tempFD, data, operations.write); err != nil {
		return cleanup(fmt.Errorf("write temporary intent file: %w", err))
	}
	if err := operations.fsync(tempFD); err != nil {
		return cleanup(fmt.Errorf("sync temporary intent file: %w", err))
	}
	tempIdentity, err := secureFileIdentityForFD(tempFD)
	if err != nil {
		return cleanup(fmt.Errorf("identify temporary intent file: %w", err))
	}
	if err := revalidatePrivateDirectory(root, components, dirIdentity, operations); err != nil {
		return cleanup(fmt.Errorf("diagnostic directory changed before intent install: %w", err))
	}
	if err := validateSecureFileAt(dirFD, tempName, tempIdentity); err != nil {
		return cleanup(fmt.Errorf("temporary intent file changed before install: %w", err))
	}
	if err := operations.renameatxNp(dirFD, tempName, dirFD, artifactwire.HaepariLockIntentFilename, unix.RENAME_EXCL); err != nil {
		return cleanup(fmt.Errorf("exclusive install intent file: %w", err))
	}
	tempName = ""
	sum := sha256.Sum256(data)
	if err := verifyInstalledFileAt(dirFD, artifactwire.HaepariLockIntentFilename, tempIdentity, sum[:], int64(len(data))); err != nil {
		_ = removeInstalledFile(operations, dirFD, artifactwire.HaepariLockIntentFilename, tempIdentity)
		_ = purgeTemporaryFile(operations, dirFD, &tempFD, &tempName)
		return fmt.Errorf("verify installed intent file: %w", err)
	}
	if err := operations.close(tempFD); err != nil {
		return fmt.Errorf("close temporary intent file: %w", err)
	}
	tempFD = -1
	if err := revalidatePrivateDirectory(root, components, dirIdentity, operations); err != nil {
		return fmt.Errorf("diagnostic directory changed after intent install: %w", err)
	}
	if err := operations.fsync(dirFD); err != nil {
		return fmt.Errorf("sync diagnostic directory after intent install: %w", err)
	}
	return nil
}

func (store *CoordinationIntentStore) replaceExistingIntentFile(
	root ports.AnchoredRoot,
	sessionID domain.SessionID,
	runID domain.RunID,
	data []byte,
) error {
	operations := store.operationSet()
	components := []string{"diagnostics", sessionID.String(), runID.String()}
	dirFD, err := walkPrivateDirectoryWithOperations(root, components, false, operations)
	if err != nil {
		return err
	}
	defer closeFD(dirFD)

	dirIdentity, err := privateDirectoryIdentityForFD(dirFD)
	if err != nil {
		return err
	}
	var existingStat unix.Stat_t
	if err := unix.Fstatat(dirFD, artifactwire.HaepariLockIntentFilename, &existingStat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("stat existing intent file: %w", err)
	}
	existingIdentity := secureFileIdentity{device: uint64(existingStat.Dev), inode: uint64(existingStat.Ino)}
	if err := validateSecureFileAt(dirFD, artifactwire.HaepariLockIntentFilename, existingIdentity); err != nil {
		return fmt.Errorf("validate existing intent file: %w", err)
	}

	tempFD, tempName, err := createPrivateTempFile(operations, dirFD)
	if err != nil {
		return err
	}
	cleanup := func(cause error) error {
		return errors.Join(cause, purgeTemporaryFile(operations, dirFD, &tempFD, &tempName))
	}
	if err := writeAllWith(tempFD, data, operations.write); err != nil {
		return cleanup(fmt.Errorf("write replacement intent file: %w", err))
	}
	if err := operations.fsync(tempFD); err != nil {
		return cleanup(fmt.Errorf("sync replacement intent file: %w", err))
	}
	tempIdentity, err := secureFileIdentityForFD(tempFD)
	if err != nil {
		return cleanup(fmt.Errorf("identify replacement intent file: %w", err))
	}
	if err := revalidatePrivateDirectory(root, components, dirIdentity, operations); err != nil {
		return cleanup(fmt.Errorf("diagnostic directory changed before intent swap: %w", err))
	}
	if err := validateSecureFileAt(dirFD, tempName, tempIdentity); err != nil {
		return cleanup(fmt.Errorf("replacement intent file changed before swap: %w", err))
	}
	if err := validateSecureFileAt(dirFD, artifactwire.HaepariLockIntentFilename, existingIdentity); err != nil {
		return cleanup(fmt.Errorf("existing intent file changed before swap: %w", err))
	}
	if err := operations.renameatxNp(dirFD, tempName, dirFD, artifactwire.HaepariLockIntentFilename, unix.RENAME_SWAP); err != nil {
		return cleanup(fmt.Errorf("swap intent file: %w", err))
	}
	sum := sha256.Sum256(data)
	if err := verifyInstalledFileAt(dirFD, artifactwire.HaepariLockIntentFilename, tempIdentity, sum[:], int64(len(data))); err != nil {
		return cleanup(fmt.Errorf("verify swapped intent file: %w", err))
	}
	if err := validateSecureFileAt(dirFD, tempName, existingIdentity); err != nil {
		return cleanup(fmt.Errorf("verify displaced intent file before unlink: %w", err))
	}
	if err := operations.unlinkat(dirFD, tempName, 0); err != nil {
		return cleanup(fmt.Errorf("unlink displaced intent file: %w", err))
	}
	tempName = ""
	if err := operations.close(tempFD); err != nil {
		return fmt.Errorf("close replacement intent file: %w", err)
	}
	tempFD = -1
	if err := revalidatePrivateDirectory(root, components, dirIdentity, operations); err != nil {
		return fmt.Errorf("diagnostic directory changed after intent swap: %w", err)
	}
	if err := operations.fsync(dirFD); err != nil {
		return fmt.Errorf("sync diagnostic directory after intent swap: %w", err)
	}
	return nil
}

func encodeCoordinationIntentWire(record ports.ReviewLockRecord) ([]byte, error) {
	if err := record.Validate(); err != nil {
		return nil, err
	}
	if record.SchemaVersion == artifactwire.HaepariLockIntentSchemaV3 {
		req := record.ObservedRequest
		return marshalDiagnosticStatus(artifactwire.HaepariLockIntentWireV3{
			SchemaVersion:   record.SchemaVersion,
			LocalDrainState: string(record.LocalDrainState),
			SessionID:       record.SessionID.String(),
			RunID:           record.RunID.String(),
			InstallationID:  record.InstallationID,
			ResourceID:      record.ResourceID,
			BorrowedGrant: artifactwire.HaepariBorrowedGrantWire{
				InstallationID: record.BorrowedGrant.InstallationID,
				LockID:         record.BorrowedGrant.LockID,
				GrantID:        record.BorrowedGrant.GrantID,
				Generation:     record.BorrowedGrant.Generation,
			},
			ObservedRequest: toLockRequestWire(*req),
			PersistedAt:     record.PersistedAt.UTC().Format(time.RFC3339Nano),
			UpdatedAt:       record.UpdatedAt.UTC().Format(time.RFC3339Nano),
		})
	}
	var queueCopy *int64
	if record.Payload.QueueSeconds != nil {
		v := *record.Payload.QueueSeconds
		queueCopy = &v
	}
	wire := artifactwire.HaepariLockIntentWire{
		SchemaVersion:  record.SchemaVersion,
		SessionID:      record.SessionID.String(),
		RunID:          record.RunID.String(),
		InstallationID: record.InstallationID,
		ResourceID:     record.ResourceID,
		Payload: artifactwire.HaepariLockPayloadWire{
			LockID:       record.Payload.LockID,
			RequestKey:   record.Payload.RequestKey,
			Holder:       record.Payload.Holder,
			QueueSeconds: queueCopy,
		},
		PayloadJSON:   string(record.Payload.CanonicalJSON),
		PayloadSHA256: record.Payload.PayloadSHA256,
		PersistedAt:   record.PersistedAt.UTC().Format(time.RFC3339Nano),
		UpdatedAt:     record.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}
	if record.ObservedReceipt != nil && record.ObservedRequest != nil {
		wire.ObservedReceipt = &artifactwire.HaepariLockReceiptWire{
			Operation:  string(record.ObservedReceipt.Operation),
			RequestID:  record.ObservedReceipt.RequestID,
			GrantID:    record.ObservedReceipt.GrantID,
			State:      string(record.ObservedReceipt.State),
			RecordedAt: record.ObservedReceipt.RecordedAt.UTC().Format(time.RFC3339Nano),
			Force:      record.ObservedReceipt.Force,
			Reason:     record.ObservedReceipt.Reason,
		}
		reqWire := toLockRequestWire(*record.ObservedRequest)
		wire.ObservedRequest = &reqWire
	}
	if record.SchemaVersion == artifactwire.HaepariLockIntentSchemaV2 {
		return marshalDiagnosticStatus(artifactwire.HaepariLockIntentWireV2{HaepariLockIntentWire: wire, LocalDrainState: string(record.LocalDrainState)})
	}
	if record.SchemaVersion == artifactwire.HaepariLockIntentSchemaV4 {
		v4 := artifactwire.HaepariLockIntentWireV4{
			HaepariLockIntentWireV2: artifactwire.HaepariLockIntentWireV2{
				HaepariLockIntentWire: wire,
				LocalDrainState:       string(record.LocalDrainState),
			},
			SendAttribution: record.SendAttribution,
		}
		if record.ContextRefs.Len() > 0 {
			v4.ContextRefs = record.ContextRefs.RawValues()
		}
		return marshalDiagnosticStatus(v4)
	}
	return marshalDiagnosticStatus(wire)
}

func toLockRequestWire(req ports.ReviewLockRequest) artifactwire.HaepariLockRequestWire {
	return artifactwire.HaepariLockRequestWire{
		InstallationID:   req.InstallationID,
		LockID:           req.LockID,
		RequestID:        req.RequestID,
		RequestKey:       req.RequestKey,
		Holder:           req.Holder,
		State:            string(req.State),
		Sequence:         req.Sequence,
		GrantID:          req.GrantID,
		Generation:       req.Generation,
		Slot:             req.Slot,
		QueuedAt:         req.QueuedAt.UTC().Format(time.RFC3339Nano),
		QueueDeadline:    formatOptionalTimePtr(req.QueueDeadline),
		GrantedAt:        formatOptionalTimePtr(req.GrantedAt),
		LivenessDeadline: formatOptionalTimePtr(req.LivenessDeadline),
		MaxHoldDeadline:  formatOptionalTimePtr(req.MaxHoldDeadline),
		LivenessSeconds:  req.LivenessSeconds,
		MaxHoldSeconds:   req.MaxHoldSeconds,
		EndedAt:          formatOptionalTimePtr(req.EndedAt),
		Reason:           req.Reason,
		Forced:           req.Forced,
	}
}

func fromLockRequestWire(reqWire artifactwire.HaepariLockRequestWire) (ports.ReviewLockRequest, error) {
	queuedAt, err := parseCleanupDiagnosticTime(reqWire.QueuedAt)
	if err != nil {
		return ports.ReviewLockRequest{}, fmt.Errorf("invalid observed_request.queued_at: %w", err)
	}
	queueDeadline, err := parseOptionalTimePtr(reqWire.QueueDeadline)
	if err != nil {
		return ports.ReviewLockRequest{}, fmt.Errorf("invalid observed_request.queue_deadline: %w", err)
	}
	grantedAt, err := parseOptionalTimePtr(reqWire.GrantedAt)
	if err != nil {
		return ports.ReviewLockRequest{}, fmt.Errorf("invalid observed_request.granted_at: %w", err)
	}
	livenessDeadline, err := parseOptionalTimePtr(reqWire.LivenessDeadline)
	if err != nil {
		return ports.ReviewLockRequest{}, fmt.Errorf("invalid observed_request.liveness_deadline: %w", err)
	}
	maxHoldDeadline, err := parseOptionalTimePtr(reqWire.MaxHoldDeadline)
	if err != nil {
		return ports.ReviewLockRequest{}, fmt.Errorf("invalid observed_request.max_hold_deadline: %w", err)
	}
	endedAt, err := parseOptionalTimePtr(reqWire.EndedAt)
	if err != nil {
		return ports.ReviewLockRequest{}, fmt.Errorf("invalid observed_request.ended_at: %w", err)
	}
	return ports.ReviewLockRequest{
		InstallationID:   reqWire.InstallationID,
		LockID:           reqWire.LockID,
		RequestID:        reqWire.RequestID,
		RequestKey:       reqWire.RequestKey,
		Holder:           reqWire.Holder,
		State:            ports.ReviewLockState(reqWire.State),
		Sequence:         reqWire.Sequence,
		GrantID:          reqWire.GrantID,
		Generation:       reqWire.Generation,
		Slot:             reqWire.Slot,
		QueuedAt:         queuedAt,
		QueueDeadline:    queueDeadline,
		GrantedAt:        grantedAt,
		LivenessDeadline: livenessDeadline,
		MaxHoldDeadline:  maxHoldDeadline,
		LivenessSeconds:  reqWire.LivenessSeconds,
		MaxHoldSeconds:   reqWire.MaxHoldSeconds,
		EndedAt:          endedAt,
		Reason:           reqWire.Reason,
		Forced:           reqWire.Forced,
	}, nil
}

func decodeCoordinationIntentWire(
	data []byte,
	expectedSessionID domain.SessionID,
	expectedRunID domain.RunID,
) (ports.ReviewLockRecord, error) {
	var header struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("decode intent schema: %w", err)
	}
	var wire artifactwire.HaepariLockIntentWire
	var localDrain ports.ReviewLocalDrainState
	var sendAttribution bool
	var contextRefs domain.ConstrainedContextRefs
	switch header.SchemaVersion {
	case artifactwire.HaepariLockIntentSchemaV1:
		if err := strictjson.DecodeObject(data, &wire); err != nil {
			return ports.ReviewLockRecord{}, fmt.Errorf("decode v1 intent JSON: %w", err)
		}
	case artifactwire.HaepariLockIntentSchemaV2:
		var v2 artifactwire.HaepariLockIntentWireV2
		if err := strictjson.DecodeObject(data, &v2); err != nil {
			return ports.ReviewLockRecord{}, fmt.Errorf("decode v2 intent JSON: %w", err)
		}
		wire, localDrain = v2.HaepariLockIntentWire, ports.ReviewLocalDrainState(v2.LocalDrainState)
	case artifactwire.HaepariLockIntentSchemaV4:
		var v4 artifactwire.HaepariLockIntentWireV4
		if err := strictjson.DecodeObject(data, &v4); err != nil {
			return ports.ReviewLockRecord{}, fmt.Errorf("decode v4 intent JSON: %w", err)
		}
		parsedRefs, err := validateV4IntentRawFields(data, v4)
		if err != nil {
			return ports.ReviewLockRecord{}, fmt.Errorf("decode v4 intent JSON: %w", err)
		}
		wire = v4.HaepariLockIntentWire
		localDrain = ports.ReviewLocalDrainState(v4.LocalDrainState)
		sendAttribution = v4.SendAttribution
		contextRefs = parsedRefs
	case artifactwire.HaepariLockIntentSchemaV3:
		var v3 artifactwire.HaepariLockIntentWireV3
		if err := strictjson.DecodeObject(data, &v3); err != nil {
			return ports.ReviewLockRecord{}, fmt.Errorf("decode v3 intent JSON: %w", err)
		}
		if v3.SessionID != expectedSessionID.String() || v3.RunID != expectedRunID.String() {
			return ports.ReviewLockRecord{}, fmt.Errorf("intent identity (%q, %q) does not match expected (%q, %q)", v3.SessionID, v3.RunID, expectedSessionID.String(), expectedRunID.String())
		}
		persistedAt, err := parseCleanupDiagnosticTime(v3.PersistedAt)
		if err != nil {
			return ports.ReviewLockRecord{}, fmt.Errorf("invalid persisted_at: %w", err)
		}
		updatedAt, err := parseCleanupDiagnosticTime(v3.UpdatedAt)
		if err != nil {
			return ports.ReviewLockRecord{}, fmt.Errorf("invalid updated_at: %w", err)
		}
		req, err := fromLockRequestWire(v3.ObservedRequest)
		if err != nil {
			return ports.ReviewLockRecord{}, err
		}
		borrowed := ports.ReviewBorrowedGrantReference{
			InstallationID: v3.BorrowedGrant.InstallationID,
			LockID:         v3.BorrowedGrant.LockID,
			GrantID:        v3.BorrowedGrant.GrantID,
			Generation:     v3.BorrowedGrant.Generation,
		}
		record := ports.ReviewLockRecord{
			SchemaVersion:   v3.SchemaVersion,
			LocalDrainState: ports.ReviewLocalDrainState(v3.LocalDrainState),
			SessionID:       expectedSessionID,
			RunID:           expectedRunID,
			InstallationID:  v3.InstallationID,
			ResourceID:      v3.ResourceID,
			BorrowedGrant:   &borrowed,
			ObservedRequest: &req,
			PersistedAt:     persistedAt,
			UpdatedAt:       updatedAt,
		}
		if err := record.Validate(); err != nil {
			return ports.ReviewLockRecord{}, err
		}
		return record, nil
	default:
		return ports.ReviewLockRecord{}, fmt.Errorf("unexpected schema_version %q", header.SchemaVersion)
	}
	if wire.SessionID != expectedSessionID.String() || wire.RunID != expectedRunID.String() {
		return ports.ReviewLockRecord{}, fmt.Errorf("intent identity (%q, %q) does not match expected (%q, %q)", wire.SessionID, wire.RunID, expectedSessionID.String(), expectedRunID.String())
	}
	persistedAt, err := parseCleanupDiagnosticTime(wire.PersistedAt)
	if err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("invalid persisted_at: %w", err)
	}
	updatedAt, err := parseCleanupDiagnosticTime(wire.UpdatedAt)
	if err != nil {
		return ports.ReviewLockRecord{}, fmt.Errorf("invalid updated_at: %w", err)
	}
	rawPayload := []byte(wire.PayloadJSON)
	sum := sha256.Sum256(rawPayload)
	nativeHex := hex.EncodeToString(sum[:])
	var queueCopy *int64
	if wire.Payload.QueueSeconds != nil {
		v := *wire.Payload.QueueSeconds
		queueCopy = &v
	}
	payload := ports.ReviewLockRequestPayload{
		LockID:              wire.Payload.LockID,
		RequestKey:          wire.Payload.RequestKey,
		Holder:              wire.Payload.Holder,
		QueueSeconds:        queueCopy,
		CanonicalJSON:       rawPayload,
		PayloadSHA256:       wire.PayloadSHA256,
		NativePayloadDigest: nativeHex,
	}
	record := ports.ReviewLockRecord{
		SchemaVersion:   wire.SchemaVersion,
		LocalDrainState: localDrain,
		SessionID:       expectedSessionID,
		RunID:           expectedRunID,
		InstallationID:  wire.InstallationID,
		ResourceID:      wire.ResourceID,
		Payload:         payload,
		SendAttribution: sendAttribution,
		ContextRefs:     contextRefs,
		PersistedAt:     persistedAt,
		UpdatedAt:       updatedAt,
	}
	if (wire.ObservedReceipt == nil) != (wire.ObservedRequest == nil) {
		return ports.ReviewLockRecord{}, fmt.Errorf("observed_receipt and observed_request must be present together")
	}
	if wire.ObservedReceipt != nil {
		recordedAt, err := parseCleanupDiagnosticTime(wire.ObservedReceipt.RecordedAt)
		if err != nil {
			return ports.ReviewLockRecord{}, fmt.Errorf("invalid observed_receipt.recorded_at: %w", err)
		}
		receipt := ports.ReviewLockReceipt{
			Operation:  ports.ReviewLockReceiptOperation(wire.ObservedReceipt.Operation),
			RequestID:  wire.ObservedReceipt.RequestID,
			GrantID:    wire.ObservedReceipt.GrantID,
			State:      ports.ReviewLockState(wire.ObservedReceipt.State),
			RecordedAt: recordedAt,
			Force:      wire.ObservedReceipt.Force,
			Reason:     wire.ObservedReceipt.Reason,
		}
		req, err := fromLockRequestWire(*wire.ObservedRequest)
		if err != nil {
			return ports.ReviewLockRecord{}, err
		}
		record.ObservedReceipt = &receipt
		record.ObservedRequest = &req
	}
	if err := record.Validate(); err != nil {
		return ports.ReviewLockRecord{}, err
	}
	return record, nil
}

func formatOptionalTimePtr(value *time.Time) *string {
	if value == nil {
		return nil
	}
	formatted := value.UTC().Format(time.RFC3339Nano)
	return &formatted
}

func parseOptionalTimePtr(raw *string) (*time.Time, error) {
	if raw == nil {
		return nil, nil
	}
	parsed, err := parseCleanupDiagnosticTime(*raw)
	if err != nil {
		return nil, err
	}
	return &parsed, nil
}

func readPrivateCoordinationIntentFile(directoryFD int, name string, maxBytes int64) ([]byte, error) {
	fd, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open private intent file: %w", err)
	}
	defer closeFD(fd)
	if err := verifyPrivateRegularFile(fd); err != nil {
		return nil, fmt.Errorf("verify private intent file: %w", err)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Size <= 0 || stat.Size > maxBytes {
		return nil, fmt.Errorf("invalid private intent file size")
	}
	data := make([]byte, int(stat.Size))
	for offset := 0; offset < len(data); {
		count, readErr := unix.Pread(fd, data[offset:], int64(offset))
		if count > 0 {
			offset += count
		}
		if errors.Is(readErr, unix.EINTR) {
			continue
		}
		if readErr != nil || count == 0 {
			return nil, fmt.Errorf("read private intent file: %w", errors.Join(readErr, io.ErrUnexpectedEOF))
		}
	}
	return data, nil
}

func cloneReviewLockRequest(req ports.ReviewLockRequest) ports.ReviewLockRequest {
	out := req
	out.QueueDeadline = cloneTimePtr(req.QueueDeadline)
	out.GrantedAt = cloneTimePtr(req.GrantedAt)
	out.LivenessDeadline = cloneTimePtr(req.LivenessDeadline)
	out.MaxHoldDeadline = cloneTimePtr(req.MaxHoldDeadline)
	out.EndedAt = cloneTimePtr(req.EndedAt)
	return out
}

func cloneTimePtr(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

var canonicalV4IntentKeys = map[string]struct{}{
	"schema_version":    {},
	"local_drain_state": {},
	"session_id":        {},
	"run_id":            {},
	"installation_id":   {},
	"resource_id":       {},
	"payload":           {},
	"payload_json":      {},
	"payload_sha256":    {},
	"persisted_at":      {},
	"updated_at":        {},
	"observed_receipt":  {},
	"observed_request":  {},
	"send_attribution":  {},
	"context_refs":      {},
}

var canonicalV4PayloadKeys = map[string]struct{}{
	"lock_id":       {},
	"request_key":   {},
	"holder":        {},
	"queue_seconds": {},
}

var canonicalV4ReceiptKeys = map[string]struct{}{
	"operation":   {},
	"request_id":  {},
	"grant_id":    {},
	"state":       {},
	"recorded_at": {},
	"force":       {},
	"reason":      {},
}

var canonicalV4RequestKeys = map[string]struct{}{
	"installation_id":   {},
	"lock_id":           {},
	"request_id":        {},
	"request_key":       {},
	"holder":            {},
	"state":             {},
	"sequence":          {},
	"grant_id":          {},
	"generation":        {},
	"slot":              {},
	"queued_at":         {},
	"queue_deadline":    {},
	"granted_at":        {},
	"liveness_deadline": {},
	"max_hold_deadline": {},
	"liveness_seconds":  {},
	"max_hold_seconds":  {},
	"ended_at":          {},
	"reason":            {},
	"forced":            {},
}

var canonicalV4NestedObjectKeys = map[string]map[string]struct{}{
	"payload":          canonicalV4PayloadKeys,
	"observed_receipt": canonicalV4ReceiptKeys,
	"observed_request": canonicalV4RequestKeys,
}

func validateStrictJSONObjectKeys(raw []byte, allowed map[string]struct{}, nested map[string]map[string]struct{}, path string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok != json.Delim('{') {
		return nil, fmt.Errorf("%s must be a JSON object", path)
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("%s key is not a string", path)
		}
		if _, dup := fields[key]; dup {
			return nil, fmt.Errorf("duplicate JSON key %q in %s", key, path)
		}
		if _, ok := allowed[key]; !ok {
			return nil, fmt.Errorf("unexpected or non-canonical field %q in %s", key, path)
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		if childAllowed, hasChild := nested[key]; hasChild {
			trimmed := bytes.TrimSpace(val)
			if !bytes.Equal(trimmed, []byte("null")) {
				if _, err := validateStrictJSONObjectKeys(trimmed, childAllowed, nil, path+"."+key); err != nil {
					return nil, err
				}
			}
		}
		fields[key] = val
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if endTok != json.Delim('}') {
		return nil, fmt.Errorf("%s is not terminated", path)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing JSON data after %s", path)
	}
	return fields, nil
}

func validateV4IntentRawFields(data []byte, v4 artifactwire.HaepariLockIntentWireV4) (domain.ConstrainedContextRefs, error) {
	fields, err := validateStrictJSONObjectKeys(data, canonicalV4IntentKeys, canonicalV4NestedObjectKeys, "v4_intent")
	if err != nil {
		return domain.ConstrainedContextRefs{}, err
	}
	rawSend, present := fields["send_attribution"]
	if !present {
		return domain.ConstrainedContextRefs{}, fmt.Errorf("missing required field send_attribution")
	}
	trimmedSend := bytes.TrimSpace(rawSend)
	if !bytes.Equal(trimmedSend, []byte("true")) && !bytes.Equal(trimmedSend, []byte("false")) {
		return domain.ConstrainedContextRefs{}, fmt.Errorf("send_attribution must be a JSON boolean")
	}
	rawRefs, hasRefs := fields["context_refs"]
	if !hasRefs {
		return domain.ConstrainedContextRefs{}, nil
	}
	if !v4.SendAttribution {
		return domain.ConstrainedContextRefs{}, fmt.Errorf("context_refs must be omitted when send_attribution is false")
	}
	trimmedRefs := bytes.TrimSpace(rawRefs)
	if len(trimmedRefs) == 0 || trimmedRefs[0] != '[' {
		return domain.ConstrainedContextRefs{}, fmt.Errorf("context_refs must be a non-empty JSON array of strings")
	}
	var elements []json.RawMessage
	if err := json.Unmarshal(trimmedRefs, &elements); err != nil {
		return domain.ConstrainedContextRefs{}, fmt.Errorf("context_refs must be a JSON array of strings")
	}
	if len(elements) == 0 || len(elements) > domain.ContextRefRecordLimit {
		return domain.ConstrainedContextRefs{}, fmt.Errorf("context_refs must contain 1 to %d strings", domain.ContextRefRecordLimit)
	}
	for _, element := range elements {
		trimmed := bytes.TrimSpace(element)
		if len(trimmed) == 0 || trimmed[0] != '"' {
			return domain.ConstrainedContextRefs{}, fmt.Errorf("context_refs elements must be strings")
		}
	}
	parsed, err := domain.ParseContextRefs(v4.ContextRefs)
	if err != nil {
		return domain.ConstrainedContextRefs{}, err
	}
	return parsed, nil
}
