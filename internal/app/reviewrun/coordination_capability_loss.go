package reviewrun

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func isCapabilityLoss(record ports.ReviewLockRecord, installation ports.ReviewLockInstallation) bool {
	return record.SchemaVersion == artifactwire.HaepariLockIntentSchemaV4 &&
		record.SendAttribution &&
		!installation.SupportsAttributionV1()
}

func (c *ReviewCoordinator) findVerifiedIntentOnLockList(
	ctx context.Context,
	record ports.ReviewLockRecord,
) (ports.ReviewLockRequest, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, coordinationCallBudget)
	defer cancel()

	var (
		cursor       string
		lastSequence int64
		matches      []ports.ReviewLockRequest
		seenCursors  = make(map[string]struct{})
	)
	recordCopy := record
	for {
		page, err := c.transport.ListLocks(lookupCtx, ports.HaepariReviewResourceID, cursor, 100)
		if err != nil {
			coordErr := ensureCoordinationError(ports.ReviewLockOperationList, ports.ReviewCoordinationReasonAcquireUncertain, err)
			if fault, ok := coordErr.(*ports.ReviewCoordinationError); ok && fault != nil {
				copied := *fault
				copied.Uncertain = true
				copied.KnownRecord = &recordCopy
				return ports.ReviewLockRequest{}, &copied
			}
			return ports.ReviewLockRequest{}, coordErr
		}
		if len(page.Requests) > 100 {
			return ports.ReviewLockRequest{}, &ports.ReviewCoordinationError{
				Reason:      ports.ReviewCoordinationReasonProtocolIncompatible,
				Operation:   ports.ReviewLockOperationList,
				Retry:       ports.ReviewCoordinationRetryInspectFirst,
				Uncertain:   true,
				Message:     "locks.list returned more than 100 requests",
				KnownRecord: &recordCopy,
			}
		}
		if err := page.Validate(record.InstallationID); err != nil {
			reason := ports.ReviewCoordinationReasonProtocolIncompatible
			if page.InstallationID != "" && page.InstallationID != record.InstallationID {
				reason = ports.ReviewCoordinationReasonInstallationMismatch
			}
			return ports.ReviewLockRequest{}, &ports.ReviewCoordinationError{
				Reason:      reason,
				Operation:   ports.ReviewLockOperationList,
				Retry:       ports.ReviewCoordinationRetryInspectFirst,
				Uncertain:   true,
				Message:     err.Error(),
				KnownRecord: &recordCopy,
				Cause:       err,
			}
		}
		for i := range page.Requests {
			row := page.Requests[i]
			if row.Sequence <= lastSequence {
				return ports.ReviewLockRequest{}, &ports.ReviewCoordinationError{
					Reason:      ports.ReviewCoordinationReasonProtocolIncompatible,
					Operation:   ports.ReviewLockOperationList,
					Retry:       ports.ReviewCoordinationRetryInspectFirst,
					Uncertain:   true,
					Message:     "locks.list returned non-progressing request sequence",
					KnownRecord: &recordCopy,
				}
			}
			lastSequence = row.Sequence
			if row.RequestKey == record.Payload.RequestKey ||
				(record.ObservedRequest != nil && row.RequestID == record.ObservedRequest.RequestID) {
				matches = append(matches, row)
			}
		}
		if !page.More {
			break
		}
		if len(page.Requests) == 0 || !validBorrowedCursor(page.NextCursor) {
			return ports.ReviewLockRequest{}, &ports.ReviewCoordinationError{
				Reason:      ports.ReviewCoordinationReasonProtocolIncompatible,
				Operation:   ports.ReviewLockOperationList,
				Retry:       ports.ReviewCoordinationRetryInspectFirst,
				Uncertain:   true,
				Message:     "locks.list returned malformed or non-progressing pagination cursor",
				KnownRecord: &recordCopy,
			}
		}
		if _, repeated := seenCursors[page.NextCursor]; repeated {
			return ports.ReviewLockRequest{}, &ports.ReviewCoordinationError{
				Reason:      ports.ReviewCoordinationReasonProtocolIncompatible,
				Operation:   ports.ReviewLockOperationList,
				Retry:       ports.ReviewCoordinationRetryInspectFirst,
				Uncertain:   true,
				Message:     "locks.list returned repeated pagination cursor",
				KnownRecord: &recordCopy,
			}
		}
		seenCursors[page.NextCursor] = struct{}{}
		cursor = page.NextCursor
	}

	if len(matches) == 0 {
		return ports.ReviewLockRequest{}, &ports.ReviewCoordinationError{
			Reason:      ports.ReviewCoordinationReasonCapabilityUnsupported,
			Operation:   ports.ReviewLockOperationList,
			Retry:       ports.ReviewCoordinationRetryInspectFirst,
			Uncertain:   true,
			Message:     "persisted attributed intent cannot be acquired without attribution/v1 and request was not found; operator recovery required",
			KnownRecord: &recordCopy,
		}
	}
	if len(matches) > 1 {
		return ports.ReviewLockRequest{}, &ports.ReviewCoordinationError{
			Reason:      ports.ReviewCoordinationReasonProtocolIncompatible,
			Operation:   ports.ReviewLockOperationList,
			Retry:       ports.ReviewCoordinationRetryInspectFirst,
			Uncertain:   true,
			Message:     "locks.list returned multiple matching rows during capability-loss reconciliation; operator recovery required",
			KnownRecord: &recordCopy,
		}
	}

	matched := matches[0]
	if err := verifyCapabilityLossRow(record, matched); err != nil {
		return ports.ReviewLockRequest{}, &ports.ReviewCoordinationError{
			Reason:      ports.ReviewCoordinationReasonProtocolIncompatible,
			Operation:   ports.ReviewLockOperationList,
			Retry:       ports.ReviewCoordinationRetryInspectFirst,
			Uncertain:   true,
			Message:     "persisted attributed intent failed capability-loss identity verification; operator recovery required",
			KnownRecord: &recordCopy,
			Cause:       err,
		}
	}
	return matched, nil
}

func verifyCapabilityLossRow(record ports.ReviewLockRecord, row ports.ReviewLockRequest) error {
	if row.InstallationID != record.InstallationID {
		return fmt.Errorf("installation_id mismatch")
	}
	if row.LockID != record.ResourceID {
		return fmt.Errorf("lock_id mismatch")
	}
	if row.RequestKey != record.Payload.RequestKey {
		return fmt.Errorf("request_key mismatch")
	}
	if row.Holder != record.Payload.Holder {
		return fmt.Errorf("holder mismatch")
	}
	if row.State == ports.ReviewLockStateGranted {
		if row.LivenessDeadline == nil || row.MaxHoldDeadline == nil || row.LivenessDeadline.After(*row.MaxHoldDeadline) {
			return fmt.Errorf("granted row has invalid lease deadlines")
		}
	}
	if record.ObservedRequest != nil {
		if err := verifyCapabilityLossRowMatch(record, *record.ObservedRequest, row); err != nil {
			return err
		}
	}
	return nil
}

// verifyCapabilityLossRowMatch verifies every immutable request and grant field
// between a prior observed request and a newly observed row or reply, while
// permitting liveness_deadline to advance across renewals.
func verifyCapabilityLossRowMatch(record ports.ReviewLockRecord, orig, row ports.ReviewLockRequest) error {
	if row.InstallationID != record.InstallationID ||
		row.LockID != record.ResourceID ||
		row.RequestKey != record.Payload.RequestKey ||
		row.Holder != record.Payload.Holder {
		return fmt.Errorf("request identity mismatch")
	}
	if row.RequestID != orig.RequestID {
		return fmt.Errorf("request_id mismatch")
	}
	if row.Sequence != orig.Sequence {
		return fmt.Errorf("sequence mismatch")
	}
	if orig.State.IsTerminal() && row.State != orig.State {
		return fmt.Errorf("terminal state regression")
	}
	if orig.State.WasGranted() {
		if !row.State.WasGranted() {
			return fmt.Errorf("granted state regression")
		}
		if row.GrantID != orig.GrantID {
			return fmt.Errorf("grant_id mismatch")
		}
		if row.Generation != orig.Generation {
			return fmt.Errorf("generation mismatch")
		}
		if row.Slot != orig.Slot {
			return fmt.Errorf("slot mismatch")
		}
		if row.GrantedAt == nil || orig.GrantedAt == nil || !row.GrantedAt.Equal(*orig.GrantedAt) {
			return fmt.Errorf("granted_at mismatch")
		}
		if row.MaxHoldDeadline == nil || orig.MaxHoldDeadline == nil || !row.MaxHoldDeadline.Equal(*orig.MaxHoldDeadline) {
			return fmt.Errorf("max_hold_deadline mismatch")
		}
		if row.MaxHoldSeconds != orig.MaxHoldSeconds {
			return fmt.Errorf("max_hold_seconds mismatch")
		}
		if row.LivenessSeconds != orig.LivenessSeconds {
			return fmt.Errorf("liveness_seconds mismatch")
		}
		if row.LivenessDeadline == nil || row.LivenessDeadline.After(*row.MaxHoldDeadline) {
			return fmt.Errorf("liveness_deadline exceeds max_hold_deadline")
		}
		if orig.LivenessDeadline != nil && row.LivenessDeadline.Before(*orig.LivenessDeadline) {
			return fmt.Errorf("liveness_deadline moved backwards")
		}
	}
	return nil
}

func (c *ReviewCoordinator) reconcileCapabilityLossAcquire(
	ctx context.Context,
	req ReviewAcquireRequest,
	installation ports.ReviewLockInstallation,
	resource ports.ReviewLockResource,
	record ports.ReviewLockRecord,
) (ReviewAcquireOutcome, error) {
	base := ReviewAcquireOutcome{
		Installation:   installation,
		Resource:       resource,
		Record:         record,
		ReplayedIntent: true,
	}
	matched, err := c.findVerifiedIntentOnLockList(ctx, record)
	if err != nil {
		return base, err
	}

	if matched.State.IsTerminal() {
		if record.HasPairedTerminalObservation() {
			base.Reply = ports.ReviewLockReply{
				Receipt: *record.ObservedReceipt,
				Current: *record.ObservedRequest,
			}
			return base, nil
		}
		recordCopy := record
		return base, &ports.ReviewCoordinationError{
			Reason:      ports.ReviewCoordinationReasonAcquireUncertain,
			Operation:   ports.ReviewLockOperationList,
			Retry:       ports.ReviewCoordinationRetryInspectFirst,
			Uncertain:   true,
			Message:     "persisted attributed intent is terminal without a recorded paired terminal receipt under capability loss; operator recovery required",
			KnownRecord: &recordCopy,
		}
	}

	if matched.State == ports.ReviewLockStateQueued {
		base.Reply = ports.ReviewLockReply{Current: matched}
		return base, nil
	}

	if matched.State == ports.ReviewLockStateGranted {
		if record.LocalDrainState != ports.ReviewLocalDrainNotStarted {
			base.Reply = ports.ReviewLockReply{Current: matched}
			recordCopy := record
			return base, &ports.ReviewCoordinationError{
				Reason:      ports.ReviewCoordinationReasonLockStateConflict,
				Operation:   ports.ReviewLockOperationList,
				Retry:       ports.ReviewCoordinationRetryInspectFirst,
				Uncertain:   true,
				Message:     "persisted attributed intent cannot replay active grant with non-not_started local drain state under capability loss",
				KnownRecord: &recordCopy,
			}
		}
		reply, renewErr := c.transport.Renew(ctx, matched.GrantID)
		if renewErr != nil {
			base.Reply = ports.ReviewLockReply{Current: matched}
			return base, ensureCoordinationError(ports.ReviewLockOperationRenew, ports.ReviewCoordinationReasonAcquireUncertain, renewErr)
		}
		if err := validateCoordinationReply(record, reply, ports.ReviewLockOperationRenew); err != nil {
			return base, err
		}
		if err := verifyCapabilityLossRowMatch(record, matched, reply.Current); err != nil {
			return base, coordinationError(ports.ReviewCoordinationReasonProtocolIncompatible, ports.ReviewLockOperationRenew, true, err)
		}
		if reply.Current.State != ports.ReviewLockStateGranted {
			return base, coordinationError(ports.ReviewCoordinationReasonLockStateConflict, ports.ReviewLockOperationRenew, true, nil)
		}

		observedAt := c.observationTime(record)
		receiptCopy := reply.Receipt
		currentCopy := reply.Current
		knownRecord := record
		knownRecord.UpdatedAt = observedAt
		knownRecord.ObservedReceipt = &receiptCopy
		knownRecord.ObservedRequest = &currentCopy
		var grantPtr *ports.ReviewLockGrantReference
		if grantRef, ok := knownRecord.GrantReference(); ok {
			grantPtr = &grantRef
		}

		persist, done := context.WithTimeout(context.WithoutCancel(ctx), coordinationCallBudget)
		persistedObs, obsErr := c.intentStore.UpdateObservation(persist, req.Root, req.SessionID, req.RunID, reply, observedAt)
		done()
		if obsErr != nil {
			knownRecordCopy := knownRecord
			replyCopy := reply
			return ReviewAcquireOutcome{
				Installation:   installation,
				Resource:       resource,
				Record:         knownRecord,
				Reply:          reply,
				Grant:          grantPtr,
				ReplayedIntent: true,
			}, &ports.ReviewCoordinationError{
				Reason:      ports.ReviewCoordinationReasonObservationPersistFailed,
				Operation:   ports.ReviewLockOperationRenew,
				Retry:       ports.ReviewCoordinationRetryInspectFirst,
				Uncertain:   true,
				Message:     "lock.renew succeeded during capability-loss reconciliation but local observation persistence failed",
				KnownRecord: &knownRecordCopy,
				KnownReply:  &replyCopy,
				Cause:       obsErr,
			}
		}
		if grantRef, ok := persistedObs.GrantReference(); ok {
			grantPtr = &grantRef
		}
		return ReviewAcquireOutcome{
			Installation:   installation,
			Resource:       resource,
			Record:         persistedObs,
			Reply:          reply,
			Grant:          grantPtr,
			ReplayedIntent: true,
		}, nil
	}

	recordCopy := record
	return base, &ports.ReviewCoordinationError{
		Reason:      ports.ReviewCoordinationReasonProtocolIncompatible,
		Operation:   ports.ReviewLockOperationList,
		Retry:       ports.ReviewCoordinationRetryInspectFirst,
		Uncertain:   true,
		Message:     "locks.list returned unrecognized lock state during capability-loss reconciliation",
		KnownRecord: &recordCopy,
	}
}

// SettleIntent reconciles an existing owned intent (including under capability
// loss per R4-10) and issues lock.release or lock.cancel ONLY when
// local_drain_state permits disposition (verified, or distinct not_started
// before protected work). When local_drain_state is unverified or unknown, both
// lock.release and lock.cancel are refused and the protected intent is retained.
func (c *ReviewCoordinator) SettleIntent(
	ctx context.Context,
	req ReviewAcquireRequest,
	abandon bool,
) (ReviewAcquireOutcome, error) {
	if ctx == nil {
		return ReviewAcquireOutcome{}, &ports.ReviewCoordinationError{
			Reason:    ports.ReviewCoordinationReasonAcquireInvalid,
			Operation: ports.ReviewLockOperationCancel,
			Retry:     ports.ReviewCoordinationRetryNever,
			Message:   "nil context",
		}
	}
	if err := ctx.Err(); err != nil {
		return ReviewAcquireOutcome{}, &ports.ReviewCoordinationError{
			Reason:    ports.ReviewCoordinationReasonContextCancelled,
			Operation: ports.ReviewLockOperationCancel,
			Retry:     ports.ReviewCoordinationRetryNever,
			Message:   "context cancelled before intent settlement",
			Cause:     err,
		}
	}
	if !req.Root.Valid() {
		return ReviewAcquireOutcome{}, &ports.ReviewCoordinationError{
			Reason:    ports.ReviewCoordinationReasonPersistenceRefused,
			Operation: ports.ReviewLockOperationCancel,
			Retry:     ports.ReviewCoordinationRetryNever,
			Message:   "invalid anchored root",
		}
	}
	if _, err := domain.ParseSessionID(req.SessionID.String()); err != nil {
		return ReviewAcquireOutcome{}, &ports.ReviewCoordinationError{
			Reason:    ports.ReviewCoordinationReasonAcquireInvalid,
			Operation: ports.ReviewLockOperationCancel,
			Retry:     ports.ReviewCoordinationRetryNever,
			Message:   "invalid session ID",
			Cause:     err,
		}
	}
	if _, err := domain.ParseRunID(req.RunID.String()); err != nil {
		return ReviewAcquireOutcome{}, &ports.ReviewCoordinationError{
			Reason:    ports.ReviewCoordinationReasonAcquireInvalid,
			Operation: ports.ReviewLockOperationCancel,
			Retry:     ports.ReviewCoordinationRetryNever,
			Message:   "invalid run ID",
			Cause:     err,
		}
	}
	if c.hasLockGrant {
		return ReviewAcquireOutcome{}, &ports.ReviewCoordinationError{
			Reason:     ports.ReviewCoordinationReasonLockStateConflict,
			Operation:  ports.ReviewLockOperationCancel,
			NativeCode: "CONFLICT",
			Retry:      ports.ReviewCoordinationRetryNever,
			Message:    "inherited HAEPARI_LOCK_GRANT forbids owned lock settlement",
		}
	}

	installation, err := c.transport.Hello(ctx)
	if err != nil {
		return ReviewAcquireOutcome{}, ensureCoordinationError(ports.ReviewLockOperationHello, ports.ReviewCoordinationReasonControllerUnreachable, err)
	}
	if err := installation.Validate(); err != nil {
		reason := ports.ReviewCoordinationReasonProtocolIncompatible
		if strings.Contains(err.Error(), "missing capability") {
			reason = ports.ReviewCoordinationReasonCapabilityUnsupported
		}
		return ReviewAcquireOutcome{}, &ports.ReviewCoordinationError{
			Reason:    reason,
			Operation: ports.ReviewLockOperationHello,
			Retry:     ports.ReviewCoordinationRetryNever,
			Message:   err.Error(),
			Cause:     err,
		}
	}

	resource, err := c.transport.InspectResource(ctx, ports.HaepariReviewResourceID)
	if err != nil {
		return ReviewAcquireOutcome{}, ensureCoordinationError(ports.ReviewLockOperationInspectResource, ports.ReviewCoordinationReasonResourceInvalid, err)
	}
	if err := resource.Validate(installation.InstallationID); err != nil {
		reason := ports.ReviewCoordinationReasonResourceInvalid
		if resource.InstallationID != "" && resource.InstallationID != installation.InstallationID {
			reason = ports.ReviewCoordinationReasonInstallationMismatch
		}
		return ReviewAcquireOutcome{}, &ports.ReviewCoordinationError{
			Reason:    reason,
			Operation: ports.ReviewLockOperationInspectResource,
			Retry:     ports.ReviewCoordinationRetryNever,
			Message:   err.Error(),
			Cause:     err,
		}
	}

	record, found, err := c.intentStore.LoadIntent(ctx, req.Root, req.SessionID, req.RunID)
	if err != nil {
		return ReviewAcquireOutcome{}, &ports.ReviewCoordinationError{
			Reason:    ports.ReviewCoordinationReasonPersistenceRefused,
			Operation: ports.ReviewLockOperationCancel,
			Retry:     ports.ReviewCoordinationRetryNever,
			Message:   "refused settlement because existing intent could not be verified",
			Cause:     err,
		}
	}
	if !found {
		return ReviewAcquireOutcome{
			Installation: installation,
			Resource:     resource,
		}, &ports.ReviewCoordinationError{
			Reason:    ports.ReviewCoordinationReasonLockNotFound,
			Operation: ports.ReviewLockOperationCancel,
			Retry:     ports.ReviewCoordinationRetryInspectFirst,
			Message:   "persisted intent absent during settlement",
		}
	}
	if err := record.Validate(); err != nil {
		return ReviewAcquireOutcome{}, &ports.ReviewCoordinationError{
			Reason:    ports.ReviewCoordinationReasonPersistenceRefused,
			Operation: ports.ReviewLockOperationCancel,
			Retry:     ports.ReviewCoordinationRetryNever,
			Message:   "persisted intent failed validation",
			Cause:     err,
		}
	}
	if record.SchemaVersion == artifactwire.HaepariLockIntentSchemaV3 || record.BorrowedGrant != nil {
		recordCopy := record
		return ReviewAcquireOutcome{
			Installation:   installation,
			Resource:       resource,
			Record:         record,
			ReplayedIntent: true,
		}, &ports.ReviewCoordinationError{
			Reason:      ports.ReviewCoordinationReasonLockStateConflict,
			Operation:   ports.ReviewLockOperationCancel,
			Retry:       ports.ReviewCoordinationRetryNever,
			Message:     "borrowed coordination record cannot be settled by child",
			KnownRecord: &recordCopy,
		}
	}
	if record.InstallationID != installation.InstallationID {
		return ReviewAcquireOutcome{}, &ports.ReviewCoordinationError{
			Reason:    ports.ReviewCoordinationReasonInstallationMismatch,
			Operation: ports.ReviewLockOperationCancel,
			Retry:     ports.ReviewCoordinationRetryNever,
			Message:   "persisted intent installation_id does not match active controller installation_id",
		}
	}
	if !sameQueueSeconds(record.Payload.QueueSeconds, req.QueueSeconds) {
		return ReviewAcquireOutcome{}, &ports.ReviewCoordinationError{
			Reason:    ports.ReviewCoordinationReasonAcquireConflict,
			Operation: ports.ReviewLockOperationCancel,
			Retry:     ports.ReviewCoordinationRetryNever,
			Message:   "requested queue_seconds conflicts with persisted immutable intent payload",
		}
	}

	base := ReviewAcquireOutcome{
		Installation:   installation,
		Resource:       resource,
		Record:         record,
		ReplayedIntent: true,
	}

	// Local-drain guard applies uniformly to BOTH lock.release and lock.cancel
	// (because Haepari lock.cancel also releases a granted request).
	canDispose := isOwnedDrainTrackedSchema(record.SchemaVersion) &&
		(record.LocalDrainState == ports.ReviewLocalDrainVerified || record.LocalDrainState == ports.ReviewLocalDrainNotStarted)
	if !canDispose {
		recordCopy := record
		return base, &ports.ReviewCoordinationError{
			Reason:      ports.ReviewCoordinationReasonLocalDrainUnverified,
			Operation:   ports.ReviewLockOperationCancel,
			Retry:       ports.ReviewCoordinationRetryInspectFirst,
			Uncertain:   true,
			Message:     "refused lock.release and lock.cancel while local_drain_state is unverified or unknown",
			KnownRecord: &recordCopy,
		}
	}

	if isCapabilityLoss(record, installation) {
		matched, listErr := c.findVerifiedIntentOnLockList(ctx, record)
		if listErr != nil {
			return base, listErr
		}
		if matched.State.IsTerminal() {
			if record.HasPairedTerminalObservation() {
				base.Reply = ports.ReviewLockReply{
					Receipt: *record.ObservedReceipt,
					Current: *record.ObservedRequest,
				}
				return base, nil
			}
			recordCopy := record
			return base, &ports.ReviewCoordinationError{
				Reason:      ports.ReviewCoordinationReasonAcquireUncertain,
				Operation:   ports.ReviewLockOperationList,
				Retry:       ports.ReviewCoordinationRetryInspectFirst,
				Uncertain:   true,
				Message:     "persisted attributed intent is terminal without a recorded paired terminal receipt under capability loss; operator recovery required",
				KnownRecord: &recordCopy,
			}
		}
		return c.disposeVerifiedRow(ctx, req, base, matched, abandon)
	}

	// Normal capability (or capability gain): replay AcquireOrReplay to observe
	// current state, then dispose if still non-terminal.
	known, replayErr := c.AcquireOrReplay(ctx, req)
	if known.Reply.Current.RequestID != "" && !known.Reply.Current.State.IsTerminal() {
		disposed, disposeErr := c.disposeVerifiedRow(ctx, req, known, known.Reply.Current, abandon)
		if disposeErr != nil {
			return disposed, errors.Join(replayErr, disposeErr)
		}
		return disposed, replayErr
	}
	return known, replayErr
}

func (c *ReviewCoordinator) disposeVerifiedRow(
	ctx context.Context,
	req ReviewAcquireRequest,
	outcome ReviewAcquireOutcome,
	current ports.ReviewLockRequest,
	abandon bool,
) (ReviewAcquireOutcome, error) {
	if !isOwnedDrainTrackedSchema(outcome.Record.SchemaVersion) ||
		(outcome.Record.LocalDrainState != ports.ReviewLocalDrainVerified && outcome.Record.LocalDrainState != ports.ReviewLocalDrainNotStarted) {
		recordCopy := outcome.Record
		return outcome, &ports.ReviewCoordinationError{
			Reason:      ports.ReviewCoordinationReasonLocalDrainUnverified,
			Operation:   ports.ReviewLockOperationCancel,
			Retry:       ports.ReviewCoordinationRetryInspectFirst,
			Uncertain:   true,
			Message:     "refused lock disposition while local_drain_state is unverified or unknown",
			KnownRecord: &recordCopy,
		}
	}
	callCtx, cancel := context.WithTimeout(ctx, coordinationCallBudget)
	defer cancel()

	operation := ports.ReviewLockOperationCancel
	var (
		reply ports.ReviewLockReply
		err   error
	)
	if !abandon && current.State == ports.ReviewLockStateGranted {
		operation = ports.ReviewLockOperationRelease
		reply, err = c.transport.Release(callCtx, current.GrantID)
	} else {
		reply, err = c.transport.Cancel(callCtx, current.RequestID)
	}
	if err != nil {
		return outcome, ensureCoordinationError(operation, ports.ReviewCoordinationReasonAcquireUncertain, err)
	}
	if err := validateCoordinationReply(outcome.Record, reply, operation); err != nil {
		return outcome, err
	}
	if err := verifyCapabilityLossRowMatch(outcome.Record, current, reply.Current); err != nil {
		return outcome, coordinationError(ports.ReviewCoordinationReasonProtocolIncompatible, operation, true, err)
	}
	if !reply.Current.State.IsTerminal() {
		return outcome, coordinationError(ports.ReviewCoordinationReasonLockStateConflict, operation, true, nil)
	}
	persistCtx, stopPersist := context.WithTimeout(context.WithoutCancel(ctx), coordinationCallBudget)
	updated, persistErr := c.intentStore.UpdateObservation(persistCtx, req.Root, req.SessionID, req.RunID, reply, c.observationTime(outcome.Record))
	stopPersist()
	if persistErr != nil {
		outcome.Reply = reply
		return outcome, coordinationError(ports.ReviewCoordinationReasonObservationPersistFailed, operation, true, persistErr)
	}
	outcome.Record = updated
	outcome.Reply = reply
	outcome.Grant = nil
	return outcome, nil
}
