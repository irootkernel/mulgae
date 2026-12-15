package reviewrun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type attrTestClock struct{ now time.Time }

func (c *attrTestClock) Now() time.Time { return c.now }

type attrTestStore struct {
	mu        sync.Mutex
	hasRecord bool
	record    ports.ReviewLockRecord
}

func (s *attrTestStore) LoadIntent(_ context.Context, _ ports.AnchoredRoot, _ domain.SessionID, _ domain.RunID) (ports.ReviewLockRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.record, s.hasRecord, nil
}

func (s *attrTestStore) PersistIntent(_ context.Context, _ ports.AnchoredRoot, record ports.ReviewLockRecord) (ports.ReviewLockRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hasRecord {
		return ports.ReviewLockRecord{}, errors.New("intent already exists")
	}
	if err := record.Validate(); err != nil {
		return ports.ReviewLockRecord{}, err
	}
	s.hasRecord = true
	s.record = record
	return record, nil
}

func (s *attrTestStore) UpdateObservation(_ context.Context, _ ports.AnchoredRoot, _ domain.SessionID, _ domain.RunID, reply ports.ReviewLockReply, updatedAt time.Time) (ports.ReviewLockRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasRecord {
		return ports.ReviewLockRecord{}, errors.New("intent absent")
	}
	updated := s.record
	r := reply.Receipt
	cur := reply.Current
	updated.ObservedReceipt = &r
	updated.ObservedRequest = &cur
	updated.UpdatedAt = updatedAt
	if err := updated.Validate(); err != nil {
		return ports.ReviewLockRecord{}, err
	}
	s.record = updated
	return updated, nil
}

func (s *attrTestStore) UpdateLocalDrain(_ context.Context, _ ports.AnchoredRoot, _ domain.SessionID, _ domain.RunID, state ports.ReviewLocalDrainState, updatedAt time.Time) (ports.ReviewLockRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasRecord || !state.Valid() {
		return ports.ReviewLockRecord{}, errors.New("invalid local drain update")
	}
	s.record.LocalDrainState = state
	s.record.UpdatedAt = updatedAt
	return s.record, s.record.Validate()
}

type attributionTestTransport struct {
	mu              sync.Mutex
	installationID  string
	attributionV1   bool
	clock           ports.Clock
	acquirePayloads [][]byte
	acquireRefs     []domain.ConstrainedContextRefs
	acquireErr      error
	acquireReplies  []ports.ReviewLockReply
	waitCalls       []string
	waitReply       ports.ReviewLockReply
	waitErr         error
	renewCalls      []string
	renewReply      ports.ReviewLockReply
	renewErr        error
	releaseCalls    []string
	releaseReply    ports.ReviewLockReply
	releaseErr      error
	cancelCalls     []string
	cancelReply     ports.ReviewLockReply
	cancelErr       error
	listPages       []ports.ReviewLockList
	listCalls       int
	listErr         error
}

func (t *attributionTestTransport) instID() string {
	if t.installationID != "" {
		return t.installationID
	}
	return "inst-attr-01"
}

func (t *attributionTestTransport) Hello(context.Context) (ports.ReviewLockInstallation, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	caps := []string{ports.HaepariCapabilityManagedExecutionV1, ports.HaepariCapabilityAdvisoryLockV1}
	if t.attributionV1 {
		caps = append(caps, ports.HaepariCapabilityAttributionV1)
	}
	return ports.ReviewLockInstallation{
		Protocol:        ports.HaepariProtocolID,
		ProtocolVersion: ports.HaepariProtocolVersion,
		InstallationID:  t.instID(),
		Capabilities:    caps,
	}, nil
}

func (t *attributionTestTransport) InspectResource(context.Context, string) (ports.ReviewLockResource, error) {
	return ports.ReviewLockResource{
		InstallationID:      t.instID(),
		ResourceID:          ports.HaepariReviewResourceID,
		Kind:                "lock",
		ConfigurationDigest: strings.Repeat("a", 64),
		ConfigRevision:      1,
		Availability:        "available",
		Capacity:            1,
	}, nil
}

func (t *attributionTestTransport) Acquire(_ context.Context, canonicalPayload []byte, refs domain.ConstrainedContextRefs) (ports.ReviewLockReply, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.acquirePayloads = append(t.acquirePayloads, append([]byte(nil), canonicalPayload...))
	t.acquireRefs = append(t.acquireRefs, refs)
	if t.acquireErr != nil {
		return ports.ReviewLockReply{}, t.acquireErr
	}
	idx := len(t.acquirePayloads) - 1
	if idx >= len(t.acquireReplies) {
		idx = len(t.acquireReplies) - 1
	}
	return t.acquireReplies[idx], nil
}

func (t *attributionTestTransport) Wait(_ context.Context, requestID string, _ time.Duration) (ports.ReviewLockReply, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.waitCalls = append(t.waitCalls, requestID)
	if t.waitErr != nil {
		return ports.ReviewLockReply{}, t.waitErr
	}
	return t.waitReply, nil
}

func (t *attributionTestTransport) Renew(_ context.Context, grantID string) (ports.ReviewLockReply, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.renewCalls = append(t.renewCalls, grantID)
	if t.renewErr != nil {
		return ports.ReviewLockReply{}, t.renewErr
	}
	return t.renewReply, nil
}

func (t *attributionTestTransport) Release(_ context.Context, grantID string) (ports.ReviewLockReply, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.releaseCalls = append(t.releaseCalls, grantID)
	if t.releaseErr != nil {
		return ports.ReviewLockReply{}, t.releaseErr
	}
	return t.releaseReply, nil
}

func (t *attributionTestTransport) Cancel(_ context.Context, requestID string) (ports.ReviewLockReply, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cancelCalls = append(t.cancelCalls, requestID)
	if t.cancelErr != nil {
		return ports.ReviewLockReply{}, t.cancelErr
	}
	return t.cancelReply, nil
}

func (t *attributionTestTransport) ListLocks(_ context.Context, _ string, cursor string, _ int) (ports.ReviewLockList, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.listCalls++
	if t.listErr != nil {
		return ports.ReviewLockList{}, t.listErr
	}
	if len(t.listPages) == 0 {
		return ports.ReviewLockList{InstallationID: t.instID(), Now: t.clock.Now().UTC()}, nil
	}
	idx := t.listCalls - 1
	if idx >= len(t.listPages) {
		idx = len(t.listPages) - 1
	}
	return t.listPages[idx], nil
}

func mustAttributionFixtures(t *testing.T) (ports.AnchoredRoot, domain.SessionID, domain.RunID, domain.ContextRef, ports.ReviewLockRequestPayload) {
	t.Helper()
	root, err := ports.NewAnchoredRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	if err != nil {
		t.Fatal(err)
	}
	runID, err := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	if err != nil {
		t.Fatal(err)
	}
	projectRef, err := domain.ParseContextRef("aq:git:repo:" + strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := ports.NewReviewLockRequestPayload(sessionID, runID, nil)
	if err != nil {
		t.Fatal(err)
	}
	return root, sessionID, runID, projectRef, payload
}

func makeGrantedRequest(instID string, payload ports.ReviewLockRequestPayload, now time.Time) ports.ReviewLockRequest {
	granted := now
	live := now.Add(5 * time.Minute)
	maxHold := now.Add(24 * time.Hour)
	return ports.ReviewLockRequest{
		InstallationID:   instID,
		LockID:           ports.HaepariReviewResourceID,
		RequestID:        "lreq_attr_01",
		RequestKey:       payload.RequestKey,
		Holder:           payload.Holder,
		State:            ports.ReviewLockStateGranted,
		Sequence:         7,
		GrantID:          "lgrant_attr_01",
		Generation:       3,
		Slot:             0,
		QueuedAt:         now.Add(-time.Second),
		GrantedAt:        &granted,
		LivenessDeadline: &live,
		MaxHoldDeadline:  &maxHold,
		LivenessSeconds:  300,
		MaxHoldSeconds:   86400,
	}
}

func makeQueuedRequest(instID string, payload ports.ReviewLockRequestPayload, now time.Time) ports.ReviewLockRequest {
	return ports.ReviewLockRequest{
		InstallationID: instID,
		LockID:         ports.HaepariReviewResourceID,
		RequestID:      "lreq_attr_01",
		RequestKey:     payload.RequestKey,
		Holder:         payload.Holder,
		State:          ports.ReviewLockStateQueued,
		Sequence:       7,
		Slot:           -1,
		QueuedAt:       now,
	}
}

func TestReviewCoordinatorAttributionCapabilityGateTruncationAndReplay(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 19, 0, 0, 0, time.UTC)
	root, sessionID, runID, projectRef, payload := mustAttributionFixtures(t)
	runRef := "aq:mulgae:run:" + runID.String()

	sixteenRaw := make([]string, 16)
	for i := range sixteenRaw {
		sixteenRaw[i] = fmt.Sprintf("aq:zq7attr:item:%02d", i+1)
	}
	sixteenRefs, err := domain.ParseContextRefs(sixteenRaw)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("with_attribution_v1_truncates_and_warns_once_then_replays_frozen", func(t *testing.T) {
		store := &attrTestStore{}
		clk := &attrTestClock{now: now}
		granted := makeGrantedRequest("inst-attr-01", payload, now)
		reply := ports.ReviewLockReply{
			Receipt: ports.ReviewLockReceipt{
				Operation:  ports.ReviewLockReceiptOperationAcquire,
				RequestID:  granted.RequestID,
				GrantID:    granted.GrantID,
				State:      ports.ReviewLockStateGranted,
				RecordedAt: now,
			},
			Current: granted,
		}
		transport := &attributionTestTransport{
			clock:         clk,
			attributionV1: true,
			acquireErr: &ports.ReviewCoordinationError{
				Reason:    ports.ReviewCoordinationReasonAcquireUncertain,
				Operation: ports.ReviewLockOperationAcquire,
				Retry:     ports.ReviewCoordinationRetryInspectFirst,
				Uncertain: true,
			},
		}
		coord, err := NewReviewCoordinator(store, transport, clk, "", false)
		if err != nil {
			t.Fatal(err)
		}
		var warnings bytes.Buffer
		coord.SetWarningWriter(&warnings)

		req := ReviewAcquireRequest{
			Root:        root,
			SessionID:   sessionID,
			RunID:       runID,
			ProjectRef:  projectRef,
			ContextRefs: sixteenRefs,
		}
		// Initial admission: persists v4, emits exact 1 count-only warning, sends 16 refs.
		_, err = coord.AcquireOrReplay(context.Background(), req)
		if err == nil {
			t.Fatal("expected uncertain acquire error")
		}
		wantWarn := "mulgae: warning: haepari lock attribution truncated; dropped 2\n"
		if warnings.String() != wantWarn {
			t.Fatalf("warnings = %q, want %q", warnings.String(), wantWarn)
		}
		if strings.Contains(warnings.String(), "zq7attr") {
			t.Fatalf("warning leaked ref value: %q", warnings.String())
		}
		wantWire := append([]string{projectRef.RawValue(), runRef}, sixteenRaw[:14]...)
		if !store.hasRecord || store.record.SchemaVersion != artifactwire.HaepariLockIntentSchemaV4 ||
			!store.record.SendAttribution || !slices.Equal(store.record.ContextRefs.RawValues(), wantWire) {
			t.Fatalf("persisted v4 record mismatch: schema=%s send=%t refs=%v", store.record.SchemaVersion, store.record.SendAttribution, store.record.ContextRefs.RawValues())
		}
		if len(transport.acquirePayloads) != 1 || !bytes.Equal(transport.acquirePayloads[0], payload.CanonicalJSON) {
			t.Fatalf("canonical 4-field payload changed: %s vs %s", transport.acquirePayloads[0], payload.CanonicalJSON)
		}
		if !slices.Equal(transport.acquireRefs[0].RawValues(), wantWire) {
			t.Fatalf("acquire refs = %v, want %v", transport.acquireRefs[0].RawValues(), wantWire)
		}

		// Replay after observation timeout with DIFFERENT caller refs/projectRef:
		// must resend exact frozen stored value without recomputing or emitting another warning.
		warnings.Reset()
		transport.acquireErr = nil
		transport.acquireReplies = []ports.ReviewLockReply{reply}
		otherProject, _ := domain.ParseContextRef("aq:git:repo:" + strings.Repeat("f", 64))
		otherRefs, _ := domain.ParseContextRefs([]string{"aq:other:changed:1"})
		replayReq := req
		replayReq.ProjectRef = otherProject
		replayReq.ContextRefs = otherRefs

		outcome, err := coord.AcquireOrReplay(context.Background(), replayReq)
		if err != nil || !outcome.ReplayedIntent {
			t.Fatalf("replay failed: %+v / %v", outcome, err)
		}
		if warnings.Len() != 0 {
			t.Fatalf("replay emitted unexpected warning: %q", warnings.String())
		}
		if len(transport.acquireRefs) != 2 || !slices.Equal(transport.acquireRefs[1].RawValues(), wantWire) {
			t.Fatalf("replay did not resend frozen refs: %v", transport.acquireRefs)
		}
	})

	t.Run("without_attribution_v1_sends_byte_identical_payload_and_zero_warnings", func(t *testing.T) {
		store := &attrTestStore{}
		clk := &attrTestClock{now: now}
		granted := makeGrantedRequest("inst-attr-01", payload, now)
		reply := ports.ReviewLockReply{
			Receipt: ports.ReviewLockReceipt{
				Operation:  ports.ReviewLockReceiptOperationAcquire,
				RequestID:  granted.RequestID,
				GrantID:    granted.GrantID,
				State:      ports.ReviewLockStateGranted,
				RecordedAt: now,
			},
			Current: granted,
		}
		transport := &attributionTestTransport{
			clock:          clk,
			attributionV1:  false,
			acquireReplies: []ports.ReviewLockReply{reply},
		}
		coord, err := NewReviewCoordinator(store, transport, clk, "", false)
		if err != nil {
			t.Fatal(err)
		}
		var warnings bytes.Buffer
		coord.SetWarningWriter(&warnings)

		outcome, err := coord.AcquireOrReplay(context.Background(), ReviewAcquireRequest{
			Root:        root,
			SessionID:   sessionID,
			RunID:       runID,
			ProjectRef:  projectRef,
			ContextRefs: sixteenRefs,
		})
		if err != nil {
			t.Fatalf("AcquireOrReplay without attribution/v1: %v", err)
		}
		if warnings.Len() != 0 {
			t.Fatalf("send_attribution=false must emit zero warnings, got %q", warnings.String())
		}
		if outcome.Record.SchemaVersion != artifactwire.HaepariLockIntentSchemaV4 || outcome.Record.SendAttribution || outcome.Record.ContextRefs.Len() != 0 {
			t.Fatalf("unexpected v4 unattributed record: %+v", outcome.Record)
		}
		if len(transport.acquireRefs) != 1 || transport.acquireRefs[0].Len() != 0 || !bytes.Equal(transport.acquirePayloads[0], payload.CanonicalJSON) {
			t.Fatalf("unattributed acquire must send exact 4-field payload with empty refs")
		}
	})

	t.Run("capability_gain_keeps_v1_v2_and_v4_false_unattributed_on_replay", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			schema string
			drain  ports.ReviewLocalDrainState
		}{
			{"v1", artifactwire.HaepariLockIntentSchemaV1, ""},
			{"v2", artifactwire.HaepariLockIntentSchemaV2, ports.ReviewLocalDrainNotStarted},
			{"v4_false", artifactwire.HaepariLockIntentSchemaV4, ports.ReviewLocalDrainNotStarted},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store := &attrTestStore{
					hasRecord: true,
					record: ports.ReviewLockRecord{
						SchemaVersion:   tc.schema,
						LocalDrainState: tc.drain,
						SessionID:       sessionID,
						RunID:           runID,
						InstallationID:  "inst-attr-01",
						ResourceID:      ports.HaepariReviewResourceID,
						Payload:         payload,
						SendAttribution: false,
						PersistedAt:     now.Add(-time.Minute),
						UpdatedAt:       now.Add(-time.Minute),
					},
				}
				clk := &attrTestClock{now: now}
				granted := makeGrantedRequest("inst-attr-01", payload, now)
				reply := ports.ReviewLockReply{
					Receipt: ports.ReviewLockReceipt{
						Operation:  ports.ReviewLockReceiptOperationAcquire,
						RequestID:  granted.RequestID,
						GrantID:    granted.GrantID,
						State:      ports.ReviewLockStateGranted,
						RecordedAt: now,
					},
					Current: granted,
				}
				transport := &attributionTestTransport{
					clock:          clk,
					attributionV1:  true, // controller gained attribution/v1!
					acquireReplies: []ports.ReviewLockReply{reply},
				}
				coord, err := NewReviewCoordinator(store, transport, clk, "", false)
				if err != nil {
					t.Fatal(err)
				}
				var warnings bytes.Buffer
				coord.SetWarningWriter(&warnings)

				outcome, err := coord.AcquireOrReplay(context.Background(), ReviewAcquireRequest{
					Root:        root,
					SessionID:   sessionID,
					RunID:       runID,
					ProjectRef:  projectRef,
					ContextRefs: sixteenRefs,
				})
				if err != nil || !outcome.ReplayedIntent {
					t.Fatalf("capability gain replay %s failed: %+v / %v", tc.name, outcome, err)
				}
				if warnings.Len() != 0 {
					t.Fatalf("capability gain emitted warning: %q", warnings.String())
				}
				if len(transport.acquireRefs) != 1 || transport.acquireRefs[0].Len() != 0 {
					t.Fatalf("capability gain must keep replay unattributed, sent %v", transport.acquireRefs)
				}
				if outcome.Record.SendAttribution || outcome.Record.ContextRefs.Len() != 0 {
					t.Fatalf("capability gain mutated stored send_attribution: %+v", outcome.Record)
				}
			})
		}
	})
}

func TestReviewCoordinatorCapabilityLossR410(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 19, 0, 0, 0, time.UTC)
	root, sessionID, runID, projectRef, payload := mustAttributionFixtures(t)
	storedRefs, _ := domain.ParseContextRefs([]string{projectRef.RawValue(), "aq:mulgae:run:" + runID.String()})

	makeV4Record := func(drain ports.ReviewLocalDrainState, receipt *ports.ReviewLockReceipt, obs *ports.ReviewLockRequest) ports.ReviewLockRecord {
		return ports.ReviewLockRecord{
			SchemaVersion:   artifactwire.HaepariLockIntentSchemaV4,
			LocalDrainState: drain,
			SessionID:       sessionID,
			RunID:           runID,
			InstallationID:  "inst-attr-01",
			ResourceID:      ports.HaepariReviewResourceID,
			Payload:         payload,
			SendAttribution: true,
			ContextRefs:     storedRefs,
			PersistedAt:     now.Add(-time.Minute),
			UpdatedAt:       now.Add(-time.Minute),
			ObservedReceipt: receipt,
			ObservedRequest: obs,
		}
	}

	t.Run("unreached_absent_fails_closed_without_acquire", func(t *testing.T) {
		clk := &attrTestClock{now: now}
		store := &attrTestStore{hasRecord: true, record: makeV4Record(ports.ReviewLocalDrainNotStarted, nil, nil)}
		transport := &attributionTestTransport{
			clock:         clk,
			attributionV1: false,
			listPages:     []ports.ReviewLockList{{InstallationID: "inst-attr-01", Now: now}},
		}
		coord, _ := NewReviewCoordinator(store, transport, clk, "", false)

		_, err := coord.AcquireOrReplay(context.Background(), ReviewAcquireRequest{Root: root, SessionID: sessionID, RunID: runID})
		var coordErr *ports.ReviewCoordinationError
		if !errors.As(err, &coordErr) || coordErr.Reason != ports.ReviewCoordinationReasonCapabilityUnsupported || coordErr.Retry != ports.ReviewCoordinationRetryInspectFirst || !coordErr.Uncertain {
			t.Fatalf("expected fail-closed capability_unsupported inspect_first, got %+v (%v)", coordErr, err)
		}
		if len(transport.acquirePayloads) != 0 || len(transport.waitCalls) != 0 || len(transport.renewCalls) != 0 || len(transport.releaseCalls) != 0 || len(transport.cancelCalls) != 0 {
			t.Fatalf("absent capability loss issued forbidden mutation: acquire=%d wait=%d renew=%d release=%d cancel=%d",
				len(transport.acquirePayloads), len(transport.waitCalls), len(transport.renewCalls), len(transport.releaseCalls), len(transport.cancelCalls))
		}
	})

	t.Run("multipage_queued_continues_via_wait_without_acquire_or_synthetic_receipt", func(t *testing.T) {
		clk := &attrTestClock{now: now}
		store := &attrTestStore{hasRecord: true, record: makeV4Record(ports.ReviewLocalDrainNotStarted, nil, nil)}
		otherRun, _ := domain.ParseRunID("r_019f596a-cf80-7c67-b265-f37053d51ccf")
		otherPayload, _ := ports.NewReviewLockRequestPayload(sessionID, otherRun, nil)
		otherRow := makeQueuedRequest("inst-attr-01", otherPayload, now.Add(-10*time.Second))
		otherRow.RequestID = "lreq_other"
		otherRow.Sequence = 1

		queuedRow := makeQueuedRequest("inst-attr-01", payload, now)
		grantedRow := makeGrantedRequest("inst-attr-01", payload, now.Add(time.Second))
		waitReply := ports.ReviewLockReply{
			Receipt: ports.ReviewLockReceipt{
				Operation:  ports.ReviewLockReceiptOperationClaim,
				RequestID:  grantedRow.RequestID,
				GrantID:    grantedRow.GrantID,
				State:      ports.ReviewLockStateGranted,
				RecordedAt: now.Add(time.Second),
			},
			Current: grantedRow,
		}
		transport := &attributionTestTransport{
			clock:         clk,
			attributionV1: false,
			listPages: []ports.ReviewLockList{
				{InstallationID: "inst-attr-01", Now: now, Requests: []ports.ReviewLockRequest{otherRow}, More: true, NextCursor: "cursor-page-2"},
				{InstallationID: "inst-attr-01", Now: now, Requests: []ports.ReviewLockRequest{queuedRow}, More: false},
			},
			waitReply: waitReply,
		}
		coord, _ := NewReviewCoordinator(store, transport, clk, "", false)

		outcome, err := coord.acquireOwnedGrant(context.Background(), ReviewAcquireRequest{Root: root, SessionID: sessionID, RunID: runID}, time.Minute)
		if err != nil {
			t.Fatalf("acquireOwnedGrant multi-page queued failed: %v", err)
		}
		if len(transport.acquirePayloads) != 0 {
			t.Fatalf("capability loss must never call Acquire, got %d", len(transport.acquirePayloads))
		}
		if transport.listCalls != 2 || !slices.Equal(transport.waitCalls, []string{queuedRow.RequestID}) {
			t.Fatalf("expected 2 list pages and Wait(%s), got list=%d wait=%v", queuedRow.RequestID, transport.listCalls, transport.waitCalls)
		}
		if outcome.Grant == nil || outcome.Grant.GrantID != grantedRow.GrantID || store.record.ObservedReceipt == nil || store.record.ObservedReceipt.Operation != ports.ReviewLockReceiptOperationClaim {
			t.Fatalf("unexpected outcome/record: grant=%+v receipt=%+v", outcome.Grant, store.record.ObservedReceipt)
		}
	})

	t.Run("granted_with_advanced_liveness_deadline_renews_without_acquire", func(t *testing.T) {
		clk := &attrTestClock{now: now}
		initialGranted := makeGrantedRequest("inst-attr-01", payload, now.Add(-30*time.Second))
		initialReceipt := ports.ReviewLockReceipt{
			Operation:  ports.ReviewLockReceiptOperationAcquire,
			RequestID:  initialGranted.RequestID,
			GrantID:    initialGranted.GrantID,
			State:      ports.ReviewLockStateGranted,
			RecordedAt: now.Add(-30 * time.Second),
		}
		store := &attrTestStore{hasRecord: true, record: makeV4Record(ports.ReviewLocalDrainNotStarted, &initialReceipt, &initialGranted)}

		// liveness_deadline advanced on an earlier renewal: MUST be accepted!
		renewedOnList := initialGranted
		advancedLive := initialGranted.LivenessDeadline.Add(time.Minute)
		renewedOnList.LivenessDeadline = &advancedLive

		renewedAfterRenew := renewedOnList
		furtherLive := advancedLive.Add(time.Minute)
		renewedAfterRenew.LivenessDeadline = &furtherLive

		transport := &attributionTestTransport{
			clock:         clk,
			attributionV1: false,
			listPages:     []ports.ReviewLockList{{InstallationID: "inst-attr-01", Now: now, Requests: []ports.ReviewLockRequest{renewedOnList}}},
			renewReply: ports.ReviewLockReply{
				Receipt: ports.ReviewLockReceipt{
					Operation:  ports.ReviewLockReceiptOperationRenew,
					RequestID:  renewedAfterRenew.RequestID,
					GrantID:    renewedAfterRenew.GrantID,
					State:      ports.ReviewLockStateGranted,
					RecordedAt: now,
				},
				Current: renewedAfterRenew,
			},
		}
		coord, _ := NewReviewCoordinator(store, transport, clk, "", false)

		outcome, err := coord.acquireOwnedGrant(context.Background(), ReviewAcquireRequest{Root: root, SessionID: sessionID, RunID: runID}, time.Minute)
		if err != nil {
			t.Fatalf("capability loss granted renew failed: %v", err)
		}
		if len(transport.acquirePayloads) != 0 || !slices.Equal(transport.renewCalls, []string{initialGranted.GrantID}) {
			t.Fatalf("expected zero Acquire and Renew(%s), got acquire=%d renew=%v", initialGranted.GrantID, len(transport.acquirePayloads), transport.renewCalls)
		}
		if outcome.Grant == nil || !outcome.Grant.LivenessDeadline.Equal(furtherLive) {
			t.Fatalf("unexpected renewed grant: %+v", outcome.Grant)
		}
	})

	t.Run("terminal_with_recorded_paired_receipt_recognized_without_wait_or_acquire", func(t *testing.T) {
		clk := &attrTestClock{now: now}
		ended := now.Add(-10 * time.Second)
		released := makeGrantedRequest("inst-attr-01", payload, now.Add(-time.Minute))
		released.State = ports.ReviewLockStateReleased
		released.EndedAt = &ended
		receipt := ports.ReviewLockReceipt{
			Operation:  ports.ReviewLockReceiptOperationRelease,
			RequestID:  released.RequestID,
			GrantID:    released.GrantID,
			State:      ports.ReviewLockStateReleased,
			RecordedAt: ended,
		}
		store := &attrTestStore{hasRecord: true, record: makeV4Record(ports.ReviewLocalDrainVerified, &receipt, &released)}
		transport := &attributionTestTransport{
			clock:         clk,
			attributionV1: false,
			listPages:     []ports.ReviewLockList{{InstallationID: "inst-attr-01", Now: now, Requests: []ports.ReviewLockRequest{released}}},
		}
		coord, _ := NewReviewCoordinator(store, transport, clk, "", false)

		outcome, err := coord.AcquireOrReplay(context.Background(), ReviewAcquireRequest{Root: root, SessionID: sessionID, RunID: runID})
		if err != nil {
			t.Fatalf("terminal with paired receipt failed: %v", err)
		}
		if outcome.Reply.Current.State != ports.ReviewLockStateReleased || outcome.Reply.Receipt.Operation != ports.ReviewLockReceiptOperationRelease {
			t.Fatalf("unexpected terminal reply: %+v", outcome.Reply)
		}
		if len(transport.acquirePayloads) != 0 || len(transport.waitCalls) != 0 {
			t.Fatalf("terminal row must never call acquire or wait: acquire=%d wait=%d", len(transport.acquirePayloads), len(transport.waitCalls))
		}
	})

	t.Run("terminal_without_recorded_receipt_fails_closed_no_wait_no_synthetic_receipt", func(t *testing.T) {
		clk := &attrTestClock{now: now}
		ended := now.Add(-10 * time.Second)
		released := makeGrantedRequest("inst-attr-01", payload, now.Add(-time.Minute))
		released.State = ports.ReviewLockStateReleased
		released.EndedAt = &ended
		// Original acquire reply was lost -> ObservedReceipt/ObservedRequest nil.
		store := &attrTestStore{hasRecord: true, record: makeV4Record(ports.ReviewLocalDrainNotStarted, nil, nil)}
		transport := &attributionTestTransport{
			clock:         clk,
			attributionV1: false,
			listPages:     []ports.ReviewLockList{{InstallationID: "inst-attr-01", Now: now, Requests: []ports.ReviewLockRequest{released}}},
		}
		coord, _ := NewReviewCoordinator(store, transport, clk, "", false)

		_, err := coord.AcquireOrReplay(context.Background(), ReviewAcquireRequest{Root: root, SessionID: sessionID, RunID: runID})
		var coordErr *ports.ReviewCoordinationError
		if !errors.As(err, &coordErr) || coordErr.Reason != ports.ReviewCoordinationReasonAcquireUncertain || coordErr.Retry != ports.ReviewCoordinationRetryInspectFirst {
			t.Fatalf("expected fail-closed acquire_uncertain inspect_first, got %+v (%v)", coordErr, err)
		}
		if len(transport.acquirePayloads) != 0 || len(transport.waitCalls) != 0 || len(transport.releaseCalls) != 0 || len(transport.cancelCalls) != 0 {
			t.Fatalf("terminal without receipt must not call acquire/wait/release/cancel")
		}
		if store.record.ObservedReceipt != nil || store.record.ObservedRequest != nil {
			t.Fatalf("must never fabricate synthetic ReviewLockReceipt: %+v", store.record)
		}
		if store.record.HasPairedTerminalObservation() {
			t.Fatal("protected intent without receipt must not become cleanup-eligible")
		}
	})

	t.Run("settle_local_drain_guard_applies_to_both_release_and_cancel", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			drain       ports.ReviewLocalDrainState
			abandon     bool
			wantAllowed bool
		}{
			{"unverified_release_refused", ports.ReviewLocalDrainUnverified, false, false},
			{"unverified_cancel_refused", ports.ReviewLocalDrainUnverified, true, false},
			{"verified_release_allowed", ports.ReviewLocalDrainVerified, false, true},
			{"verified_cancel_allowed", ports.ReviewLocalDrainVerified, true, true},
			{"not_started_release_allowed", ports.ReviewLocalDrainNotStarted, false, true},
			{"not_started_cancel_allowed", ports.ReviewLocalDrainNotStarted, true, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clk := &attrTestClock{now: now}
				granted := makeGrantedRequest("inst-attr-01", payload, now.Add(-time.Minute))
				ended := now
				terminal := granted
				terminal.State = ports.ReviewLockStateReleased
				terminal.EndedAt = &ended
				op := ports.ReviewLockReceiptOperationRelease
				if tc.abandon {
					op = ports.ReviewLockReceiptOperationCancel
				}
				termReply := ports.ReviewLockReply{
					Receipt: ports.ReviewLockReceipt{
						Operation:  op,
						RequestID:  terminal.RequestID,
						GrantID:    terminal.GrantID,
						State:      ports.ReviewLockStateReleased,
						RecordedAt: ended,
					},
					Current: terminal,
				}
				store := &attrTestStore{hasRecord: true, record: makeV4Record(tc.drain, nil, nil)}
				transport := &attributionTestTransport{
					clock:         clk,
					attributionV1: false,
					listPages:     []ports.ReviewLockList{{InstallationID: "inst-attr-01", Now: now, Requests: []ports.ReviewLockRequest{granted}}},
					releaseReply:  termReply,
					cancelReply:   termReply,
				}
				coord, _ := NewReviewCoordinator(store, transport, clk, "", false)

				_, err := coord.SettleIntent(context.Background(), ReviewAcquireRequest{Root: root, SessionID: sessionID, RunID: runID}, tc.abandon)
				if !tc.wantAllowed {
					var coordErr *ports.ReviewCoordinationError
					if !errors.As(err, &coordErr) || coordErr.Reason != ports.ReviewCoordinationReasonLocalDrainUnverified {
						t.Fatalf("expected local_drain_unverified, got %+v (%v)", coordErr, err)
					}
					if len(transport.releaseCalls) != 0 || len(transport.cancelCalls) != 0 || len(transport.acquirePayloads) != 0 {
						t.Fatalf("unverified drain issued mutation: release=%d cancel=%d acquire=%d", len(transport.releaseCalls), len(transport.cancelCalls), len(transport.acquirePayloads))
					}
					return
				}
				if err != nil {
					t.Fatalf("expected settlement allowed, got %v", err)
				}
				if len(transport.acquirePayloads) != 0 {
					t.Fatal("capability-loss settlement called Acquire")
				}
				if tc.abandon && len(transport.cancelCalls) != 1 || !tc.abandon && len(transport.releaseCalls) != 1 {
					t.Fatalf("unexpected disposition calls: release=%v cancel=%v", transport.releaseCalls, transport.cancelCalls)
				}
				if !store.record.HasPairedTerminalObservation() {
					t.Fatalf("settlement did not persist paired terminal receipt: %+v", store.record)
				}
			})
		}
	})

	t.Run("multiple_matches_fails_closed_without_mutation", func(t *testing.T) {
		clk := &attrTestClock{now: now}
		store := &attrTestStore{hasRecord: true, record: makeV4Record(ports.ReviewLocalDrainNotStarted, nil, nil)}
		row1 := makeQueuedRequest("inst-attr-01", payload, now)
		row1.Sequence = 1
		row2 := makeQueuedRequest("inst-attr-01", payload, now)
		row2.RequestID = "lreq_dup_02"
		row2.Sequence = 2
		transport := &attributionTestTransport{
			clock:         clk,
			attributionV1: false,
			listPages: []ports.ReviewLockList{
				{InstallationID: "inst-attr-01", Now: now, Requests: []ports.ReviewLockRequest{row1}, More: true, NextCursor: "cursor-2"},
				{InstallationID: "inst-attr-01", Now: now, Requests: []ports.ReviewLockRequest{row2}, More: false},
			},
		}
		coord, _ := NewReviewCoordinator(store, transport, clk, "", false)

		_, err := coord.AcquireOrReplay(context.Background(), ReviewAcquireRequest{Root: root, SessionID: sessionID, RunID: runID})
		var coordErr *ports.ReviewCoordinationError
		if !errors.As(err, &coordErr) || coordErr.Reason != ports.ReviewCoordinationReasonProtocolIncompatible {
			t.Fatalf("expected protocol_incompatible on duplicate matches, got %+v (%v)", coordErr, err)
		}
		if len(transport.acquirePayloads) != 0 || len(transport.waitCalls) != 0 || len(transport.releaseCalls) != 0 || len(transport.cancelCalls) != 0 {
			t.Fatal("duplicate matches issued mutation")
		}
	})

	t.Run("every_immutable_field_mismatch_fails_closed_without_mutation", func(t *testing.T) {
		baseGranted := makeGrantedRequest("inst-attr-01", payload, now.Add(-time.Minute))
		baseReceipt := ports.ReviewLockReceipt{
			Operation:  ports.ReviewLockReceiptOperationAcquire,
			RequestID:  baseGranted.RequestID,
			GrantID:    baseGranted.GrantID,
			State:      ports.ReviewLockStateGranted,
			RecordedAt: now.Add(-time.Minute),
		}
		mutations := []struct {
			name   string
			mutate func(*ports.ReviewLockRequest)
		}{
			{"holder", func(r *ports.ReviewLockRequest) { r.Holder = "mulgae:other:holder" }},
			{"request_id", func(r *ports.ReviewLockRequest) { r.RequestID = "lreq_different" }},
			{"sequence", func(r *ports.ReviewLockRequest) { r.Sequence = baseGranted.Sequence + 1 }},
			{"grant_id", func(r *ports.ReviewLockRequest) { r.GrantID = "lgrant_different" }},
			{"generation", func(r *ports.ReviewLockRequest) { r.Generation = baseGranted.Generation + 1 }},
			{"granted_at", func(r *ports.ReviewLockRequest) {
				t2 := baseGranted.GrantedAt.Add(time.Second)
				r.GrantedAt = &t2
			}},
			{"max_hold_deadline", func(r *ports.ReviewLockRequest) {
				t2 := baseGranted.MaxHoldDeadline.Add(time.Second)
				r.MaxHoldDeadline = &t2
			}},
			{"max_hold_seconds", func(r *ports.ReviewLockRequest) { r.MaxHoldSeconds = baseGranted.MaxHoldSeconds + 1 }},
			{"liveness_seconds", func(r *ports.ReviewLockRequest) { r.LivenessSeconds = baseGranted.LivenessSeconds + 1 }},
			{"backward_liveness_deadline", func(r *ports.ReviewLockRequest) {
				t2 := baseGranted.LivenessDeadline.Add(-time.Second)
				r.LivenessDeadline = &t2
			}},
			{"state_regressed_to_queued", func(r *ports.ReviewLockRequest) {
				r.State = ports.ReviewLockStateQueued
				r.Slot = -1
				r.GrantID = ""
				r.Generation = 0
				r.GrantedAt = nil
				r.LivenessDeadline = nil
				r.MaxHoldDeadline = nil
			}},
		}
		for _, tc := range mutations {
			t.Run(tc.name, func(t *testing.T) {
				clk := &attrTestClock{now: now}
				orig := baseGranted
				rec := makeV4Record(ports.ReviewLocalDrainNotStarted, &baseReceipt, &orig)
				store := &attrTestStore{hasRecord: true, record: rec}
				row := baseGranted
				tc.mutate(&row)
				transport := &attributionTestTransport{
					clock:         clk,
					attributionV1: false,
					listPages:     []ports.ReviewLockList{{InstallationID: "inst-attr-01", Now: now, Requests: []ports.ReviewLockRequest{row}}},
				}
				coord, _ := NewReviewCoordinator(store, transport, clk, "", false)

				_, err := coord.AcquireOrReplay(context.Background(), ReviewAcquireRequest{Root: root, SessionID: sessionID, RunID: runID})
				var coordErr *ports.ReviewCoordinationError
				if !errors.As(err, &coordErr) || coordErr.Reason != ports.ReviewCoordinationReasonProtocolIncompatible {
					t.Fatalf("%s: expected protocol_incompatible, got %+v (%v)", tc.name, coordErr, err)
				}
				if len(transport.acquirePayloads) != 0 || len(transport.renewCalls) != 0 || len(transport.releaseCalls) != 0 || len(transport.cancelCalls) != 0 {
					t.Fatalf("%s: field mismatch issued forbidden mutation", tc.name)
				}
			})
		}
	})

	t.Run("queued_prior_observation_wait_sequence_mismatch_fails_closed", func(t *testing.T) {
		clk := &attrTestClock{now: now}
		queuedPrior := makeQueuedRequest("inst-attr-01", payload, now.Add(-10*time.Second))
		queuedReceipt := ports.ReviewLockReceipt{
			Operation:  ports.ReviewLockReceiptOperationAcquire,
			RequestID:  queuedPrior.RequestID,
			State:      ports.ReviewLockStateQueued,
			RecordedAt: now.Add(-10 * time.Second),
		}
		store := &attrTestStore{hasRecord: true, record: makeV4Record(ports.ReviewLocalDrainNotStarted, &queuedReceipt, &queuedPrior)}

		// locks.list returns the verified queued row (sequence=7), while
		// lock.wait tampers with sequence (sequence=8) on the same request_id.
		tamperedGranted := makeGrantedRequest("inst-attr-01", payload, now)
		tamperedGranted.Sequence = queuedPrior.Sequence + 1
		waitReply := ports.ReviewLockReply{
			Receipt: ports.ReviewLockReceipt{
				Operation:  ports.ReviewLockReceiptOperationClaim,
				RequestID:  tamperedGranted.RequestID,
				GrantID:    tamperedGranted.GrantID,
				State:      ports.ReviewLockStateGranted,
				RecordedAt: now,
			},
			Current: tamperedGranted,
		}
		transport := &attributionTestTransport{
			clock:         clk,
			attributionV1: false,
			listPages:     []ports.ReviewLockList{{InstallationID: "inst-attr-01", Now: now, Requests: []ports.ReviewLockRequest{queuedPrior}}},
			waitReply:     waitReply,
		}
		coord, _ := NewReviewCoordinator(store, transport, clk, "", false)

		outcome, err := coord.acquireOwnedGrant(context.Background(), ReviewAcquireRequest{Root: root, SessionID: sessionID, RunID: runID}, time.Minute)
		if err == nil {
			t.Fatalf("expected sequence-mismatched wait reply to fail closed, got grant %+v", outcome.Grant)
		}
		var coordErr *ports.ReviewCoordinationError
		if !errors.As(err, &coordErr) || coordErr.Reason != ports.ReviewCoordinationReasonProtocolIncompatible {
			t.Fatalf("expected protocol_incompatible, got %+v (%v)", coordErr, err)
		}
		if outcome.Grant != nil {
			t.Fatalf("must not return grant on wait sequence mismatch: %+v", outcome.Grant)
		}
		if store.record.ObservedRequest == nil || store.record.ObservedRequest.State != ports.ReviewLockStateQueued || store.record.ObservedRequest.Sequence != queuedPrior.Sequence {
			t.Fatalf("tampered grant must not be persisted: %+v", store.record.ObservedRequest)
		}
		if len(transport.acquirePayloads) != 0 {
			t.Fatalf("must not call acquire, got %d", len(transport.acquirePayloads))
		}
	})

	t.Run("list_failure_does_not_trigger_settle_intent_or_mutations", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"deadline_exceeded", context.DeadlineExceeded},
			{"controller_unreachable", &ports.ReviewCoordinationError{
				Reason:    ports.ReviewCoordinationReasonControllerUnreachable,
				Operation: ports.ReviewLockOperationList,
				Retry:     ports.ReviewCoordinationRetryWhenAvailable,
				Uncertain: false,
				Message:   "socket dial failed",
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clk := &attrTestClock{now: now}
				store := &attrTestStore{hasRecord: true, record: makeV4Record(ports.ReviewLocalDrainNotStarted, nil, nil)}
				transport := &attributionTestTransport{
					clock:         clk,
					attributionV1: false,
					listErr:       tc.err,
				}
				coord, _ := NewReviewCoordinator(store, transport, clk, "", false)

				_, err := coord.acquireOwnedGrant(context.Background(), ReviewAcquireRequest{Root: root, SessionID: sessionID, RunID: runID}, time.Minute)
				if err == nil {
					t.Fatal("expected locks.list failure to fail closed")
				}
				if transport.listCalls != 1 {
					t.Fatalf("expected exactly 1 locks.list call (no SettleIntent retry), got %d", transport.listCalls)
				}
				if len(transport.acquirePayloads) != 0 || len(transport.releaseCalls) != 0 || len(transport.cancelCalls) != 0 || len(transport.renewCalls) != 0 || len(transport.waitCalls) != 0 {
					t.Fatalf("locks.list failure triggered forbidden mutations: acquire=%d release=%d cancel=%d renew=%d wait=%d",
						len(transport.acquirePayloads), len(transport.releaseCalls), len(transport.cancelCalls), len(transport.renewCalls), len(transport.waitCalls))
				}
				if !store.hasRecord || store.record.SchemaVersion != artifactwire.HaepariLockIntentSchemaV4 || store.record.ObservedReceipt != nil {
					t.Fatalf("persisted intent unexpectedly altered: %+v", store.record)
				}
			})
		}
	})

	t.Run("cursor_cycle_A_B_A_fails_closed_without_mutation", func(t *testing.T) {
		clk := &attrTestClock{now: now}
		store := &attrTestStore{hasRecord: true, record: makeV4Record(ports.ReviewLocalDrainNotStarted, nil, nil)}
		otherRun, _ := domain.ParseRunID("r_019f596a-cf80-7c67-b265-f37053d51ccf")
		otherPayload, _ := ports.NewReviewLockRequestPayload(sessionID, otherRun, nil)
		row1 := makeQueuedRequest("inst-attr-01", otherPayload, now.Add(-30*time.Second))
		row1.RequestID = "lreq_page_1"
		row1.Sequence = 1
		row2 := makeQueuedRequest("inst-attr-01", otherPayload, now.Add(-20*time.Second))
		row2.RequestID = "lreq_page_2"
		row2.Sequence = 2
		row3 := makeQueuedRequest("inst-attr-01", otherPayload, now.Add(-10*time.Second))
		row3.RequestID = "lreq_page_3"
		row3.Sequence = 3
		transport := &attributionTestTransport{
			clock:         clk,
			attributionV1: false,
			listPages: []ports.ReviewLockList{
				{InstallationID: "inst-attr-01", Now: now, Requests: []ports.ReviewLockRequest{row1}, More: true, NextCursor: "cursor-A"},
				{InstallationID: "inst-attr-01", Now: now, Requests: []ports.ReviewLockRequest{row2}, More: true, NextCursor: "cursor-B"},
				{InstallationID: "inst-attr-01", Now: now, Requests: []ports.ReviewLockRequest{row3}, More: true, NextCursor: "cursor-A"},
			},
		}
		coord, _ := NewReviewCoordinator(store, transport, clk, "", false)

		_, err := coord.AcquireOrReplay(context.Background(), ReviewAcquireRequest{Root: root, SessionID: sessionID, RunID: runID})
		var coordErr *ports.ReviewCoordinationError
		if !errors.As(err, &coordErr) || coordErr.Reason != ports.ReviewCoordinationReasonProtocolIncompatible {
			t.Fatalf("expected protocol_incompatible on A->B->A cursor cycle, got %+v (%v)", coordErr, err)
		}
		if transport.listCalls != 3 {
			t.Fatalf("expected 3 list calls before detecting A->B->A cycle, got %d", transport.listCalls)
		}
		if len(transport.acquirePayloads) != 0 || len(transport.waitCalls) != 0 || len(transport.renewCalls) != 0 || len(transport.releaseCalls) != 0 || len(transport.cancelCalls) != 0 {
			t.Fatalf("cursor cycle issued forbidden mutation: acquire=%d wait=%d renew=%d release=%d cancel=%d",
				len(transport.acquirePayloads), len(transport.waitCalls), len(transport.renewCalls), len(transport.releaseCalls), len(transport.cancelCalls))
		}
	})
}

func TestReviewCoordinatorBorrowedGrantSendsNoAcquireOrAttributionWarning(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 19, 0, 0, 0, time.UTC)
	root, sessionID, runID, projectRef, payload := mustAttributionFixtures(t)
	sixteenRaw := make([]string, 16)
	for i := range sixteenRaw {
		sixteenRaw[i] = fmt.Sprintf("aq:borrow:item:%02d", i+1)
	}
	sixteenRefs, _ := domain.ParseContextRefs(sixteenRaw)

	parentGrant := makeGrantedRequest("inst-attr-01", payload, now)
	rawGrant := fmt.Sprintf(`{"installation_id":"inst-attr-01","lock_id":"mulgae-review","grant_id":%q,"generation":%d}`, parentGrant.GrantID, parentGrant.Generation)

	clk := &attrTestClock{now: now}
	store := &attrTestStore{}
	transport := &attributionTestTransport{
		clock:         clk,
		attributionV1: true,
		listPages:     []ports.ReviewLockList{{InstallationID: "inst-attr-01", Now: now, Requests: []ports.ReviewLockRequest{parentGrant}}},
	}
	coord, err := NewReviewCoordinator(store, transport, clk, rawGrant, true)
	if err != nil {
		t.Fatal(err)
	}
	var warnings bytes.Buffer
	coord.SetWarningWriter(&warnings)

	borrowed, err := coord.startReview(context.Background(), ReviewAcquireRequest{
		Root:        root,
		SessionID:   sessionID,
		RunID:       runID,
		ProjectRef:  projectRef,
		ContextRefs: sixteenRefs,
	}, time.Minute)
	if err != nil {
		t.Fatalf("startReview borrowed failed: %v", err)
	}
	_, _ = borrowed.finish(context.Background(), true)

	if len(transport.acquirePayloads) != 0 {
		t.Fatalf("borrowed grant must send zero Acquire requests, got %d", len(transport.acquirePayloads))
	}
	if warnings.Len() != 0 {
		t.Fatalf("borrowed grant must emit zero truncation warnings, got %q", warnings.String())
	}
	if store.record.SchemaVersion != artifactwire.HaepariLockIntentSchemaV3 || store.record.SendAttribution || store.record.ContextRefs.Len() != 0 {
		t.Fatalf("borrowed record must stay v3 with zero attribution: %+v", store.record)
	}
}
