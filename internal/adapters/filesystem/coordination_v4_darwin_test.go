//go:build darwin && arm64

package filesystem

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

func coordinationV4Fixture(t *testing.T) ([]byte, ports.ReviewLockRecord) {
	t.Helper()
	data, err := os.ReadFile("testdata/haepari-lock-intent-v4.json")
	if err != nil {
		t.Fatal(err)
	}
	session, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	run, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	record, err := decodeCoordinationIntentWire(data, session, run)
	if err != nil {
		t.Fatal(err)
	}
	return data, record
}

func TestCoordinationIntentStoreV4ValidationAndCompatibility(t *testing.T) {
	t.Parallel()
	data, record := coordinationV4Fixture(t)
	if record.SchemaVersion != artifactwire.HaepariLockIntentSchemaV4 ||
		record.LocalDrainState != ports.ReviewLocalDrainNotStarted ||
		!record.SendAttribution ||
		record.ContextRefs.Len() != 2 {
		t.Fatalf("invalid canonical v4 fixture: %+v", record)
	}

	for _, state := range []ports.ReviewLocalDrainState{ports.ReviewLocalDrainNotStarted, ports.ReviewLocalDrainUnverified, ports.ReviewLocalDrainVerified} {
		candidate := record
		candidate.LocalDrainState = state
		encoded, err := encodeCoordinationIntentWire(candidate)
		if err != nil {
			t.Fatalf("encode v4 %s: %v", state, err)
		}
		decoded, err := decodeCoordinationIntentWire(encoded, record.SessionID, record.RunID)
		if err != nil || decoded.LocalDrainState != state || !decoded.SendAttribution || !decoded.ContextRefs.Equal(record.ContextRefs) {
			t.Fatalf("round trip v4 %s: %+v / %v", state, decoded, err)
		}
	}

	for _, sendAttr := range []bool{false, true} {
		candidate := record
		candidate.SendAttribution = sendAttr
		candidate.ContextRefs = domain.ConstrainedContextRefs{}
		encoded, err := encodeCoordinationIntentWire(candidate)
		if err != nil {
			t.Fatalf("encode empty refs send=%t: %v", sendAttr, err)
		}
		if bytes.Contains(encoded, []byte(`"context_refs"`)) {
			t.Fatalf("empty context_refs must be omitted (send=%t), got: %s", sendAttr, encoded)
		}
		decoded, err := decodeCoordinationIntentWire(encoded, record.SessionID, record.RunID)
		if err != nil || decoded.SendAttribution != sendAttr || decoded.ContextRefs.Len() != 0 {
			t.Fatalf("decode empty refs send=%t: %+v / %v", sendAttr, decoded, err)
		}
	}

	base := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &base); err != nil {
		t.Fatal(err)
	}
	cloneBase := func() map[string]json.RawMessage {
		out := make(map[string]json.RawMessage, len(base))
		for k, v := range base {
			out[k] = v
		}
		return out
	}
	over256 := `"aq:` + strings.Repeat("a", 32) + `:` + strings.Repeat("b", 32) + `:` + strings.Repeat("c", 188) + `"`
	seventeen := make([]string, 17)
	for i := range seventeen {
		seventeen[i] = fmt.Sprintf("aq:test:k:%02d", i+1)
	}
	seventeenJSON, _ := json.Marshal(seventeen)

	invalidCases := []struct {
		name   string
		mutate func(map[string]json.RawMessage)
	}{
		{"missing_send_attribution", func(m map[string]json.RawMessage) { delete(m, "send_attribution") }},
		{"null_send_attribution", func(m map[string]json.RawMessage) { m["send_attribution"] = json.RawMessage(`null`) }},
		{"string_send_attribution", func(m map[string]json.RawMessage) { m["send_attribution"] = json.RawMessage(`"true"`) }},
		{"false_with_refs", func(m map[string]json.RawMessage) { m["send_attribution"] = json.RawMessage(`false`) }},
		{"false_with_empty_array", func(m map[string]json.RawMessage) {
			m["send_attribution"] = json.RawMessage(`false`)
			m["context_refs"] = json.RawMessage(`[]`)
		}},
		{"false_with_null_refs", func(m map[string]json.RawMessage) {
			m["send_attribution"] = json.RawMessage(`false`)
			m["context_refs"] = json.RawMessage(`null`)
		}},
		{"true_with_empty_array", func(m map[string]json.RawMessage) { m["context_refs"] = json.RawMessage(`[]`) }},
		{"true_with_null_refs", func(m map[string]json.RawMessage) { m["context_refs"] = json.RawMessage(`null`) }},
		{"non_string_element_null", func(m map[string]json.RawMessage) { m["context_refs"] = json.RawMessage(`["aq:a:b:1",null]`) }},
		{"non_string_element_number", func(m map[string]json.RawMessage) { m["context_refs"] = json.RawMessage(`[123]`) }},
		{"duplicate_refs", func(m map[string]json.RawMessage) { m["context_refs"] = json.RawMessage(`["aq:a:b:1","aq:a:b:1"]`) }},
		{"invalid_grammar", func(m map[string]json.RawMessage) { m["context_refs"] = json.RawMessage(`["not-a-ref"]`) }},
		{"over_256_bytes", func(m map[string]json.RawMessage) { m["context_refs"] = json.RawMessage(`[` + over256 + `]`) }},
		{"seventeen_refs", func(m map[string]json.RawMessage) { m["context_refs"] = json.RawMessage(seventeenJSON) }},
		{"case_variant_send_attribution", func(m map[string]json.RawMessage) {
			delete(m, "send_attribution")
			m["Send_Attribution"] = json.RawMessage(`true`)
		}},
		{"case_variant_context_refs", func(m map[string]json.RawMessage) {
			delete(m, "context_refs")
			m["Context_Refs"] = json.RawMessage(`["aq:a:b:1"]`)
		}},
		{"unknown_field", func(m map[string]json.RawMessage) { m["extra"] = json.RawMessage(`1`) }},
		{"missing_local_drain_state", func(m map[string]json.RawMessage) { delete(m, "local_drain_state") }},
		{"nested_case_variant_payload_holder", func(m map[string]json.RawMessage) {
			var p map[string]json.RawMessage
			_ = json.Unmarshal(m["payload"], &p)
			p["Holder"] = p["holder"]
			delete(p, "holder")
			m["payload"], _ = json.Marshal(p)
		}},
		{"nested_case_variant_observed_receipt_state", func(m map[string]json.RawMessage) {
			granted := record.PersistedAt.Add(time.Second)
			live, maximum := granted.Add(30*time.Second), granted.Add(time.Hour)
			withObs := record
			withObs.ObservedReceipt = &ports.ReviewLockReceipt{Operation: ports.ReviewLockReceiptOperationAcquire, RequestID: "lreq_01", GrantID: "lgrant_01", State: ports.ReviewLockStateGranted, RecordedAt: granted}
			withObs.ObservedRequest = &ports.ReviewLockRequest{InstallationID: record.InstallationID, LockID: record.ResourceID, RequestID: "lreq_01", RequestKey: record.Payload.RequestKey, Holder: record.Payload.Holder, State: ports.ReviewLockStateGranted, Sequence: 1, GrantID: "lgrant_01", Generation: 1, Slot: 0, QueuedAt: record.PersistedAt, GrantedAt: &granted, LivenessDeadline: &live, MaxHoldDeadline: &maximum, LivenessSeconds: 30, MaxHoldSeconds: 3600}
			enc, _ := encodeCoordinationIntentWire(withObs)
			var full map[string]json.RawMessage
			_ = json.Unmarshal(enc, &full)
			var r map[string]json.RawMessage
			_ = json.Unmarshal(full["observed_receipt"], &r)
			r["State"] = r["state"]
			delete(r, "state")
			m["observed_receipt"], _ = json.Marshal(r)
			m["observed_request"] = full["observed_request"]
		}},
		{"nested_case_variant_observed_request_grant_id", func(m map[string]json.RawMessage) {
			granted := record.PersistedAt.Add(time.Second)
			live, maximum := granted.Add(30*time.Second), granted.Add(time.Hour)
			withObs := record
			withObs.ObservedReceipt = &ports.ReviewLockReceipt{Operation: ports.ReviewLockReceiptOperationAcquire, RequestID: "lreq_01", GrantID: "lgrant_01", State: ports.ReviewLockStateGranted, RecordedAt: granted}
			withObs.ObservedRequest = &ports.ReviewLockRequest{InstallationID: record.InstallationID, LockID: record.ResourceID, RequestID: "lreq_01", RequestKey: record.Payload.RequestKey, Holder: record.Payload.Holder, State: ports.ReviewLockStateGranted, Sequence: 1, GrantID: "lgrant_01", Generation: 1, Slot: 0, QueuedAt: record.PersistedAt, GrantedAt: &granted, LivenessDeadline: &live, MaxHoldDeadline: &maximum, LivenessSeconds: 30, MaxHoldSeconds: 3600}
			enc, _ := encodeCoordinationIntentWire(withObs)
			var full map[string]json.RawMessage
			_ = json.Unmarshal(enc, &full)
			var req map[string]json.RawMessage
			_ = json.Unmarshal(full["observed_request"], &req)
			req["Grant_ID"] = req["grant_id"]
			delete(req, "grant_id")
			m["observed_receipt"] = full["observed_receipt"]
			m["observed_request"], _ = json.Marshal(req)
		}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			m := cloneBase()
			tc.mutate(m)
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeCoordinationIntentWire(raw, record.SessionID, record.RunID); err == nil {
				t.Fatalf("accepted invalid v4 intent %s: %s", tc.name, raw)
			}
		})
	}

	t.Run("duplicate_top_level_key", func(t *testing.T) {
		dup := bytes.Replace(data, []byte(`"send_attribution": true`), []byte(`"send_attribution": true, "send_attribution": true`), 1)
		if bytes.Equal(dup, data) {
			t.Fatal("failed to construct top-level duplicate fixture")
		}
		if _, err := decodeCoordinationIntentWire(dup, record.SessionID, record.RunID); err == nil {
			t.Fatalf("accepted v4 intent with duplicate top-level key: %s", dup)
		}
	})
	t.Run("duplicate_nested_payload_key", func(t *testing.T) {
		dup := bytes.Replace(data, []byte(`"lock_id": "mulgae-review"`), []byte(`"lock_id": "mulgae-review", "lock_id": "mulgae-review"`), 1)
		if bytes.Equal(dup, data) {
			t.Fatal("failed to construct nested duplicate fixture")
		}
		if _, err := decodeCoordinationIntentWire(dup, record.SessionID, record.RunID); err == nil {
			t.Fatalf("accepted v4 intent with duplicate nested payload key: %s", dup)
		}
	})
}

func TestCoordinationIntentStoreV4MaxSizeNonBlockingReaderAndLifecycle(t *testing.T) {
	t.Parallel()
	fixture := newDiagnosticStoreFixture(t)
	t.Cleanup(func() { _, _ = fixture.store.Finalize(context.Background(), mustDiagnosticFinalizeRequest(t, fixture)) })
	_, record := coordinationV4Fixture(t)

	maxRefsRaw := make([]string, 16)
	for i := range maxRefsRaw {
		suffix := fmt.Sprintf("%02d", i+1)
		maxRefsRaw[i] = "aq:" + strings.Repeat("a", 32) + ":" + strings.Repeat("b", 32) + ":" + suffix + strings.Repeat("c", 185)
		if len(maxRefsRaw[i]) != domain.ContextRefMaxBytes {
			t.Fatalf("ref[%d] len = %d, want %d", i, len(maxRefsRaw[i]), domain.ContextRefMaxBytes)
		}
	}
	maxRefs, err := domain.ParseContextRefs(maxRefsRaw)
	if err != nil {
		t.Fatal(err)
	}
	record.ContextRefs = maxRefs
	record.SendAttribution = true

	store := NewCoordinationIntentStore()
	ctx, root := context.Background(), fixture.request.Root()
	persisted, err := store.PersistIntent(ctx, root, record)
	if err != nil {
		t.Fatalf("PersistIntent(max v4): %v", err)
	}
	if persisted.SchemaVersion != artifactwire.HaepariLockIntentSchemaV4 ||
		!persisted.SendAttribution ||
		!slices.Equal(persisted.ContextRefs.RawValues(), maxRefsRaw) {
		t.Fatalf("loaded max v4 mismatch: %+v", persisted)
	}

	now := persisted.UpdatedAt.Add(time.Second)
	grantedAt := now
	live, maximum := now.Add(30*time.Second), now.Add(time.Hour)
	reply := ports.ReviewLockReply{
		Receipt: ports.ReviewLockReceipt{Operation: ports.ReviewLockReceiptOperationAcquire, RequestID: "lreq_01", GrantID: "lgrant_01", State: ports.ReviewLockStateGranted, RecordedAt: now},
		Current: ports.ReviewLockRequest{InstallationID: record.InstallationID, LockID: record.ResourceID, RequestID: "lreq_01", RequestKey: record.Payload.RequestKey, Holder: record.Payload.Holder, State: ports.ReviewLockStateGranted, Sequence: 1, GrantID: "lgrant_01", Generation: 1, Slot: 0, QueuedAt: now, GrantedAt: &grantedAt, LivenessDeadline: &live, MaxHoldDeadline: &maximum, LivenessSeconds: 30, MaxHoldSeconds: 3600},
	}
	updated, err := store.UpdateObservation(ctx, root, record.SessionID, record.RunID, reply, now)
	if err != nil || !updated.SendAttribution || !slices.Equal(updated.ContextRefs.RawValues(), maxRefsRaw) {
		t.Fatalf("UpdateObservation dropped attribution: %+v / %v", updated, err)
	}
	unverified, err := store.UpdateLocalDrain(ctx, root, record.SessionID, record.RunID, ports.ReviewLocalDrainUnverified, now.Add(time.Second))
	if err != nil || unverified.LocalDrainState != ports.ReviewLocalDrainUnverified || !slices.Equal(unverified.ContextRefs.RawValues(), maxRefsRaw) {
		t.Fatalf("UpdateLocalDrain(unverified): %+v / %v", unverified, err)
	}
	verified, err := store.UpdateLocalDrain(ctx, root, record.SessionID, record.RunID, ports.ReviewLocalDrainVerified, now.Add(2*time.Second))
	if err != nil || verified.LocalDrainState != ports.ReviewLocalDrainVerified || !slices.Equal(verified.ContextRefs.RawValues(), maxRefsRaw) {
		t.Fatalf("UpdateLocalDrain(verified): %+v / %v", verified, err)
	}

	diagDir := filepath.Join(root.String(), "diagnostics", record.SessionID.String(), record.RunID.String())
	dirFD, err := unix.Open(diagDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFD(dirFD)
	raw, err := readPrivateCoordinationIntentFile(dirFD, artifactwire.HaepariLockIntentFilename, ports.RuntimeDiagnosticStatusMaxBytes)
	if err != nil {
		t.Fatalf("readPrivateCoordinationIntentFile(max v4): %v", err)
	}
	if int64(len(raw)) >= ports.RuntimeDiagnosticStatusMaxBytes {
		t.Fatalf("max v4 intent size %d exceeds RuntimeDiagnosticStatusMaxBytes %d", len(raw), ports.RuntimeDiagnosticStatusMaxBytes)
	}

	fifoPath := filepath.Join(diagDir, "fifo-intent")
	if err := unix.Mkfifo(fifoPath, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateCoordinationIntentFile(dirFD, "fifo-intent", ports.RuntimeDiagnosticStatusMaxBytes); err == nil {
		t.Fatal("readPrivateCoordinationIntentFile accepted a FIFO")
	}
}

type capLossCouplingTransport struct {
	installationID string
	row            ports.ReviewLockRequest
}

func (c *capLossCouplingTransport) Hello(context.Context) (ports.ReviewLockInstallation, error) {
	return ports.ReviewLockInstallation{
		Protocol:        ports.HaepariProtocolID,
		ProtocolVersion: ports.HaepariProtocolVersion,
		InstallationID:  c.installationID,
		Capabilities:    []string{ports.HaepariCapabilityManagedExecutionV1, ports.HaepariCapabilityAdvisoryLockV1},
	}, nil
}

func (c *capLossCouplingTransport) InspectResource(context.Context, string) (ports.ReviewLockResource, error) {
	return ports.ReviewLockResource{
		InstallationID:      c.installationID,
		ResourceID:          ports.HaepariReviewResourceID,
		Kind:                "lock",
		ConfigurationDigest: strings.Repeat("a", 64),
		ConfigRevision:      1,
		Availability:        "available",
		Capacity:            1,
	}, nil
}

func (c *capLossCouplingTransport) Acquire(context.Context, []byte, domain.ConstrainedContextRefs) (ports.ReviewLockReply, error) {
	return ports.ReviewLockReply{}, errors.New("capability-loss reconciliation must not call lock.acquire")
}

func (c *capLossCouplingTransport) Wait(context.Context, string, time.Duration) (ports.ReviewLockReply, error) {
	return ports.ReviewLockReply{}, errors.New("capability-loss terminal reconciliation must not call lock.wait")
}

func (c *capLossCouplingTransport) Renew(context.Context, string) (ports.ReviewLockReply, error) {
	return ports.ReviewLockReply{}, errors.New("unexpected renew")
}

func (c *capLossCouplingTransport) Release(context.Context, string) (ports.ReviewLockReply, error) {
	return ports.ReviewLockReply{}, errors.New("unexpected release")
}

func (c *capLossCouplingTransport) Cancel(context.Context, string) (ports.ReviewLockReply, error) {
	return ports.ReviewLockReply{}, errors.New("unexpected cancel")
}

func (c *capLossCouplingTransport) ListLocks(context.Context, string, string, int) (ports.ReviewLockList, error) {
	return ports.ReviewLockList{
		InstallationID: c.installationID,
		Now:            c.row.QueuedAt.Add(2 * time.Second),
		Requests:       []ports.ReviewLockRequest{c.row},
	}, nil
}

type capLossCouplingClock struct{ now time.Time }

func (c capLossCouplingClock) Now() time.Time { return c.now }
