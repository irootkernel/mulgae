//go:build darwin && arm64

package haepari_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/haepari"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestClientAcquireAttributionSiblingAndByteIdenticalUnattributed(t *testing.T) {
	t.Parallel()
	session, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	run, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	queue := int64(30)
	payload, err := ports.NewReviewLockRequestPayload(session, run, &queue)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := domain.ParseContextRefs([]string{
		"aq:git:repo:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"aq:mulgae:run:" + run.String(),
		"aq:test:ticket:42",
	})
	if err != nil {
		t.Fatal(err)
	}

	var received [][]byte
	now := time.Date(2026, 12, 15, 19, 0, 0, 0, time.UTC)
	writeResp := func(w http.ResponseWriter, operation string, data any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"schema":    "haepari.envelope/v1",
			"operation": operation,
			"ok":        true,
			"data":      data,
		})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/locks/acquire", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received = append(received, body)
		writeResp(w, "lock.acquire", map[string]any{
			"receipt": map[string]any{
				"operation":   "acquire",
				"request_id":  "lreq_01",
				"state":       "queued",
				"recorded_at": now.Format(time.RFC3339Nano),
			},
			"current": map[string]any{
				"installation_id": "inst-01",
				"lock_id":         "mulgae-review",
				"request_id":      "lreq_01",
				"request_key":     payload.RequestKey,
				"holder":          payload.Holder,
				"state":           "queued",
				"sequence":        1,
				"slot":            -1,
				"queued_at":       now.Format(time.RFC3339Nano),
			},
		})
	})
	// Closed decoder check (R4-01): unopted locks.list row with unexpected
	// context_refs must still be rejected by Mulgae's closed decoder.
	mux.HandleFunc("GET /v1/locks", func(w http.ResponseWriter, r *http.Request) {
		writeResp(w, "locks.list", map[string]any{
			"installation_id": "inst-01",
			"now":             now.Format(time.RFC3339Nano),
			"requests": []map[string]any{{
				"installation_id": "inst-01",
				"lock_id":         "mulgae-review",
				"request_id":      "lreq_01",
				"request_key":     payload.RequestKey,
				"holder":          payload.Holder,
				"state":           "queued",
				"sequence":        1,
				"slot":            -1,
				"queued_at":       now.Format(time.RFC3339Nano),
				"context_refs":    []string{"aq:test:unexpected:1"},
			}},
			"more": false,
		})
	})

	fix := newShortSocketFixture(t, mux)
	client := haepari.NewClient(haepari.Config{RawHome: fix.home})

	// 1. Unattributed acquire must be byte-identical to payload.CanonicalJSON.
	if _, err := client.Acquire(context.Background(), payload.CanonicalJSON, domain.ConstrainedContextRefs{}); err != nil {
		t.Fatalf("unattributed Acquire: %v", err)
	}
	if len(received) != 1 || !bytes.Equal(received[0], payload.CanonicalJSON) {
		t.Fatalf("unattributed body = %s, want byte-identical %s", received[0], payload.CanonicalJSON)
	}
	if bytes.Contains(received[0], []byte("context_refs")) {
		t.Fatalf("unattributed body must omit context_refs: %s", received[0])
	}

	// 2. Attributed acquire sends top-level context_refs sibling beside the exact 4 fields.
	if _, err := client.Acquire(context.Background(), payload.CanonicalJSON, refs); err != nil {
		t.Fatalf("attributed Acquire: %v", err)
	}
	if len(received) != 2 {
		t.Fatalf("expected 2 acquire bodies, got %d", len(received))
	}
	var decoded struct {
		LockID       string   `json:"lock_id"`
		RequestKey   string   `json:"request_key"`
		Holder       string   `json:"holder"`
		QueueSeconds *int64   `json:"queue_seconds"`
		ContextRefs  []string `json:"context_refs"`
	}
	if err := json.Unmarshal(received[1], &decoded); err != nil {
		t.Fatalf("unmarshal attributed body: %v (%s)", err, received[1])
	}
	if decoded.LockID != payload.LockID ||
		decoded.RequestKey != payload.RequestKey ||
		decoded.Holder != payload.Holder ||
		decoded.QueueSeconds == nil || *decoded.QueueSeconds != queue ||
		len(decoded.ContextRefs) != 3 || decoded.ContextRefs[2] != "aq:test:ticket:42" {
		t.Fatalf("attributed acquire wire mismatch: %+v", decoded)
	}

	// 3. Closed decoder check (R4-01).
	_, err = client.ListLocks(context.Background(), ports.HaepariReviewResourceID, "", 100)
	var coordErr *ports.ReviewCoordinationError
	if !errors.As(err, &coordErr) || coordErr.Reason != ports.ReviewCoordinationReasonProtocolIncompatible {
		t.Fatalf("expected closed decoder to reject unexpected context_refs on unopted locks.list, got %v", err)
	}
}
