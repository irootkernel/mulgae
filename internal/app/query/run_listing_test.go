package query

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/domain"
)

const listingRunID = "r_019f596a-cfe4-7c9c-b82e-7149158243b1"

func rawRunsCursor(payload string) string {
	sum := sha256.Sum256(append([]byte(RunsCursorDomain+"\x00"), payload...))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + hex.EncodeToString(sum[:])
}

func listingBinding(digit byte) *string {
	value := "sha256:" + strings.Repeat(string(digit), 64)
	return &value
}

func TestRunsCursorRoundTrip(t *testing.T) {
	runID, err := domain.ParseRunID(listingRunID)
	if err != nil {
		t.Fatal(err)
	}
	for _, binding := range []*string{nil, listingBinding('a')} {
		token, err := EncodeRunsCursor(binding, runID)
		if err != nil {
			t.Fatal(err)
		}
		payload := `{"v":1,"query_kind":"runs","project_binding":null,"last_run_id":"` + listingRunID + `"}`
		if binding != nil {
			payload = `{"v":1,"query_kind":"runs","project_binding":"` + *binding + `","last_run_id":"` + listingRunID + `"}`
		}
		if token != rawRunsCursor(payload) {
			t.Fatalf("token = %s, want the canonical framing of %s", token, payload)
		}
		if token[0] != 'e' || len(token) > RunsCursorMaxBytes {
			t.Fatalf("token %q must start with e and fit the bound", token)
		}
		cursor, err := DecodeRunsCursor(token)
		if err != nil || cursor.LastRunID() != runID {
			t.Fatalf("DecodeRunsCursor() = %v, %v", cursor.LastRunID(), err)
		}
		if err := cursor.CheckBinding(binding); err != nil {
			t.Fatalf("CheckBinding(same) = %v", err)
		}
	}
}

func TestRunsCursorDecodeOrder(t *testing.T) {
	valid := `{"v":1,"query_kind":"runs","project_binding":null,"last_run_id":"` + listingRunID + `"}`
	token := rawRunsCursor(valid)
	encoded, digest, _ := strings.Cut(token, ".")
	invalid := map[string]string{
		"empty":                "",
		"over bound":           strings.Repeat("e", RunsCursorMaxBytes+1),
		"no dot":               encoded,
		"two dots":             token + ".00",
		"standard alphabet":    strings.NewReplacer("-", "+", "_", "/").Replace(encoded) + "x." + digest,
		"short digest":         encoded + "." + digest[:63],
		"uppercase digest":     encoded + "." + strings.ToUpper(digest),
		"digest mismatch":      encoded + "." + strings.Repeat("0", 64),
		"non-object":           rawRunsCursor(`[1]`),
		"duplicate v":          rawRunsCursor(`{"v":1,"v":1,"query_kind":"runs","project_binding":null,"last_run_id":"` + listingRunID + `"}`),
		"v missing":            rawRunsCursor(`{"query_kind":"runs","project_binding":null,"last_run_id":"` + listingRunID + `"}`),
		"v string":             rawRunsCursor(`{"v":"1"}`),
		"v fraction":           rawRunsCursor(`{"v":1.0}`),
		"v exponent":           rawRunsCursor(`{"v":1e0}`),
		"v true":               rawRunsCursor(`{"v":true}`),
		"v null":               rawRunsCursor(`{"v":null}`),
		"unknown key":          rawRunsCursor(`{"v":1,"query_kind":"runs","project_binding":null,"last_run_id":"` + listingRunID + `","limit":2}`),
		"reordered keys":       rawRunsCursor(`{"query_kind":"runs","v":1,"project_binding":null,"last_run_id":"` + listingRunID + `"}`),
		"whitespace":           rawRunsCursor(`{"v":1, "query_kind":"runs","project_binding":null,"last_run_id":"` + listingRunID + `"}`),
		"wrong query kind":     rawRunsCursor(`{"v":1,"query_kind":"findings","project_binding":null,"last_run_id":"` + listingRunID + `"}`),
		"bad binding":          rawRunsCursor(`{"v":1,"query_kind":"runs","project_binding":"sha256:ABC","last_run_id":"` + listingRunID + `"}`),
		"bad run id":           rawRunsCursor(`{"v":1,"query_kind":"runs","project_binding":null,"last_run_id":"r_1"}`),
		"invalid UTF-8 token":  "\xff\xfe",
		"control byte token":   "\x01",
		"padded token payload": encoded + "=." + digest,
	}
	for name, value := range invalid {
		if _, err := DecodeRunsCursor(value); !errors.Is(err, ErrCursorInvalid) {
			t.Errorf("%s: error = %v, want cursor_invalid", name, err)
		}
	}
	mismatch := map[string]string{
		"other version with other keys": rawRunsCursor(`{"v":2,"position":"x"}`),
		"zero version":                  rawRunsCursor(`{"v":0}`),
		"v2 without v1 keys":            rawRunsCursor(`{"v":2}`),
		"negative version":              rawRunsCursor(`{"v":-1}`),
		"huge version":                  rawRunsCursor(`{"v":1180591620717411303424}`),
	}
	for name, value := range mismatch {
		if _, err := DecodeRunsCursor(value); !errors.Is(err, ErrCursorMismatch) {
			t.Errorf("%s: error = %v, want cursor_mismatch", name, err)
		}
	}
	runID, _ := domain.ParseRunID(listingRunID)
	for name, pair := range map[string][2]*string{
		"digest vs digest": {listingBinding('a'), listingBinding('b')},
		"null vs digest":   {nil, listingBinding('b')},
		"digest vs null":   {listingBinding('a'), nil},
	} {
		token, err := EncodeRunsCursor(pair[0], runID)
		if err != nil {
			t.Fatal(err)
		}
		cursor, err := DecodeRunsCursor(token)
		if err != nil {
			t.Fatal(err)
		}
		if err := cursor.CheckBinding(pair[1]); !errors.Is(err, ErrCursorMismatch) {
			t.Errorf("%s: CheckBinding = %v, want cursor_mismatch", name, err)
		}
	}
}

func TestRunsCursorPayloadHoldsNoPathOrRef(t *testing.T) {
	runID, _ := domain.ParseRunID(listingRunID)
	token, err := EncodeRunsCursor(listingBinding('c'), runID)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _, _ := strings.Cut(token, ".")
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]any
	if err := json.Unmarshal(payload, &members); err != nil {
		t.Fatal(err)
	}
	if len(members) != 4 || members["query_kind"] != "runs" || members["last_run_id"] != listingRunID || members["v"] != float64(1) {
		t.Fatalf("payload = %s", payload)
	}
	for _, forbidden := range []string{"/", "aq:", "limit", "context", "root", "error"} {
		if strings.Contains(strings.ReplaceAll(string(payload), `"project_binding":"sha256:`, ""), forbidden) {
			t.Fatalf("payload %s holds %q", payload, forbidden)
		}
	}
}

func TestObservationRevision(t *testing.T) {
	type row struct {
		RunID   string  `json:"run_id"`
		LastSeq *uint64 `json:"last_seq"`
		Note    string  `json:"note"`
	}
	type data struct {
		Runs         []row    `json:"runs"`
		OmittedCount int      `json:"omitted_count"`
		Reasons      []string `json:"reasons"`
	}
	type selectors struct {
		Limit  int     `json:"limit"`
		Cursor *string `json:"cursor"`
	}
	revision := func(selector selectors, value data) string {
		t.Helper()
		result, err := ObservationRevision(RunsListRevisionSchema, selector, value)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(result, "sha256:") || len(result) != 71 {
			t.Fatalf("revision = %q", result)
		}
		return result
	}
	big := uint64(math.MaxInt64) + 7
	base := data{Runs: []row{{RunID: "r_2", Note: "<a&b>"}, {RunID: "r_1", LastSeq: &big}}, Reasons: []string{}}
	defaultLimit := revision(selectors{Limit: 20}, base)
	if revision(selectors{Limit: 20}, base) != defaultLimit {
		t.Fatal("revision is not deterministic")
	}
	changedTail := base
	changedTail.Runs = []row{base.Runs[0], {RunID: "r_1"}}
	omitted := base
	omitted.OmittedCount = 1
	cursor := "token"
	for name, other := range map[string]string{
		"non-leading row":  revision(selectors{Limit: 20}, changedTail),
		"omitted only":     revision(selectors{Limit: 20}, omitted),
		"empty page":       revision(selectors{Limit: 20}, data{Runs: []row{}, Reasons: []string{}}),
		"other limit":      revision(selectors{Limit: 21}, base),
		"cursor":           revision(selectors{Limit: 20, Cursor: &cursor}, base),
		"null vs empty []": revision(selectors{Limit: 20}, data{Reasons: []string{}}),
	} {
		if other == defaultLimit {
			t.Errorf("%s did not change the revision", name)
		}
	}
	canonical, err := canonicalJSON([]any{RunsListRevisionSchema, selectors{Limit: 20}, base})
	if err != nil {
		t.Fatal(err)
	}
	want := `["mulgae.runs-list/v1",{"cursor":null,"limit":20},{"omitted_count":0,"reasons":[],"runs":[{"last_seq":null,"note":"<a&b>","run_id":"r_2"},{"last_seq":` + strconv.FormatUint(big, 10) + `,"note":"","run_id":"r_1"}]}]`
	if string(canonical) != want {
		t.Fatalf("canonical = %s\nwant      %s", canonical, want)
	}
	if _, err := canonicalJSON(map[string]any{"x": 1.5}); err == nil {
		t.Fatal("canonicalJSON accepted a fraction")
	}
}
