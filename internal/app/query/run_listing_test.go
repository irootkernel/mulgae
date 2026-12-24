package query

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const listingRunID = "r_019f596a-cfe4-7c9c-b82e-7149158243b1"

// rawRunsCursor frames payload exactly as the issuer does (PD-5).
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

func listingTarget(t *testing.T, scope domain.LiveSourceScope, selector string, base, head string, emptyBase bool) ports.LiveSourceTarget {
	t.Helper()
	parsedSelector, err := ports.NewLiveSourceSelector(scope, selector)
	if err != nil {
		t.Fatal(err)
	}
	var baseID, headID ports.GitObjectID
	if base != "" {
		if baseID, err = ports.ParseGitObjectID(base); err != nil {
			t.Fatal(err)
		}
	}
	if head != "" {
		if headID, err = ports.ParseGitObjectID(head); err != nil {
			t.Fatal(err)
		}
	}
	target, err := ports.NewLiveSourceTarget(parsedSelector, baseID, headID, emptyBase, nil)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func TestRunListingAnchors(t *testing.T) {
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	value := func(pointer *string) string {
		if pointer == nil {
			return "<nil>"
		}
		return *pointer
	}
	for _, test := range []struct {
		name                     string
		target                   ports.LiveSourceTarget
		scope, base, head, state string
	}{
		{"workspace", listingTarget(t, domain.LiveSourceWorkspace, "", "", "", false), "workspace", "<nil>", "<nil>", HeadStateNotApplicable},
		{"stage", listingTarget(t, domain.LiveSourceStage, "", a, "", false), "stage", "<nil>", a, HeadStateResolved},
		{"unborn stage", listingTarget(t, domain.LiveSourceStage, "", "", "", true), "stage", "<nil>", "<nil>", HeadStateUnborn},
		{"head", listingTarget(t, domain.LiveSourceHead, "", "", b, false), "head", "<nil>", b, HeadStateResolved},
		{"commit", listingTarget(t, domain.LiveSourceCommit, "HEAD", a, b, false), "commit", a, b, HeadStateResolved},
		{"root commit", listingTarget(t, domain.LiveSourceCommit, "HEAD", "", b, true), "commit", "<nil>", b, HeadStateResolved},
		{"diff two dots", listingTarget(t, domain.LiveSourceDiff, "main..topic", a, b, false), "diff", a, b, HeadStateResolved},
		{"diff three dots", listingTarget(t, domain.LiveSourceDiff, "main...topic", a, b, false), "diff", a, b, HeadStateResolved},
	} {
		anchors := ProjectRunAnchors(test.target)
		if value(anchors.Scope) != test.scope || value(anchors.BaseOID) != test.base || value(anchors.HeadOID) != test.head || anchors.HeadState != test.state {
			t.Errorf("%s anchors = %s %s %s %s", test.name, value(anchors.Scope), value(anchors.BaseOID), value(anchors.HeadOID), anchors.HeadState)
		}
	}
	if unknown := UnknownRunAnchors(); unknown.Scope != nil || unknown.BaseOID != nil || unknown.HeadOID != nil || unknown.HeadState != HeadStateUnknown {
		t.Fatalf("UnknownRunAnchors() = %+v", unknown)
	}
}

func TestRunListingParent(t *testing.T) {
	parent := "r_019f596a-cfe4-7c9c-b82e-7149158243ba"
	var listing RunListing
	listing.fromCommittedReview(CommittedReview{liveComposition: &artifactwire.LiveComposition{Parent: artifactwire.LiveCompositeParent{RunID: parent}}})
	if listing.ParentRunID == nil || listing.ParentRunID.String() != parent {
		t.Fatalf("live composite parent = %v", listing.ParentRunID)
	}
	var ordinary RunListing
	ordinary.fromCommittedReview(CommittedReview{})
	if ordinary.ParentRunID != nil || ordinary.Anchors.HeadState != "" {
		t.Fatalf("ordinary parent = %v", ordinary.ParentRunID)
	}
}

func manifestTimes(t *testing.T, raw []byte) (string, string) {
	t.Helper()
	var times struct {
		StartedAt   *string `json:"started_at"`
		CompletedAt *string `json:"completed_at"`
	}
	if err := json.Unmarshal(raw, &times); err != nil {
		t.Fatal(err)
	}
	value := func(pointer *string) string {
		if pointer == nil {
			return ""
		}
		return *pointer
	}
	return value(times.StartedAt), value(times.CompletedAt)
}

func TestRunListingFieldSources(t *testing.T) {
	t.Run("live committed", func(t *testing.T) {
		service, store, run, _ := liveCommittedFixture(t, 1, 1)
		listing, err := service.ReadRunListing(context.Background(), run)
		if err != nil {
			t.Fatal(err)
		}
		status, err := service.ReadRunStatus(context.Background(), run)
		if err != nil {
			t.Fatal(err)
		}
		started, completed := manifestTimes(t, store.snapshot.Manifest().Bytes())
		if listing.Status.PublicationStatus() != domain.PublicationCommitted || !listing.RunType.Valid() || listing.StartedAt != started || listing.CompletedAt != completed || completed == "" {
			t.Fatalf("listing = %+v, manifest times %q %q", listing, started, completed)
		}
		var manifest struct {
			SelectedRoles []string `json:"selected_roles"`
		}
		if err := json.Unmarshal(store.snapshot.Manifest().Bytes(), &manifest); err != nil {
			t.Fatal(err)
		}
		if len(listing.SelectedRoles) == 0 || strings.Join(roleStrings(listing.SelectedRoles), ",") != strings.Join(manifest.SelectedRoles, ",") || status.PublicationStatus() != listing.Status.PublicationStatus() {
			t.Fatalf("roles = %v, manifest roles = %v", listing.SelectedRoles, manifest.SelectedRoles)
		}
		if listing.Anchors.HeadState == HeadStateUnknown || listing.Anchors.Scope == nil || listing.ParentRunID != nil {
			t.Fatalf("anchors = %+v parent = %v", listing.Anchors, listing.ParentRunID)
		}
	})
	t.Run("installed", func(t *testing.T) {
		run, snapshot, _ := queryCommittedFixture(t, domain.ExitCommittedCIRejected)
		store := &queryStore{observation: queryP1StatusObservation(t, run, snapshot), snapshot: snapshot}
		listing, err := mustQueryService(t, store, &queryValidator{}).ReadRunListing(context.Background(), run)
		if err != nil {
			t.Fatal(err)
		}
		if listing.Status.PublicationStatus() != domain.PublicationInstalled || listing.RunType != "" || listing.SelectedRoles != nil || listing.StartedAt != "" || listing.Anchors.HeadState != HeadStateUnknown || store.snapshotReads != 0 {
			t.Fatalf("installed listing = %+v, snapshot reads %d", listing, store.snapshotReads)
		}
	})
}

func roleStrings(roles []domain.Role) []string {
	names := make([]string, 0, len(roles))
	for _, role := range roles {
		names = append(names, string(role))
	}
	return names
}

func TestProjectRefFromCommonDirectory(t *testing.T) {
	if got := projectRefFromCommonDirectory("/Users/example/src/project/.git"); got != "aq:git:repo:def1d916fe498a7319bc673ab7ab69b8e31e6404cdaa56222bd5ea613a920ac4" {
		t.Fatalf("project ref = %s", got)
	}
	if projectRefFromCommonDirectory("/Users/example/src/Project/.git") == projectRefFromCommonDirectory("/Users/example/src/project/.git") {
		t.Fatal("project ref folded case")
	}
}

// rebindHistoricalCommitted rewrites one committed run's final and manifest
// and rebinds every digest that covers them, as the retirement tests do.
