package runstatus

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func refsOf(t *testing.T, values ...string) domain.ConstrainedContextRefs {
	t.Helper()
	refs, err := domain.ParseContextRefs(values)
	if err != nil {
		t.Fatal(err)
	}
	return refs
}

// TestContextRefsRowAndStatusParity is U-10 and U-11: each record kind
// projects the same refs, anchors and parent as a runs row and through the
// status service, and the populated filter matches by Equal.
func TestContextRefsRowAndStatusParity(t *testing.T) {
	session := listSession(t, 1)
	parent := listRun(t, 90)
	parentText := parent.String()
	scope, head := "head", fmt.Sprintf("%040x", 1)
	recorded := query.RunAnchors{Scope: &scope, HeadOID: &head, HeadState: query.HeadStateResolved}
	// P1: a stored ref that today's redaction would alter stays readable.
	stored := refsOf(t, "aq:test:ref:1", "aq:a:token:1", "aq:test:ref:3")
	type want struct {
		refs   []string
		state  string
		parent *string
	}
	fixture := newListFixture(t)
	admitted := func(run domain.RunID, admission ports.RuntimeDiagnosticAdmission) ports.RuntimeDiagnosticRunStatus {
		started := time.Date(2026, time.July, 23, 6, 0, 0, 0, time.UTC)
		status, err := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{
			SessionID: session, RunID: run, State: domain.RunRunning, StartedAt: started, UpdatedAt: started.Add(time.Second),
			SelectedRoles: []domain.Role{"security"}, RolePathTotal: 2, RolePathCompleted: 1, LastSequence: 4, Admission: admission,
		})
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	v5 := ports.RuntimeDiagnosticAdmission{ContextRefs: stored, ParentRunID: &parent, Anchors: recorded}
	kinds := map[string]struct {
		run  domain.RunID
		want want
	}{}
	// Committed run manifest v7: refs from the manifest.
	committed := listRun(t, 1)
	fixture.committed(session, committed)
	listing := fixture.queries.runs[committed]
	listing.listing.ContextRefs = stored
	fixture.queries.runs[committed] = listing
	kinds["committed v7"] = struct {
		run  domain.RunID
		want want
	}{committed, want{stored.RawValues(), query.HeadStateResolved, nil}}
	// Committed composite run manifest v4: refs and the composition parent.
	composite := listRun(t, 2)
	fixture.committed(session, composite)
	listing = fixture.queries.runs[composite]
	listing.listing.ContextRefs, listing.listing.ParentRunID = stored, &parent
	fixture.queries.runs[composite] = listing
	kinds["committed composite v4"] = struct {
		run  domain.RunID
		want want
	}{composite, want{stored.RawValues(), query.HeadStateResolved, &parentText}}
	// Diagnostic-only runtime status v5 and v4.
	diagnostic5, diagnostic4 := listRun(t, 3), listRun(t, 4)
	fixture.candidate(ports.RunNamespaceDiagnostic, session, diagnostic5)
	fixture.diagnostics.records[candidateKey(ports.RunNamespaceDiagnostic, session, diagnostic5)] = admitted(diagnostic5, v5)
	kinds["diagnostic v5"] = struct {
		run  domain.RunID
		want want
	}{diagnostic5, want{stored.RawValues(), query.HeadStateResolved, &parentText}}
	fixture.diagnostic(session, diagnostic4, domain.RunFailed)
	kinds["diagnostic v4"] = struct {
		run  domain.RunID
		want want
	}{diagnostic4, want{[]string{}, query.HeadStateUnknown, nil}}
	// Non-committed publications with and without a v5 companion.
	withCompanion, without := listRun(t, 5), listRun(t, 6)
	for _, run := range []domain.RunID{withCompanion, without} {
		fixture.candidate(ports.RunNamespacePublication, session, run)
		fixture.queries.runs[run] = listPublication{session: session, listing: PublicationListing{PublicationState: domain.PublicationNotPublished, Anchors: query.UnknownRunAnchors()}}
	}
	fixture.candidate(ports.RunNamespaceDiagnostic, session, withCompanion)
	fixture.diagnostics.records[candidateKey(ports.RunNamespaceDiagnostic, session, withCompanion)] = admitted(withCompanion, v5)
	kinds["non-committed v5 companion"] = struct {
		run  domain.RunID
		want want
	}{withCompanion, want{stored.RawValues(), query.HeadStateResolved, &parentText}}
	kinds["non-committed no companion"] = struct {
		run  domain.RunID
		want want
	}{without, want{[]string{}, query.HeadStateUnknown, nil}}

	page := fixture.mustList(ListRequest{})
	rows := map[string]ListRow{}
	for _, row := range page.Runs {
		rows[row.RunID] = row
	}
	for name, kind := range kinds {
		row, present := rows[kind.run.String()]
		if !present {
			t.Fatalf("%s: no row", name)
		}
		if got := row.ContextRefs().RawValues(); !slices.Equal(got, kind.want.refs) || row.HeadState != kind.want.state ||
			(row.ParentRunID == nil) != (kind.want.parent == nil) || row.ParentRunID != nil && *row.ParentRunID != *kind.want.parent {
			t.Errorf("%s row: refs %d, head %s, parent %v", name, len(got), row.HeadState, row.ParentRunID)
		}
		// The status service reads the same facts for the same run.
		status := statusFacts(t, fixture, kind.run, session)
		if got := status.refs.RawValues(); !slices.Equal(got, kind.want.refs) || status.anchors.HeadState != kind.want.state ||
			(status.parent == nil) != (kind.want.parent == nil) || status.parent != nil && status.parent.String() != *kind.want.parent {
			t.Errorf("%s status: refs %d, head %s, parent %v", name, len(got), status.anchors.HeadState, status.parent)
		}
	}
	// Populated filter: a leading, a non-leading and a stored altered ref
	// match the ref-bearing rows; another ref matches none.
	for _, value := range []string{"aq:test:ref:1", "aq:test:ref:3", "aq:a:token:1"} {
		filter, err := domain.ParseContextRef(value)
		if err != nil {
			t.Fatal(err)
		}
		matched := fixture.mustList(ListRequest{ContextRef: filter})
		if len(matched.Runs) != 4 {
			t.Errorf("filter %d matched %d rows, want 4", len(value), len(matched.Runs))
		}
	}
	other, _ := domain.ParseContextRef("aq:test:ref:2")
	if none := fixture.mustList(ListRequest{ContextRef: other}); len(none.Runs) != 0 {
		t.Errorf("non-matching filter returned %d rows", len(none.Runs))
	}
}

type statusFactsView struct {
	refs    domain.ConstrainedContextRefs
	anchors query.RunAnchors
	parent  *domain.RunID
}

// statusFacts reads one run through the status service over the list
// fixture's records.
func statusFacts(t *testing.T, fixture *listFixture, run domain.RunID, session domain.SessionID) statusFactsView {
	t.Helper()
	diagnostics := &diagnosticFake{err: ports.ErrRuntimeDiagnosticRunNotFound}
	if record, present := fixture.diagnostics.records[candidateKey(ports.RunNamespaceDiagnostic, session, run)]; present {
		diagnostics = &diagnosticFake{status: record}
	}
	publication := &publicationFake{resolveErr: ports.ErrPublicationRunNotFound}
	if entry, present := fixture.queries.runs[run]; present {
		resolved, err := ports.NewPublicationRun(fixture.root, session, run)
		if err != nil {
			t.Fatal(err)
		}
		publication = &publicationFake{run: resolved, status: PublicationStatus{
			SessionID: session.String(), RunID: run.String(), PublicationState: entry.listing.PublicationState,
			Anchors: entry.listing.Anchors, ParentRunID: entry.listing.ParentRunID, ContextRefs: entry.listing.ContextRefs,
		}}
	}
	result, err := New(publication, diagnostics).Read(context.Background(), fixture.root, run)
	if err != nil {
		t.Fatal(err)
	}
	if result.Kind == Diagnostic {
		admission := result.Diagnostic.Admission()
		return statusFactsView{admission.ContextRefs, admission.Anchors, admission.ParentRunID}
	}
	anchors := result.Status.Anchors
	if anchors.HeadState == "" {
		anchors = query.UnknownRunAnchors()
	}
	return statusFactsView{result.Status.ContextRefs, anchors, result.Status.ParentRunID}
}

// TestContextRefsLeaveRowWireUnchanged is the row part of U-12: refs never
// enter a row's native wire, so the runs list revision, which hashes the
// native rows, is equal with and without recorded refs.
func TestContextRefsLeaveRowWireUnchanged(t *testing.T) {
	session := listSession(t, 1)
	with, without := newListFixture(t), newListFixture(t)
	for _, fixture := range []*listFixture{with, without} {
		fixture.committed(session, listRun(t, 1))
	}
	entry := with.queries.runs[listRun(t, 1)]
	entry.listing.ContextRefs = refsOf(t, "aq:test:ref:1")
	with.queries.runs[listRun(t, 1)] = entry
	first, second := with.mustList(ListRequest{}), without.mustList(ListRequest{})
	if first.Runs[0].ContextRefs().Len() != 1 || second.Runs[0].ContextRefs().Len() != 0 {
		t.Fatal("fixture rows do not differ in refs")
	}
	a, errA := json.Marshal(first)
	b, errB := json.Marshal(second)
	if errA != nil || errB != nil || !bytes.Equal(a, b) {
		t.Fatalf("row wire changed with refs: %s / %s", a, b)
	}
	filter, _ := domain.ParseContextRef("aq:test:ref:1")
	filtered, _ := json.Marshal(with.mustList(ListRequest{ContextRef: filter}))
	if !bytes.Equal(filtered, a) {
		t.Fatalf("a filter that keeps every row changed the page wire: %s", filtered)
	}
}
