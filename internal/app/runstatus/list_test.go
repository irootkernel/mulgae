package runstatus

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type listIdentityFake struct {
	binding, ref *string
	err          error
	calls        int
}

func (fake *listIdentityFake) ReadIdentity(context.Context, ports.AnchoredRoot) (*string, *string, error) {
	fake.calls++
	return fake.binding, fake.ref, fake.err
}

type listEnumeratorFake struct {
	enumeration ports.RunEnumeration
	err         error
	calls       int
	absent      map[string]bool
	presentErr  error
	presence    int
}

func (fake *listEnumeratorFake) EnumerateRuns(context.Context, ports.AnchoredRoot) (ports.RunEnumeration, error) {
	fake.calls++
	return fake.enumeration, fake.err
}

func (fake *listEnumeratorFake) CandidatePresent(_ context.Context, _ ports.AnchoredRoot, candidate ports.RunCandidate) (bool, error) {
	fake.presence++
	if fake.presentErr != nil {
		return false, fake.presentErr
	}
	return !fake.absent[candidateKey(candidate.Namespace(), candidate.SessionID(), candidate.RunID())], nil
}

type listReaderFake struct {
	calls        int
	enumerations []ports.RunEnumeration
	err          error
}

func (fake *listReaderFake) WithRunView(_ context.Context, _ ports.AnchoredRoot, enumeration ports.RunEnumeration, read func(ports.PublicationRunView) error) error {
	fake.calls++
	fake.enumerations = append(fake.enumerations, enumeration)
	if fake.err != nil {
		return fake.err
	}
	return read(nil)
}

type listPublication struct {
	session    domain.SessionID
	resolveErr error
	listing    PublicationListing
	readErr    error
	onRead     func()
}

type listQueryFake struct {
	runs             map[domain.RunID]listPublication
	resolves, reads  int
	resolvedSessions []domain.SessionID
}

func (fake *listQueryFake) bind(ports.PublicationRunView) (ListingQuery, error) { return fake, nil }

func (fake *listQueryFake) ResolveRun(_ context.Context, root ports.AnchoredRoot, runID domain.RunID) (ports.PublicationRun, error) {
	fake.resolves++
	publication, present := fake.runs[runID]
	if !present {
		return ports.PublicationRun{}, ports.ErrPublicationRunNotFound
	}
	if publication.resolveErr != nil {
		return ports.PublicationRun{}, publication.resolveErr
	}
	return ports.NewPublicationRun(root, publication.session, runID)
}

func (fake *listQueryFake) ReadRunListing(_ context.Context, run ports.PublicationRun) (PublicationListing, error) {
	fake.reads++
	publication := fake.runs[run.RunID()]
	if publication.onRead != nil {
		publication.onRead()
	}
	return publication.listing, publication.readErr
}

type listDiagnosticFake struct {
	records map[string]ports.RuntimeDiagnosticRunStatus
	errs    map[string]error
	calls   int
	onRead  func()
}

func (fake *listDiagnosticFake) ReadRunStatus(context.Context, ports.AnchoredRoot, domain.RunID) (ports.RuntimeDiagnosticRunStatus, error) {
	return ports.RuntimeDiagnosticRunStatus{}, errors.New("listing must read one session's record")
}

func (fake *listDiagnosticFake) ReadSessionRunStatus(_ context.Context, _ ports.AnchoredRoot, session domain.SessionID, run domain.RunID) (ports.RuntimeDiagnosticRunStatus, error) {
	fake.calls++
	if fake.onRead != nil {
		fake.onRead()
	}
	key := candidateKey(ports.RunNamespaceDiagnostic, session, run)
	if err, present := fake.errs[key]; present {
		return ports.RuntimeDiagnosticRunStatus{}, err
	}
	if record, present := fake.records[key]; present {
		return record, nil
	}
	return ports.RuntimeDiagnosticRunStatus{}, ports.ErrRuntimeDiagnosticRunNotFound
}

func candidateKey(namespace ports.RunNamespace, session domain.SessionID, run domain.RunID) string {
	return fmt.Sprintf("%d/%s/%s", namespace, session, run)
}

type listFixture struct {
	t           *testing.T
	root        ports.AnchoredRoot
	identity    *listIdentityFake
	enumerator  *listEnumeratorFake
	reader      *listReaderFake
	queries     *listQueryFake
	diagnostics *listDiagnosticFake
	candidates  []ports.RunCandidate
	unreadable  int
}

func newListFixture(t *testing.T) *listFixture {
	t.Helper()
	root, err := ports.NewAnchoredRoot("/fixture/.mulgae")
	if err != nil {
		t.Fatal(err)
	}
	binding := "sha256:" + fmt.Sprintf("%064x", 7)
	ref := "aq:git:repo:" + fmt.Sprintf("%064x", 9)
	return &listFixture{
		t: t, root: root,
		identity:    &listIdentityFake{binding: &binding, ref: &ref},
		enumerator:  &listEnumeratorFake{absent: map[string]bool{}},
		reader:      &listReaderFake{},
		queries:     &listQueryFake{runs: map[domain.RunID]listPublication{}},
		diagnostics: &listDiagnosticFake{records: map[string]ports.RuntimeDiagnosticRunStatus{}, errs: map[string]error{}},
	}
}

func listSession(t *testing.T, index int) domain.SessionID {
	t.Helper()
	session, err := domain.ParseSessionID(fmt.Sprintf("s_019f596a-cfe4-7c9c-b82e-%012x", index))
	if err != nil {
		t.Fatal(err)
	}
	return session
}

func listRun(t *testing.T, index int) domain.RunID {
	t.Helper()
	run, err := domain.ParseRunID(fmt.Sprintf("r_019f596a-cf80-7c67-b265-%012x", index))
	if err != nil {
		t.Fatal(err)
	}
	return run
}

func (fixture *listFixture) candidate(namespace ports.RunNamespace, session domain.SessionID, run domain.RunID) {
	candidate, err := ports.NewRunCandidate(namespace, session, run)
	if err != nil {
		fixture.t.Fatal(err)
	}
	fixture.candidates = append(fixture.candidates, candidate)
}

// committed plants one committed publication record in session.
func (fixture *listFixture) committed(session domain.SessionID, run domain.RunID) {
	fixture.candidate(ports.RunNamespacePublication, session, run)
	scope := "head"
	head := fmt.Sprintf("%040x", 1)
	fixture.queries.runs[run] = listPublication{session: session, listing: PublicationListing{
		PublicationState: domain.PublicationCommitted, RunState: domain.RunCompleted, HasRunState: true,
		ContentVerdict: domain.ContentVerdict("no_findings"), CoverageStatus: domain.CoverageStatus("complete"), CIDecision: domain.CIDecision("pass"), HasAxes: true,
		RunType: domain.RunTypeReview, SelectedRoles: []domain.Role{"security"}, StartedAt: "2026-07-23T06:00:00Z", CompletedAt: "2026-07-23T06:05:00Z",
		Anchors: query.RunAnchors{Scope: &scope, HeadOID: &head, HeadState: query.HeadStateResolved},
	}}
}

func (fixture *listFixture) diagnostic(session domain.SessionID, run domain.RunID, state domain.RunState) ports.RuntimeDiagnosticRunStatus {
	fixture.candidate(ports.RunNamespaceDiagnostic, session, run)
	record := fixture.record(session, run, state)
	fixture.diagnostics.records[candidateKey(ports.RunNamespaceDiagnostic, session, run)] = record
	return record
}

func (fixture *listFixture) record(session domain.SessionID, run domain.RunID, state domain.RunState) ports.RuntimeDiagnosticRunStatus {
	started := time.Date(2026, time.July, 23, 6, 0, 0, 0, time.UTC)
	input := ports.RuntimeDiagnosticRunStatusInput{
		SessionID: session, RunID: run, State: state, StartedAt: started, UpdatedAt: started.Add(time.Second),
		SelectedRoles: []domain.Role{"security"}, RolePathTotal: 2, RolePathCompleted: 1, LastSequence: 4,
	}
	if state == domain.RunFailed || state == domain.RunCancelled || state == domain.RunCompleted || state == domain.RunDegraded {
		input.CompletedAt, input.HasCompletedAt = started.Add(2*time.Second), true
		if state == domain.RunFailed || state == domain.RunCancelled {
			input.TerminalCause, input.TerminalPhase = domain.RuntimeDiagnosticCause("provider_failure"), domain.RuntimeDiagnosticPhase("role_execution")
		}
	}
	record, err := ports.NewRuntimeDiagnosticRunStatus(input)
	if err != nil {
		input.TerminalCause, input.TerminalPhase = "", ""
		if record, err = ports.NewRuntimeDiagnosticRunStatus(input); err != nil {
			fixture.t.Fatal(err)
		}
	}
	return record
}

func (fixture *listFixture) lister() *Lister {
	enumeration, err := ports.NewRunEnumeration(fixture.candidates, fixture.unreadable)
	if err != nil {
		fixture.t.Fatal(err)
	}
	fixture.enumerator.enumeration = enumeration
	lister, err := NewLister(fixture.identity, fixture.enumerator, fixture.reader, fixture.queries.bind, fixture.diagnostics)
	if err != nil {
		fixture.t.Fatal(err)
	}
	return lister
}

func (fixture *listFixture) list(request ListRequest) (ListPage, error) {
	request.ProjectRoot, _ = ports.NewAnchoredRoot("/fixture")
	request.ArtifactRoot = fixture.root
	if request.Limit == 0 {
		request.Limit = DefaultListLimit
	}
	return fixture.lister().List(context.Background(), request)
}

func (fixture *listFixture) mustList(request ListRequest) ListPage {
	fixture.t.Helper()
	page, err := fixture.list(request)
	if err != nil {
		fixture.t.Fatal(err)
	}
	return page
}

func rowIDs(page ListPage) []string {
	ids := make([]string, 0, len(page.Runs))
	for _, row := range page.Runs {
		ids = append(ids, row.RunID)
	}
	return ids
}

func TestListRunsMergeAndClassification(t *testing.T) {
	s1, s2 := listSession(t, 1), listSession(t, 2)
	t.Run("publication wins over its own diagnostic record", func(t *testing.T) {
		fixture := newListFixture(t)
		run := listRun(t, 1)
		fixture.committed(s1, run)
		fixture.diagnostic(s1, run, domain.RunRunning)
		page := fixture.mustList(ListRequest{})
		if len(page.Runs) != 1 || page.OmittedCount != 0 {
			t.Fatalf("page = %+v", page)
		}
		row := page.Runs[0]
		if row.Kind != "status_read" || row.DiagnosticOnly || *row.PublicationStatus != "committed" || *row.RunState != "completed" || *row.ContentVerdict != "no_findings" {
			t.Fatalf("row = %+v", row)
		}
		if row.RolePathTotal == nil || *row.RolePathTotal != 2 || *row.LastSeq != 4 || row.UpdatedAt == nil || *row.StartedAt != "2026-07-23T06:00:00Z" || *row.CompletedAt != "2026-07-23T06:05:00Z" {
			t.Fatalf("companion members = %+v", row)
		}
		if row.RunRef != "aq:mulgae:run:"+run.String() || *row.Scope != "head" || row.HeadState != "resolved" || row.ParentRunID != nil || row.ParentRunRef != nil {
			t.Fatalf("refs or anchors = %+v", row)
		}
	})
	t.Run("absent publication falls back to one diagnostic record", func(t *testing.T) {
		fixture := newListFixture(t)
		run := listRun(t, 1)
		fixture.candidate(ports.RunNamespacePublication, s1, run)
		fixture.diagnostic(s1, run, domain.RunRunning)
		page := fixture.mustList(ListRequest{})
		if len(page.Runs) != 1 || page.Runs[0].Kind != "diagnostic_status_read" || !page.Runs[0].DiagnosticOnly || page.OmittedCount != 0 {
			t.Fatalf("page = %+v", page)
		}
		row := page.Runs[0]
		if row.PublicationStatus != nil || row.ContentVerdict != nil || row.RunType != nil || row.Scope != nil || row.HeadState != "unknown" || row.CompletedAt != nil || *row.RunState != "running" {
			t.Fatalf("diagnostic row = %+v", row)
		}
	})
	t.Run("absent publication without a diagnostic record is counted", func(t *testing.T) {
		fixture := newListFixture(t)
		fixture.candidate(ports.RunNamespacePublication, s1, listRun(t, 1))
		page := fixture.mustList(ListRequest{})
		if len(page.Runs) != 0 || page.OmittedCount != 1 {
			t.Fatalf("page = %+v", page)
		}
	})
	t.Run("presence error is counted with no diagnostic fallback", func(t *testing.T) {
		fixture := newListFixture(t)
		run := listRun(t, 1)
		fixture.candidate(ports.RunNamespacePublication, s1, run)
		fixture.candidate(ports.RunNamespacePublication, s2, run)
		fixture.queries.runs[run] = listPublication{resolveErr: errors.New("publication run identity does not match")}
		fixture.diagnostic(s1, run, domain.RunRunning)
		page := fixture.mustList(ListRequest{})
		if len(page.Runs) != 0 || page.OmittedCount != 1 || fixture.diagnostics.calls != 0 {
			t.Fatalf("page = %+v, diagnostic reads = %d", page, fixture.diagnostics.calls)
		}
	})
	t.Run("two present publication records are counted once", func(t *testing.T) {
		fixture := newListFixture(t)
		run := listRun(t, 1)
		fixture.candidate(ports.RunNamespacePublication, s1, run)
		fixture.candidate(ports.RunNamespacePublication, s2, run)
		fixture.queries.runs[run] = listPublication{resolveErr: errors.New("multiple publication runs match run ID")}
		page := fixture.mustList(ListRequest{})
		if len(page.Runs) != 0 || page.OmittedCount != 1 {
			t.Fatalf("page = %+v", page)
		}
	})
	t.Run("present S1 beside manifestless S2 reads S1", func(t *testing.T) {
		fixture := newListFixture(t)
		run := listRun(t, 1)
		fixture.committed(s1, run)
		fixture.candidate(ports.RunNamespacePublication, s2, run)
		page := fixture.mustList(ListRequest{})
		if len(page.Runs) != 1 || page.Runs[0].SessionID != s1.String() || page.OmittedCount != 0 {
			t.Fatalf("page = %+v", page)
		}
	})
	t.Run("diagnostic ambiguity is counted once", func(t *testing.T) {
		fixture := newListFixture(t)
		run := listRun(t, 1)
		fixture.diagnostic(s1, run, domain.RunRunning)
		fixture.diagnostic(s2, run, domain.RunFailed)
		page := fixture.mustList(ListRequest{})
		if len(page.Runs) != 0 || page.OmittedCount != 1 {
			t.Fatalf("page = %+v", page)
		}
	})
	t.Run("run-level diagnostic read error is counted once", func(t *testing.T) {
		fixture := newListFixture(t)
		run := listRun(t, 1)
		fixture.diagnostic(s1, run, domain.RunRunning)
		fixture.candidate(ports.RunNamespaceDiagnostic, s2, run)
		fixture.diagnostics.errs[candidateKey(ports.RunNamespaceDiagnostic, s2, run)] = ports.ErrRuntimeDiagnosticContractUnsupported
		page := fixture.mustList(ListRequest{})
		if len(page.Runs) != 0 || page.OmittedCount != 1 {
			t.Fatalf("page = %+v", page)
		}
	})
	t.Run("diagnostic directory without status is counted", func(t *testing.T) {
		fixture := newListFixture(t)
		fixture.candidate(ports.RunNamespaceDiagnostic, s1, listRun(t, 1))
		page := fixture.mustList(ListRequest{})
		if len(page.Runs) != 0 || page.OmittedCount != 1 {
			t.Fatalf("page = %+v", page)
		}
	})
	t.Run("cross-namespace record keeps the publication row and counts the shadowed record", func(t *testing.T) {
		fixture := newListFixture(t)
		run := listRun(t, 1)
		fixture.committed(s1, run)
		fixture.diagnostic(s2, run, domain.RunRunning)
		page := fixture.mustList(ListRequest{})
		if len(page.Runs) != 1 || page.Runs[0].Kind != "status_read" || page.OmittedCount != 1 {
			t.Fatalf("page = %+v", page)
		}
		if row := page.Runs[0]; row.RolePathTotal != nil || row.LastSeq != nil || row.UpdatedAt != nil {
			t.Fatalf("foreign companion leaked: %+v", row)
		}
	})
	t.Run("row read failure is counted", func(t *testing.T) {
		fixture := newListFixture(t)
		run := listRun(t, 1)
		fixture.committed(s1, run)
		retired, _ := domain.NewFailure("query.status", domain.FailureArtifact, "retired_provider_artifact", nil)
		publication := fixture.queries.runs[run]
		publication.readErr = retired
		fixture.queries.runs[run] = publication
		page := fixture.mustList(ListRequest{})
		if len(page.Runs) != 0 || page.OmittedCount != 1 {
			t.Fatalf("page = %+v", page)
		}
	})
	t.Run("record removed after enumeration is dropped", func(t *testing.T) {
		fixture := newListFixture(t)
		run := listRun(t, 1)
		fixture.candidate(ports.RunNamespaceDiagnostic, s1, run)
		fixture.enumerator.absent[candidateKey(ports.RunNamespaceDiagnostic, s1, run)] = true
		page := fixture.mustList(ListRequest{})
		if len(page.Runs) != 0 || page.OmittedCount != 0 {
			t.Fatalf("page = %+v", page)
		}
	})
	t.Run("view failure is counted", func(t *testing.T) {
		fixture := newListFixture(t)
		fixture.committed(s1, listRun(t, 1))
		fixture.reader.err = errors.New("publication lock appeared during preflight")
		page := fixture.mustList(ListRequest{})
		if len(page.Runs) != 0 || page.OmittedCount != 1 {
			t.Fatalf("page = %+v", page)
		}
	})
}

func TestListRunsRowMembers(t *testing.T) {
	s1, s2 := listSession(t, 1), listSession(t, 2)
	t.Run("companion absent, unreadable or foreign leaves members null", func(t *testing.T) {
		fixture := newListFixture(t)
		absent, unreadable := listRun(t, 2), listRun(t, 1)
		fixture.committed(s1, absent)
		fixture.committed(s1, unreadable)
		fixture.candidate(ports.RunNamespaceDiagnostic, s1, unreadable)
		fixture.diagnostics.errs[candidateKey(ports.RunNamespaceDiagnostic, s1, unreadable)] = ports.ErrRuntimeDiagnosticContractUnsupported
		page := fixture.mustList(ListRequest{})
		if len(page.Runs) != 2 || page.OmittedCount != 0 {
			t.Fatalf("page = %+v", page)
		}
		for _, row := range page.Runs {
			if row.RolePathTotal != nil || row.RolePathCompleted != nil || row.RolePathFailed != nil || row.LastSeq != nil || row.UpdatedAt != nil {
				t.Fatalf("row %s companion = %+v", row.RunID, row)
			}
		}
	})
	t.Run("noncommitted row takes times from its companion and reports unknown anchors", func(t *testing.T) {
		fixture := newListFixture(t)
		run := listRun(t, 1)
		fixture.candidate(ports.RunNamespacePublication, s1, run)
		fixture.queries.runs[run] = listPublication{session: s1, listing: PublicationListing{
			PublicationState: domain.PublicationNotPublished, RunState: domain.RunFailed, HasRunState: true,
			Anchors: query.UnknownRunAnchors(),
		}}
		fixture.diagnostic(s1, run, domain.RunFailed)
		row := fixture.mustList(ListRequest{}).Runs[0]
		if *row.PublicationStatus != "not_published" || row.ContentVerdict != nil || row.CoverageStatus != nil || row.CIDecision != nil || row.RunType != nil || row.SelectedRoles != nil {
			t.Fatalf("row = %+v", row)
		}
		if row.StartedAt == nil || row.CompletedAt == nil || row.HeadState != "unknown" || row.Scope != nil || row.HeadOID != nil {
			t.Fatalf("row times or anchors = %+v", row)
		}
	})
	t.Run("live composite parent", func(t *testing.T) {
		fixture := newListFixture(t)
		run, parent := listRun(t, 2), listRun(t, 1)
		fixture.committed(s1, run)
		publication := fixture.queries.runs[run]
		publication.listing.ParentRunID = &parent
		fixture.queries.runs[run] = publication
		row := fixture.mustList(ListRequest{}).Runs[0]
		if *row.ParentRunID != parent.String() || *row.ParentRunRef != "aq:mulgae:run:"+parent.String() {
			t.Fatalf("parent = %v %v", row.ParentRunID, row.ParentRunRef)
		}
	})
	t.Run("diagnostic run_state passes through", func(t *testing.T) {
		fixture := newListFixture(t)
		states := []domain.RunState{domain.RunPending, domain.RunRunning, domain.RunCompleted, domain.RunDegraded, domain.RunFailed, domain.RunCancelled}
		for index, state := range states {
			fixture.diagnostic(s2, listRun(t, index+1), state)
		}
		page := fixture.mustList(ListRequest{})
		if len(page.Runs) != len(states) {
			t.Fatalf("page = %+v", page)
		}
		for index, row := range page.Runs {
			want := states[len(states)-1-index]
			if *row.RunState != string(want) || (row.CompletedAt != nil) != (want != domain.RunPending && want != domain.RunRunning) {
				t.Fatalf("row %d state = %s completed_at = %v, want %s", index, *row.RunState, row.CompletedAt, want)
			}
		}
	})
}

func TestListRunsSessionIsolationAndOmittedRule(t *testing.T) {
	s1 := listSession(t, 1)
	fixture := newListFixture(t)
	fixture.unreadable = 2
	for index := 1; index <= 7; index++ {
		run := listRun(t, index)
		switch index % 3 {
		case 0:
			fixture.candidate(ports.RunNamespaceDiagnostic, s1, run)
		default:
			fixture.diagnostic(s1, run, domain.RunFailed)
		}
	}
	all := fixture.mustList(ListRequest{Limit: MaxListLimit})
	if len(all.Runs) != 5 || all.OmittedCount != 4 || all.NextCursor != nil {
		t.Fatalf("full page = %v omitted %d", rowIDs(all), all.OmittedCount)
	}
	for _, limit := range []int{1, 2, 3} {
		var rows []string
		omitted, pages := 0, 0
		request := ListRequest{Limit: limit}
		for {
			page := fixture.mustList(request)
			pages++
			rows = append(rows, rowIDs(page)...)
			omitted += page.OmittedCount
			if page.NextCursor == nil {
				break
			}
			request = ListRequest{Limit: limit, Cursor: *page.NextCursor, HasCursor: true}
		}
		if !reflect.DeepEqual(rows, rowIDs(all)) || omitted != all.OmittedCount {
			t.Fatalf("limit %d: rows %v omitted %d over %d pages, want %v and %d", limit, rows, omitted, pages, rowIDs(all), all.OmittedCount)
		}
	}
	page := fixture.mustList(ListRequest{Limit: 1})
	if page.OmittedCount != 2 || len(page.Runs) != 1 || page.Runs[0].RunID != listRun(t, 7).String() {
		t.Fatalf("first page = %v omitted %d; positionless entries count on the first page only", rowIDs(page), page.OmittedCount)
	}
}

func TestListRunsKeysetAndFilter(t *testing.T) {
	s1 := listSession(t, 1)
	fixture := newListFixture(t)
	for index := 1; index <= 120; index++ {
		fixture.diagnostic(s1, listRun(t, index), domain.RunFailed)
	}
	for _, limit := range []int{1, 20, 100} {
		page := fixture.mustList(ListRequest{Limit: limit})
		if len(page.Runs) != limit || page.NextCursor == nil || page.Runs[0].RunID != listRun(t, 120).String() || page.Runs[limit-1].RunID != listRun(t, 121-limit).String() {
			t.Fatalf("limit %d page = %d rows, cursor %v", limit, len(page.Runs), page.NextCursor)
		}
		cursor, err := query.DecodeRunsCursor(*page.NextCursor)
		if err != nil || cursor.LastRunID() != listRun(t, 121-limit) {
			t.Fatalf("limit %d cursor = %v, %v", limit, cursor.LastRunID(), err)
		}
		next := fixture.mustList(ListRequest{Limit: limit, Cursor: *page.NextCursor, HasCursor: true})
		if next.Runs[0].RunID != listRun(t, 120-limit).String() {
			t.Fatalf("limit %d next page starts at %s", limit, next.Runs[0].RunID)
		}
	}
	last := fixture.mustList(ListRequest{Limit: 100, Cursor: mustCursor(t, fixture.identity.binding, listRun(t, 21)), HasCursor: true})
	if len(last.Runs) != 20 || last.NextCursor != nil {
		t.Fatalf("last page = %d rows, cursor %v", len(last.Runs), last.NextCursor)
	}
	full := fixture.mustList(ListRequest{Limit: 20, Cursor: mustCursor(t, fixture.identity.binding, listRun(t, 21)), HasCursor: true})
	if len(full.Runs) != 20 || full.NextCursor != nil {
		t.Fatalf("exactly full final page = %d rows, cursor %v", len(full.Runs), full.NextCursor)
	}
	ref, err := domain.ParseContextRef("aq:test:ref:none")
	if err != nil {
		t.Fatal(err)
	}
	reads := fixture.diagnostics.calls
	filtered := fixture.mustList(ListRequest{Limit: 20, ContextRef: ref})
	if len(filtered.Runs) != 0 || filtered.NextCursor != nil || filtered.OmittedCount != 0 || fixture.diagnostics.calls-reads != 120 {
		t.Fatalf("filtered page = %+v after %d reads", filtered, fixture.diagnostics.calls-reads)
	}
	replay := fixture.mustList(ListRequest{Limit: 20, ContextRef: ref, Cursor: mustCursor(t, fixture.identity.binding, listRun(t, 50)), HasCursor: true})
	if len(replay.Runs) != 0 || replay.NextCursor != nil {
		t.Fatalf("filtered cursor replay = %+v", replay)
	}
}

func mustCursor(t *testing.T, binding *string, run domain.RunID) string {
	t.Helper()
	cursor, err := query.EncodeRunsCursor(binding, run)
	if err != nil {
		t.Fatal(err)
	}
	return cursor
}

func TestListRunsMissingArtifactRoot(t *testing.T) {
	fixture := newListFixture(t)
	lister := fixture.lister()
	fixture.enumerator.enumeration = ports.AbsentRunEnumeration()
	projectRoot, _ := ports.NewAnchoredRoot("/fixture")
	page, err := lister.List(context.Background(), ListRequest{ProjectRoot: projectRoot, ArtifactRoot: fixture.root, Limit: DefaultListLimit})
	if err != nil {
		t.Fatal(err)
	}
	if page.Runs == nil || len(page.Runs) != 0 || page.OmittedCount != 0 || page.NextCursor != nil || fixture.reader.calls != 0 || page.ProjectRef == nil {
		t.Fatalf("page = %+v, view holds %d", page, fixture.reader.calls)
	}
}

func TestListRunsCursorFailuresReadNothing(t *testing.T) {
	other := "sha256:" + fmt.Sprintf("%064x", 8)
	for _, test := range []struct {
		name         string
		cursor       func(*listFixture) string
		want         query.ReadContractError
		identityRead int
	}{
		{"empty", func(*listFixture) string { return "" }, query.ErrCursorInvalid, 0},
		{"malformed", func(*listFixture) string { return "e30.00" }, query.ErrCursorInvalid, 0},
		{"foreign binding", func(fixture *listFixture) string { return mustCursor(fixture.t, &other, listRun(fixture.t, 1)) }, query.ErrCursorMismatch, 1},
		{"null against bound", func(fixture *listFixture) string { return mustCursor(fixture.t, nil, listRun(fixture.t, 1)) }, query.ErrCursorMismatch, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newListFixture(t)
			fixture.diagnostic(listSession(t, 1), listRun(t, 1), domain.RunFailed)
			_, err := fixture.list(ListRequest{Cursor: test.cursor(fixture), HasCursor: true})
			if !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}
			if fixture.identity.calls != test.identityRead || fixture.enumerator.calls != 0 || fixture.reader.calls != 0 || fixture.diagnostics.calls != 0 || fixture.queries.resolves != 0 {
				t.Fatalf("calls identity=%d enumerate=%d view=%d diagnostic=%d resolve=%d", fixture.identity.calls, fixture.enumerator.calls, fixture.reader.calls, fixture.diagnostics.calls, fixture.queries.resolves)
			}
		})
	}
}

// TestListRunsViewReceivesFullEnumeration pins D-CO-18: every hold gets the
// complete enumeration, whatever the cursor, limit, or filter.
func TestListRunsViewReceivesFullEnumeration(t *testing.T) {
	s1, s2 := listSession(t, 1), listSession(t, 2)
	fixture := newListFixture(t)
	fixture.unreadable = 1
	for index := 2; index <= 7; index++ {
		fixture.committed(s1, listRun(t, index))
	}
	fixture.diagnostic(s2, listRun(t, 1), domain.RunRunning)
	ref, _ := domain.ParseContextRef("aq:test:ref:none")
	for _, request := range []ListRequest{
		{Limit: 1},
		{Limit: 2, Cursor: mustCursor(t, fixture.identity.binding, listRun(t, 4)), HasCursor: true},
		{Limit: 20, ContextRef: ref},
	} {
		fixture.reader.enumerations = nil
		fixture.mustList(request)
		if len(fixture.reader.enumerations) == 0 {
			t.Fatalf("request %+v opened no view", request)
		}
		for _, enumeration := range fixture.reader.enumerations {
			if !reflect.DeepEqual(enumeration, fixture.enumerator.enumeration) {
				t.Fatalf("request %+v view enumeration = %+v, want the full enumeration", request, enumeration)
			}
		}
	}
}

// TestListRunsCancellationAbortsPage pins D-CO-18: cancellation and deadline
// errors abort the page with the cancellation failure and are never counted.
func TestListRunsCancellationAbortsPage(t *testing.T) {
	s1 := listSession(t, 1)
	for _, test := range []struct {
		name   string
		inject func(*listFixture, context.CancelFunc)
	}{
		{"row read", func(fixture *listFixture, cancel context.CancelFunc) {
			run := listRun(fixture.t, 2)
			publication := fixture.queries.runs[run]
			publication.onRead, publication.readErr = cancel, context.Canceled
			fixture.queries.runs[run] = publication
		}},
		{"diagnostic read", func(fixture *listFixture, cancel context.CancelFunc) {
			fixture.diagnostics.onRead = cancel
		}},
		{"view hold", func(fixture *listFixture, cancel context.CancelFunc) {
			fixture.reader.err = fmt.Errorf("acquire shared lock: %w", context.DeadlineExceeded)
		}},
		{"presence check", func(fixture *listFixture, cancel context.CancelFunc) {
			fixture.candidate(ports.RunNamespaceDiagnostic, s1, listRun(fixture.t, 3))
			fixture.enumerator.presentErr = context.Canceled
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newListFixture(t)
			fixture.committed(s1, listRun(t, 2))
			fixture.diagnostic(s1, listRun(t, 1), domain.RunRunning)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			test.inject(fixture, cancel)
			projectRoot, _ := ports.NewAnchoredRoot("/fixture")
			page, err := fixture.lister().List(ctx, ListRequest{ProjectRoot: projectRoot, ArtifactRoot: fixture.root, Limit: DefaultListLimit})
			var failure *domain.Failure
			if !errors.As(err, &failure) || failure.Class() != domain.FailureCancelled {
				t.Fatalf("List() = %+v, %v; want a cancellation failure", page, err)
			}
			if page.Runs != nil || page.OmittedCount != 0 {
				t.Fatalf("cancelled page = %+v", page)
			}
		})
	}
}

func TestListRunsRejectsInvalidRequest(t *testing.T) {
	fixture := newListFixture(t)
	for _, limit := range []int{-1, 101} {
		if _, err := fixture.list(ListRequest{Limit: limit}); err == nil {
			t.Fatalf("limit %d accepted", limit)
		}
	}
	if _, err := NewLister(nil, fixture.enumerator, fixture.reader, fixture.queries.bind, fixture.diagnostics); err == nil {
		t.Fatal("NewLister accepted a nil identity")
	}
}
