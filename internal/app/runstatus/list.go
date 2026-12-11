package runstatus

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// Runs listing page bounds.
const (
	DefaultListLimit = 20
	MaxListLimit     = 100
)

const listStage = "runstatus.list"

// ListRequest is one runs listing page. Cursor is the raw received value;
// HasCursor separates an absent cursor from "". A zero ContextRef is no filter.
type ListRequest struct {
	ProjectRoot  ports.AnchoredRoot
	ArtifactRoot ports.AnchoredRoot
	Limit        int
	Cursor       string
	HasCursor    bool
	ContextRef   domain.ContextRef
}

// ProjectIdentity reads the admitted root's project binding and project ref.
type ProjectIdentity interface {
	ReadIdentity(context.Context, ports.AnchoredRoot) (binding, projectRef *string, err error)
}

// ListingQuery resolves and reads one publication row through one run view.
type ListingQuery interface {
	ResolveRun(context.Context, ports.AnchoredRoot, domain.RunID) (ports.PublicationRun, error)
	ReadRunListing(context.Context, ports.PublicationRun) (PublicationListing, error)
}

// ListingQueries binds a ListingQuery to one read-only run view.
type ListingQueries func(ports.PublicationRunView) (ListingQuery, error)

// PublicationListing is one verified publication row: the status projection
// status returns for the run, plus listing-owned members. Empty or nil
// members are unknown.
type PublicationListing struct {
	PublicationState domain.PublicationStatus
	RunState         domain.RunState
	HasRunState      bool
	ContentVerdict   domain.ContentVerdict
	CoverageStatus   domain.CoverageStatus
	CIDecision       domain.CIDecision
	HasAxes          bool
	RunType          domain.RunType
	SelectedRoles    []domain.Role
	StartedAt        string
	CompletedAt      string
	Anchors          query.RunAnchors
	ParentRunID      *domain.RunID
	ContextRefs      domain.ConstrainedContextRefs
}

// NewPublicationListingQueries reads rows with the verified query service,
// rebound to each hold's view.
func NewPublicationListingQueries(service *query.Service) ListingQueries {
	if service == nil {
		return nil
	}
	return func(view ports.PublicationRunView) (ListingQuery, error) {
		bound, err := service.WithStore(view)
		if err != nil {
			return nil, err
		}
		return listingQueryAdapter{service: bound}, nil
	}
}

type listingQueryAdapter struct {
	service *query.Service
}

func (adapter listingQueryAdapter) ResolveRun(ctx context.Context, root ports.AnchoredRoot, runID domain.RunID) (ports.PublicationRun, error) {
	return adapter.service.ResolveRun(ctx, root, runID)
}

func (adapter listingQueryAdapter) ReadRunListing(ctx context.Context, run ports.PublicationRun) (PublicationListing, error) {
	listing, err := adapter.service.ReadRunListing(ctx, run)
	if err != nil {
		return PublicationListing{}, err
	}
	status := listing.Status
	view := PublicationListing{
		PublicationState: status.PublicationStatus(), RunType: listing.RunType, SelectedRoles: listing.SelectedRoles,
		StartedAt: listing.StartedAt, CompletedAt: listing.CompletedAt, Anchors: listing.Anchors, ParentRunID: listing.ParentRunID,
		ContextRefs: listing.ContextRefs,
	}
	view.RunState, view.HasRunState = status.RunState()
	if status.PublicationStatus() == domain.PublicationCommitted {
		content, hasContent := status.ContentVerdict()
		coverage, hasCoverage := status.CoverageStatus()
		ci, hasCI := status.CIDecision()
		if hasContent && hasCoverage && hasCI && content.Valid() && coverage.Valid() && ci.Valid() {
			view.ContentVerdict, view.CoverageStatus, view.CIDecision, view.HasAxes = content, coverage, ci, true
		}
	}
	return view, nil
}

// ListPage is one native runs list page without its revision.
type ListPage struct {
	ProjectRef     *string
	ProjectBinding *string
	Runs           []ListRow
	OmittedCount   int
	NextCursor     *string
}

// ListRow is one native row. Every member is always present; nil is unknown.
// Rows are observations, not publication authority.
type ListRow struct {
	RunID             string   `json:"run_id"`
	SessionID         string   `json:"session_id"`
	RunRef            string   `json:"run_ref"`
	Kind              string   `json:"kind"`
	DiagnosticOnly    bool     `json:"diagnostic_only"`
	RunState          *string  `json:"run_state"`
	PublicationStatus *string  `json:"publication_status"`
	CoverageStatus    *string  `json:"coverage_status"`
	ContentVerdict    *string  `json:"content_verdict"`
	CIDecision        *string  `json:"ci_decision"`
	RunType           *string  `json:"run_type"`
	SelectedRoles     []string `json:"selected_roles"`
	RolePathTotal     *int     `json:"role_path_total"`
	RolePathCompleted *int     `json:"role_path_completed"`
	RolePathFailed    *int     `json:"role_path_failed"`
	LastSeq           *uint64  `json:"last_seq"`
	StartedAt         *string  `json:"started_at"`
	UpdatedAt         *string  `json:"updated_at"`
	CompletedAt       *string  `json:"completed_at"`
	Scope             *string  `json:"scope"`
	BaseOID           *string  `json:"base_oid"`
	HeadOID           *string  `json:"head_oid"`
	HeadState         string   `json:"head_state"`
	ParentRunID       *string  `json:"parent_run_id"`
	ParentRunRef      *string  `json:"parent_run_ref"`

	// contextRefs are the record's admission refs: run manifest v7 or
	// composite run manifest v4 for a committed run, otherwise the matched
	// runtime run status v5. Earlier record versions record none.
	contextRefs domain.ConstrainedContextRefs
}

// ContextRefs returns the record's admission refs. Only observation output
// carries them.
func (row ListRow) ContextRefs() domain.ConstrainedContextRefs { return row.contextRefs }

// Lister owns the runs listing use case: merge, keyset paging, omitted count,
// filter, and row assembly. It writes nothing.
type Lister struct {
	identity    ProjectIdentity
	enumerator  ports.RunListingEnumerator
	reader      ports.ReadOnlyPublicationReader
	queries     ListingQueries
	diagnostics ports.RuntimeDiagnosticQuery
}

func NewLister(identity ProjectIdentity, enumerator ports.RunListingEnumerator, reader ports.ReadOnlyPublicationReader, queries ListingQueries, diagnostics ports.RuntimeDiagnosticQuery) (*Lister, error) {
	if identity == nil || enumerator == nil || reader == nil || queries == nil || diagnostics == nil {
		return nil, errors.New("runs listing: dependency is unavailable")
	}
	return &Lister{identity: identity, enumerator: enumerator, reader: reader, queries: queries, diagnostics: diagnostics}, nil
}

// RunRef is the Mulgae-owned ref of a run.
func RunRef(runID string) string { return "aq:mulgae:run:" + runID }

// List decodes cursor steps 1 to 3, reads the project identity, checks the
// cursor binding, and only then enumerates and reads records. Cancellation and
// deadline errors abort the page; they are never counted as unreadable rows.
func (lister *Lister) List(ctx context.Context, request ListRequest) (ListPage, error) {
	if lister == nil {
		return ListPage{}, typedListFailure(domain.FailureInternal, "runs listing is unavailable", nil)
	}
	if ctx == nil {
		return ListPage{}, typedListFailure(domain.FailureInternal, "runs listing context is nil", nil)
	}
	if request.Limit < 1 || request.Limit > MaxListLimit || !request.ProjectRoot.Valid() || !request.ArtifactRoot.Valid() {
		return ListPage{}, typedListFailure(domain.FailureInternal, "runs listing request is invalid", nil)
	}
	var cursor query.RunsCursor
	if request.HasCursor {
		decoded, err := query.DecodeRunsCursor(request.Cursor)
		if err != nil {
			return ListPage{}, err
		}
		cursor = decoded
	}
	binding, projectRef, err := lister.identity.ReadIdentity(ctx, request.ProjectRoot)
	if err != nil {
		return ListPage{}, err
	}
	if request.HasCursor {
		if err := cursor.CheckBinding(binding); err != nil {
			return ListPage{}, err
		}
	}
	page := ListPage{ProjectRef: projectRef, ProjectBinding: binding, Runs: []ListRow{}}
	enumeration, err := lister.enumerator.EnumerateRuns(ctx, request.ArtifactRoot)
	if err != nil {
		if cancelled(ctx, err) {
			return ListPage{}, cancellationFailure(ctx, err)
		}
		return ListPage{}, typedListFailure(domain.FailureArtifact, "run namespaces cannot be listed", err)
	}
	if enumeration.ArtifactRootAbsent() {
		return page, nil
	}
	if !request.HasCursor {
		page.OmittedCount = enumeration.Unreadable()
	}
	groups := groupRunCandidates(enumeration.Candidates())
	start := 0
	if request.HasCursor {
		position := cursor.LastRunID().String()
		start = sort.Search(len(groups), func(index int) bool { return groups[index].runID.String() < position })
	}
	for index := start; index < len(groups); index++ {
		if len(page.Runs) == request.Limit {
			next, err := query.EncodeRunsCursor(binding, page.lastRunID())
			if err != nil {
				return ListPage{}, typedListFailure(domain.FailureInternal, "runs cursor cannot be issued", err)
			}
			page.NextCursor = &next
			break
		}
		row, omitted, err := lister.readGroup(ctx, request.ArtifactRoot, enumeration, groups[index])
		if err != nil {
			return ListPage{}, err
		}
		page.OmittedCount += omitted
		if row != nil && row.matches(request.ContextRef) {
			page.Runs = append(page.Runs, *row)
		}
	}
	return page, nil
}

func (page ListPage) lastRunID() domain.RunID {
	runID, _ := domain.ParseRunID(page.Runs[len(page.Runs)-1].RunID)
	return runID
}

func (row ListRow) matches(ref domain.ContextRef) bool {
	return !ref.Valid() || row.contextRefs.Contains(ref)
}

type runGroup struct {
	runID       domain.RunID
	publication []ports.RunCandidate
	diagnostic  []ports.RunCandidate
}

// groupRunCandidates merges both namespaces by run ID, newest first. UUIDv7
// run IDs in lowercase hex sort by issue time.
func groupRunCandidates(candidates []ports.RunCandidate) []runGroup {
	byRun := make(map[string]*runGroup)
	for _, candidate := range candidates {
		key := candidate.RunID().String()
		group, present := byRun[key]
		if !present {
			group = &runGroup{runID: candidate.RunID()}
			byRun[key] = group
		}
		if candidate.Namespace() == ports.RunNamespacePublication {
			group.publication = append(group.publication, candidate)
		} else {
			group.diagnostic = append(group.diagnostic, candidate)
		}
	}
	groups := make([]runGroup, 0, len(byRun))
	for _, group := range byRun {
		for _, list := range [][]ports.RunCandidate{group.publication, group.diagnostic} {
			sort.Slice(list, func(i, j int) bool { return list[i].SessionID().String() < list[j].SessionID().String() })
		}
		groups = append(groups, *group)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].runID.String() > groups[j].runID.String() })
	return groups
}

// readGroup classifies one run ID. A present publication record is the row;
// an absent one falls back to exactly one diagnostic record; everything else
// that still exists is counted once. It returns an error only for
// cancellation.
func (lister *Lister) readGroup(ctx context.Context, root ports.AnchoredRoot, enumeration ports.RunEnumeration, group runGroup) (*ListRow, int, error) {
	if len(group.publication) > 0 {
		var listing PublicationListing
		var resolved ports.PublicationRun
		found := false
		err := lister.reader.WithRunView(ctx, root, enumeration, func(view ports.PublicationRunView) error {
			found = false
			reads, err := lister.queries(view)
			if err != nil {
				return err
			}
			run, err := reads.ResolveRun(ctx, root, group.runID)
			if err != nil {
				if SolelyWraps(err, ports.ErrPublicationRunNotFound) {
					return nil
				}
				return err
			}
			if listing, err = reads.ReadRunListing(ctx, run); err != nil {
				return err
			}
			resolved, found = run, true
			return nil
		})
		if cancelled(ctx, err) {
			return nil, 0, cancellationFailure(ctx, err)
		}
		if err != nil {
			return lister.unreadable(ctx, root, group)
		}
		if found {
			return lister.publicationRow(ctx, root, group, resolved, listing)
		}
	}
	var records []ports.RuntimeDiagnosticRunStatus
	for _, candidate := range group.diagnostic {
		status, err := lister.diagnostics.ReadSessionRunStatus(ctx, root, candidate.SessionID(), group.runID)
		if cancelled(ctx, err) {
			return nil, 0, cancellationFailure(ctx, err)
		}
		if SolelyWraps(err, ports.ErrRuntimeDiagnosticRunNotFound) {
			continue
		}
		if err != nil {
			return lister.unreadable(ctx, root, group)
		}
		records = append(records, status)
	}
	if len(records) == 1 && records[0].State().Valid() && records[0].RunID() == group.runID {
		row := diagnosticRow(records[0])
		return &row, 0, nil
	}
	return lister.unreadable(ctx, root, group)
}

// unreadable counts a run ID once while any of its run entries still exists,
// and drops it when every entry was removed after enumeration.
func (lister *Lister) unreadable(ctx context.Context, root ports.AnchoredRoot, group runGroup) (*ListRow, int, error) {
	for _, candidate := range append(append([]ports.RunCandidate(nil), group.publication...), group.diagnostic...) {
		present, err := lister.enumerator.CandidatePresent(ctx, root, candidate)
		if cancelled(ctx, err) {
			return nil, 0, cancellationFailure(ctx, err)
		}
		if err != nil || present {
			return nil, 1, nil
		}
	}
	return nil, 0, nil
}

// publicationRow assembles a status_read row. The companion runtime status of
// the publication's own session supplies the non-authoritative role-path,
// sequence, and time members; a diagnostic record under another session is
// shadowed by the publication and counted once.
func (lister *Lister) publicationRow(ctx context.Context, root ports.AnchoredRoot, group runGroup, run ports.PublicationRun, listing PublicationListing) (*ListRow, int, error) {
	row := ListRow{
		RunID: run.RunID().String(), SessionID: run.SessionID().String(), RunRef: RunRef(run.RunID().String()),
		Kind: "status_read", HeadState: listing.Anchors.HeadState,
		Scope: listing.Anchors.Scope, BaseOID: listing.Anchors.BaseOID, HeadOID: listing.Anchors.HeadOID,
	}
	if row.HeadState == "" {
		row.HeadState = query.HeadStateUnknown
	}
	row.PublicationStatus = stringPointer(string(listing.PublicationState))
	if listing.HasRunState && listing.RunState.Valid() {
		row.RunState = stringPointer(string(listing.RunState))
	}
	if listing.PublicationState == domain.PublicationCommitted && listing.HasAxes {
		row.ContentVerdict = stringPointer(string(listing.ContentVerdict))
		row.CoverageStatus = stringPointer(string(listing.CoverageStatus))
		row.CIDecision = stringPointer(string(listing.CIDecision))
	}
	if listing.RunType.Valid() {
		row.RunType = stringPointer(string(listing.RunType))
	}
	if listing.SelectedRoles != nil {
		row.SelectedRoles = roleNames(listing.SelectedRoles)
	}
	if listing.StartedAt != "" {
		row.StartedAt = stringPointer(listing.StartedAt)
	}
	if listing.CompletedAt != "" {
		row.CompletedAt = stringPointer(listing.CompletedAt)
	}
	row.setParent(listing.ParentRunID)
	row.contextRefs = listing.ContextRefs
	shadowed := 0
	for _, candidate := range group.diagnostic {
		companion, err := lister.diagnostics.ReadSessionRunStatus(ctx, root, candidate.SessionID(), group.runID)
		if cancelled(ctx, err) {
			return nil, 0, cancellationFailure(ctx, err)
		}
		if candidate.SessionID() != run.SessionID() {
			if !SolelyWraps(err, ports.ErrRuntimeDiagnosticRunNotFound) {
				shadowed = 1
			}
			continue
		}
		if err != nil || companion.SessionID() != run.SessionID() || companion.RunID() != run.RunID() {
			continue
		}
		if listing.PublicationState != domain.PublicationCommitted {
			row.applyAdmission(companion.Admission())
		}
		total, completed, failed := companion.RolePathCounts()
		sequence := companion.LastSequence()
		row.RolePathTotal, row.RolePathCompleted, row.RolePathFailed = &total, &completed, &failed
		row.LastSeq = &sequence
		row.UpdatedAt = stringPointer(formatListTime(companion.UpdatedAt()))
		if row.StartedAt == nil {
			row.StartedAt = stringPointer(formatListTime(companion.StartedAt()))
		}
		if row.CompletedAt == nil && listing.PublicationState != domain.PublicationCommitted {
			if completedAt, ok := companion.CompletedAt(); ok {
				row.CompletedAt = stringPointer(formatListTime(completedAt))
			}
		}
	}
	return &row, shadowed, nil
}

// setParent sets the parent members from a recorded parent, or leaves them
// null.
func (row *ListRow) setParent(parent *domain.RunID) {
	if parent == nil {
		return
	}
	value := parent.String()
	row.ParentRunID = &value
	row.ParentRunRef = stringPointer(RunRef(value))
}

// applyAdmission takes the anchors, parent and refs a runtime run status v5
// records at admission. Runtime status v2 to v4 decodes as the unknown
// admission: unknown anchors, a null parent and no refs.
func (row *ListRow) applyAdmission(admission ports.RuntimeDiagnosticAdmission) {
	anchors := admission.Anchors
	row.Scope, row.BaseOID, row.HeadOID, row.HeadState = anchors.Scope, anchors.BaseOID, anchors.HeadOID, anchors.HeadState
	if row.HeadState == "" {
		row.HeadState = query.HeadStateUnknown
	}
	row.ParentRunID, row.ParentRunRef = nil, nil
	row.setParent(admission.ParentRunID)
	row.contextRefs = admission.ContextRefs
}

// diagnosticRow passes the recorded runtime status through, with the anchors,
// parent and refs of its admission.
func diagnosticRow(status ports.RuntimeDiagnosticRunStatus) ListRow {
	total, completed, failed := status.RolePathCounts()
	sequence := status.LastSequence()
	row := ListRow{
		RunID: status.RunID().String(), SessionID: status.SessionID().String(), RunRef: RunRef(status.RunID().String()),
		Kind: "diagnostic_status_read", DiagnosticOnly: true, RunState: stringPointer(string(status.State())),
		SelectedRoles: roleNames(status.SelectedRoles()), RolePathTotal: &total, RolePathCompleted: &completed,
		RolePathFailed: &failed, LastSeq: &sequence, StartedAt: stringPointer(formatListTime(status.StartedAt())),
		UpdatedAt: stringPointer(formatListTime(status.UpdatedAt())), HeadState: query.HeadStateUnknown,
	}
	if completedAt, ok := status.CompletedAt(); ok {
		row.CompletedAt = stringPointer(formatListTime(completedAt))
	}
	row.applyAdmission(status.Admission())
	return row
}

func roleNames(roles []domain.Role) []string {
	names := make([]string, 0, len(roles))
	for _, role := range roles {
		names = append(names, string(role))
	}
	return names
}

func stringPointer(value string) *string { return &value }

// formatListTime uses the encoding status uses for runtime status times.
func formatListTime(value time.Time) string { return value.Format(time.RFC3339Nano) }

func cancelled(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func cancellationFailure(ctx context.Context, err error) error {
	return typedListFailure(domain.FailureCancelled, "runs listing was cancelled", errors.Join(err, ctx.Err()))
}

func typedListFailure(class domain.FailureClass, reason string, cause error) error {
	failure, err := domain.NewFailure(listStage, class, reason, cause)
	if err != nil {
		return err
	}
	return failure
}
