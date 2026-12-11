package query

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/irootkernel/mulgae/internal/app/recovery"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// RunListing is one publication row's verified facts. It holds the status
// projection status would return for the run, plus listing-owned members taken
// from the verified committed review or the verified recovery document. An
// empty or nil member is unknown.
type RunListing struct {
	Status RunStatus
	// RunType is the verified run type, or "" when unknown.
	RunType domain.RunType
	// SelectedRoles is the verified roster, or nil when unknown.
	SelectedRoles []domain.Role
	// StartedAt and CompletedAt are the recorded manifest values, or "".
	StartedAt   string
	CompletedAt string
	Anchors     RunAnchors
	// ParentRunID is a live composite's immediate parent, or nil.
	ParentRunID *domain.RunID
	// ContextRefs are the caller refs a committed manifest records.
	ContextRefs domain.ConstrainedContextRefs
}

// RunAnchors are the target anchors of one row. Nil members are unknown.
type RunAnchors = ports.RunAnchors

// Head states of the target anchors.
const (
	HeadStateResolved      = ports.HeadStateResolved
	HeadStateUnborn        = ports.HeadStateUnborn
	HeadStateNotApplicable = ports.HeadStateNotApplicable
	HeadStateUnknown       = ports.HeadStateUnknown
)

// UnknownRunAnchors is the projection of a record without a verified live
// source: a captured-era run, a noncommitted publication, or runtime status v2
// through v4.
func UnknownRunAnchors() RunAnchors { return ports.UnknownRunAnchors() }

// ProjectRunAnchors maps a verified live-source target to anchors. A stage run
// records admission HEAD as its base; the anchor reports it as head_oid
// context and leaves base_oid null.
func ProjectRunAnchors(target ports.LiveSourceTarget) RunAnchors {
	return ports.ProjectRunAnchors(target)
}

// WithStore returns a service over store with the same validator and read
// bound. The runs listing reads through a read-only run view this way.
func (service *Service) WithStore(store PublicationReadStore) (*Service, error) {
	if missingDependency(service) {
		return nil, errors.New("query service: service is required")
	}
	return NewService(store, service.validator, service.maxReadBytes)
}

// ReadRunListing reads one publication row in one read context: the status
// projection status returns, then the listing-owned members. It fails wherever
// ReadRunStatus fails, so a corrupt, retired, or unverifiable run is never a
// row.
func (service *Service) ReadRunListing(ctx context.Context, run ports.PublicationRun) (RunListing, error) {
	if err := service.preflight(ctx, readStatusStage); err != nil {
		return RunListing{}, err
	}
	context := service.newReadContext()
	node, err := context.ensureRun(ctx, run, readStatusStage)
	if err != nil {
		return RunListing{}, err
	}
	status, err := service.statusWithin(ctx, context, node)
	if err != nil {
		return RunListing{}, err
	}
	listing := RunListing{Status: status, Anchors: UnknownRunAnchors()}
	if status.publication == domain.PublicationCommitted && node.hasReview {
		listing.fromCommittedReview(node.review)
	}
	if err := context.finish(ctx); err != nil {
		return RunListing{}, err
	}
	if status.publication == domain.PublicationNotPublished && status.failedRunRecovery.Available {
		snapshot, err := service.ReadFailedRunRecovery(ctx, run)
		if err != nil && !errors.Is(err, recovery.ErrUnavailable) {
			return RunListing{}, err
		}
		if err == nil {
			document := snapshot.Document()
			if document.RunType.Valid() {
				listing.RunType = document.RunType
			}
			listing.SelectedRoles = make([]domain.Role, 0, len(document.Roles))
			for _, role := range document.Roles {
				listing.SelectedRoles = append(listing.SelectedRoles, role.Role)
			}
		}
	}
	return listing, nil
}

func (listing *RunListing) fromCommittedReview(review CommittedReview) {
	listing.RunType = review.RunType()
	listing.SelectedRoles = make([]domain.Role, 0, len(review.roles))
	for _, role := range review.roles {
		listing.SelectedRoles = append(listing.SelectedRoles, role.Name())
	}
	var times struct {
		StartedAt   *string `json:"started_at"`
		CompletedAt *string `json:"completed_at"`
	}
	// The manifest bytes are already schema-validated and digest-bound.
	if json.Unmarshal(review.manifestBytes, &times) == nil {
		if times.StartedAt != nil {
			listing.StartedAt = *times.StartedAt
		}
		if times.CompletedAt != nil {
			listing.CompletedAt = *times.CompletedAt
		}
	}
	if anchors, recorded := liveSourceAnchors(review); recorded {
		listing.Anchors = anchors
	}
	if parent := liveCompositeParent(review); parent != nil {
		listing.ParentRunID = parent
	}
	listing.ContextRefs = review.contextRefs
}

// liveSourceAnchors projects the anchors of a review with a recorded live source.
func liveSourceAnchors(review CommittedReview) (RunAnchors, bool) {
	source, recorded := review.LiveSource()
	if !recorded {
		return RunAnchors{}, false
	}
	return ProjectRunAnchors(source.Identity.Target()), true
}

// liveCompositeParent returns a live composite's immediate parent, or nil.
func liveCompositeParent(review CommittedReview) *domain.RunID {
	if review.liveComposition == nil {
		return nil
	}
	parent, err := domain.ParseRunID(review.liveComposition.Parent.RunID)
	if err != nil {
		return nil
	}
	return &parent
}

// committedRunFacts returns the declared facts of one verified committed
// review as the runs listing projects them: unknown anchors without a recorded
// live source, a parent only for a live composite, and the refs the manifest
// records.
func committedRunFacts(review CommittedReview) (RunAnchors, *domain.RunID, domain.ConstrainedContextRefs) {
	anchors, recorded := liveSourceAnchors(review)
	if !recorded {
		anchors = UnknownRunAnchors()
	}
	return anchors, liveCompositeParent(review), review.contextRefs
}

// manifestContextRefs reads the refs a manifest records: required in run
// manifest v7 and composite run manifest v4, absent from every earlier
// version, and read by grammar only.
func manifestContextRefs(manifest manifestDTO) (domain.ConstrainedContextRefs, error) {
	if artifactwire.ManifestHasContextRefs(manifest.SchemaVersion) != (manifest.ContextRefs != nil) {
		return domain.ConstrainedContextRefs{}, errors.New("manifest context refs do not match its version")
	}
	if manifest.ContextRefs == nil {
		return domain.ConstrainedContextRefs{}, nil
	}
	refs, err := domain.ParseContextRefs(*manifest.ContextRefs)
	if err != nil {
		return domain.ConstrainedContextRefs{}, errors.New("manifest context refs are invalid")
	}
	return refs, nil
}
