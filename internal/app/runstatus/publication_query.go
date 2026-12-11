package runstatus

import (
	"context"

	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/report"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// PublicationQueries combines status resolution and verified content reads.
type PublicationQueries interface {
	PublicationQuery
	query.PublicationContent
}

var (
	_ PublicationQueries    = publicationQueryAdapter{}
	_ BoundPublicationQuery = publicationQueryAdapter{}
)

// NewPublicationQueryService adapts the existing query service for transport callers.
// A nil service remains nil for optional dependency validation.
func NewPublicationQueryService(service *query.Service) PublicationQueries {
	if service == nil {
		return nil
	}
	return publicationQueryAdapter{service: service}
}

type publicationQueryAdapter struct {
	service *query.Service
}

func (adapter publicationQueryAdapter) ResolveRun(
	ctx context.Context,
	root ports.AnchoredRoot,
	runID domain.RunID,
) (ports.PublicationRun, error) {
	return adapter.service.ResolveRun(ctx, root, runID)
}

func (adapter publicationQueryAdapter) ReadRunStatus(
	ctx context.Context,
	run ports.PublicationRun,
) (PublicationStatus, error) {
	status, err := adapter.service.ReadRunStatus(ctx, run)
	if err != nil {
		return PublicationStatus{}, err
	}
	return publicationStatusView(status), nil
}

// ReadRunStatusBound adds the observation receipts to the status view.
func (adapter publicationQueryAdapter) ReadRunStatusBound(
	ctx context.Context,
	run ports.PublicationRun,
	binding *domain.ProjectBinding,
) (PublicationStatus, error) {
	status, err := adapter.service.ReadRunStatusBound(ctx, run, binding)
	if err != nil {
		return PublicationStatus{}, err
	}
	view := publicationStatusView(status)
	view.PublicationReceipt = status.ObservedPublicationReceipt()
	view.RecordedPublicationReceipt = status.RecordedPublicationReceipt()
	return view, nil
}

func publicationStatusView(status query.RunStatus) PublicationStatus {
	view := PublicationStatus{
		CompositeAttempts: status.CompositeAttempts(),
		SelectedRoles:     status.SelectedRoles(), RoleFailures: status.RoleFailures(),
		FailedRunRecovery: status.FailedRunRecovery(),
		SessionID:         status.SessionID().String(),
		RunID:             status.RunID().String(),
		PublicationState:  status.PublicationStatus(),
		RecoveryAction:    status.RecoveryAction(),
	}
	if runState, available := status.RunState(); available {
		view.RunState = runState
		view.HasRunState = true
	}
	if status.PublicationStatus() == domain.PublicationCommitted {
		if finalPath, available := status.FinalPath(); available {
			view.FinalArtifactURI = ".mulgae/" + finalPath.String()
			view.HasFinalArtifact = true
		}
		content, hasContent := status.ContentVerdict()
		coverage, hasCoverage := status.CoverageStatus()
		ci, hasCI := status.CIDecision()
		if hasContent && hasCoverage && hasCI && content.Valid() && coverage.Valid() && ci.Valid() {
			view.ContentVerdict = content
			view.CoverageStatus = coverage
			view.CIDecision = ci
			view.HasAxes = true
		}
		for _, report := range status.RoleReportURIs() {
			view.RoleReportURIs = append(view.RoleReportURIs, RoleReportURI{Role: report.Role, URI: report.URI})
		}
	}
	view.Anchors = status.Anchors()
	view.ContextRefs = status.ContextRefs()
	if parent, ok := status.ParentRunID(); ok {
		view.ParentRunID = &parent
	}
	return view
}

func (adapter publicationQueryAdapter) RenderExcerpt(
	ctx context.Context,
	run ports.PublicationRun,
	findingID string,
	targetSHA256 string,
) ([]byte, error) {
	return adapter.service.RenderExcerpt(ctx, run, findingID, targetSHA256)
}

func (adapter publicationQueryAdapter) Inspect(ctx context.Context, run ports.PublicationRun, binding domain.ProjectBinding, request query.InspectionRequest) (query.Inspection, error) {
	return adapter.service.Inspect(ctx, run, binding, request)
}
func (adapter publicationQueryAdapter) ReadRequirement(ctx context.Context, run ports.PublicationRun, binding domain.ProjectBinding, id string, continuation query.ContentContinuation) (query.ContentChunk, error) {
	return adapter.service.ReadRequirement(ctx, run, binding, id, continuation)
}

func (adapter publicationQueryAdapter) ReadFinding(ctx context.Context, run ports.PublicationRun, binding domain.ProjectBinding, id string, continuation query.ContentContinuation) (query.ContentChunk, error) {
	return adapter.service.ReadFinding(ctx, run, binding, id, continuation)
}

func (adapter publicationQueryAdapter) ReadReport(ctx context.Context, run ports.PublicationRun, binding domain.ProjectBinding, role string, continuation query.ContentContinuation) (query.ContentChunk, error) {
	return report.ReadContent(ctx, adapter.service, run, binding, role, continuation)
}
func (adapter publicationQueryAdapter) ReadEvidence(ctx context.Context, run ports.PublicationRun, binding domain.ProjectBinding, finding, target string, index int, continuation query.ContentContinuation) (query.ContentChunk, error) {
	return adapter.service.ReadEvidence(ctx, run, binding, finding, target, index, continuation)
}

func (adapter publicationQueryAdapter) ReadSourceEvidence(ctx context.Context, run ports.PublicationRun, binding domain.ProjectBinding, finding, source string, index int, continuation query.ContentContinuation) (query.ContentChunk, error) {
	return adapter.service.ReadSourceEvidence(ctx, run, binding, finding, source, index, continuation)
}

func (adapter publicationQueryAdapter) ReadSourceImage(ctx context.Context, run ports.PublicationRun, binding domain.ProjectBinding, source, side, path string, continuation query.ContentContinuation) (query.ContentChunk, error) {
	return adapter.service.ReadSourceImage(ctx, run, binding, source, side, path, continuation)
}
