package query

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// CompositeAttempt exposes the immutable reference and availability of one
// accepted attempt. The attempt payload remains in its originating run.
type CompositeAttempt = artifactwire.CompositeAttempt

func (service *Service) projectCompositeAttempts(ctx context.Context, node *contextRun, binding domain.ProjectBinding, receipt domain.PublicationReceipt) ([]CompositeAttempt, error) {
	var attempts []CompositeAttempt
	for _, origin := range node.review.liveComposition.Origins {
		attempt := CompositeAttempt{
			Role: origin.Role, SessionID: origin.SessionID, RunID: origin.RunID, ReviewID: origin.ReviewID,
			AttemptID: origin.AttemptID, PublicationReceipt: receipt.String(), SourceSHA256: origin.SourceIdentitySHA256, Availability: "verified",
		}
		if origin.PublicationReceipt != nil {
			attempt.Reused, attempt.PublicationReceipt = true, *origin.PublicationReceipt
			available, err := service.verifyOriginAttempt(ctx, node.run, origin, binding)
			if err != nil {
				return nil, err
			}
			if !available {
				attempt.Availability = "attempt_unavailable"
			}
		}
		attempts = append(attempts, attempt)
	}
	return attempts, nil
}

type exactAttemptStore struct{ PublicationReadStore }

func (store exactAttemptStore) ObserveRun(ctx context.Context, request ports.ObserveRunRequest) (ports.PublicationObservation, error) {
	return store.PublicationReadStore.ObserveRun(ctx, request.ForExactInspection())
}

func (store exactAttemptStore) ReadCommittedSnapshot(ctx context.Context, request ports.ReadCommittedSnapshotRequest) (ports.CommittedPublicationSnapshot, error) {
	return store.PublicationReadStore.ReadCommittedSnapshot(ctx, request.ForExactInspection())
}

func (store exactAttemptStore) ReadAuxiliaryArtifact(ctx context.Context, request ports.ReadAuxiliaryArtifactRequest) (ports.ImmutablePublicationArtifact, error) {
	return store.PublicationReadStore.ReadAuxiliaryArtifact(ctx, request.ForExactInspection())
}

func (service *Service) verifyOriginAttempt(ctx context.Context, child ports.PublicationRun, origin artifactwire.LiveCompositeRoleOrigin, binding domain.ProjectBinding) (bool, error) {
	stage := "query.inspect"
	session, err := domain.ParseSessionID(origin.SessionID)
	if err != nil {
		return false, err
	}
	id, err := domain.ParseRunID(origin.RunID)
	if err != nil {
		return false, err
	}
	run, err := ports.NewPublicationRun(child.Root(), session, id)
	if err != nil {
		return false, err
	}
	reader := *service
	reader.store = exactAttemptStore{service.store}
	read := reader.newReadContext()
	verify := func() error {
		node, err := read.snapshotReview(ctx, run, stage)
		if err != nil {
			return err
		}
		_, receipt, _, err := reader.inspectCommitted(ctx, read, node, binding)
		if err != nil {
			return err
		}
		identity, err := receipt.Identity()
		if err != nil || origin.PublicationReceipt == nil || identity.String() != *origin.PublicationReceipt {
			return typedFailure(stage, domain.FailureArtifact, "origin publication receipt differs", err)
		}
		final, err := decodeFinalDTO(node.review.FinalBytes())
		if err != nil {
			return err
		}
		if final.Provenance.LiveProduction == nil ||
			origin.ObservationSHA256 != evidence.LiveImageObservationSHA256(final.Provenance.LiveProduction.SourceTerminalReceipt) {
			return typedFailure(stage, domain.FailureArtifact, "origin source observation differs", nil)
		}
		if !matchesAcceptedOriginAttempt(final.RoleOutcomes, origin) {
			return typedFailure(stage, domain.FailureArtifact, "origin is not the role's accepted attempt", nil)
		}
		for _, attempt := range node.review.Attempts() {
			if attempt.AttemptID().String() != origin.AttemptID || string(attempt.Role()) != origin.Role ||
				attempt.ProviderInstance() != origin.ProviderInstance || attempt.State() != domain.AttemptSucceeded {
				continue
			}
			path, err := runSupportPath(run, artifactwire.AttemptPath(origin.AttemptID, "status.json"))
			if err != nil {
				return err
			}
			status, err := read.indexedArtifact(ctx, node, path)
			if err != nil {
				return err
			}
			if status.SHA256() != origin.ExecutionReceipt {
				return typedFailure(stage, domain.FailureArtifact, "origin attempt receipt differs", nil)
			}
			return read.finish(ctx)
		}
		return typedFailure(stage, domain.FailureArtifact, "bound origin attempt is missing", nil)
	}
	if err := verify(); err != nil {
		request, requestErr := ports.NewObserveRunRequest(run, service.maxReadBytes)
		if requestErr != nil {
			return false, errors.Join(err, requestErr)
		}
		_, observedErr := reader.store.ObserveRun(ctx, request)
		if errors.Is(observedErr, ports.ErrExactPublicationRunAbsent) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func matchesAcceptedOriginAttempt(roles []finalRoleDTO, origin artifactwire.LiveCompositeRoleOrigin) bool {
	return slices.ContainsFunc(roles, func(role finalRoleDTO) bool {
		return role.Role == origin.Role && (role.Outcome == "completed" || role.Outcome == "degraded") &&
			role.AttemptID != nil && *role.AttemptID == origin.AttemptID
	})
}

func (review CommittedReview) LiveFindingOrigins() map[string]artifactwire.LiveCompositeRoleOrigin {
	if review.liveComposition == nil {
		return nil
	}
	origins := make(map[string]artifactwire.LiveCompositeRoleOrigin)
	for _, origin := range review.liveComposition.Origins {
		for _, binding := range origin.FindingBindings {
			findingOrigin := origin
			findingOrigin.FindingBindings = []artifactwire.LiveFindingBinding{binding}
			if origin.PublicationReceipt != nil {
				receipt := *origin.PublicationReceipt
				findingOrigin.PublicationReceipt = &receipt
			}
			origins[binding.FindingID] = findingOrigin
		}
	}
	return origins
}

func (review CommittedReview) LiveRoleOrigin(role domain.Role) (artifactwire.LiveCompositeRoleOrigin, bool) {
	if review.liveComposition != nil {
		for _, origin := range review.liveComposition.Origins {
			if origin.Role == string(role) {
				origin.FindingBindings = nil
				if origin.PublicationReceipt != nil {
					receipt := *origin.PublicationReceipt
					origin.PublicationReceipt = &receipt
				}
				return origin, true
			}
		}
	}
	return artifactwire.LiveCompositeRoleOrigin{}, false
}

// LiveCompositeReceipt uses the project binding already verified by the
// composite support reader and confirms that the requested snapshot is stable.
func (service *Service) LiveCompositeReceipt(ctx context.Context, run ports.PublicationRun, finalSHA256 string) (domain.PublicationReceipt, error) {
	read := service.newReadContext()
	node, err := read.readCommitted(ctx, run, "query.live_composite_receipt")
	if err != nil {
		return domain.PublicationReceipt{}, err
	}
	if node.review.liveComposition == nil || node.recovery == nil || node.recovery.ProjectBinding == nil || node.review.FinalSHA256() != finalSHA256 {
		return domain.PublicationReceipt{}, ErrPublicationReceiptMismatch
	}
	binding, err := domain.ParseProjectBinding(*node.recovery.ProjectBinding)
	if err != nil {
		return domain.PublicationReceipt{}, fmt.Errorf("composite project binding: %w", err)
	}
	_, receipt, _, err := service.inspectCommitted(ctx, read, node, binding)
	if err != nil {
		return domain.PublicationReceipt{}, err
	}
	if err := read.finish(ctx); err != nil {
		return domain.PublicationReceipt{}, err
	}
	return receipt.Identity()
}
