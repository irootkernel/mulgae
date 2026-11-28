package query

import (
	"context"

	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type VerifiedResumeParent struct {
	Document     artifactwire.SelectiveRecovery
	Receipt      domain.PublicationReceipt
	Accepted     []domain.Role
	Pending      []domain.Role
	Requirements []byte
}

// ReadResumeParent verifies the ordinary recovery parent in one read context.
// Composition supplies the no-adoption preflight store for this operation.
func (service *Service) ReadResumeParent(ctx context.Context, root ports.AnchoredRoot, id domain.RunID) (VerifiedResumeParent, error) {
	const stage = "query.resume"
	run, err := service.ResolveRun(ctx, root, id)
	if err != nil {
		return VerifiedResumeParent{}, err
	}
	reader := service.newReadContext()
	reader.retainRecoveryInputs = true
	node, err := reader.readCommitted(ctx, run, stage)
	if err != nil {
		return VerifiedResumeParent{}, err
	}
	if node.recovery == nil {
		return VerifiedResumeParent{}, typedFailure(stage, domain.FailureConfiguration, "resume_parent_unsupported", nil)
	}
	result := VerifiedResumeParent{Document: *node.recovery, Requirements: node.recoveryRequirements}
	for _, role := range node.review.Roles() {
		_, hasAttempt := role.AttemptID()
		if hasAttempt && (role.Outcome() == "completed" || role.Outcome() == "degraded") {
			result.Accepted = append(result.Accepted, role.Name())
		} else {
			result.Pending = append(result.Pending, role.Name())
		}
	}
	if node.recovery.ProjectBinding != nil {
		binding, _ := domain.ParseProjectBinding(*node.recovery.ProjectBinding)
		_, receipt, _, err := service.inspectCommitted(ctx, reader, node, binding)
		if err != nil {
			return VerifiedResumeParent{}, err
		}
		result.Receipt, err = receipt.Identity()
		if err != nil {
			return VerifiedResumeParent{}, err
		}
	}
	if err := reader.finish(ctx); err != nil {
		return VerifiedResumeParent{}, err
	}
	return result, nil
}
