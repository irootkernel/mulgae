package query

import (
	"context"
	"encoding/json"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type VerifiedResumeParent struct {
	Document     artifactwire.SelectiveRecovery
	Receipt      domain.PublicationReceipt
	Inspection   InspectionReceipt
	Accepted     []domain.Role
	Pending      []domain.Role
	Requirements []byte
	Material     *coreapp.LiveCompositeParentMaterial
}

// ReadResumeParent verifies the ordinary recovery parent in one read context.
// Composition supplies the no-adoption preflight store for this operation.
func (service *Service) ReadResumeParent(ctx context.Context, root ports.AnchoredRoot, id domain.RunID) (VerifiedResumeParent, error) {
	return service.readResumeParent(ctx, root, id, false)
}

func (service *Service) ReadResumeParentMaterial(ctx context.Context, root ports.AnchoredRoot, id domain.RunID) (VerifiedResumeParent, error) {
	return service.readResumeParent(ctx, root, id, true)
}

func (service *Service) readResumeParent(ctx context.Context, root ports.AnchoredRoot, id domain.RunID, material bool) (VerifiedResumeParent, error) {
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
		result.Inspection = receipt
		if material {
			result.Material, err = reader.copyResumeMaterial(ctx, node, result)
			if err != nil {
				return VerifiedResumeParent{}, err
			}
		}
	}
	if err := reader.finish(ctx); err != nil {
		return VerifiedResumeParent{}, err
	}
	return result, nil
}

func (reader *readContext) copyResumeMaterial(ctx context.Context, node *contextRun, parent VerifiedResumeParent) (*coreapp.LiveCompositeParentMaterial, error) {
	receipt, err := json.Marshal(parent.Inspection)
	if err != nil {
		return nil, err
	}
	value := &coreapp.LiveCompositeParentMaterial{
		Parent: artifactwire.LiveCompositeParent{
			SessionID: parent.Inspection.SessionID, RunID: parent.Inspection.RunID,
			ReviewID: parent.Inspection.ReviewID, Receipt: parent.Receipt.String(),
		},
		Recovery: parent.Document, Final: node.review.FinalBytes(), Manifest: node.review.ManifestBytes(), Receipt: receipt,
		Support: make(map[string]ports.ImmutablePublicationArtifact),
	}
	prefix := artifactwire.RunPath(parent.Inspection.SessionID, parent.Inspection.RunID, "")
	for name := range node.index {
		path, err := ports.NewSafeRelativePath(name)
		if err != nil {
			return nil, err
		}
		kind, err := ports.ClassifyRunSupportArtifactPath(node.run.SessionID(), node.run.RunID(), path)
		if err != nil {
			return nil, err
		}
		switch kind {
		case ports.RunSupportArtifactAttemptStatus, ports.RunSupportArtifactRoleReport, ports.RunSupportArtifactExcerpt,
			ports.RunSupportArtifactSourceImage, ports.RunSupportArtifactLiveOriginReceipt, ports.RunSupportArtifactRequirements,
			ports.RunSupportArtifactRequirementsInput, ports.RunSupportArtifactRequirementsContent:
		default:
			continue
		}
		artifact, err := reader.indexedArtifact(ctx, node, path)
		if err != nil {
			return nil, err
		}
		value.Support[name[len(prefix):]] = artifact
	}
	return value, nil
}
