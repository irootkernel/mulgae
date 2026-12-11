package reviewrun

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/publication"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type ResumeExecutionPin interface {
	Close() error
	MarkDispatched(context.Context) error
	MarkDrained(context.Context) error
	Abort(context.Context) error
	Settle(context.Context) error
}

type ResumeExecutionPins interface {
	PinResumeExecution(context.Context, ports.PublicationRun, ResumeParent) (ResumeExecutionPin, *coreapp.LiveCompositeParentMaterial, error)
}

type ResumeExecutionDependencies struct {
	Admission ResumeAdmissionService
	Pins      ResumeExecutionPins
	Publisher interface {
		PublishLiveCompositeObserved(context.Context, ports.AnchoredRoot, publication.LiveCompositeCandidate, publication.LifecycleObserver) (publication.PublicationResult, error)
	}
}

type resumeExecution struct {
	request  Request
	parent   ResumeParent
	policy   ResumePolicyInput
	pin      ResumeExecutionPin
	material *coreapp.LiveCompositeParentMaterial
	admitted resumeSourceAdmission
}

func (service *LiveService) ExecuteResume(ctx context.Context, request Request, root ports.AnchoredRoot) (result Result, err error) {
	deps := service.dependencies.Resume
	if deps == nil || request.resume == nil || request.Preflight() {
		return Result{}, guardFailure(GuardError("resume_execution_unavailable"))
	}
	artifactRoot, err := ports.NewAnchoredRoot(filepath.Join(root.String(), ".mulgae"))
	if err != nil {
		return Result{}, err
	}
	parent, err := deps.Admission.Parents.ReadResumeParent(ctx, artifactRoot, request.resume.parent)
	if err != nil {
		return Result{}, err
	}
	if parent.value.RunID != request.resume.parent || !parent.value.Source.Git() || len(parent.value.Accepted) == 0 {
		return Result{}, guardFailure(GuardError("resume_parent_unsupported"))
	}
	if len(parent.value.Pending) == 0 {
		return Result{}, guardFailure(GuardError("resume_no_pending_roles"))
	}
	policy, err := deps.Admission.Policy.LoadResumePolicy(ctx, root)
	if err != nil {
		return Result{}, err
	}
	policy.Guide = liveExecutionGuide{service.dependencies.ReviewerHome}
	resume := &resumeExecution{request: request, parent: parent, policy: policy}
	selection, err := NewRunSelection(parent.value.Pending, nil)
	if err != nil {
		return Result{}, err
	}
	live := LiveRequest{ProjectRoot: root, ArtifactRoot: artifactRoot, Target: parent.value.Source.Selector(), Selection: selection,
		ExpectedProjectBinding: request.resume.input.ExpectedProjectBinding, ContextRefs: request.ContextRefs()}
	objective, present := request.Objective()
	live.Objective, live.HasObjective = []byte(objective), present
	if parent.value.Inputs.Requirements != nil {
		live.HasRequirements, live.RequirementsPath = true, parent.value.Inputs.Requirements.Path
	}
	defer func() {
		if resume.pin == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), coordinationDrainBudget)
		defer cancel()
		if err != nil && !result.Final().Valid() {
			if abortErr := resume.pin.Abort(ctx); abortErr != nil {
				err = errors.Join(err, publicationCandidateFailure(abortErr))
				// Releasing the owner without a durable abort can give
				// restart authority to the failed preparation.
				return
			}
		}
		settleErr := errors.Join(resume.pin.Settle(ctx), resume.pin.Close())
		if settleErr != nil && !result.Final().Valid() && (err == nil || errors.Is(settleErr, ports.ErrResumePinIntegrity)) {
			err = errors.Join(err, publicationCandidateFailure(settleErr))
		}
	}()
	return service.execute(ctx, live, resume)
}

type liveExecutionGuide struct{ home ports.ReviewerHome }

func (guide liveExecutionGuide) ObserveReviewerGuide(context.Context) ([]byte, error) {
	return guide.home.Guide(), nil
}

func (resume *resumeExecution) openSource(ctx context.Context, root ports.AnchoredRoot) (ports.RecoverySourceReader, error) {
	project, err := resume.policy.Sources.OpenRecoveryProject(ctx, root)
	if err != nil {
		return nil, liveSourceAdmissionFailure(err)
	}
	err = checkRecoveryProject(project.Observation(), root, resume.parent.value, resume.request.resume.input.ExpectedProjectBinding)
	if err != nil {
		return nil, errors.Join(err, project.Close())
	}
	source, err := project.OpenRecoverySource(ctx, resume.parent.value.Source)
	if err != nil {
		return nil, errors.Join(liveSourceAdmissionFailure(err), project.Close())
	}
	return source, nil
}

func (resume *resumeExecution) pinParent(ctx context.Context, pins ResumeExecutionPins, root ports.AnchoredRoot, identity rootRunIdentity) error {
	child, err := ports.NewPublicationRun(root, identity.sessionID, identity.runID)
	if err != nil {
		return err
	}
	resume.pin, resume.material, err = pins.PinResumeExecution(ctx, child, resume.parent)
	if err != nil {
		return err
	}
	if resume.material == nil || resume.material.Parent.Receipt != resume.parent.value.Receipt.String() {
		return fmt.Errorf("protected parent material does not match admission")
	}
	return nil
}

func (parent ResumeParent) Identity() (artifactwire.LiveCompositeParent, domain.ProjectBinding) {
	return artifactwire.LiveCompositeParent{
		SessionID: parent.value.SessionID.String(), RunID: parent.value.RunID.String(),
		ReviewID: parent.value.ReviewID.String(), Receipt: parent.value.Receipt.String(),
	}, parent.value.Binding
}
