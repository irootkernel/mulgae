package reviewrun

import (
	"context"
	"errors"

	"github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// RunService receives the typed request and project root.
type RunService interface {
	StartReviewRun(context.Context, Request, ports.AnchoredRoot) (RunResult, error)
}

// RunServicePreparer optionally constructs per-request execution authority.
type RunServicePreparer interface {
	PrepareReviewRun(context.Context, ports.AnchoredRoot) (RunService, error)
}

// PreflightService admits the request without allocating a review or invoking providers.
type PreflightService interface {
	PreflightReview(context.Context, Request, ports.AnchoredRoot) (PreflightResult, error)
}

// PreflightReview admits and validates the execution-free review result.
func PreflightReview(
	ctx context.Context,
	reviewRuns RunService,
	request Request,
	projectRoot ports.AnchoredRoot,
) (PreflightResult, error) {
	if nilInterface(reviewRuns) || !projectRoot.Valid() || !request.Preflight() {
		return PreflightResult{}, workflowFailure("review.preflight", domain.FailureInternal, "review preflight application is unavailable", nil)
	}
	preflight, ok := reviewRuns.(PreflightService)
	if !ok || nilInterface(preflight) {
		return PreflightResult{}, workflowFailure("review.preflight", domain.FailureProviderUnavailable, "review preflight authority is unavailable", nil)
	}
	result, err := preflight.PreflightReview(ctx, request, projectRoot)
	if err != nil {
		return PreflightResult{}, classifyWorkflowFailure("review.preflight", domain.FailureConfiguration, "review preflight failed", err)
	}
	if err := result.Validate(); err != nil {
		return PreflightResult{}, workflowFailure("review.preflight.validate", domain.FailureInternal, "review preflight projection is invalid", err)
	}
	return result, nil
}

// StartReviewRun prepares execution authority and verifies its terminal result.
func StartReviewRun(
	ctx context.Context,
	reviewRuns RunService,
	request Request,
	projectRoot ports.AnchoredRoot,
) (RunResult, error) {
	if err := RejectResumeExecution(request); err != nil {
		return RunResult{}, err
	}
	if nilInterface(reviewRuns) || !projectRoot.Valid() {
		return RunResult{}, workflowFailure("review.start", domain.FailureInternal, "review application is unavailable", nil)
	}
	var err error
	if preparer, ok := reviewRuns.(RunServicePreparer); ok {
		reviewRuns, err = preparer.PrepareReviewRun(ctx, projectRoot)
		if err != nil {
			return RunResult{}, classifyWorkflowFailure("review.start", domain.FailureProviderUnavailable, "review service preparation failed", err)
		}
	}
	if nilInterface(reviewRuns) {
		return RunResult{}, workflowFailure("review.start", domain.FailureInternal, "review application is unavailable", nil)
	}
	result, err := reviewRuns.StartReviewRun(ctx, request, projectRoot)
	if err != nil {
		return RunResult{}, classifyWorkflowFailure("review.start", domain.FailureProviderUnavailable, "review service failed", err)
	}
	if err := result.Validate(); err != nil {
		return RunResult{}, workflowFailure("review.start", domain.FailureInternal, "review result is invalid", err)
	}
	return result, nil
}

type reviewRunComposer func(context.Context, ports.AnchoredRoot) (RunService, error)
type reviewPreflightComposer func(context.Context, ports.AnchoredRoot) (PreflightService, error)

// deferredRunService keeps repository configuration outside startup and
// offline commands. The review graph is composed only after a review request
// has reached the independent review boundary.
type deferredRunService struct {
	compose          reviewRunComposer
	composePreflight reviewPreflightComposer
	resume           *ResumeAdmissionService
}

func NewDeferredRunService(compose reviewRunComposer) RunService {
	if compose == nil {
		return NewUnavailableRunService(errors.New("review composition is unavailable"))
	}
	return &deferredRunService{compose: compose}
}

func NewDeferredRunServiceWithPreflight(compose reviewRunComposer, preflight reviewPreflightComposer, resume ...ResumeAdmissionService) RunService {
	if compose == nil || preflight == nil {
		return NewUnavailableRunService(errors.New("review composition is unavailable"))
	}
	service := &deferredRunService{compose: compose, composePreflight: preflight}
	if len(resume) != 0 {
		service.resume = &resume[0]
	}
	return service
}

func (service *deferredRunService) PreflightResume(ctx context.Context, request Request, root ports.AnchoredRoot) (ResumePreflightResult, error) {
	if service == nil || service.resume == nil {
		return ResumePreflightResult{}, guardFailure(GuardError("resume_preflight_unavailable"))
	}
	return service.resume.PreflightResume(ctx, request, root)
}

func (service *deferredRunService) StartReviewRun(ctx context.Context, request Request, root ports.AnchoredRoot) (RunResult, error) {
	if err := RejectResumeExecution(request); err != nil {
		return RunResult{}, err
	}
	composed, err := service.PrepareReviewRun(ctx, root)
	if err != nil {
		return RunResult{}, err
	}
	return composed.StartReviewRun(ctx, request, root)
}

func (service *deferredRunService) PreflightReview(ctx context.Context, request Request, root ports.AnchoredRoot) (PreflightResult, error) {
	if service == nil || service.composePreflight == nil {
		return PreflightResult{}, errors.New("review preflight composition is unavailable")
	}
	composed, err := service.composePreflight(ctx, root)
	if err != nil {
		return PreflightResult{}, err
	}
	if nilInterface(composed) {
		return PreflightResult{}, errors.New("review preflight composition returned no service")
	}
	return composed.PreflightReview(ctx, request, root)
}

func (service *deferredRunService) PrepareReviewRun(ctx context.Context, root ports.AnchoredRoot) (RunService, error) {
	if service == nil || service.compose == nil {
		return nil, errors.New("review composition is unavailable")
	}
	composed, err := service.compose(ctx, root)
	if err != nil {
		unavailable := NewUnavailableRunService(err)
		if unavailable == nil {
			return nil, err
		}
		return unavailable, nil
	}
	if nilInterface(composed) {
		return nil, errors.New("review composition returned no service")
	}
	return composed, nil
}

// NewUnavailableRunService retains a safe, typed composition diagnostic
// when production review authority could not be composed. It is deliberately a
// service rather than a nil dependency so review failures remain actionable.
func NewUnavailableRunService(cause error) RunService {
	selected, _ := app.SelectFailure(cause, app.FailureCLIRawFallback, domain.FailureConfiguration)
	failure, err := domain.NewFailure(
		"review.composition",
		selected.Class,
		"production review authority is unavailable",
		cause,
	)
	if err != nil {
		return nil
	}
	return unavailableRunService{failure: failure}
}

type unavailableRunService struct{ failure *domain.Failure }

func (service unavailableRunService) StartReviewRun(
	context.Context,
	Request,
	ports.AnchoredRoot,
) (RunResult, error) {
	return RunResult{}, service.failure
}

func classifyWorkflowFailure(stage string, fallback domain.FailureClass, reason string, cause error) error {
	if cause != nil {
		if _, _, preparationFailed := ReviewPreparationFailureFromError(cause); preparationFailed {
			return cause
		}
		var failure *domain.Failure
		var source *ports.LiveSourceError
		if errors.As(cause, &failure) || errors.As(cause, &source) ||
			errors.Is(cause, context.Canceled) ||
			errors.Is(cause, context.DeadlineExceeded) {
			return cause
		}
	}
	return workflowFailure(stage, fallback, reason, cause)
}
func workflowFailure(stage string, class domain.FailureClass, reason string, cause error) error {
	failure, err := domain.NewFailure(stage, class, reason, cause)
	if err != nil {
		return errors.New("handler failure invariant")
	}
	return failure
}
