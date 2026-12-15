package reviewrun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"sort"
	"time"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/prompt"
	"github.com/irootkernel/mulgae/internal/app/publication"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type LiveRequest struct {
	RequirementsPath       string
	HasRequirements        bool
	ProjectRoot            ports.AnchoredRoot
	ArtifactRoot           ports.AnchoredRoot
	Target                 ports.LiveSourceSelector
	Selection              RunSelection
	Objective              []byte
	HasObjective           bool
	ExpectedProjectBinding domain.ProjectBinding
	ArtistInputs           ports.ArtistReviewInputs
	HasArtistInputs        bool
	// ContextRefs are the caller refs recorded at admission. A resume carries
	// its own refs, never the parent's.
	ContextRefs domain.ConstrainedContextRefs
}

type LiveRunAuthorityFactory interface {
	NewQualifiedLiveRun(context.Context, ports.LiveReviewExecution, RunSelection) (RunAuthority, error)
}

type LiveRequestAdmission interface {
	AdmitLive(context.Context, LiveRequest, ports.LiveSourceReader, domain.ProjectBinding) (ExecutionPlan, error)
}

type LivePublicationCommitter interface {
	PublishLiveNextObserved(context.Context, ports.AnchoredRoot, publication.PreparedLiveCandidate, publication.LifecycleObserver) (publication.PublicationResult, error)
}

type LiveDependencies struct {
	Resume               *ResumeExecutionDependencies
	RecoverySettings     map[Family]ProviderRecoverySettings
	Coordination         *ReviewCoordinator
	ProjectIdentity      ports.ProjectIdentityObserver
	PublicationWriter    ports.SecureFileWriter
	RequirementsPrompt   prompt.TrustedLayer
	Sources              ports.LiveSourceOpener
	ReviewerHome         ports.ReviewerHome
	CredentialRoots      []ports.AnchoredRoot
	ControlPlaneRoots    []ports.AnchoredRoot
	ControlPlaneLiterals []ports.AnchoredRoot
	Admission            LiveRequestAdmission
	Clock                ports.Clock
	IDs                  review.IdentityGenerator
	Build                BuildIdentity
	Authority            LiveRunAuthorityFactory
	Validator            *validation.ReviewValidator
	Publication          LivePublicationCommitter
	Templates            review.TemplateSet
	Common               prompt.TrustedLayer
	Diagnostics          ports.RuntimeDiagnosticSinkFactory
	Detector             ports.ReviewInputContentDetector
	ProjectContext       []byte
}

type LiveService struct{ dependencies LiveDependencies }

func NewLiveService(dependencies LiveDependencies) (*LiveService, error) {
	if dependencies.Coordination == nil || nilInterface(dependencies.Sources) || nilInterface(dependencies.ReviewerHome) || len(dependencies.CredentialRoots) == 0 || nilInterface(dependencies.Admission) || nilInterface(dependencies.Clock) || nilInterface(dependencies.IDs) || !dependencies.Build.Valid() || nilInterface(dependencies.Authority) || dependencies.Validator == nil || nilInterface(dependencies.Publication) || dependencies.Templates.Common().ID() == "" || dependencies.Common.ID() == "" || nilInterface(dependencies.Diagnostics) || nilInterface(dependencies.Detector) {
		return nil, fmt.Errorf("live review: invalid dependencies")
	}
	dependencies.CredentialRoots = append([]ports.AnchoredRoot(nil), dependencies.CredentialRoots...)
	dependencies.ControlPlaneRoots = append([]ports.AnchoredRoot(nil), dependencies.ControlPlaneRoots...)
	dependencies.ControlPlaneLiterals = append([]ports.AnchoredRoot(nil), dependencies.ControlPlaneLiterals...)
	dependencies.ProjectContext = append([]byte(nil), dependencies.ProjectContext...)
	dependencies.RecoverySettings = maps.Clone(dependencies.RecoverySettings)
	return &LiveService{dependencies: dependencies}, nil
}

// Execute retains the original-source lease until every provider has drained
// and evidence has been verified. Publication follows successful source closure.
func (service *LiveService) Execute(ctx context.Context, request LiveRequest) (Result, error) {
	return service.execute(ctx, request, nil)
}

func (service *LiveService) execute(ctx context.Context, request LiveRequest, resume *resumeExecution) (result Result, err error) {
	if service == nil || ctx == nil || !request.ProjectRoot.Valid() || !request.ArtifactRoot.Valid() || !request.Target.Valid() || !request.Selection.Valid() || !request.HasObjective && len(request.Objective) != 0 {
		return Result{}, fmt.Errorf("live review: malformed request")
	}
	artistSelected := false
	for _, role := range request.Selection.Roles() {
		artistSelected = artistSelected || role == domain.RoleArtist
	}
	if resume == nil && (artistSelected != request.HasArtistInputs || request.HasArtistInputs && !request.ArtistInputs.Valid()) {
		return Result{}, fmt.Errorf("live review: artist inputs do not match role selection")
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if request.HasObjective {
		if err := prompt.NewObjective(request.Objective).Lint().Err(); err != nil {
			return Result{}, guardFailure(err)
		}
	}
	var source ports.LiveSourceReader
	if resume == nil {
		source, err = service.dependencies.Sources.OpenLiveSource(ctx, request.ProjectRoot, request.Target)
	} else {
		source, err = resume.openSource(ctx, request.ProjectRoot)
	}
	if err != nil {
		return Result{}, liveSourceAdmissionFailure(err)
	}
	if nilInterface(source) {
		return Result{}, projectAdmissionFailure(fmt.Errorf("missing source lease"))
	}
	callerCtx := ctx
	sourceClosed := false
	var qualified RunAuthority
	var execution ports.LiveReviewExecution
	providersDrained := false
	providerCompletionKnown := true
	var owner reviewProtection
	var terminal QualifiedRunTerminalReceipt
	var dispositionErr error
	resumeDispatched := false
	cleanupAttempted := false
	var cleanupErr error
	finishCleanup := func() error {
		if cleanupAttempted {
			return cleanupErr
		}
		cleanupAttempted = true
		if owner != nil {
			owner.beginTerminal()
		}
		drain, cancel := context.WithTimeout(context.WithoutCancel(callerCtx), coordinationDrainBudget)
		defer cancel()
		if !nilInterface(qualified) && !providersDrained {
			terminal, cleanupErr = drainRunAuthorityTerminal(drain, qualified)
			providersDrained = cleanupErr == nil
			providerCompletionKnown = providersDrained
		}
		if providersDrained || nilInterface(qualified) && providerCompletionKnown {
			if execution.Valid() {
				if revalidateErr := execution.Revalidate(drain); revalidateErr != nil {
					cleanupErr = errors.Join(cleanupErr, projectAdmissionFailure(revalidateErr))
				}
			}
			cleanup := &LiveRunCleanup{source: source, provider: qualified, providerDrained: providersDrained, sourceClosed: sourceClosed}
			cleanupErr = errors.Join(cleanupErr, cleanup.drainAndClose(drain))
			sourceClosed = cleanup.sourceClosed
		}
		if owner != nil {
			if !sourceClosed || !providerCompletionKnown {
				cleanupErr = coordinationFailure(coordinationError(ports.ReviewCoordinationReasonLocalDrainUnverified, "", true, cleanupErr), true)
			}
			protection, disposition := owner.finish(drain, sourceClosed && providerCompletionKnown)
			cleanupErr, dispositionErr = errors.Join(cleanupErr, protection), disposition
		}
		if resumeDispatched && cleanupErr == nil && dispositionErr == nil && sourceClosed && providerCompletionKnown {
			if err := resume.pin.MarkDrained(drain); err != nil {
				cleanupErr = publicationCandidateFailure(err)
			}
		}
		return cleanupErr
	}
	var diagnostics *runtimeDiagnosticLifecycle
	var coordinated review.CoordinatorResult
	var blocks []domain.QualificationBlock
	defer func() {
		err = errors.Join(err, finishCleanup(), dispositionErr)
		if !sourceClosed {
			cleanup := &LiveRunCleanup{source: source, provider: qualified, providerDrained: providersDrained, sourceClosed: sourceClosed, coordination: owner, providerUnknown: !providerCompletionKnown && nilInterface(qualified)}
			err = &liveCleanupError{cause: err, cleanup: cleanup}
		}
		if owner != nil {
			owner.cancel(context.Canceled)
		}
		uri, uriErr := runtimeDiagnosticP2URI(result, err)
		err = errors.Join(err, uriErr)
		if !uri.Valid() {
			err = errors.Join(err, callerCtx.Err())
		}
		if diagnostics == nil {
			return
		}
		state, cause, phase := runtimeDiagnosticTerminalDecision(callerCtx, result, err)
		if uri.Valid() && result.Snapshot().Valid() {
			state, _, _ = runtimeDiagnosticTerminalDecision(callerCtx, result, nil)
		}
		if err != nil {
			result = Result{}
		}
		summary, _ := coordinationDiagnosticSummary(err)
		finalized, finalizeErr := diagnostics.finalize(callerCtx, state, cause, phase, uri, coordinated, blocks, summary)
		if finalizeErr != nil {
			result = Result{}
			err = NewAllocatedRunIdentityError(diagnostics.identity.sessionID, diagnostics.identity.runID, errors.Join(err, finalizeErr))
			return
		}
		if err != nil {
			projectURI, uriErr := ports.NewSafeRelativePath(".mulgae/" + finalized.URI().String())
			if uriErr != nil {
				err = errors.Join(err, uriErr)
				return
			}
			err = NewRuntimeDiagnosticReferenceErrorWithIdentity(projectURI, diagnostics.identity.sessionID, diagnostics.identity.runID, err)
			return
		}
		result.diagnostic = finalized.URI()
	}()
	observation, err := source.RevalidateExecution(ctx)
	if err != nil {
		return Result{}, projectAdmissionFailure(err)
	}
	if source.Root() != request.ProjectRoot {
		return Result{}, projectAdmissionFailure(fmt.Errorf("canonical source root mismatch"))
	}
	binding, err := AdmitLiveProjectBinding(observation, request.Target, request.ExpectedProjectBinding)
	if err != nil {
		return Result{}, err
	}
	var plan ExecutionPlan
	var requirements validation.RequirementsInput
	if resume == nil {
		plan, err = service.dependencies.Admission.AdmitLive(ctx, request, source, binding)
	} else {
		resume.admitted, err = admitResumeOnSource(ctx, resume.request, resume.parent.value, resume.policy, source.(ports.RecoverySourceReader))
		if err == nil {
			plan, requirements = resume.admitted.plan, resume.admitted.requirements
			if resume.admitted.artist.identity != nil {
				request.ArtistInputs, request.HasArtistInputs = resume.admitted.artist.inputs, true
			}
		}
	}
	if err != nil {
		return Result{}, err
	}
	if resume != nil && source.Target().NoChange() {
		return Result{}, guardFailure(GuardError("resume_source_changed"))
	}
	if request.HasRequirements && resume == nil {
		if !binding.Valid() {
			return Result{}, guardFailure(ErrContractUnsupported)
		}
		if service.dependencies.RequirementsPrompt.ID() == "" {
			return Result{}, fmt.Errorf("live review: requirements prompt unavailable")
		}
		requirements, err = AdmitRequirementsInput(ctx, source, request.RequirementsPath, request.Selection.Roles())
		if err != nil {
			return Result{}, err
		}
	} else if !request.HasRequirements && request.RequirementsPath != "" {
		return Result{}, fmt.Errorf("live review: unadmitted requirements path")
	}
	receipt, err := validatePlan(plan, request.Selection.Roles())
	if err != nil {
		return Result{}, err
	}
	if !nilInterface(service.dependencies.PublicationWriter) {
		path, _ := ports.NewSafeRelativePath(".mulgae")
		if err := service.dependencies.PublicationWriter.EnsurePrivateDir(request.ProjectRoot, path); err != nil {
			failure, _ := domain.NewFailure("review.start", domain.FailureArtifact, "private publication root unavailable", err)
			return Result{}, failure
		}
	}
	identity, err := issueRootRunIdentity(service.dependencies.Clock, service.dependencies.IDs, request.Selection)
	if err != nil {
		return Result{}, err
	}
	admission := ports.RuntimeDiagnosticAdmission{ContextRefs: request.ContextRefs, Anchors: ports.ProjectRunAnchors(source.Target())}
	if resume != nil {
		parent := resume.parent.value.RunID
		admission.ParentRunID = &parent
	}
	diagnostics, err = openRuntimeDiagnosticLifecycle(ctx, service.dependencies.Diagnostics, request.ArtifactRoot, identity, request.Selection.Roles(), service.dependencies.Clock, admission)
	if err != nil {
		return Result{}, NewAllocatedRunIdentityError(identity.sessionID, identity.runID, err)
	}
	if resume != nil {
		if err := resume.pinParent(ctx, service.dependencies.Resume.Pins, request.ArtifactRoot, identity); err != nil {
			return Result{}, publicationCandidateFailure(err)
		}
	}
	ctx = qualificationDiagnosticContext(ctx, diagnostics, service.dependencies.IDs)
	sourceIdentity, err := evidence.NewLiveSourceIdentity(source.Target())
	if err != nil {
		return Result{}, err
	}
	var attempts []publication.AttemptArtifactInput
	var requirementResults validation.RequirementResults
	var artist liveArtistContext
	var recovery *artifactwire.SelectiveRecovery
	var resumedExecution artifactwire.RecoveryExecution
	if !source.Target().NoChange() {
		projectRef, err := service.resolveAttributionProjectRef(ctx, request.ProjectRoot, observation)
		if err != nil {
			return Result{}, err
		}
		acquire := ReviewAcquireRequest{
			Root:        request.ArtifactRoot,
			SessionID:   identity.sessionID,
			RunID:       identity.runID,
			ProjectRef:  projectRef,
			ParentRunID: admission.ParentRunID,
			ContextRefs: request.ContextRefs,
		}
		if resume != nil {
			var owned *ownedReview
			owned, err = service.dependencies.Coordination.startOwnedReview(ctx, acquire, receipt.RunDeadline())
			if owned != nil {
				owner = owned
			}
		} else {
			owner, err = service.dependencies.Coordination.startReview(ctx, acquire, receipt.RunDeadline())
		}
		if err != nil {
			return Result{}, err
		}
		preparation, cancelPreparation := owner.preparationContext(receipt.RunDeadline())
		defer cancelPreparation()
		defer func() { err = owner.preparationFailure(preparation, err) }()
		ctx = preparation
		if resume != nil {
			if err := source.Close(); err != nil {
				return Result{}, projectAdmissionFailure(err)
			}
			sourceClosed = true
			policy, err := service.dependencies.Resume.Admission.Policy.LoadResumePolicy(ctx, request.ProjectRoot)
			if err != nil {
				return Result{}, err
			}
			policy.Guide = liveExecutionGuide{service.dependencies.ReviewerHome}
			resume.policy = policy
			next, err := resume.openSource(ctx, request.ProjectRoot)
			if err != nil {
				return Result{}, err
			}
			source, sourceClosed = next, false
			resume.admitted, err = admitResumeOnSource(ctx, resume.request, resume.parent.value, resume.policy, next)
			if err != nil || !reflect.DeepEqual(resume.admitted.plan, plan) {
				return Result{}, guardFailure(errors.Join(fmt.Errorf("resume admission changed while queued"), err))
			}
			requirements, artist = resume.admitted.requirements, resume.admitted.artist.context
		}
		current, readErr := source.RevalidateExecution(ctx)
		if readErr != nil {
			return Result{}, projectAdmissionFailure(readErr)
		}
		currentBinding, bindErr := AdmitLiveProjectBinding(current, request.Target, request.ExpectedProjectBinding)
		if bindErr != nil || currentBinding != binding {
			return Result{}, projectAdmissionFailure(errors.Join(fmt.Errorf("project binding changed while waiting for coordination"), bindErr))
		}
		currentPlan, planErr := service.dependencies.Admission.AdmitLive(ctx, request, source, currentBinding)
		if planErr != nil || !reflect.DeepEqual(currentPlan, plan) {
			return Result{}, guardFailure(errors.Join(fmt.Errorf("admitted plan changed while waiting for coordination"), planErr))
		}
		if request.HasRequirements && resume == nil {
			currentRequirements, readErr := AdmitRequirementsInput(ctx, source, request.RequirementsPath, request.Selection.Roles())
			if readErr != nil || !reflect.DeepEqual(currentRequirements, requirements) {
				return Result{}, projectAdmissionFailure(errors.Join(fmt.Errorf("requirements changed while waiting for coordination"), readErr))
			}
		}
		if request.HasArtistInputs && resume == nil {
			artist, err = prepareLiveArtistContext(ctx, source, request.ArtistInputs)
			if err != nil {
				return Result{}, projectAdmissionFailure(err)
			}
		}
		execution, err = ports.NewLiveReviewExecution(ctx, source, service.dependencies.ReviewerHome, service.dependencies.CredentialRoots)
		if err != nil {
			return Result{}, projectAdmissionFailure(err)
		}
		if len(service.dependencies.ControlPlaneRoots) > 0 || len(service.dependencies.ControlPlaneLiterals) > 0 {
			execution, err = ports.NewLiveReviewExecutionWithControlPlane(execution, service.dependencies.ControlPlaneRoots, service.dependencies.ControlPlaneLiterals)
			if err != nil {
				return Result{}, projectAdmissionFailure(err)
			}
		}
		if service.dependencies.RecoverySettings != nil && resume == nil {
			reader, ok := source.(ports.RecoverySourceReader)
			if !ok {
				return Result{}, liveSourceAdmissionFailure(ports.NewLiveSourceError(ports.LiveSourceUnavailable, fmt.Errorf("recovery observation unavailable")))
			}
			observation, err := reader.ObserveRecoverySource(ctx)
			if err != nil {
				return Result{}, liveSourceAdmissionFailure(err)
			}
			policy, err := buildResumePolicy(currentPlan, resumePolicyMaterials{
				templates: service.dependencies.Templates, common: service.dependencies.Common, requirements: service.dependencies.RequirementsPrompt,
				projectContext: service.dependencies.ProjectContext, guide: service.dependencies.ReviewerHome.Guide(), settings: service.dependencies.RecoverySettings,
			}, request.HasObjective, requirements.Requirements())
			if err != nil {
				return Result{}, publicationCandidateFailure(err)
			}
			inputs, err := recoveryInputIdentities(request, requirements, artist)
			if err != nil {
				return Result{}, publicationCandidateFailure(err)
			}
			recovery = &artifactwire.SelectiveRecovery{
				SchemaVersion: artifactwire.SelectiveRecoveryV1, SessionID: identity.sessionID.String(), RunID: identity.runID.String(),
				SourceIdentitySHA256: sourceIdentity.SHA256(), Source: coreapp.RecoverySourceWire(observation), Policy: policy, Inputs: inputs,
			}
			if binding.Valid() {
				value := binding.String()
				recovery.ProjectBinding = &value
			}
		}
		if err := diagnostics.observeRunEvent(ctx, domain.DiagnosticQualificationStarted, "qualification", "admit", ""); err != nil {
			return Result{}, err
		}
		if resume != nil {
			if err := resume.pin.MarkDispatched(ctx); err != nil {
				return Result{}, publicationCandidateFailure(err)
			}
			resumeDispatched = true
		}
		providerCompletionKnown = false
		qualified, err = service.dependencies.Authority.NewQualifiedLiveRun(ctx, execution, request.Selection)
		if nilInterface(qualified) {
			if owner, ok := CleanupOwnerFromError(err); ok {
				qualified = owner
			} else if owner, ok := RunAuthorityFromError(err); ok {
				qualified = owner
			}
		}
		if nilInterface(qualified) {
			if receipt, verified := ProviderRunTerminalReceiptFromError(err); verified && receipt.Valid() {
				providerCompletionKnown = true
			}
		}
		if err != nil {
			blocks = qualificationBlocksFromError(err)
			if callerErr := callerCtx.Err(); callerErr != nil {
				return Result{}, errors.Join(err, callerErr)
			}
			for _, observation := range qualificationObservationsFromError(err) {
				if diagnosticErr := diagnostics.observeQualificationCandidate(ctx, observation); diagnosticErr != nil {
					return Result{}, errors.Join(err, diagnosticErr)
				}
			}
			if diagnosticErr := diagnostics.observeRunEvent(ctx, domain.DiagnosticQualificationRejected, "qualification", "admit", ""); diagnosticErr != nil {
				return Result{}, errors.Join(err, diagnosticErr)
			}
			if providerCompletionKnown {
				return Result{}, reduceSettledQualificationFailure(err, plan, blocks, resume != nil)
			}
			return Result{}, err
		}
		if nilInterface(qualified) || nilInterface(qualified.Provider()) || qualified.BuildIdentity() != service.dependencies.Build {
			if err := diagnostics.observeRunEvent(ctx, domain.DiagnosticQualificationRejected, "qualification", "admit", ""); err != nil {
				return Result{}, err
			}
			return Result{}, fmt.Errorf("live review: malformed qualified authority")
		}
		if source, ok := qualified.(interface {
			QualificationObservations() []ProviderQualificationObservation
		}); ok {
			for _, observation := range source.QualificationObservations() {
				if err := diagnostics.observeQualificationCandidate(ctx, observation); err != nil {
					return Result{}, err
				}
			}
		}
		planner := qualified.Planner()
		if nilInterface(planner) {
			if err := diagnostics.observeRunEvent(ctx, domain.DiagnosticQualificationRejected, "qualification", "admit", ""); err != nil {
				return Result{}, err
			}
			return Result{}, fmt.Errorf("live review: qualified role planner unavailable")
		}
		if outcome, ok := qualified.(interface {
			QualificationBlocks() []domain.QualificationBlock
		}); ok {
			blocks = outcome.QualificationBlocks()
		}
		executablePlan, admittedRoles, err := partitionQualifiedPlan(plan, blocks)
		if err != nil {
			return Result{}, protectedQualificationError(err)
		}
		qualifiedPlan, err := planner.PlanSelectedRoles(ctx, admittedRoles)
		if err != nil || !reflect.DeepEqual(qualifiedPlan, executablePlan) {
			diagnosticErr := diagnostics.observeRunEvent(ctx, domain.DiagnosticQualificationRejected, "qualification", "admit", "")
			return Result{}, errors.Join(protectedQualificationError(fmt.Errorf("live review: qualified plan differs from admitted plan: %w", err)), diagnosticErr)
		}
		executionReceipt, err := validatePlan(qualifiedPlan, admittedRoles)
		if err != nil {
			return Result{}, protectedQualificationError(err)
		}
		if err := diagnostics.observeRunEvent(ctx, domain.DiagnosticQualificationSucceeded, "qualification", "admit", ""); err != nil {
			return Result{}, err
		}
		runIDs, err := newRunIdentityAuthority(service.dependencies.Clock, service.dependencies.IDs)
		if err != nil {
			return Result{}, err
		}
		prompts, err := newLivePromptSource(execution, service.dependencies.Templates, service.dependencies.Common, request.Objective, request.HasObjective, invocationIDs{ids: runIDs, clock: service.dependencies.Clock}, func() (prompt.RoleTaskID, error) {
			value, err := runIDs.NewRoleTaskID(time.Time{})
			if err != nil {
				return prompt.RoleTaskID{}, err
			}
			return prompt.ParseRoleTaskID(value)
		})
		if err != nil {
			return Result{}, classifyReviewPreparationFailure(ctx, diagnostics, ReviewPreparationPromptSource, err)
		}
		prompts.requirements, prompts.requirementsLayer = requirements.Requirements(), service.dependencies.RequirementsPrompt
		prompts.artist, prompts.projectContext = artist, append([]byte(nil), service.dependencies.ProjectContext...)
		screened := &packetScreeningProvider{provider: qualified.Provider(), detector: service.dependencies.Detector}
		runtime, err := review.NewObservedProviderInvocationRuntimeInLiveSource(screened, prompts, execution, service.dependencies.Validator, diagnostics)
		if err != nil {
			return Result{}, classifyReviewPreparationFailure(ctx, diagnostics, ReviewPreparationProviderRuntime, err)
		}
		if request.HasRequirements {
			if err := runtime.BindRequirements(requirements, request.RequirementsPath); err != nil {
				return Result{}, err
			}
		}
		if request.HasArtistInputs {
			if err := runtime.BindLiveArtistEvidence(artist.images, artist.ready); err != nil {
				return Result{}, err
			}
		}
		defer runtime.DrainRuntimeArtifactsForRun(identity.runID)
		defer runtime.DiscardInitialInputsForRun(identity.runID)
		coordinator, err := review.NewCoordinatorWithRuntimeDiagnostics(service.dependencies.Clock, runIDs, runtime, qualifiedPlan.MaxWorkers, executionReceipt, diagnostics.Sink())
		if err != nil {
			return Result{}, classifyReviewPreparationFailure(ctx, diagnostics, ReviewPreparationCoordinator, err)
		}
		if plan.Extraction {
			if err := coordinator.AdmitStructuredExtraction(); err != nil {
				return Result{}, err
			}
		}
		runTarget, err := sourceIdentity.RunTarget()
		if err != nil {
			return Result{}, err
		}
		run, err := newRootReviewRun(identity, runTarget, qualifiedPlan.Assignments)
		if err != nil {
			return Result{}, err
		}
		if err := owner.preparationFailure(preparation, nil); err != nil {
			return Result{}, err
		}
		if err := owner.admitExecution(executionReceipt.RunDeadline()); err != nil {
			return Result{}, err
		}
		cancelPreparation()
		ctx = owner.workContext()
		coordinated, err = coordinator.ExecuteRun(ctx, &run, qualifiedPlan.Assignments, plan.Threshold, plan.Policy)
		if err != nil {
			return Result{}, classifyCoordinatorExecutionFailure(ctx, diagnostics, err)
		}
		summaries := coordinated.RoleSummaries()
		if len(summaries) != len(admittedRoles) {
			return Result{}, protectedQualificationError(errors.New("review coordinator returned an incomplete admitted roster"))
		}
		summarized := make(map[domain.Role]bool, len(summaries))
		for _, summary := range summaries {
			summarized[summary.Role()] = true
		}
		for _, role := range admittedRoles {
			if !summarized[role] {
				return Result{}, protectedQualificationError(errors.New("review coordinator role differs from admitted roster"))
			}
		}
		if err := screened.DetectorError(); err != nil {
			return Result{}, err
		}
		if screened.Blocked() {
			return Result{}, projectAdmissionFailure(fmt.Errorf("provider packet rejected"))
		}
		if err := callerCtx.Err(); err != nil {
			return Result{}, errors.Join(err, coordinatorTerminalFailure(coordinated, blocks))
		}
		if err := coordinatorTerminalFailure(coordinated, blocks); err != nil {
			return Result{}, err
		}
		if resume != nil {
			accepted := false
			for _, summary := range summaries {
				accepted = accepted || summary.Valid()
			}
			if !accepted {
				facts, err := coordinatorTerminalProviderFailures(summaries)
				if err != nil {
					return Result{}, err
				}
				aggregate := newProviderExecutionFailuresError(append(facts, qualificationTerminalFailures(blocks)...))
				if winner, ok := AttemptedProviderFailureFromError(aggregate); ok {
					return Result{}, workflowFailure("review.resume", winner.class, "pending roles produced no accepted result", aggregate)
				}
				return Result{}, workflowFailure("review.resume", domain.FailureProviderUnavailable, "pending roles produced no accepted result", aggregate)
			}
			resumedExecution = executionRecovery(qualifiedPlan, executionReceipt, summaries)
		}
		if request.HasRequirements {
			requirementResults, err = runtime.RequirementsResult(plan.Extraction, blocks)
			if err != nil {
				return Result{}, err
			}
		}
		captures := runtime.DrainCaptures()
		if recovery != nil {
			recovery.Execution = executionRecovery(qualifiedPlan, executionReceipt, summaries)
		}
		for _, capture := range captures {
			for _, artifact := range capture.Artifacts() {
				attempts = append(attempts, publication.AttemptArtifactInput{AttemptID: capture.AttemptID(), InvocationSequence: capture.Sequence(), Artifact: artifact})
			}
		}
	}
	if request.HasRequirements && source.Target().NoChange() {
		requirementResults, err = validation.NormalizeRequirements(requirements, nil, nil, sourceIdentity.SHA256(), true)
		if err != nil {
			return Result{}, err
		}
	}
	if err := errors.Join(finishCleanup(), callerCtx.Err()); err != nil {
		return Result{}, err
	}
	provenance := liveProductionProvenance(service.dependencies.Build, request, sourceIdentity, binding, identity, terminal)
	var candidate publication.PreparedLiveCandidate
	if source.Target().NoChange() {
		roles := request.Selection.Roles()
		sort.Slice(roles, func(i, j int) bool { return roleOrdinal(roles[i]) < roleOrdinal(roles[j]) })
		candidate, err = publication.PrepareLiveNoChangeCandidate(identity.sessionID, identity.runID, source.Target(), roles, plan.Threshold, provenance)
	} else {
		for _, block := range blocks {
			if block.Role() == domain.RoleArtist {
				artist.images = nil
			}
		}
		candidate, err = publication.PrepareLiveCandidate(publication.LiveCandidateInput{ConfiguredAssignments: plan.Assignments, QualificationBlocks: blocks, Result: coordinated, Target: source.Target(), SeverityThreshold: plan.Threshold, Provenance: provenance, AttemptArtifacts: attempts, BinaryEvidence: artist.images})
	}
	if err != nil {
		return Result{}, publicationCandidateFailure(err)
	}
	if request.HasRequirements && resume == nil {
		candidate, err = publication.WithRequirements(candidate, requirementResults)
		if err != nil {
			return Result{}, publicationCandidateFailure(err)
		}
	}
	if service.dependencies.RecoverySettings != nil && resume == nil {
		candidate, err = publication.WithSelectiveRecovery(candidate, recovery)
		if err != nil {
			return Result{}, publicationCandidateFailure(err)
		}
		candidate, err = publication.WithContextRefs(candidate, request.ContextRefs)
		if err != nil {
			return Result{}, publicationCandidateFailure(err)
		}
	}
	if err := callerCtx.Err(); err != nil {
		return Result{}, err
	}
	var published publication.PublicationResult
	if resume == nil {
		published, err = service.dependencies.Publication.PublishLiveNextObserved(callerCtx, request.ArtifactRoot, candidate, diagnostics)
	} else {
		composite, buildErr := publication.PrepareLiveComposite(candidate, *resume.material, resumedExecution, resume.admitted.artist.identity, requirementResults, &request.ContextRefs)
		if buildErr != nil {
			return Result{}, publicationCandidateFailure(buildErr)
		}
		published, err = service.dependencies.Resume.Publisher.PublishLiveCompositeObserved(callerCtx, request.ArtifactRoot, composite, diagnostics)
	}
	if err != nil {
		return Result{}, err
	}
	final, hasFinal := published.Final()
	snapshot, hasSnapshot := published.Snapshot()
	exit, hasExit := published.TerminalExit()
	if published.Decision().Authority() != domain.PublicationAuthorityP2 || !hasFinal || !hasSnapshot || !hasExit {
		return Result{}, fmt.Errorf("live review: incomplete P2 authority")
	}
	reports, err := projectRoleReportURIs(published)
	if err != nil {
		return Result{}, err
	}
	result, err = newResult(identity.sessionID, identity.runID, coordinated, final, snapshot, reports, exit)
	if err == nil && resume != nil {
		var outcome struct {
			Coverage domain.CoverageStatus `json:"coverage_status"`
		}
		err = json.Unmarshal(snapshot.Final().Bytes(), &outcome)
		result.compositeCoverage = outcome.Coverage
	}
	if err == nil {
		result.projectBinding, result.sourceIdentity = binding, sourceIdentity.SHA256()
		result.guarded = request.ExpectedProjectBinding.String() != ""
		result.blocks, result.selectedRoles = blocks, request.Selection.Roles()
		if resume != nil {
			result.resumeParent = resume.parent.value.RunID
			for _, role := range resume.parent.value.Policy.Roster {
				result.compositeRoles = append(result.compositeRoles, domain.Role(role.Role))
			}
		}
	}
	return result, err
}

func (service *LiveService) resolveAttributionProjectRef(ctx context.Context, projectRoot ports.AnchoredRoot, observation ports.ProjectBindingObservation) (domain.ContextRef, error) {
	if observation.CommonDirectory.Valid() {
		ref, err := domain.ParseContextRef(coreapp.ProjectRefStringFromCommonDirectory(observation.CommonDirectory.String()))
		if err != nil {
			return domain.ContextRef{}, nil
		}
		return ref, nil
	}
	if !nilInterface(service.dependencies.ProjectIdentity) {
		common, found, err := service.dependencies.ProjectIdentity.ObserveEnclosingCommonDirectory(ctx, projectRoot)
		if err != nil {
			if ctx.Err() != nil {
				return domain.ContextRef{}, ctx.Err()
			}
			return domain.ContextRef{}, nil
		}
		if found && common.Valid() {
			ref, parseErr := domain.ParseContextRef(coreapp.ProjectRefStringFromCommonDirectory(common.String()))
			if parseErr == nil {
				return ref, nil
			}
		}
	}
	return domain.ContextRef{}, nil
}

func liveProductionProvenance(build BuildIdentity, request LiveRequest, source evidence.LiveSourceIdentity, binding domain.ProjectBinding, run rootRunIdentity, terminal QualifiedRunTerminalReceipt) publication.LiveProductionProvenance {
	closure := sha256.Sum256([]byte("mulgae-source-terminal/v1\x00" + run.sessionID.String() + "\x00" + run.runID.String() + "\x00" + binding.String() + "\x00" + source.SHA256()))
	value := publication.LiveProductionProvenance{BuildProduct: build.Product, BuildVersion: build.Version, BuildCommit: build.ImmutableReference(), HasObjective: request.HasObjective, SourceIdentitySHA256: source.SHA256(), SourceTerminalReceipt: "source-terminal:v1:sha256:" + hex.EncodeToString(closure[:])}
	if request.HasObjective {
		digest := sha256.Sum256(request.Objective)
		value.ObjectiveSHA256 = "sha256:" + hex.EncodeToString(digest[:])
	}
	for _, provider := range terminal.Providers() {
		identity := provider.Identity()
		value.Providers = append(value.Providers, publication.ProductionProviderProvenance{Family: string(identity.Family), Instance: identity.Instance, Version: identity.Version, Executable: identity.Executable, ExecutableSHA256: identity.ExecutableSHA256, Launcher: identity.Launcher, LauncherSHA256: identity.LauncherSHA256, ProfileGeneration: identity.ProfileGeneration, AdapterProfile: identity.AdapterProfile, QualificationReceiptIDs: provider.QualificationReceiptIDs(), PacketTransportReceiptIDs: provider.PacketTransportReceiptIDs(), NamespaceTerminalReceipt: provider.NamespaceTerminalReceiptID()})
	}
	return value
}
