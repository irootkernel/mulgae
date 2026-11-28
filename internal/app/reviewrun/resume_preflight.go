package reviewrun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/config"
	"github.com/irootkernel/mulgae/internal/app/prompt"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type ResumeParentInput struct {
	SessionID         domain.SessionID
	RunID             domain.RunID
	ReviewID          domain.ReviewID
	Receipt           domain.PublicationReceipt
	Binding           domain.ProjectBinding
	Source            ports.RecoverySourceObservation
	Policy            artifactwire.RecoveryPolicy
	Inputs            artifactwire.RecoveryInputs
	Accepted, Pending []domain.Role
	Requirements      []byte
}

// ResumeParent holds verified admission material without an ordinary or
// composite manifest representation.
type ResumeParent struct {
	value ResumeParentInput
}

func NewResumeParent(input ResumeParentInput) (ResumeParent, error) {
	if input.SessionID.String() == "" || input.RunID.String() == "" || !input.Source.Selector().Valid() ||
		input.Source.Git() != (input.Binding.Valid() && input.Receipt.Valid()) {
		return ResumeParent{}, fmt.Errorf("invalid verified recovery parent")
	}
	bytes, err := json.Marshal(struct {
		Policy artifactwire.RecoveryPolicy
		Inputs artifactwire.RecoveryInputs
	}{input.Policy, input.Inputs})
	if err != nil {
		return ResumeParent{}, err
	}
	var copy struct {
		Policy artifactwire.RecoveryPolicy
		Inputs artifactwire.RecoveryInputs
	}
	if err := json.Unmarshal(bytes, &copy); err != nil {
		return ResumeParent{}, err
	}
	input.Policy, input.Inputs = copy.Policy, copy.Inputs
	input.Accepted, input.Pending, input.Requirements = slices.Clone(input.Accepted), slices.Clone(input.Pending), slices.Clone(input.Requirements)
	return ResumeParent{value: input}, nil
}

type ResumeParentReader interface {
	ReadResumeParent(context.Context, ports.AnchoredRoot, domain.RunID) (ResumeParent, error)
}

type ReviewerGuideObserver interface {
	ObserveReviewerGuide(context.Context) ([]byte, error)
}

// ResumePolicyInput supplies the policy and source capabilities resolved for
// the currently verified checkout without composing provider authority.
type ResumePolicyInput struct {
	Sources              ports.RecoverySourceOpener
	Admission            LiveRequestAdmission
	Roles                RolePolicy
	Planner              PlannerPolicy
	Timeouts             map[Family]time.Duration
	Settings             map[Family]ProviderRecoverySettings
	Templates            review.TemplateSet
	Common, Requirements prompt.TrustedLayer
	ProjectContext       []byte
	Guide                ReviewerGuideObserver
}

type ResumePolicyLoader interface {
	LoadResumePolicy(context.Context, ports.AnchoredRoot) (ResumePolicyInput, error)
}

type ResumeAdmissionService struct {
	Parents  ResumeParentReader
	Projects ports.RecoverySourceOpener
	Policy   ResumePolicyLoader
}

type ResumePreflightResult struct {
	ParentRunID         domain.RunID
	ParentReceipt       domain.PublicationReceipt
	ProjectBinding      domain.ProjectBinding
	Observation         ports.RecoverySourceObservation
	Accepted, Pending   []domain.Role
	Routes              []PreflightRoute
	Budget              review.RunBudgetReceipt
	RequirementsCount   int
	RequirementsSHA256  string
	ArtistBriefSHA256   string
	ArtistVisualCount   int
	ArtistVisualsSHA256 string
	Comparison          string
}

type resumeSourceAdmission struct {
	ResumePreflightResult
	plan         ExecutionPlan
	requirements validation.RequirementsInput
	artist       resumeArtistAdmission
}

type resumeArtistAdmission struct {
	identity *artifactwire.RecoveryArtist
	inputs   ports.ArtistReviewInputs
	context  liveArtistContext
}

func (service ResumeAdmissionService) PreflightResume(ctx context.Context, request Request, root ports.AnchoredRoot) (result ResumePreflightResult, err error) {
	if ctx == nil || !root.Valid() || request.resume == nil || !request.Preflight() ||
		nilInterface(service.Parents) || nilInterface(service.Projects) || nilInterface(service.Policy) {
		return result, guardFailure(GuardError("resume_preflight_invalid"))
	}
	artifactRoot, err := ports.NewAnchoredRoot(filepath.Join(root.String(), ".mulgae"))
	if err != nil {
		return result, err
	}
	verified, err := service.Parents.ReadResumeParent(ctx, artifactRoot, request.resume.parent)
	if err != nil {
		return result, err
	}
	parent := verified.value
	if parent.RunID != request.resume.parent || !parent.Source.Git() || len(parent.Accepted) == 0 {
		return result, guardFailure(GuardError("resume_parent_unsupported"))
	}
	if len(parent.Pending) == 0 {
		return result, guardFailure(GuardError("resume_no_pending_roles"))
	}
	project, err := service.Projects.OpenRecoveryProject(ctx, root)
	if err != nil {
		return result, liveSourceAdmissionFailure(err)
	}
	defer func() {
		if closeErr := project.Close(); closeErr != nil {
			result = ResumePreflightResult{}
			err = errors.Join(err, closeErr)
		}
	}()
	if err := checkRecoveryProject(project.Observation(), root, parent, request.resume.input.ExpectedProjectBinding); err != nil {
		return result, err
	}
	policy, err := service.Policy.LoadResumePolicy(ctx, root)
	if err != nil {
		return result, err
	}
	if nilInterface(policy.Sources) || nilInterface(policy.Admission) || nilInterface(policy.Guide) {
		return result, fmt.Errorf("resume preflight policy capabilities unavailable")
	}
	sourceProject, err := policy.Sources.OpenRecoveryProject(ctx, root)
	if err != nil {
		return result, liveSourceAdmissionFailure(err)
	}
	defer func() {
		if closeErr := sourceProject.Close(); closeErr != nil {
			result = ResumePreflightResult{}
			err = errors.Join(err, closeErr)
		}
	}()
	if err := checkRecoveryProject(sourceProject.Observation(), root, parent, request.resume.input.ExpectedProjectBinding); err != nil {
		return result, err
	}
	source, err := sourceProject.OpenRecoverySource(ctx, parent.Source)
	if err != nil {
		return result, liveSourceAdmissionFailure(err)
	}
	admitted, err := admitResumeOnSource(ctx, request, parent, policy, source)
	return admitted.ResumePreflightResult, err
}

func checkRecoveryProject(observed ports.ProjectBindingObservation, root ports.AnchoredRoot, parent ResumeParentInput, expected domain.ProjectBinding) error {
	binding, err := AdmitLiveProjectBinding(observed, parent.Source.Selector(), domain.ProjectBinding{})
	if err != nil || observed.Root != root || !binding.Valid() || binding != parent.Binding {
		return projectAdmissionFailure(errors.Join(err, ErrProjectBindingMismatch))
	}
	if expected.Valid() && expected != binding {
		return guardFailure(ErrProjectBindingMismatch)
	}
	return nil
}

// admitResumeOnSource is also the comparison boundary for a fresh post-queue
// lease. The previous preview carries no execution or coordination authority.
func admitResumeOnSource(ctx context.Context, request Request, parent ResumeParentInput, policy ResumePolicyInput, source ports.RecoverySourceReader) (resumeSourceAdmission, error) {
	var zero resumeSourceAdmission
	observed, err := source.RevalidateExecution(ctx)
	if err != nil {
		return zero, liveSourceAdmissionFailure(err)
	}
	if err := checkRecoveryProject(observed, source.Root(), parent, request.resume.input.ExpectedProjectBinding); err != nil {
		return zero, err
	}
	snapshot, err := source.ObserveRecoverySource(ctx)
	if err != nil {
		return zero, liveSourceAdmissionFailure(err)
	}
	if snapshot != parent.Source {
		return zero, guardFailure(GuardError("resume_source_changed"))
	}
	argument := request.resume.input
	if (argument.Objective == nil) != (parent.Inputs.ObjectiveSHA256 == nil) ||
		argument.Objective != nil && coreapp.RecoveryDigest([]byte(*argument.Objective)) != *parent.Inputs.ObjectiveSHA256 {
		return zero, guardFailure(GuardError("resume_objective_mismatch"))
	}
	roster := make([]domain.Role, 0, len(parent.Policy.Roster))
	for _, row := range parent.Policy.Roster {
		role := domain.Role(row.Role)
		if !policy.Roles.enabled[role] {
			return zero, guardFailure(GuardError("resume_policy_changed"))
		}
		roster = append(roster, role)
	}
	var requirements validation.RequirementsInput
	if parent.Inputs.Requirements != nil {
		requirements, err = validation.DecodeRequirementsInput(parent.Requirements, roster)
		if err != nil || requirements.SHA256() != parent.Inputs.Requirements.SHA256 {
			return zero, workflowFailure("review.resume", domain.FailureArtifact, "resume_requirements_invalid", err)
		}
	}
	full, err := buildConfiguredPlan(policy.Planner, policy.Timeouts, roster)
	if err != nil {
		return zero, guardFailure(GuardError("resume_policy_changed"))
	}
	guide, err := policy.Guide.ObserveReviewerGuide(ctx)
	if err != nil {
		return zero, projectAdmissionFailure(err)
	}
	descriptor, err := buildResumePolicy(full, resumePolicyMaterials{templates: policy.Templates, common: policy.Common,
		requirements: policy.Requirements, projectContext: policy.ProjectContext, guide: guide, settings: policy.Settings}, argument.Objective != nil, requirements.Requirements())
	if err != nil {
		return zero, err
	}
	if !compatibleRecoveryPolicy(parent.Policy, descriptor, parent.Pending) {
		return zero, guardFailure(GuardError("resume_policy_changed"))
	}
	selection, err := NewRunSelection(parent.Pending, nil)
	if err != nil {
		return zero, err
	}
	pending, err := policy.Admission.AdmitLive(ctx, LiveRequest{ProjectRoot: source.Root(), Target: snapshot.Selector(), Selection: selection}, source, parent.Binding)
	if err != nil {
		return zero, err
	}
	budget, err := validatePlan(pending, parent.Pending)
	if err != nil {
		return zero, err
	}
	artist, err := admitResumeArtist(ctx, argument, parent, policy.Roles, source)
	if err != nil {
		return zero, err
	}
	after, err := source.RevalidateExecution(ctx)
	if err != nil {
		return zero, liveSourceAdmissionFailure(err)
	}
	if err := checkRecoveryProject(after, source.Root(), parent, argument.ExpectedProjectBinding); err != nil {
		return zero, err
	}
	result := resumeSourceAdmission{
		ResumePreflightResult: ResumePreflightResult{ParentRunID: parent.RunID, ParentReceipt: parent.Receipt, ProjectBinding: parent.Binding,
			Observation: snapshot, Accepted: slices.Clone(parent.Accepted), Pending: slices.Clone(parent.Pending), Budget: budget,
			RequirementsCount: len(requirements.Requirements()), RequirementsSHA256: requirements.SHA256()},
		plan: pending, requirements: requirements, artist: artist,
	}
	for _, row := range pending.Budgets {
		route := row.Primary()
		result.Routes = append(result.Routes, PreflightRoute{Role: row.Role(), Family: Family(strings.SplitN(route.Route().ProviderInstance(), "-", 2)[0]), ProviderInstance: route.Route().ProviderInstance(), Timeout: route.Limits().Timeout()})
	}
	switch snapshot.Selector().Scope() {
	case domain.LiveSourceWorkspace:
		result.Comparison = "Workspace comparison uses the count of eligible Git worktree changes and untracked paths. Equal counts can describe different paths or bytes. Recheck after coordination admission before qualification."
	case domain.LiveSourceStage:
		result.Comparison = "Stage comparison uses the original HEAD and index inventory observation. It provides no atomic index guarantee."
	default:
		result.Comparison = "Git scope uses the recorded objects and original range semantics."
	}
	if artist.identity != nil {
		if artist.identity.BriefSHA256 != nil {
			result.ArtistBriefSHA256 = *artist.identity.BriefSHA256
		}
		result.ArtistVisualCount, result.ArtistVisualsSHA256 = artist.identity.VisualCount, artist.identity.VisualsSHA256
	}
	return result, nil
}

func compatibleRecoveryPolicy(parent, current artifactwire.RecoveryPolicy, pending []domain.Role) bool {
	if len(parent.Roster) != len(current.Roster) {
		return false
	}
	current.Roster = slices.Clone(current.Roster)
	for i, row := range parent.Roster {
		target := &current.Roster[i]
		if row.Role != target.Role || row.Required != target.Required {
			return false
		}
		if !slices.Contains(pending, domain.Role(row.Role)) {
			target.Route, target.Model, target.Effort = row.Route, row.Model, row.Effort
		}
	}
	return reflect.DeepEqual(parent, current)
}

func admitResumeArtist(ctx context.Context, input ResumeRequestInput, parent ResumeParentInput, roles RolePolicy, source ports.LiveSourceReader) (resumeArtistAdmission, error) {
	var zero resumeArtistAdmission
	previous := parent.Inputs.Artist
	if !slices.Contains(parent.Pending, domain.RoleArtist) {
		if input.ArtistBrief != nil || input.ArtistGlobs != nil || input.ArtistMode != nil {
			return zero, guardFailure(GuardError("resume_artist_override_forbidden"))
		}
		return zero, nil
	}
	if previous == nil {
		return zero, workflowFailure("review.resume", domain.FailureArtifact, "resume_artist_identity_missing", nil)
	}
	defaults, _, err := roles.artistDefaults()
	if err != nil {
		return zero, err
	}
	brief, globs := defaults.BriefPath(), defaults.DesignSpecGlobs()
	if input.ArtistBrief != nil {
		brief = *input.ArtistBrief
	}
	if input.ArtistGlobs != nil {
		globs = input.ArtistGlobs
	}
	automatic := previous.Automatic
	if input.ArtistMode != nil {
		automatic = *input.ArtistMode == "automatic"
	}
	if brief != previous.BriefPath || !slices.Equal(globs, previous.DesignSpecGlobs) || automatic != previous.Automatic {
		return zero, guardFailure(GuardError("resume_artist_selectors_changed"))
	}
	constructor := ports.NewArtistReviewInputs
	if automatic {
		constructor = ports.NewAutomaticArtistReviewInputs
	}
	selection, err := constructor(brief, globs)
	if err != nil {
		return zero, err
	}
	artist, err := prepareLiveArtistContext(ctx, source, selection)
	if err != nil {
		return zero, projectAdmissionFailure(err)
	}
	current, err := artistRecoveryInputs(selection, artist)
	if err != nil {
		return zero, err
	}
	if source.Target().Selector().Scope() != domain.LiveSourceWorkspace && !reflect.DeepEqual(previous, current) {
		return zero, guardFailure(GuardError("resume_artist_inputs_changed"))
	}
	return resumeArtistAdmission{identity: current, inputs: selection, context: artist}, nil
}

const ResumePreflightSchemaVersion = "mulgae-review-preflight.v14"

func ReviewResumePreflight(ctx context.Context, service RunService, request Request, root ports.AnchoredRoot) (ResumePreflightResult, error) {
	preflight, ok := service.(interface {
		PreflightResume(context.Context, Request, ports.AnchoredRoot) (ResumePreflightResult, error)
	})
	if !ok || nilInterface(preflight) {
		return ResumePreflightResult{}, guardFailure(GuardError("resume_preflight_unavailable"))
	}
	return preflight.PreflightResume(ctx, request, root)
}

// ProjectResumePreflight exposes the same provider-free proof and budget on
// CLI and MCP. Inputs are represented only by bounded counts and identities.
func ProjectResumePreflight(result ResumePreflightResult) map[string]any {
	source, _ := coreapp.EncodeRecoverySource(coreapp.RecoverySourceWire(result.Observation))
	var requirements, artist any
	if result.RequirementsCount != 0 {
		requirements = map[string]any{"selected_count": result.RequirementsCount, "input_sha256": result.RequirementsSHA256}
	}
	if result.ArtistVisualsSHA256 != "" {
		var brief any
		if result.ArtistBriefSHA256 != "" {
			brief = result.ArtistBriefSHA256
		}
		artist = map[string]any{"brief_sha256": brief, "visual_count": result.ArtistVisualCount, "visuals_sha256": result.ArtistVisualsSHA256}
	}
	transmissions := make([]map[string]any, 0, len(result.Routes))
	for _, route := range result.Routes {
		transmissions = append(transmissions, map[string]any{
			"role": route.Role, "route_kind": "primary", "provider_instance": route.ProviderInstance, "provider_family": route.Family,
			"configured_timeout": config.ProviderTimeoutText(route.Timeout), "permission_mode": "read_only", "target_channel": "native_source",
		})
	}
	paths := []map[string]any{}
	budget := result.Budget
	for _, path := range budget.RolePathDeadlines() {
		paths = append(paths, map[string]any{
			"role": path.Role(), "provider_instance": path.ProviderInstance(), "invocation_count": path.InvocationCount(),
			"transition_count": path.TransitionCount(), "invocation_timeouts": path.InvocationTimeouts().String(), "deadline": path.Deadline().String(),
		})
	}
	ceilings := budget.Ceilings()
	return map[string]any{
		"schema_version": ResumePreflightSchemaVersion, "mode": "resume", "status": "eligible", "qualification": "not_run",
		"capabilities":  map[string]string{"live_source": "v1", "project_binding": "v1", "composite_evidence": "v1", "selective_recovery": "v1"},
		"parent_run_id": result.ParentRunID.String(), "parent_publication_receipt": result.ParentReceipt.String(),
		"project_binding": result.ProjectBinding.String(), "source": source, "comparison": result.Comparison,
		"accepted_roles": result.Accepted, "pending_roles": result.Pending, "transmissions": transmissions,
		"requirements": requirements, "artist": artist,
		"budget": map[string]any{
			"eligible": budget.Eligible(), "reason_code": budget.ReasonCode(), "max_active_lanes": budget.MaxActiveLanes(),
			"total_invocations": budget.TotalInvocations(), "critical_path_deadline": budget.CriticalPathDeadline().String(),
			"run_deadline": budget.RunDeadline().String(), "role_paths": paths,
			"ceilings": map[string]any{
				"provider_timeout": config.ProviderTimeoutText(ceilings.MaxTimeout()), "role_path_deadline": ceilings.MaxRolePathDeadline().String(),
				"run_deadline": ceilings.MaxRunDeadline().String(), "max_invocations_per_role": ceilings.MaxInvocationsPerRole(),
				"max_invocations_per_run": ceilings.MaxInvocationsPerRun(),
			},
		},
	}
}
