package reviewrun

import (
	"context"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/irootkernel/mulgae/internal/app/prompt"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type liveReviewRunAdapter struct{ service *LiveService }

// NewLiveReviewRunService binds the resolved role policy to the live workflow.
func NewLiveReviewRunService(service *LiveService, policy RolePolicy) (RunService, error) {
	if service == nil {
		return nil, fmt.Errorf("live review: unavailable service")
	}
	return newPolicyReviewRunService(liveReviewRunAdapter{service}, policy)
}

type policyReviewRunService struct {
	service     RunService
	enabled     map[domain.Role]bool
	defaults    ports.ArtistReviewInputs
	hasDefaults bool
}

func newPolicyReviewRunService(service RunService, policy RolePolicy) (RunService, error) {
	defaults, present, err := policy.artistDefaults()
	if err != nil {
		return nil, err
	}
	return policyReviewRunService{service: service, enabled: policy.enabled, defaults: defaults, hasDefaults: present}, nil
}

func (service policyReviewRunService) StartReviewRun(ctx context.Context, request Request, root ports.AnchoredRoot) (RunResult, error) {
	if _, resume := request.ResumeParentRunID(); resume {
		return service.service.StartReviewRun(ctx, request, root)
	}
	admitted, err := ResolveRequest(request, service.enabled, service.defaults, service.hasDefaults)
	if err != nil {
		reason := ErrRoleNotEnabled.Error()
		switch {
		case errors.Is(err, ErrArtistInputsRequired):
			reason = ErrArtistInputsRequired.Error()
		case errors.Is(err, ErrArtistRoleRequired):
			reason = ErrArtistRoleRequired.Error()
		}
		return RunResult{}, workflowFailure("review.policy", domain.FailureConfiguration, reason, err)
	}
	return service.service.StartReviewRun(ctx, admitted.Request(), root)
}

func (adapter liveReviewRunAdapter) StartReviewRun(ctx context.Context, request Request, root ports.AnchoredRoot) (RunResult, error) {
	if _, resume := request.ResumeParentRunID(); resume {
		result, err := adapter.service.ExecuteResume(ctx, request, root)
		if err != nil {
			return RunResult{}, err
		}
		return newRunResultFromLive(result)
	}
	if ctx == nil || !root.Valid() || !validReviewRunRequest(request) {
		return RunResult{}, fmt.Errorf("live review: malformed request")
	}
	value := request.Target().Value()
	scope := domain.LiveSourceScope(request.Target().Kind())
	if scope == domain.LiveSourceWorkspace || scope == domain.LiveSourceStage || scope == domain.LiveSourceHead {
		value = ""
	}
	target, err := ports.NewLiveSourceSelector(scope, value)
	if err != nil {
		return RunResult{}, err
	}
	selected := resolvedRoles(request)
	var session *domain.SessionID
	if value, present := request.SessionID(); present {
		parsed, err := domain.ParseSessionID(value)
		if err != nil {
			return RunResult{}, err
		}
		session = &parsed
	}
	selection, err := NewRunSelection(selected, session)
	if err != nil {
		return RunResult{}, err
	}
	artifactRoot, err := ports.NewAnchoredRoot(filepath.Join(root.String(), ".mulgae"))
	if err != nil {
		return RunResult{}, err
	}
	var binding domain.ProjectBinding
	if request.ExpectedProjectBinding() != "" {
		binding, err = domain.ParseProjectBinding(request.ExpectedProjectBinding())
		if err != nil {
			return RunResult{}, err
		}
	}
	objective, present := request.Objective()
	liveRequest := LiveRequest{ProjectRoot: root, ArtifactRoot: artifactRoot, Target: target, Selection: selection, Objective: []byte(objective), HasObjective: present, ExpectedProjectBinding: binding, ContextRefs: request.ContextRefs()}
	if path, present := request.RequirementsPath(); present {
		liveRequest.RequirementsPath, liveRequest.HasRequirements = path, true
	}
	liveRequest.ArtistInputs, liveRequest.HasArtistInputs, err = resolvedArtistInputs(request, selected)
	if err != nil {
		return RunResult{}, err
	}
	result, err := adapter.service.Execute(ctx, liveRequest)
	if err != nil {
		return RunResult{}, err
	}
	return newRunResultFromLive(result)
}

func validReviewRunRequest(request Request) bool {
	switch request.Target().Kind() {
	case "workspace", "stage", "head", "commit", "diff":
	default:
		return false
	}
	value := request.Target().Value()
	if request.Target().Kind() == "workspace" || request.Target().Kind() == "stage" || request.Target().Kind() == "head" {
		if value != "" && value != request.Target().Kind() {
			return false
		}
		value = ""
	}
	if _, err := ports.NewLiveSourceSelector(domain.LiveSourceScope(request.Target().Kind()), value); err != nil {
		return false
	}
	roles, globs := request.Roles(), request.ArtistDesignSpecs()
	objective, hasObjective := request.Objective()
	if hasObjective && (objective == "" || len(objective) > prompt.MaxObjectiveBytes || strings.ContainsAny(objective, "\x00\r\n")) || len(roles) == 0 {
		return false
	}
	brief, hasBrief := request.ArtistBrief()
	if hasBrief != (brief != "") || hasBrief && !validResolvedArtistPath(brief) {
		return false
	}
	seenArtistGlobs := make(map[string]struct{}, len(globs))
	for _, pattern := range globs {
		if !validResolvedArtistGlob(pattern) {
			return false
		}
		if _, duplicate := seenArtistGlobs[pattern]; duplicate {
			return false
		}
		seenArtistGlobs[pattern] = struct{}{}
	}
	if len(globs) > 16 {
		return false
	}
	if (hasBrief || len(globs) != 0) && !slices.Contains(roles, string(domain.RoleArtist)) {
		return false
	}
	for _, role := range roles {
		if !domain.Role(role).Valid() {
			return false
		}
	}
	if session, present := request.SessionID(); present {
		if _, err := domain.ParseSessionID(session); err != nil {
			return false
		}
	}
	return true
}

func validResolvedArtistPath(value string) bool {
	if len(value) > 4096 || strings.ContainsAny(value, "\r\n") {
		return false
	}
	_, err := ports.NewSafeRelativePath(value)
	return err == nil
}

func validResolvedArtistGlob(value string) bool {
	if !validResolvedArtistPath(value) || strings.ContainsAny(value, "[]{}!\\") {
		return false
	}
	switch strings.ToLower(path.Ext(value)) {
	case ".png", ".jpg", ".jpeg", ".webp":
		return true
	default:
		return false
	}
}
