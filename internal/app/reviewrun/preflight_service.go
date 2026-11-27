package reviewrun

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/irootkernel/mulgae/internal/app/prompt"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type configuredPreflightService struct {
	sources             ports.LiveSourceOpener
	admission           LiveRequestAdmission
	roles               RolePolicy
	planner             PlannerPolicy
	timeouts            map[Family]time.Duration
	configurationSHA256 string
}

// NewConfiguredPreflightService binds only the capabilities needed for preflight.
func NewConfiguredPreflightService(sources ports.LiveSourceOpener, admission LiveRequestAdmission, roles RolePolicy, planner PlannerPolicy, timeouts map[Family]time.Duration, configurationSHA256 string) PreflightService {
	planner.Assignments = slices.Clone(planner.Assignments)
	planner.RequiredRoles = slices.Clone(planner.RequiredRoles)
	if planner.Policy != nil {
		policy := *planner.Policy
		planner.Policy = &policy
	}
	return &configuredPreflightService{sources, admission, roles, planner, maps.Clone(timeouts), configurationSHA256}
}

func (service *configuredPreflightService) PreflightReview(ctx context.Context, request Request, root ports.AnchoredRoot) (result PreflightResult, err error) {
	if service == nil || ctx == nil || !root.Valid() || nilInterface(service.sources) || nilInterface(service.admission) {
		return result, fmt.Errorf("review preflight: invalid service")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	defaults, hasDefaults, err := service.roles.artistDefaults()
	if err != nil {
		return result, err
	}
	admitted, err := ResolveRequest(request, service.roles.enabled, defaults, hasDefaults)
	if err != nil {
		return result, err
	}
	roles := resolvedRoles(admitted.Request())
	artistInputs, hasArtistInputs, err := resolvedArtistInputs(admitted.Request(), roles)
	if err != nil {
		return result, err
	}
	selection, err := NewRunSelection(roles, nil)
	if err != nil {
		return result, err
	}
	selector, err := ports.NewLiveSourceSelector(domain.LiveSourceScope(request.Target().Kind()), request.Target().Value())
	if err != nil {
		return result, err
	}
	if objective, present := request.Objective(); present {
		if err := prompt.NewObjective([]byte(objective)).Lint().Err(); err != nil {
			return result, err
		}
	}
	source, err := service.sources.OpenLiveSource(ctx, root, selector)
	if err != nil {
		return result, err
	}
	if nilInterface(source) {
		return result, fmt.Errorf("review preflight: missing original source")
	}
	defer func() {
		_, terminalErr := source.RevalidateExecution(context.WithoutCancel(ctx))
		err = errors.Join(err, terminalErr, source.Close())
		if err != nil {
			result = PreflightResult{}
		}
	}()
	observed, err := source.RevalidateExecution(ctx)
	if err != nil {
		return result, err
	}
	var expected domain.ProjectBinding
	if value := request.ExpectedProjectBinding(); value != "" {
		expected, err = domain.ParseProjectBinding(value)
		if err != nil {
			return result, err
		}
	}
	binding, err := AdmitLiveProjectBinding(observed, selector, expected)
	if err != nil {
		return result, err
	}
	_, err = service.admission.AdmitLive(ctx, LiveRequest{ProjectRoot: root, Target: selector, Selection: selection}, source, binding)
	if err != nil {
		return result, err
	}
	var requirements *RequirementsPreflightSummary
	if path, present := request.RequirementsPath(); present {
		input, inputErr := AdmitRequirementsInput(ctx, source, path, roles)
		if inputErr != nil {
			return result, inputErr
		}
		requirements, err = NewRequirementsPreflightSummary(input.SHA256(), input.Requirements(), service.planner.Extraction, binding.Valid())
		if err != nil {
			return result, err
		}
	}
	if hasArtistInputs && !source.Target().NoChange() {
		if err := ValidateLiveArtistInputs(ctx, source, artistInputs); err != nil {
			reason := "artist inputs are unavailable"
			if locality, ok := ports.ConfigLocalityReasonFromError(err); ok {
				reason = string(locality)
			}
			return result, workflowFailure("review.composition", domain.FailureConfiguration, reason, err)
		}
	}
	reads, err := ports.LiveSourceReadPlan(ctx, source)
	if err != nil {
		return result, err
	}
	plan, budget, err := PreflightConfiguredPlan(service.planner, service.timeouts, roles)
	if err != nil {
		return result, err
	}
	observation := source.Target()
	readPlan := make([]PreflightRead, 0, len(reads))
	for _, read := range reads {
		readPlan = append(readPlan, PreflightRead{Side: read.Side(), Path: read.Path()})
	}
	return NewPreflightResult(observation, binding, service.configurationSHA256, readPlan, plan, budget, requirements)
}
