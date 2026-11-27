package reviewrun

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/irootkernel/mulgae/internal/app/config"
	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// ErrPreflightResultInvariant identifies a full-result validation failure.
var ErrPreflightResultInvariant = errors.New("review preflight projection violated an internal invariant")

type PreflightRead struct {
	Side domain.LiveSourceSide
	Path ports.SafeRelativePath
}

type PreflightRoute struct {
	Role             domain.Role
	Family           Family
	ProviderInstance string
	Timeout          time.Duration
}

type PreflightRequirement struct {
	ID    string
	Owner domain.Role
}

// RequirementsPreflightSummary carries admitted metadata without requirement prose.
type RequirementsPreflightSummary struct {
	digest             string
	items              []PreflightRequirement
	extraction         bool
	executionAvailable bool
}

func NewRequirementsPreflightSummary(digest string, requirements []domain.Requirement, extraction, executionAvailable bool) (*RequirementsPreflightSummary, error) {
	result := &RequirementsPreflightSummary{
		digest: digest, items: make([]PreflightRequirement, 0, len(requirements)),
		extraction: extraction, executionAvailable: executionAvailable,
	}
	for _, requirement := range requirements {
		if !requirement.Valid() {
			return nil, fmt.Errorf("requirements preflight: invalid admitted item")
		}
		result.items = append(result.items, PreflightRequirement{ID: requirement.ID(), Owner: requirement.OwnerRole()})
	}
	if !result.valid() {
		return nil, fmt.Errorf("requirements preflight: invalid summary")
	}
	return result, nil
}

func (summary RequirementsPreflightSummary) SHA256() string          { return summary.digest }
func (summary RequirementsPreflightSummary) ExtractionEnabled() bool { return summary.extraction }
func (summary RequirementsPreflightSummary) ExecutionAvailable() bool {
	return summary.executionAvailable
}
func (summary RequirementsPreflightSummary) Items() []PreflightRequirement {
	return append([]PreflightRequirement(nil), summary.items...)
}

var preflightRequirementID = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

func (summary RequirementsPreflightSummary) valid() bool {
	if !validRoleReportDigest(summary.digest) || len(summary.items) < 1 || len(summary.items) > domain.MaxRequirements {
		return false
	}
	seen := make(map[string]bool, len(summary.items))
	for _, item := range summary.items {
		if !preflightRequirementID.MatchString(item.ID) || !item.Owner.Valid() || seen[item.ID] {
			return false
		}
		seen[item.ID] = true
	}
	return true
}

// PreflightResult records selection and configured routes without execution authority.
type PreflightResult struct {
	source              evidence.LiveSourceIdentity
	binding             domain.ProjectBinding
	configurationSHA256 string
	candidates          int
	reads               []PreflightRead
	routes              []PreflightRoute
	budget              review.RunBudgetReceipt
	requirements        *RequirementsPreflightSummary
}

func NewPreflightResult(target ports.LiveSourceTarget, binding domain.ProjectBinding, configurationSHA256 string, reads []PreflightRead, plan ExecutionPlan, budget review.RunBudgetReceipt, requirements *RequirementsPreflightSummary) (PreflightResult, error) {
	source, err := evidence.NewLiveSourceIdentity(target)
	if err != nil || !binding.Valid() && target.Selector().Scope() != domain.LiveSourceWorkspace || !budget.Eligible() || len(plan.Assignments) != len(plan.Budgets) {
		return PreflightResult{}, fmt.Errorf("live preflight: invalid admitted plan")
	}
	roles := make([]domain.Role, 0, len(plan.Assignments))
	routes := make([]PreflightRoute, 0, len(plan.Assignments))
	for index, assignment := range plan.Assignments {
		route := plan.Budgets[index].Primary()
		instance := route.Route().ProviderInstance()
		family, _, _ := strings.Cut(instance, "-")
		roles = append(roles, assignment.Role())
		routes = append(routes, PreflightRoute{Role: assignment.Role(), Family: Family(family), ProviderInstance: instance, Timeout: route.Limits().Timeout()})
	}
	checked, err := validatePlan(plan, roles)
	if err != nil || !reflect.DeepEqual(checked, budget) {
		return PreflightResult{}, ErrPreflightResultInvariant
	}
	result := PreflightResult{
		source: source, binding: binding, configurationSHA256: configurationSHA256, candidates: len(target.Changes()),
		reads: append([]PreflightRead(nil), reads...), routes: routes, budget: budget, requirements: requirements,
	}
	return result, result.Validate()
}

func (result PreflightResult) Source() evidence.LiveSourceIdentity   { return result.source }
func (result PreflightResult) ProjectBinding() domain.ProjectBinding { return result.binding }
func (result PreflightResult) ConfigurationSHA256() string           { return result.configurationSHA256 }
func (result PreflightResult) CandidateCount() int                   { return result.candidates }
func (result PreflightResult) NoChange() bool                        { return result.candidates == 0 }
func (result PreflightResult) ReadPlan() []PreflightRead {
	return append([]PreflightRead(nil), result.reads...)
}
func (result PreflightResult) ReadCount() int                  { return len(result.reads) }
func (result PreflightResult) Budget() review.RunBudgetReceipt { return result.budget }
func (result PreflightResult) Routes() []PreflightRoute {
	if result.NoChange() {
		return nil
	}
	return append([]PreflightRoute(nil), result.routes...)
}
func (result PreflightResult) Requirements() (RequirementsPreflightSummary, bool) {
	if result.requirements == nil {
		return RequirementsPreflightSummary{}, false
	}
	return *result.requirements, true
}

func (result PreflightResult) Validate() error {
	target := result.source.Target()
	if !result.source.Valid() || !validRoleReportDigest(result.configurationSHA256) || result.candidates < 0 ||
		!result.binding.Valid() && target.Selector().Scope() != domain.LiveSourceWorkspace || !result.budget.Eligible() {
		return ErrPreflightResultInvariant
	}
	if summary := result.requirements; summary != nil && (!summary.valid() || summary.ExecutionAvailable() != result.binding.Valid()) {
		return ErrPreflightResultInvariant
	}
	if err := validatePreflightReads(target, result.reads); err != nil {
		return err
	}
	ceiling := result.budget.Ceilings().MaxTimeout()
	if !validPreflightTimeout(ceiling) {
		return ErrPreflightResultInvariant
	}
	budgets := result.budget.RoleBudgets()
	if len(result.routes) == 0 || len(budgets) != len(result.routes) {
		return ErrPreflightResultInvariant
	}
	lastRole := -1
	for index, route := range result.routes {
		ordinal := roleOrdinal(route.Role)
		budget := budgets[index]
		if ordinal <= lastRole || !RoleProviderInstanceMatches(route.Family, route.Role, route.ProviderInstance) ||
			budget.Role() != route.Role || budget.Primary().Route().ProviderInstance() != route.ProviderInstance ||
			!validPreflightTimeout(route.Timeout) || budget.Primary().Limits().Timeout() != route.Timeout {
			return ErrPreflightResultInvariant
		}
		lastRole = ordinal
	}
	return nil
}

func validPreflightTimeout(timeout time.Duration) bool {
	return timeout >= config.MinimumProviderTimeout && timeout <= config.MaximumProviderTimeout
}

func validatePreflightReads(target ports.LiveSourceTarget, reads []PreflightRead) error {
	previousSide, previousPath := domain.LiveSourceSide(""), ""
	seen := map[domain.LiveSourceSide]bool{}
	for _, read := range reads {
		var validSide bool
		switch target.Selector().Scope() {
		case domain.LiveSourceWorkspace:
			validSide = read.Side == domain.LiveSourceWorktree
		case domain.LiveSourceStage:
			validSide = read.Side == domain.LiveSourceIndex || !target.EmptyBase() && read.Side == domain.LiveSourceBefore
		case domain.LiveSourceHead:
			validSide = read.Side == domain.LiveSourceAfter
		default:
			validSide = read.Side == domain.LiveSourceAfter || !target.EmptyBase() && read.Side == domain.LiveSourceBefore
		}
		if !read.Path.Valid() || !validSide {
			return ErrPreflightResultInvariant
		}
		if previousSide != read.Side {
			if seen[read.Side] || read.Side == domain.LiveSourceBefore && previousSide != "" {
				return ErrPreflightResultInvariant
			}
			seen[read.Side] = true
			previousPath = ""
		}
		if read.Path.String() <= previousPath {
			return ErrPreflightResultInvariant
		}
		previousSide, previousPath = read.Side, read.Path.String()
	}
	return nil
}
