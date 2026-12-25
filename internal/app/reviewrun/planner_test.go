package reviewrun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"sync"
	"testing"
	"time"

	adapterruntime "github.com/irootkernel/mulgae/internal/adapters/runtime"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type plannerCoordinatorRuntime struct {
	entered chan review.InvocationJob
	release chan struct{}
	mu      sync.Mutex
	jobs    []review.InvocationJob
}

func (runtime *plannerCoordinatorRuntime) Invoke(_ context.Context, job review.InvocationJob) review.AttemptOutcome {
	runtime.mu.Lock()
	runtime.jobs = append(runtime.jobs, job)
	runtime.mu.Unlock()
	runtime.entered <- job
	<-runtime.release
	output, err := review.NewValidatedRoleOutput(job.Role(), job.Route().ProviderInstance(), job.Target(), nil, "complete", nil)
	if err != nil {
		condition := review.AttemptConditionInternalInvariant
		outcome, _ := review.NewAttemptOutcome(job, nil, &condition)
		return outcome
	}
	outcome, err := review.NewAttemptOutcome(job, &output, nil)
	if err != nil {
		return review.AttemptOutcome{}
	}
	return outcome
}

func TestQualifiedPlannerGoldenProviderSubsetsAndPermutations(t *testing.T) {
	roles := domain.CoreRoleOrder()
	for _, test := range []struct {
		name     string
		routes   []QualifiedRoute
		want     []string
		fallback []bool
	}{
		{
			name:     "singleton null fallback",
			routes:   []QualifiedRoute{plannerTestRoute(t, FamilyZCode, "zcode.one", roles)},
			want:     repeatPlannerTestString("zcode.one", len(roles)),
			fallback: make([]bool, len(roles)),
		},
		{
			name: "all configured providers follow role matrix",
			routes: []QualifiedRoute{
				plannerTestRoute(t, FamilyGrok, "grok.one", roles),
				plannerTestRoute(t, FamilyZCode, "zcode.one", roles),
			},
			want:     []string{"zcode.one", "grok.one", "grok.one", "grok.one", "zcode.one", "grok.one"},
			fallback: repeatPlannerTestBool(true, len(roles)),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			families := make([]Family, 0, len(test.routes))
			for _, route := range test.routes {
				families = append(families, route.Qualification().Identity().Family)
			}
			planner, err := NewQualifiedPlanner(test.routes, plannerTestCanonicalPolicy(t, families))
			if err != nil {
				t.Fatal(err)
			}
			plan := plannerTestPlan(t, planner, roles)
			got := plannerTestAssignments(plan)
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("assignment golden = %v, want %v", got, test.want)
			}
		})
	}
}
func TestQualifiedPlannerGoldenEveryProviderSubset(t *testing.T) {
	roles := domain.CoreRoleOrder()
	families := []Family{FamilyZCode, FamilyGrok}
	for mask := 1; mask < 1<<len(families); mask++ {
		routes := make([]QualifiedRoute, 0, len(families))
		selected := make([]Family, 0, len(families))
		for index, family := range families {
			if mask&(1<<index) != 0 {
				selected = append(selected, family)
				routes = append(routes, plannerTestRoute(t, family, string(family)+".one", roles))
			}
		}
		planner, err := NewQualifiedPlanner(routes, plannerTestCanonicalPolicy(t, selected))
		if err != nil {
			t.Fatalf("subset %02b: %v", mask, err)
		}
		plan := plannerTestPlan(t, planner, roles)
		if _, err := validatePlan(plan, roles); err != nil {
			t.Fatalf("subset %02b plan preflight: %v", mask, err)
		}
	}
}

func TestQualifiedPlannerGoldenInputPermutations(t *testing.T) {
	roles := domain.CoreRoleOrder()
	routes := []QualifiedRoute{
		plannerTestRoute(t, FamilyZCode, "zcode.one", roles),
		plannerTestRoute(t, FamilyGrok, "grok.one", roles),
	}
	policy := plannerTestCanonicalPolicy(t, []Family{FamilyZCode, FamilyGrok})
	var golden []string
	for _, permutation := range [][]QualifiedRoute{routes, {routes[1], routes[0]}} {
		planner, err := NewQualifiedPlanner(permutation, policy)
		if err != nil {
			t.Fatal(err)
		}
		got := plannerTestAssignments(plannerTestPlan(t, planner, roles))
		if golden == nil {
			golden = got
		} else if !reflect.DeepEqual(got, golden) {
			t.Fatalf("permuted routes chose %v, want %v", got, golden)
		}
	}
}

func TestQualifiedPlannerUsesExactConfiguredPrimaryAndFallbackMatrix(t *testing.T) {
	roles := domain.CoreRoleOrder()
	routes := []QualifiedRoute{
		plannerTestRoute(t, FamilyZCode, "zcode.one", roles),
		plannerTestRoute(t, FamilyGrok, "grok.one", roles),
	}
	planner, err := NewQualifiedPlanner(routes, plannerTestCanonicalPolicy(t, []Family{FamilyZCode, FamilyGrok}))
	if err != nil {
		t.Fatal(err)
	}
	plan := plannerTestPlan(t, planner, roles)
	primary := plannerTestRouteInstances(plan)
	if want := []string{"zcode.one", "grok.one", "grok.one", "grok.one", "zcode.one", "grok.one"}; !reflect.DeepEqual(primary, want) {
		t.Fatalf("primary matrix = %v, want %v", primary, want)
	}
}

func TestQualifiedPlannerUsesProviderRoleRoutesWithoutAmbiguity(t *testing.T) {
	roles := domain.CoreRoleOrder()
	routes := make([]QualifiedRoute, 0, 12)
	primaryFamilies := []Family{FamilyZCode, FamilyGrok, FamilyGrok, FamilyGrok, FamilyZCode, FamilyGrok}
	fallbackFamilies := []Family{FamilyGrok, FamilyZCode, FamilyZCode, FamilyZCode, FamilyGrok, FamilyZCode}
	for index, role := range roles {
		for _, family := range []Family{primaryFamilies[index], fallbackFamilies[index]} {
			instance := string(family) + "-" + string(role)
			routes = append(routes, plannerTestRoute(t, family, instance, []domain.Role{role}))
		}
	}
	planner, err := NewQualifiedPlanner(routes, plannerTestCanonicalPolicy(t, []Family{FamilyZCode, FamilyGrok}))
	if err != nil {
		t.Fatal(err)
	}
	plan := plannerTestPlan(t, planner, roles)
	primary := plannerTestRouteInstances(plan)
	if want := []string{"zcode-logic", "grok-security", "grok-maintainability", "grok-product", "zcode-documentation", "grok-testing"}; !reflect.DeepEqual(primary, want) {
		t.Fatalf("sharded primary matrix = %v, want %v", primary, want)
	}
	for index, assignment := range plan.Assignments {
		if got := plan.Budgets[index].Primary().Route(); got != assignment.PrimaryRoute() {
			t.Fatalf("primary route for %q changed between assignment and budget", assignment.Role())
		}
	}
}

func TestIntegrationQualifiedPlannerRoutesReachSixRoleCoordinatorUnchanged(t *testing.T) {
	roles := domain.CoreRoleOrder()
	routes := make([]QualifiedRoute, 0, 12)
	primaryFamilies := []Family{FamilyZCode, FamilyGrok, FamilyGrok, FamilyGrok, FamilyZCode, FamilyGrok}
	fallbackFamilies := []Family{FamilyGrok, FamilyZCode, FamilyZCode, FamilyZCode, FamilyGrok, FamilyZCode}
	for index, role := range roles {
		for _, family := range []Family{primaryFamilies[index], fallbackFamilies[index]} {
			instance := string(family) + "-" + string(role)
			routes = append(routes, plannerTestRoute(t, family, instance, []domain.Role{role}))
		}
	}
	policy := plannerTestCanonicalPolicy(t, []Family{FamilyZCode, FamilyGrok})
	policy.MaxWorkers = 6
	planner, err := NewQualifiedPlanner(routes, policy)
	if err != nil {
		t.Fatal(err)
	}
	request := plannerTestRequest(t, roles)
	plan, err := planner.PlanSelectedRoles(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := review.PreflightRunBudgetWithCapacity(plan.Budgets, plan.Ceilings, plan.MaxWorkers)
	if err != nil {
		t.Fatal(err)
	}
	runtime := &plannerCoordinatorRuntime{entered: make(chan review.InvocationJob, 6), release: make(chan struct{})}
	coordinator, err := review.NewCoordinator(adapterruntime.SystemClock{}, adapterruntime.NewUUIDv7Generator(), runtime, plan.MaxWorkers, receipt)
	if err != nil {
		t.Fatal(err)
	}
	type execution struct {
		result review.CoordinatorResult
		err    error
	}
	patchSum := sha256.Sum256([]byte("patch"))
	patchID, err := domain.NewTargetIdentity(domain.TargetIdentityInput{Kind: domain.TargetPatch, SHA256: hex.EncodeToString(patchSum[:])})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan execution, 1)
	go func() {
		result, executeErr := coordinator.Execute(context.Background(), patchID, plan.Assignments, plan.Threshold, plan.Policy)
		done <- execution{result: result, err: executeErr}
	}()
	want := map[domain.Role]string{
		domain.RoleLogic: "zcode-logic", domain.RoleSecurity: "grok-security",
		domain.RoleMaintainability: "grok-maintainability", domain.RoleProduct: "grok-product",
		domain.RoleDocumentation: "zcode-documentation", domain.RoleTesting: "grok-testing",
	}
	seen := make(map[domain.Role]bool, 6)
	for range roles {
		select {
		case job := <-runtime.entered:
			instance := want[job.Role()]
			if job.Route().ProviderInstance() != instance {
				close(runtime.release)
				t.Fatalf("coordinator job for %q = %q, want %q", job.Role(), job.Route().ProviderInstance(), instance)
			}
			seen[job.Role()] = true
		case <-time.After(3 * time.Second):
			close(runtime.release)
			t.Fatal("planner routes did not reach all six coordinator assignments")
		}
	}
	if len(seen) != 6 {
		close(runtime.release)
		t.Fatalf("coordinator received %d roles, want 6", len(seen))
	}
	close(runtime.release)
	executed := <-done
	if executed.err != nil || executed.result.RunState() != domain.RunCompleted {
		t.Fatalf("planned coordinator execution = state:%q error:%v", executed.result.RunState(), executed.err)
	}
}

func plannerTestPlan(t *testing.T, planner ExecutionPlanner, roles []domain.Role) ExecutionPlan {
	t.Helper()
	request := plannerTestRequest(t, roles)
	plan, err := planner.PlanSelectedRoles(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func plannerTestRequest(t *testing.T, roles []domain.Role) []domain.Role {
	t.Helper()
	return append([]domain.Role(nil), roles...)
}

func plannerTestAssignments(plan ExecutionPlan) []string {
	instances := make([]string, len(plan.Assignments))
	for index, assignment := range plan.Assignments {
		instances[index] = assignment.PrimaryRoute().ProviderInstance()
	}
	return instances
}

func plannerTestRouteInstances(plan ExecutionPlan) []string {
	primary := make([]string, len(plan.Assignments))
	for index, assignment := range plan.Assignments {
		primary[index] = assignment.PrimaryRoute().ProviderInstance()
	}
	return primary
}

func plannerTestCanonicalPolicy(t *testing.T, families []Family) PlannerPolicy {
	t.Helper()
	configured := make(map[Family]struct{}, len(families))
	for _, family := range families {
		configured[family] = struct{}{}
	}

	pick := func(preferences []Family) Family {
		for _, family := range preferences {
			if _, ok := configured[family]; ok {
				return family
			}
		}
		return ""
	}
	policy := DefaultPlannerPolicy()
	for _, role := range domain.CoreRoleOrder() {
		preferences := []Family{FamilyGrok, FamilyZCode}
		if role == domain.RoleLogic || role == domain.RoleDocumentation {
			preferences = []Family{FamilyZCode, FamilyGrok}
		}
		assignment, err := NewRoleProviderAssignment(role, pick(preferences))
		if err != nil {
			t.Fatal(err)
		}
		policy.Assignments = append(policy.Assignments, assignment)
	}
	return policy
}

func plannerTestRoute(t *testing.T, family Family, instance string, roles []domain.Role) QualifiedRoute {
	t.Helper()
	qualification := plannerTestQualification(t, family, instance, plannerTestGuidanceVersion(t, family), ReceiptPass)
	route, err := ports.NewProviderRoute(instance)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := review.NewInvocationLimits(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ordinal, ok := familyOrdinal(family)
	if !ok {
		t.Fatal("invalid test family")
	}
	base := qualificationBaseRole(roles)
	qualified, err := NewQualifiedRoute(qualification, route, limits, roles, base, ordinal)
	if err != nil {
		t.Fatal(err)
	}
	return qualified
}

func plannerTestQualification(t *testing.T, family Family, instance, version string, state ReceiptState) Qualification {
	t.Helper()
	input := currentProbeAuthorityInputForInstance(t, family, instance, version)
	for index := range input.Receipts {
		input.Receipts[index].State = state
	}
	qualification := ValidateQualification(input)
	if state == ReceiptPass && !qualification.Available() {
		t.Fatalf("qualification unexpectedly unavailable: %s", qualification.Reason())
	}
	return qualification
}
func plannerTestGuidanceVersion(t *testing.T, family Family) string {
	t.Helper()
	guidance, ok := Guidance(family)
	if !ok {
		t.Fatalf("Guidance(%q) unavailable", family)
	}
	return guidance.VerifiedLatest
}

func repeatPlannerTestString(value string, count int) []string {
	values := make([]string, count)
	for index := range values {
		values[index] = value
	}
	return values
}

func repeatPlannerTestBool(value bool, count int) []bool {
	values := make([]bool, count)
	for index := range values {
		values[index] = value
	}
	return values
}
