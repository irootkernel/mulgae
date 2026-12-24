package reviewrun

import (
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/app/prompt"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestRunSelectionDefendsOwnedValues(t *testing.T) {
	roles := []domain.Role{domain.RoleSecurity, domain.RoleLogic}
	session, err := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	if err != nil {
		t.Fatal(err)
	}
	selection, err := NewRunSelection(roles, &session)
	if err != nil {
		t.Fatal(err)
	}
	roles[0] = domain.RoleProduct
	if got := selection.Roles(); !equalRoles(got, []domain.Role{domain.RoleSecurity, domain.RoleLogic}) {
		t.Fatalf("Roles() = %v", got)
	}
	copy := selection.Roles()
	copy[0] = domain.RoleProduct
	if got := selection.Roles(); got[0] != domain.RoleSecurity {
		t.Fatalf("Roles() retained accessor mutation: %v", got)
	}
	if got, ok := selection.SessionID(); !ok || got != session {
		t.Fatalf("SessionID() = %q, %t", got.String(), ok)
	}
	withoutSession, err := NewRunSelection([]domain.Role{domain.RoleLogic}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := withoutSession.SessionID(); ok {
		t.Fatal("nil session reported present")
	}
	for _, roles := range [][]domain.Role{nil, {domain.RoleLogic, domain.RoleLogic}, {domain.Role("invalid")}} {
		if _, err := NewRunSelection(roles, nil); err == nil {
			t.Fatalf("invalid role selection accepted: %v", roles)
		}
	}

}

type reviewRunPromptIssuer struct{}

func (reviewRunPromptIssuer) NewSourceInvocationID() (prompt.SourceInvocationID, error) {
	return prompt.ParseSourceInvocationID("i_019f5a09-5eec-7001-8001-000000000001")
}

func (reviewRunPromptIssuer) NewExecutionInvocationID() (prompt.ExecutionInvocationID, error) {
	return prompt.ParseExecutionInvocationID("019f5a09-5eec-7001-8001-000000000002")
}

func reviewRunRoleTask() (prompt.RoleTaskID, error) {
	return prompt.ParseRoleTaskID("rt_019f5a09-5eec-7001-8001-000000000003")
}

func reviewRunPromptScope(t *testing.T) prompt.ScopeCoordinates {
	t.Helper()
	session, err := domain.ParseSessionID("s_019f5a09-5eec-7001-8001-000000000004")
	if err != nil {
		t.Fatal(err)
	}
	run, err := domain.ParseRunID("r_019f5a09-5eec-7001-8001-000000000005")
	if err != nil {
		t.Fatal(err)
	}
	roleTask, err := reviewRunRoleTask()
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := domain.ParseAttemptID("a_019f5a09-5eec-7001-8001-000000000006")
	if err != nil {
		t.Fatal(err)
	}
	scope, err := prompt.NewScopeCoordinates(session, run, roleTask, attempt)
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

func TestValidatePlanRejectsRoleAddDropAndReorder(t *testing.T) {
	requested := []domain.Role{domain.RoleLogic, domain.RoleSecurity}
	valid := reviewRunPlan(t, requested)
	if _, err := validatePlan(valid, append(requested, domain.RoleProduct)); err == nil {
		t.Fatal("added planned role accepted")
	}
	if _, err := validatePlan(valid, requested[:1]); err == nil {
		t.Fatal("dropped planned role accepted")
	}
	if _, err := validatePlan(valid, []domain.Role{domain.RoleSecurity, domain.RoleLogic}); err == nil {
		t.Fatal("reordered planned roles accepted")
	}
}

func reviewRunPlan(t *testing.T, roles []domain.Role) ExecutionPlan {
	t.Helper()
	return reviewRunPlanWithRoutes(t, roles, func(role domain.Role) string { return "provider." + string(role) })
}

func reviewRunPlanWithRoutes(t *testing.T, roles []domain.Role, instance func(domain.Role) string) ExecutionPlan {
	t.Helper()
	limits, err := review.NewInvocationLimits(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	assignments := make([]review.Assignment, 0, len(roles))
	budgets := make([]review.RoleBudget, 0, len(roles))
	for _, role := range roles {
		route, err := ports.NewProviderRoute(instance(role))
		if err != nil {
			t.Fatal(err)
		}
		assignment, err := review.NewScheduledAssignment(role, false, route)
		if err != nil {
			t.Fatal(err)
		}
		routeBudget, err := review.NewRouteBudget(assignment.PrimaryRoute(), limits)
		if err != nil {
			t.Fatal(err)
		}
		budget, err := review.NewRoleBudget(role, routeBudget)
		if err != nil {
			t.Fatal(err)
		}
		assignments = append(assignments, assignment)
		budgets = append(budgets, budget)
	}
	return ExecutionPlan{Assignments: assignments, Budgets: budgets, Threshold: domain.SeverityLow, MaxWorkers: 1}
}

func equalRoles(left, right []domain.Role) bool {
	return len(left) == len(right) && func() bool {
		for index := range left {
			if left[index] != right[index] {
				return false
			}
		}
		return true
	}()
}
