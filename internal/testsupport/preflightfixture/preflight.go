// Package preflightfixture constructs typed inputs and pinned v13 expectations.
package preflightfixture

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type Case struct {
	Name         string
	Requirements bool
	NoChange     bool
	Unbound      bool
	Large        bool
}

func Cases() []Case {
	return []Case{
		{Name: "eligible with requirements", Requirements: true},
		{Name: "eligible without requirements"},
		{Name: "no change", NoChange: true},
		{Name: "no change with requirements", NoChange: true, Requirements: true},
		{Name: "unbound", Unbound: true},
		{Name: "unbound with requirements", Unbound: true, Requirements: true},
		{Name: "large read inventory", Large: true},
	}
}

const bindingText = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
const configDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
const requirementsDigest = "sha256:069a86dd6300603e51ce3d6c658a452e28d9c76756e208053093ac992d7eec8c"

func (input Case) Build(t testing.TB) reviewrun.PreflightResult {
	t.Helper()
	scope := domain.LiveSourceStage
	base, err := ports.ParseGitObjectID(strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	binding, err := domain.ParseProjectBinding(bindingText)
	if err != nil {
		t.Fatal(err)
	}
	side := domain.LiveSourceIndex
	path := safePath(t, "src/main.go")
	change := ports.LiveSourceChange{Kind: "modified", Before: path, After: path}
	if input.Unbound {
		scope, side, base, binding = domain.LiveSourceWorkspace, domain.LiveSourceWorktree, ports.GitObjectID{}, domain.ProjectBinding{}
		change = ports.LiveSourceChange{Kind: "included", After: path}
	}
	reads := []reviewrun.PreflightRead{{Side: side, Path: path}}
	if !input.Unbound {
		reads = append([]reviewrun.PreflightRead{{Side: domain.LiveSourceBefore, Path: path}}, reads...)
	}
	if input.Large {
		reads = make([]reviewrun.PreflightRead, 10_002)
		for i := range reads {
			reads[i] = reviewrun.PreflightRead{Side: side, Path: safePath(t, fmt.Sprintf("files/%05d.png", i))}
		}
	}
	changes := []ports.LiveSourceChange{change}
	if input.NoChange {
		changes = nil
	}
	selector, err := ports.NewLiveSourceSelector(scope, "")
	if err != nil {
		t.Fatal(err)
	}
	target, err := ports.NewLiveSourceTarget(selector, base, ports.GitObjectID{}, false, changes)
	if err != nil {
		t.Fatal(err)
	}
	var requirements *reviewrun.RequirementsPreflightSummary
	if input.Requirements {
		item, err := domain.NewRequirement("RCI-001", "Fixture requirement.", []string{"Fixture criterion."}, domain.RoleLogic)
		if err != nil {
			t.Fatal(err)
		}
		requirements, err = reviewrun.NewRequirementsPreflightSummary(requirementsDigest, []domain.Requirement{item}, false, !input.Unbound)
		if err != nil {
			t.Fatal(err)
		}
	}
	assignment, err := reviewrun.NewRoleProviderAssignment(domain.RoleLogic, reviewrun.FamilyZCode)
	if err != nil {
		t.Fatal(err)
	}
	policy := reviewrun.DefaultPlannerPolicy()
	policy.MaxWorkers = 2
	policy.Assignments = []reviewrun.RoleProviderAssignment{assignment}
	timeouts := map[reviewrun.Family]time.Duration{reviewrun.FamilyZCode: 30 * time.Minute, reviewrun.FamilyGrok: 30 * time.Minute}
	plan, budget, err := reviewrun.PreflightConfiguredPlan(policy, timeouts, []domain.Role{domain.RoleLogic})
	if err != nil {
		t.Fatal(err)
	}
	result, err := reviewrun.NewPreflightResult(target, binding, configDigest, reads, plan, budget, requirements)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func safePath(t testing.TB, value string) ports.SafeRelativePath {
	t.Helper()
	path, err := ports.NewSafeRelativePath(value)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// Expected starts from the pinned v13 specimen and applies the frozen policy
// for each independent case. It never consumes a transport's output.
func (input Case) Expected(t testing.TB, mcp bool) map[string]any {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate preflight fixture")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "builtin", "assets", "examples", "review-preflight.v13.valid.json"))
	if err != nil {
		t.Fatal(err)
	}
	var expected map[string]any
	if err := json.Unmarshal(raw, &expected); err != nil {
		t.Fatal(err)
	}
	if !input.Requirements {
		expected["requirements"] = nil
	}
	if input.Unbound {
		const source = `{"schema_version":"mulgae-live-source.v1","scope":"workspace","operand":"","base_oid":"","head_oid":"","empty_base":false}`
		var target map[string]any
		if err := json.Unmarshal([]byte(source), &target); err != nil {
			t.Fatal(err)
		}
		expected["target"] = target
		expected["source_identity_sha256"] = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(source)))
		expected["project_binding"] = ""
		capabilities := expected["capabilities"].(map[string]any)
		capabilities["project_binding"], capabilities["requirements_assessment"] = "", ""
		expected["read_plan"] = []any{map[string]any{"side": "worktree", "path": "src/main.go"}}
		if input.Requirements {
			expected["requirements"].(map[string]any)["execution_available"] = false
		}
	}
	if input.NoChange {
		expected["status"], expected["candidate_count"], expected["transmissions"] = "no_change", float64(0), []any{}
		budget := expected["budget"].(map[string]any)
		budget["reason_code"], budget["max_active_lanes"], budget["total_invocations"] = "no_change", float64(0), float64(0)
		budget["critical_path_deadline"], budget["run_deadline"], budget["role_paths"] = "0s", "0s", []any{}
	}
	if input.Large {
		reads := make([]any, 10_002)
		for i := range reads {
			reads[i] = map[string]any{"side": "index", "path": fmt.Sprintf("files/%05d.png", i)}
		}
		expected["read_plan"] = reads
	}
	if mcp {
		count := len(expected["read_plan"].([]any))
		return map[string]any{
			"schema_version": expected["schema_version"], "status": expected["status"], "qualification": expected["qualification"],
			"requirements": expected["requirements"], "target": expected["target"], "candidate_count": expected["candidate_count"],
			"read_count": float64(count), "warnings": expected["warnings"], "transmissions": expected["transmissions"], "budget": expected["budget"],
			"project_binding": expected["project_binding"], "configuration_sha256": expected["configuration_sha256"],
			"source_identity_sha256": expected["source_identity_sha256"], "capabilities": expected["capabilities"],
		}
	}
	return expected
}
