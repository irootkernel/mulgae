package mcpentry

import (
	"encoding/json"
	"fmt"

	appconfig "github.com/irootkernel/mulgae/internal/app/config"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
)

const reviewPreflightSchemaVersion = "mulgae-review-preflight.v14"

type reviewPreflightWire struct {
	Requirements         *requirementsPreflightWire     `json:"requirements"`
	SchemaVersion        string                         `json:"schema_version"`
	Capabilities         query.VerifiedReadCapabilities `json:"capabilities"`
	ProjectBinding       string                         `json:"project_binding"`
	ConfigurationSHA256  string                         `json:"configuration_sha256"`
	SourceIdentitySHA256 string                         `json:"source_identity_sha256"`
	Target               json.RawMessage                `json:"target"`
	CandidateCount       int                            `json:"candidate_count"`
	Status               string                         `json:"status"`
	Qualification        string                         `json:"qualification"`
	Warnings             []string                       `json:"warnings"`
	ReadCount            int                            `json:"read_count"`
	Transmissions        []reviewPreflightTransmission  `json:"transmissions"`
	Budget               reviewPreflightBudget          `json:"budget"`
}

type reviewPreflightTransmission struct {
	Role              string `json:"role"`
	RouteKind         string `json:"route_kind"`
	ProviderInstance  string `json:"provider_instance"`
	ProviderFamily    string `json:"provider_family"`
	ConfiguredTimeout string `json:"configured_timeout"`
	PermissionMode    string `json:"permission_mode"`
	TargetChannel     string `json:"target_channel"`
}

type reviewPreflightBudget struct {
	Eligible             bool                      `json:"eligible"`
	ReasonCode           string                    `json:"reason_code"`
	MaxActiveLanes       int                       `json:"max_active_lanes"`
	TotalInvocations     int                       `json:"total_invocations"`
	CriticalPathDeadline string                    `json:"critical_path_deadline"`
	RunDeadline          string                    `json:"run_deadline"`
	Ceilings             reviewPreflightCeilings   `json:"ceilings"`
	RolePaths            []reviewPreflightRolePath `json:"role_paths"`
}

type reviewPreflightCeilings struct {
	ProviderTimeout       string `json:"provider_timeout"`
	RolePathDeadline      string `json:"role_path_deadline"`
	RunDeadline           string `json:"run_deadline"`
	MaxInvocationsPerRole int    `json:"max_invocations_per_role"`
	MaxInvocationsPerRun  int    `json:"max_invocations_per_run"`
}

type reviewPreflightRolePath struct {
	Role               string `json:"role"`
	ProviderInstance   string `json:"provider_instance"`
	InvocationCount    int    `json:"invocation_count"`
	TransitionCount    int    `json:"transition_count"`
	InvocationTimeouts string `json:"invocation_timeouts"`
	Deadline           string `json:"deadline"`
}

// requirementsPreflightWire is bounded admission metadata. It is neither
// a published assessment nor a content lock, and contains no requirement prose.
type requirementsPreflightWire struct {
	InputSHA256        string                          `json:"input_sha256"`
	SelectedCount      int                             `json:"selected_count"`
	Items              []requirementsPreflightItemWire `json:"items"`
	EvaluationStatus   string                          `json:"evaluation_status"`
	ExtractionPolicy   string                          `json:"extraction_policy"`
	SourceLimit        string                          `json:"source_limit"`
	ExecutionAvailable bool                            `json:"execution_available"`
}

type requirementsPreflightItemWire struct {
	RequirementID string      `json:"requirement_id"`
	OwnerRole     domain.Role `json:"owner_role"`
}

// ProjectReviewPreflight maps a validated preflight result to MCP v1.
func ProjectReviewPreflight(result reviewrun.PreflightResult) BackendResult {
	wire := projectReviewPreflight(result)
	return BackendResult{Outcome: "success", Data: map[string]any{
		"schema_version": wire.SchemaVersion, "status": wire.Status, "qualification": wire.Qualification, "requirements": wire.Requirements,
		"target": wire.Target, "candidate_count": wire.CandidateCount, "read_count": wire.ReadCount,
		"warnings": wire.Warnings, "transmissions": wire.Transmissions, "budget": wire.Budget,
		"project_binding": wire.ProjectBinding, "configuration_sha256": wire.ConfigurationSHA256,
		"source_identity_sha256": wire.SourceIdentitySHA256, "capabilities": wire.Capabilities,
	}}
}

func projectReviewPreflight(result reviewrun.PreflightResult) reviewPreflightWire {
	binding := result.ProjectBinding().String()
	source := result.Source()
	wire := reviewPreflightWire{
		SchemaVersion: reviewPreflightSchemaVersion,
		Status:        "eligible", Qualification: "not_run", Warnings: []string{},
		Requirements:   projectRequirementsPreflight(result),
		ProjectBinding: binding, ConfigurationSHA256: result.ConfigurationSHA256(),
		SourceIdentitySHA256: source.SHA256(), Target: source.Bytes(), CandidateCount: result.CandidateCount(), ReadCount: result.ReadCount(),
		Capabilities:  query.VerifiedReadCapabilities{LiveSource: "v1"},
		Transmissions: []reviewPreflightTransmission{},
	}
	if binding != "" {
		wire.Capabilities.ProjectBinding = "v1"
		wire.Capabilities.RequirementsAssessment = "v1"
	}
	budget := result.Budget()
	ceilings := budget.Ceilings()
	wire.Budget = reviewPreflightBudget{
		Eligible: true, ReasonCode: string(budget.ReasonCode()), MaxActiveLanes: budget.MaxActiveLanes(),
		TotalInvocations: budget.TotalInvocations(), CriticalPathDeadline: budget.CriticalPathDeadline().String(), RunDeadline: budget.RunDeadline().String(),
		Ceilings: reviewPreflightCeilings{
			ProviderTimeout: appconfig.ProviderTimeoutText(ceilings.MaxTimeout()), RolePathDeadline: ceilings.MaxRolePathDeadline().String(),
			RunDeadline: ceilings.MaxRunDeadline().String(), MaxInvocationsPerRole: ceilings.MaxInvocationsPerRole(), MaxInvocationsPerRun: ceilings.MaxInvocationsPerRun(),
		},
		RolePaths: []reviewPreflightRolePath{},
	}
	if result.NoChange() {
		wire.Status = "no_change"
		wire.Budget.ReasonCode, wire.Budget.MaxActiveLanes, wire.Budget.TotalInvocations = "no_change", 0, 0
		wire.Budget.CriticalPathDeadline, wire.Budget.RunDeadline = "0s", "0s"
		return wire
	}
	for _, route := range result.Routes() {
		wire.Transmissions = append(wire.Transmissions, reviewPreflightTransmission{
			Role: string(route.Role), RouteKind: "primary", ProviderInstance: route.ProviderInstance, ProviderFamily: string(route.Family),
			ConfiguredTimeout: appconfig.ProviderTimeoutText(route.Timeout), PermissionMode: "read_only", TargetChannel: "native_source",
		})
	}
	for _, rolePath := range budget.RolePathDeadlines() {
		wire.Budget.RolePaths = append(wire.Budget.RolePaths, reviewPreflightRolePath{
			Role: string(rolePath.Role()), ProviderInstance: rolePath.ProviderInstance(),
			InvocationCount: rolePath.InvocationCount(), TransitionCount: rolePath.TransitionCount(),
			InvocationTimeouts: rolePath.InvocationTimeouts().String(), Deadline: rolePath.Deadline().String(),
		})
	}
	return wire
}

func projectRequirementsPreflight(result reviewrun.PreflightResult) *requirementsPreflightWire {
	summary, ok := result.Requirements()
	if !ok {
		return nil
	}
	items := summary.Items()
	wire := &requirementsPreflightWire{
		InputSHA256: summary.SHA256(), SelectedCount: len(items), Items: make([]requirementsPreflightItemWire, 0, len(items)),
		EvaluationStatus: "not_run", ExtractionPolicy: "disabled", SourceLimit: "selected_target_only", ExecutionAvailable: summary.ExecutionAvailable(),
	}
	if summary.ExtractionEnabled() {
		wire.ExtractionPolicy = "enabled"
	}
	for _, item := range items {
		wire.Items = append(wire.Items, requirementsPreflightItemWire{RequirementID: item.ID, OwnerRole: item.Owner})
	}
	return wire
}

// ProjectReviewRun maps a validated committed application result to MCP v1.
func ProjectReviewRun(result reviewrun.RunResult) (BackendResult, error) {
	decision := result.TerminalExit()
	outcome := "success"
	if decision.Code() == domain.ExitCommittedCIRejected {
		outcome = "request_changes"
	}
	reasons := make([]any, 0, len(decision.Reasons()))
	for _, reason := range decision.Reasons() {
		reasons = append(reasons, map[string]any{
			"code": reason.ReasonCode(), "exit_code": int(reason.Code()),
		})
	}
	reports := make([]any, 0, len(result.RoleReportURIs()))
	for _, report := range result.RoleReportURIs() {
		reports = append(reports, map[string]any{"role": report.Role, "uri": report.URI})
	}
	reportURI, err := NewReportResourceURI(result.RunID().String())
	if err != nil {
		return BackendResult{}, fmt.Errorf("MCP review report URI is invalid")
	}
	data := map[string]any{
		"session_id": result.SessionID().String(), "run_id": result.RunID().String(),
		"run_manifest_uri": result.RunManifestURI(), "review_artifact_uri": result.ReviewArtifactURI(),
		"role_report_uris": reports, "report_resource_uri": reportURI,
		"terminal_exit_code": int(decision.Code()), "reasons": reasons,
		"guarded": result.Guarded(), "project_binding": result.ProjectBinding().String(), "source_identity_sha256": result.SourceIdentitySHA256(),
	}
	projectMCPIncompleteReview(data, result.CoverageStatus(), result.TerminalProviderFailures())
	if result.ResumeParent().String() != "" {
		data["parent_run_id"] = result.ResumeParent().String()
		data["coverage_status"] = string(result.CoverageStatus())
	}
	if result.CoverageStatus() == domain.CoverageIncomplete && len(result.SelectedRoles()) != 0 {
		data["selected_roles"] = result.SelectedRoles()
	}
	return BackendResult{Outcome: outcome, Data: data}, nil
}

func projectMCPIncompleteReview(data map[string]any, coverage domain.CoverageStatus, failures []reviewrun.TerminalProviderFailure) {
	if coverage != domain.CoverageIncomplete {
		return
	}
	data["coverage_status"] = string(coverage)
	roleFailures := make([]any, 0, len(failures))
	for _, failure := range failures {
		fact := failure.RoleFailure()
		row := map[string]any{
			"role": string(fact.Role), "provider_instance": fact.ProviderInstance, "reason_code": fact.ReasonCode,
			"stage": fact.Stage, "class": fact.Class, "attempt_count": fact.AttemptCount,
		}
		if fact.ProviderFamily != "" {
			row["provider_family"] = fact.ProviderFamily
		}
		if failure.LoginRequired() {
			row["login_guidance"] = "Authenticate outside Mulgae, then rerun."
		}
		roleFailures = append(roleFailures, row)
	}
	data["role_failures"] = roleFailures
}
