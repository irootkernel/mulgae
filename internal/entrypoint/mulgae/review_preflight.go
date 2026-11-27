package mulgae

import (
	"encoding/json"
	"fmt"
	"strings"

	appconfig "github.com/irootkernel/mulgae/internal/app/config"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
)

const reviewPreflightSchemaVersion = "mulgae-review-preflight.v13"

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
	ReadPlan             []reviewPreflightRead          `json:"read_plan"`
	Transmissions        []reviewPreflightTransmission  `json:"transmissions"`
	Budget               reviewPreflightBudget          `json:"budget"`
}

type reviewPreflightRead struct {
	Side domain.LiveSourceSide `json:"side"`
	Path string                `json:"path"`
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

func projectReviewPreflight(result reviewrun.PreflightResult) reviewPreflightWire {
	binding := result.ProjectBinding().String()
	source := result.Source()
	wire := reviewPreflightWire{
		SchemaVersion: reviewPreflightSchemaVersion,
		Status:        "eligible", Qualification: "not_run", Warnings: []string{},
		Requirements:   projectRequirementsPreflight(result),
		ProjectBinding: binding, ConfigurationSHA256: result.ConfigurationSHA256(),
		SourceIdentitySHA256: source.SHA256(), Target: source.Bytes(), CandidateCount: result.CandidateCount(),
		Capabilities:  query.VerifiedReadCapabilities{LiveSource: "v1"},
		Transmissions: []reviewPreflightTransmission{},
	}
	if binding != "" {
		wire.Capabilities.ProjectBinding = "v1"
		wire.Capabilities.RequirementsAssessment = "v1"
	}
	reads := result.ReadPlan()
	wire.ReadPlan = make([]reviewPreflightRead, 0, len(reads))
	for _, read := range reads {
		wire.ReadPlan = append(wire.ReadPlan, reviewPreflightRead{Side: read.Side, Path: read.Path.String()})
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

func renderReviewPreflightHuman(result reviewPreflightWire) []byte {
	var output strings.Builder
	binding := result.ProjectBinding
	if binding == "" {
		binding = "unavailable (non-Git workspace)"
	}
	fmt.Fprintf(&output, "review preflight: %s\nqualification: %s\nproject binding: %s\nsource identity: %s\nselection: %s\ncandidates: %d\n", result.Status, result.Qualification, binding, result.SourceIdentitySHA256, result.Target, result.CandidateCount)
	if summary := result.Requirements; summary != nil {
		availability := "unavailable"
		if summary.ExecutionAvailable {
			availability = "available"
		}
		fmt.Fprintf(&output, "requirements: %d selected; evaluation=%s; requirements execution %s\ninput digest: %s\nsource limit: %s\n", summary.SelectedCount, summary.EvaluationStatus, availability, summary.InputSHA256, summary.SourceLimit)
		for _, item := range summary.Items {
			fmt.Fprintf(&output, "requirement: %s owner=%s\n", item.RequirementID, item.OwnerRole)
		}
		fmt.Fprintf(&output, "extraction policy: %s", summary.ExtractionPolicy)
		if summary.ExtractionPolicy == "disabled" {
			output.WriteString("; missing structured answers will remain unverified")
		}
		output.WriteString("\npreflight does not lock requirements or source content\n")
	}
	for _, read := range result.ReadPlan {
		fmt.Fprintf(&output, "read: %s %s\n", read.Side, read.Path)
	}
	for _, route := range result.Transmissions {
		fmt.Fprintf(&output, "route: %s %s timeout=%s permission=%s target_channel=%s\n", route.Role, route.ProviderInstance, route.ConfiguredTimeout, route.PermissionMode, route.TargetChannel)
	}
	fmt.Fprintf(&output, "budget: %s invocations=%d run_deadline=%s max_active_lanes=%d", result.Budget.ReasonCode, result.Budget.TotalInvocations, result.Budget.RunDeadline, result.Budget.MaxActiveLanes)
	return []byte(output.String())
}

func reviewPreflightFailureJSON() []byte {
	bytes, _ := json.Marshal(struct {
		Kind          string `json:"kind"`
		SchemaVersion string `json:"schema_version"`
		Eligible      bool   `json:"eligible"`
	}{"review_preflight_failed", reviewPreflightSchemaVersion, false})
	return bytes
}

func reviewPreflightSuccessJSON(result reviewPreflightWire) ([]byte, error) {
	return json.Marshal(struct {
		Kind      string              `json:"kind"`
		Preflight reviewPreflightWire `json:"preflight"`
	}{"review_preflight", result})
}
