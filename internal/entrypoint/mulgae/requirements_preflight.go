package mulgae

import (
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
)

// requirementsPreflightWire projects the bounded requirements admission metadata.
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
