package query

import (
	"fmt"

	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
)

func publicationRoleFailures(manifest manifestDTO, roles []Role) ([]domain.RoleFailure, error) {
	if !artifactwire.ManifestHasQualificationBlocks(manifest.SchemaVersion) {
		return nil, nil
	}
	failures := make(map[string]manifestFailureDTO, len(manifest.Failures))
	for _, failure := range manifest.Failures {
		if failure.AttemptID != nil {
			failures[*failure.AttemptID] = failure
		}
	}
	counts := make(map[domain.Role]int, len(roles))
	for _, attempt := range manifest.Attempts {
		counts[domain.Role(attempt.Role)]++
	}
	var out []domain.RoleFailure
	for _, role := range roles {
		if block, ok := role.QualificationBlock(); ok {
			out = append(out, block.RoleFailure())
		} else if role.Outcome() == "failed" {
			row := domain.RoleFailure{
				Role: role.Name(), ProviderInstance: role.providerInstance, Stage: domain.FailureStageExecution,
				Class: domain.FailureClass(failures[role.attemptID].Class), ReasonCode: role.failureReason, AttemptCount: counts[role.Name()],
			}
			if !row.Valid() {
				return nil, fmt.Errorf("invalid v5 execution failure for role %q", role.Name())
			}
			out = append(out, row)
		}
	}
	return out, nil
}

func (review CommittedReview) hasQualificationBlocks() bool {
	for _, row := range review.roleFailures {
		if row.Stage == domain.FailureStageQualification {
			return true
		}
	}
	return false
}
