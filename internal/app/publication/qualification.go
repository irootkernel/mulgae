package publication

import (
	"fmt"
	"sort"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
)

func (candidate PreparedCandidate) qualificationBlocks() []artifactwire.QualificationBlock {
	blocks := make([]artifactwire.QualificationBlock, 0)
	for _, role := range candidate.roles {
		if role.qualification.Valid() {
			blocks = append(blocks, coreapp.QualificationBlockWire(role.qualification))
		}
	}
	return blocks
}

func (candidate *PreparedCandidate) applyQualificationBlocks(configured []review.Assignment, blocks []domain.QualificationBlock, findings []domain.Finding) error {
	assignments := make(map[domain.Role]review.Assignment, len(configured))
	for _, assignment := range configured {
		assignments[assignment.Role()] = assignment
	}
	if len(assignments) != len(configured) || len(configured) != len(candidate.roles)+len(blocks) {
		return fmt.Errorf("qualification blocks and execution do not cover the configured roster")
	}
	var accepted bool
	for _, role := range candidate.roles {
		assignment, ok := assignments[role.role]
		if !ok || assignment.Required() != role.required || assignment.PrimaryRoute().ProviderInstance() != role.attempts[0].provider {
			return fmt.Errorf("executed role does not match configured assignment")
		}
		accepted = accepted || role.valid
		delete(assignments, role.role)
	}
	if !accepted {
		return fmt.Errorf("qualification-blocked publication requires an accepted peer")
	}
	for _, block := range blocks {
		assignment, ok := assignments[block.Role()]
		if !block.Valid() || !ok || assignment.PrimaryRoute().ProviderInstance() != block.Instance() ||
			block.Role() == domain.RoleArtist && len(candidate.target.live.binary) != 0 {
			return fmt.Errorf("qualification block does not match the configured role")
		}
		delete(assignments, block.Role())
		candidate.roles = append(candidate.roles, preparedRole{
			role: block.Role(), required: assignment.Required(), state: domain.RoleTaskFailed,
			outcome: domain.QualificationBlockedOutcome, failureClass: block.Class(), failureReason: block.Reason(),
			qualification: block, limitations: []string{domain.QualificationBlockedLimitation},
		})
	}
	sort.Slice(candidate.roles, func(i, j int) bool {
		return roleOrdinal(candidate.roles[i].role) < roleOrdinal(candidate.roles[j].role)
	})
	summaries := make([]domain.RoleResultSummary, 0, len(candidate.roles))
	for _, role := range candidate.roles {
		summaries = append(summaries, domain.RoleResultSummary{
			Role: role.role, Selected: true, Required: role.required, Valid: role.valid, Degraded: role.degraded, ReportsOnly: role.reportsOnly,
		})
	}
	axes, err := domain.ComputeOutcomeAxes(findings, summaries, candidate.threshold, domain.PublicationNotPublished, nil)
	if err != nil {
		return err
	}
	candidate.axes = preparedAxes{axes.ContentVerdict(), axes.CoverageStatus(), axes.CIDecision(), domain.ComputeStructuredExtractionStatus(summaries)}
	candidate.reasons = ciReasonCodesForPublicationAxes(candidate.axes.content, candidate.axes.coverage)
	candidate.limits = publicationLimitationsForCoverage(candidate.axes.coverage)
	candidate.exitCode = int(domain.ExitIncompleteCoverage)
	candidate.runState = domain.RunFailed
	return candidate.validate()
}
