package app

import (
	"fmt"
	"slices"

	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
)

// RoleQualificationBlock interprets an attributed, zero-attempt final role.
func RoleQualificationBlock(role artifactwire.RoleOutcome) (domain.QualificationBlock, error) {
	if role.Outcome != domain.QualificationBlockedOutcome || role.QualificationFailure == nil ||
		role.ProviderInstance == nil || role.FailureReason == nil || *role.FailureReason != role.QualificationFailure.ReasonCode ||
		role.AttemptID != nil || role.SelectedVia != nil || len(role.ValidFindingIDs) != 0 ||
		!slices.Equal(role.Limitations, []string{domain.QualificationBlockedLimitation}) {
		return domain.QualificationBlock{}, fmt.Errorf("invalid final qualification block for role %q", role.Role)
	}
	return domain.NewQualificationBlock(domain.Role(role.Role), *role.ProviderInstance, role.QualificationFailure.ProviderFamily,
		domain.FailureClass(role.QualificationFailure.Class), role.QualificationFailure.ReasonCode)
}

// QualificationBlockWire renders a validated application fact for persistence.
func QualificationBlockWire(block domain.QualificationBlock) artifactwire.QualificationBlock {
	return artifactwire.QualificationBlock{
		Role: string(block.Role()), ProviderInstance: block.Instance(),
		QualificationFailure: artifactwire.QualificationFailure{ProviderFamily: block.Family(), Class: string(block.Class()), ReasonCode: block.Reason()},
	}
}

// ValidateQualificationBindings verifies both copies of the roster and checks
// that blocked roles cannot supply attempts, provenance, or artist evidence.
func ValidateQualificationBindings(version string, roles []artifactwire.RoleOutcome, blocks *[]artifactwire.QualificationBlock, attempts []artifactwire.ManifestAttempt, production *artifactwire.LiveProductionProvenance, binaryCount int) error {
	if artifactwire.ReviewHasQualificationBlocks(version) != (blocks != nil) || blocks != nil && *blocks == nil {
		return fmt.Errorf("invalid qualification block inventory for publication format")
	}
	expected := make([]artifactwire.QualificationBlock, 0)
	var accepted bool
	for _, role := range roles {
		if role.Outcome != domain.QualificationBlockedOutcome {
			if role.QualificationFailure != nil {
				return fmt.Errorf("attempted role contains qualification failure")
			}
			accepted = accepted || ((role.Outcome == "completed" || role.Outcome == "degraded") && role.AttemptID != nil)
			continue
		}
		block, err := RoleQualificationBlock(role)
		if err != nil {
			return err
		}
		for _, attempt := range attempts {
			if attempt.Role == role.Role || attempt.ProviderInstance == block.Instance() {
				return fmt.Errorf("qualification block has a review attempt")
			}
		}
		if production != nil {
			for _, provider := range production.Providers {
				if provider.Instance == block.Instance() {
					return fmt.Errorf("qualification block has admitted provider provenance")
				}
			}
		}
		if block.Role() == domain.RoleArtist && binaryCount != 0 {
			return fmt.Errorf("qualification-blocked artist has retained binary evidence")
		}
		expected = append(expected, QualificationBlockWire(block))
	}
	if blocks == nil {
		if len(expected) != 0 {
			return fmt.Errorf("qualification block requires a v5 publication")
		}
		return nil
	}
	if !slices.Equal(*blocks, expected) || len(expected) != 0 && !accepted {
		return fmt.Errorf("qualification block inventory or accepted review peer is inconsistent")
	}
	return nil
}

// ValidatePublicationRoleRoster binds the manifest order and required subset
// to the role outcomes in the final review.
func ValidatePublicationRoleRoster(roles []artifactwire.RoleOutcome, selected, required []string) error {
	expectedSelected := make([]string, 0, len(roles))
	expectedRequired := make([]string, 0, len(roles))
	for _, role := range roles {
		expectedSelected = append(expectedSelected, role.Role)
		if role.Required {
			expectedRequired = append(expectedRequired, role.Role)
		}
	}
	if !slices.Equal(selected, expectedSelected) || !slices.Equal(required, expectedRequired) {
		return fmt.Errorf("manifest role binding is invalid")
	}
	return nil
}
