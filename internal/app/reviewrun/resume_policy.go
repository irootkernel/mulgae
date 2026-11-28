package reviewrun

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/prompt"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// ProviderRecoverySettings holds the effective requested values independently
// of credential, launch, timeout, and runtime discovery information.
type ProviderRecoverySettings struct {
	Model, Effort string
}

func recoveryRequested(value string) artifactwire.RecoveryRequestedSetting {
	if value == "" {
		return artifactwire.RecoveryRequestedSetting{Mode: "inherited"}
	}
	return artifactwire.RecoveryRequestedSetting{Mode: "explicit", Value: &value}
}

func recoveryLayer(layer prompt.TrustedLayer) artifactwire.RecoveryLayer {
	return artifactwire.RecoveryLayer{ID: layer.ID(), Version: layer.Version(), SHA256: "sha256:" + layer.SHA256()}
}

type resumePolicyMaterials struct {
	templates             review.TemplateSet
	common, requirements  prompt.TrustedLayer
	projectContext, guide []byte
	settings              map[Family]ProviderRecoverySettings
}

func buildResumePolicy(plan ExecutionPlan, materials resumePolicyMaterials, objective bool, requirements []domain.Requirement) (artifactwire.RecoveryPolicy, error) {
	guide, err := review.LiveSharedGuideLayer(materials.guide)
	if err != nil {
		return artifactwire.RecoveryPolicy{}, err
	}
	ci := domain.DefaultCIPolicy()
	if plan.Policy != nil {
		ci = *plan.Policy
	}
	policy := artifactwire.RecoveryPolicy{
		Version: 1,
		CI: artifactwire.RecoveryCI{RequestChangesFails: ci.RequestChangesFails, DegradedReviewFails: ci.DegradedReviewFails,
			IncompleteReviewFails: ci.IncompleteReviewFails, Threshold: string(plan.Threshold)},
		Extraction: artifactwire.RecoveryExtraction{Enabled: plan.Extraction, Version: 1,
			RoleMaxInvocations: plan.Ceilings.MaxInvocationsPerRole(), RunMaxInvocations: plan.Ceilings.MaxInvocationsPerRun()},
		ProjectContextSHA256: coreapp.RecoveryDigest(materials.projectContext), ReviewerGuide: recoveryLayer(guide),
	}
	for _, assignment := range plan.Assignments {
		role := assignment.Role()
		instance := assignment.PrimaryRoute().ProviderInstance()
		family, _, _ := strings.Cut(instance, "-")
		configured := materials.settings[Family(family)]
		policy.Roster = append(policy.Roster, artifactwire.RecoveryRole{Role: string(role), Required: assignment.Required(),
			Route: artifactwire.RecoveryRoute{Family: family, Instance: instance},
			Model: recoveryRequested(configured.Model), Effort: recoveryRequested(configured.Effort)})
		requirementsAssigned := slices.ContainsFunc(requirements, func(requirement domain.Requirement) bool { return requirement.OwnerRole() == role })
		for _, purpose := range []domain.InvocationPurpose{domain.InvocationInitial, domain.InvocationRetry, domain.InvocationRepair, domain.InvocationExtract} {
			if purpose == domain.InvocationExtract && !plan.Extraction {
				continue
			}
			template, err := materials.templates.ComposeLivePolicyTemplate(materials.common, guide, role, purpose, objective)
			if err == nil {
				template, err = completeLivePromptTemplate(materials.templates, template, materials.requirements, requirementsAssigned, role == domain.RoleArtist)
			}
			if err != nil {
				return artifactwire.RecoveryPolicy{}, err
			}
			row := artifactwire.RecoveryTemplate{Role: string(role), Purpose: string(purpose), TemplateID: template.ID(), TemplateVersion: template.Version()}
			for _, layer := range template.TrustedLayerManifest() {
				row.Layers = append(row.Layers, artifactwire.RecoveryLayer{ID: layer.ID(), Version: layer.Version(), SHA256: "sha256:" + layer.SHA256()})
			}
			policy.Templates = append(policy.Templates, row)
		}
	}
	return policy, nil
}

func artistRecoveryInputs(inputs ports.ArtistReviewInputs, artist liveArtistContext) (*artifactwire.RecoveryArtist, error) {
	type visual struct {
		Side      string `json:"side"`
		Path      string `json:"path"`
		MediaType string `json:"media_type"`
		SHA256    string `json:"sha256"`
	}
	visuals := make([]visual, 0, len(artist.images))
	for _, receipt := range artist.images {
		visuals = append(visuals, visual{string(receipt.Side()), receipt.Path().String(), receipt.MediaType(), receipt.FileSHA256()})
	}
	slices.SortFunc(visuals, func(a, b visual) int {
		return cmp.Or(cmp.Compare(a.Side, b.Side), cmp.Compare(a.Path, b.Path), cmp.Compare(a.MediaType, b.MediaType), cmp.Compare(a.SHA256, b.SHA256))
	})
	visuals = slices.Compact(visuals)
	raw, err := json.Marshal(visuals)
	if err != nil {
		return nil, err
	}
	value := &artifactwire.RecoveryArtist{BriefPath: inputs.BriefPath(), DesignSpecGlobs: inputs.DesignSpecGlobs(), Automatic: inputs.Automatic(),
		BriefState: "missing", VisualCount: len(visuals), VisualsSHA256: coreapp.RecoveryDigest(append([]byte("mulgae-recovery-artist-visuals/v1\x00"), raw...))}
	if artist.briefSHA256 != "" {
		value.BriefState, value.BriefSHA256 = "present", &artist.briefSHA256
	}
	return value, nil
}

func recoveryInputIdentities(req LiveRequest, requirements validation.RequirementsInput, artist liveArtistContext) (artifactwire.RecoveryInputs, error) {
	var result artifactwire.RecoveryInputs
	if req.HasObjective {
		digest := coreapp.RecoveryDigest(req.Objective)
		result.ObjectiveSHA256 = &digest
	}
	if req.HasRequirements {
		result.Requirements = &artifactwire.RecoveryRequirements{Path: validation.RequirementsInputPath, SHA256: requirements.SHA256()}
	}
	if req.HasArtistInputs {
		var err error
		result.Artist, err = artistRecoveryInputs(req.ArtistInputs, artist)
		if err != nil {
			return result, err
		}
	}
	return result, nil
}

func executionRecovery(plan ExecutionPlan, receipt review.RunBudgetReceipt, roles []review.CoordinatorRoleSummary) artifactwire.RecoveryExecution {
	result := artifactwire.RecoveryExecution{MaxWorkers: plan.MaxWorkers, MaxActiveLanes: receipt.MaxActiveLanes(), RunDeadlineNS: int64(receipt.RunDeadline()),
		Roles: make([]artifactwire.RecoveryExecutionRole, 0, len(plan.Budgets)), Invocations: make([]artifactwire.RecoveryInvocation, 0)}
	for _, budget := range plan.Budgets {
		route := budget.Primary()
		result.Roles = append(result.Roles, artifactwire.RecoveryExecutionRole{Role: string(budget.Role()), ProviderInstance: route.Route().ProviderInstance(), TimeoutNS: int64(route.Limits().Timeout())})
	}
	// Current provider execution receipts carry no structured model or effort.
	unavailable := artifactwire.RecoveryObservedSetting{State: "unavailable"}
	for _, role := range roles {
		for _, attempt := range role.Attempts() {
			for _, invocation := range attempt.Invocations() {
				result.Invocations = append(result.Invocations, artifactwire.RecoveryInvocation{Role: string(role.Role()), AttemptID: attempt.ID().String(),
					Sequence: invocation.Sequence(), Purpose: string(invocation.Purpose()), Model: unavailable, Effort: unavailable})
			}
		}
	}
	slices.SortFunc(result.Invocations, func(a, b artifactwire.RecoveryInvocation) int {
		return cmp.Or(cmp.Compare(roleOrdinal(domain.Role(a.Role)), roleOrdinal(domain.Role(b.Role))), cmp.Compare(a.AttemptID, b.AttemptID), cmp.Compare(a.Sequence, b.Sequence))
	})
	return result
}
