//go:build darwin && arm64

package composition

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	"github.com/irootkernel/mulgae/internal/adapters/providercli"
	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func configuredRecoverySettings(cfg config.Config) map[reviewrun.Family]reviewrun.ProviderRecoverySettings {
	settings := make(map[reviewrun.Family]reviewrun.ProviderRecoverySettings)
	if provider := cfg.Providers.ZCode; provider != nil {
		settings[reviewrun.FamilyZCode] = reviewrun.ProviderRecoverySettings{Model: provider.Model, Effort: provider.ReasoningEffort}
	}
	if provider := cfg.Providers.Grok; provider != nil {
		settings[reviewrun.FamilyGrok] = reviewrun.ProviderRecoverySettings{Model: provider.Model, Effort: provider.ReasoningEffort}
	}
	return settings
}

type resumeParentReader struct {
	store     *filesystem.PublicationStore
	validator query.SchemaValidator
}

func (reader resumeParentReader) ReadResumeParent(ctx context.Context, artifactRoot ports.AnchoredRoot, id domain.RunID) (parent reviewrun.ResumeParent, err error) {
	entered := false
	err = reader.store.WithResumePreflightStore(ctx, artifactRoot, func(view filesystem.ResumePreflightStore) error {
		entered = true
		queries, err := query.NewService(view, reader.validator, ports.PublicationStructuredMemberMaxBytes)
		if err != nil {
			return err
		}
		material, err := queries.ReadResumeParent(ctx, artifactRoot, id)
		if err != nil {
			return err
		}
		document := material.Document
		session, err := domain.ParseSessionID(document.SessionID)
		if err != nil {
			return err
		}
		var binding domain.ProjectBinding
		if document.ProjectBinding != nil {
			binding, err = domain.ParseProjectBinding(*document.ProjectBinding)
			if err != nil {
				return err
			}
		}
		source, err := coreapp.DecodeRecoverySource(document.Source)
		if err != nil {
			return err
		}
		reviewID, _ := domain.ParseReviewID(material.Inspection.ReviewID)
		parent, err = reviewrun.NewResumeParent(reviewrun.ResumeParentInput{SessionID: session, RunID: id, ReviewID: reviewID, Receipt: material.Receipt,
			Binding: binding, Source: source, Policy: document.Policy, Inputs: document.Inputs, Accepted: material.Accepted,
			Pending: material.Pending, Requirements: material.Requirements})
		return err
	})
	if err != nil && !entered && errors.Is(err, os.ErrNotExist) {
		if failure, failureErr := domain.NewFailure("query.resume", domain.FailureArtifact, "publication run resolution failed", ports.ErrPublicationRunNotFound); failureErr == nil {
			return reviewrun.ResumeParent{}, failure
		}
	}
	return parent, err
}

func (reader resumeParentReader) PinResumeExecution(ctx context.Context, child ports.PublicationRun, parent reviewrun.ResumeParent) (reviewrun.ResumeExecutionPin, *coreapp.LiveCompositeParentMaterial, error) {
	identity, binding := parent.Identity()
	id, err := domain.ParseRunID(identity.RunID)
	if err != nil {
		return nil, nil, err
	}
	var material *coreapp.LiveCompositeParentMaterial
	pin, err := reader.store.PinResume(ctx, child, identity, binding, func(tx context.Context, _ filesystem.ResumePreflightStore) error {
		verified, err := reader.readProtectedMaterial(tx, child.Root(), id)
		if err != nil {
			return err
		}
		if verified.Parent != identity || verified.Recovery.ProjectBinding == nil || *verified.Recovery.ProjectBinding != binding.String() {
			return fmt.Errorf("resume parent changed under the store transaction")
		}
		material = verified
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return pin, material, nil
}

func (reader resumeParentReader) readProtectedMaterial(ctx context.Context, root ports.AnchoredRoot, id domain.RunID) (material *coreapp.LiveCompositeParentMaterial, err error) {
	err = reader.store.WithResumePreflightStore(ctx, root, func(view filesystem.ResumePreflightStore) error {
		service, err := query.NewService(view, reader.validator, ports.PublicationStructuredMemberMaxBytes)
		if err != nil {
			return err
		}
		verified, err := service.ReadResumeParentMaterial(ctx, root, id)
		if err != nil {
			return err
		}
		if verified.Material == nil || len(verified.Accepted) == 0 || len(verified.Pending) == 0 {
			return fmt.Errorf("resume parent is missing verified partial material")
		}
		material = verified.Material
		return nil
	})
	return material, err
}

type resumeGuideObserver struct {
	operatorHome ports.AnchoredRoot
	defaultGuide []byte
}

func (observer resumeGuideObserver) ObserveReviewerGuide(ctx context.Context) ([]byte, error) {
	return providercli.ObserveReviewerGuide(ctx, observer.operatorHome, observer.defaultGuide)
}

type resumePolicyLoader struct {
	catalog       ports.ContractCatalog
	projectReader ports.TrustedProjectReader
}

func (loader resumePolicyLoader) LoadResumePolicy(ctx context.Context, root ports.AnchoredRoot) (reviewrun.ResumePolicyInput, error) {
	var result reviewrun.ResumePolicyInput
	policy, err := resolveProductionRunPolicy(ctx, root, loader.projectReader)
	if err != nil {
		return result, err
	}
	opener, _, err := productionLiveSources(policy.config, root)
	if err != nil {
		return result, err
	}
	sources, ok := opener.(ports.RecoverySourceOpener)
	if !ok {
		return result, fmt.Errorf("resume source opener unavailable")
	}
	templates, err := reviewrun.LoadDefaultTemplateSet(ctx, loader.catalog)
	if err != nil {
		return result, err
	}
	common, err := reviewrun.LoadLiveReviewCommon(ctx, loader.catalog)
	if err != nil {
		return result, err
	}
	requirements, err := reviewrun.LoadRequirementsPrompt(ctx, loader.catalog)
	if err != nil {
		return result, err
	}
	guide, err := reviewrun.LoadDefaultReviewerGuide(ctx, loader.catalog)
	if err != nil {
		return result, err
	}
	operatorHome, err := ports.NewAnchoredRoot(policy.config.NativeUser.Home)
	if err != nil {
		return result, err
	}
	if err := rejectProjectAncestorOfReviewerHome(root, operatorHome.String()); err != nil {
		return result, err
	}
	return reviewrun.ResumePolicyInput{Sources: sources, Admission: productionLiveRequestAdmission{policy: policy},
		Roles: reviewrun.NewRolePolicy(policy.enabledRoles, policy.config.Roles.Artist.Inputs), Planner: policy.planner,
		Timeouts: policy.providerTimeouts, Settings: configuredRecoverySettings(policy.config), Templates: templates,
		Common: common, Requirements: requirements, ProjectContext: []byte(policy.config.Project.Context),
		Guide: resumeGuideObserver{operatorHome, guide}}, nil
}

func composeResumeAdmission(store *filesystem.PublicationStore, validator query.SchemaValidator, catalog ports.ContractCatalog, reader ports.TrustedProjectReader) (reviewrun.ResumeAdmissionService, error) {
	projects, err := gittarget.NewLiveSourceAdapter(gittarget.NewExecRunner(), nil)
	if err != nil {
		return reviewrun.ResumeAdmissionService{}, err
	}
	return reviewrun.ResumeAdmissionService{Parents: resumeParentReader{store, validator}, Projects: projects, Policy: resumePolicyLoader{catalog, reader}}, nil
}
