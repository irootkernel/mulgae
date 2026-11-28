//go:build darwin && arm64

package composition

import (
	"context"
	"fmt"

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
	err = reader.store.WithResumePreflightStore(ctx, artifactRoot, func(view filesystem.ResumePreflightStore) error {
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
		parent, err = reviewrun.NewResumeParent(reviewrun.ResumeParentInput{SessionID: session, RunID: id, Receipt: material.Receipt,
			Binding: binding, Source: source, Policy: document.Policy, Inputs: document.Inputs, Accepted: material.Accepted,
			Pending: material.Pending, Requirements: material.Requirements})
		return err
	})
	return parent, err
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
