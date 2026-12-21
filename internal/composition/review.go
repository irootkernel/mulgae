//go:build darwin && arm64

package composition

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	"github.com/irootkernel/mulgae/internal/adapters/haepari"
	"github.com/irootkernel/mulgae/internal/adapters/providercli"
	appconfig "github.com/irootkernel/mulgae/internal/app/config"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const (
	reviewWorkspacePrefix = "mulgae-review-workspaces-"
	reviewNamespacePrefix = "mulgae-review-namespaces-"
)

// composeReviewRuns constructs the independent review authority. Its failure is
// deliberately local to review readiness: callers can still expose offline
// commands from the already-composed application graph.
func composeReviewRuns(
	ctx context.Context,
	build reviewrun.BuildIdentity,
	root ports.AnchoredRoot,
	catalog *builtin.Catalog,
	validator validation.SchemaValidator,
	projectReader ports.TrustedProjectReader,
	clock ports.Clock,
	ids review.IdentityGenerator,
	writer ports.SecureFileWriter,
	publicationStore ports.PublicationStore,
	warningWriter io.Writer,
	seams runtimeSeams,
) (reviewrun.RunService, error) {
	if !build.Valid() {
		return nil, unavailableBuildMetadata(nil)
	}
	if ctx == nil || !root.Valid() || catalog == nil || validator == nil || projectReader == nil || clock == nil || ids == nil || writer == nil || publicationStore == nil {
		return nil, fmt.Errorf("review composition: invalid dependencies")
	}

	graph, err := composeProductionRuntimeGraph(ctx, build, root, catalog, validator, projectReader, clock, ids, writer, publicationStore, seams)
	if err != nil {
		return nil, err
	}
	if err := graph.openLiveReview(ctx, catalog); err != nil {
		return nil, errors.Join(err, graph.cleanupRoots())
	}
	requirementsPrompt, err := reviewrun.LoadRequirementsPrompt(ctx, catalog)
	if err != nil {
		return nil, errors.Join(err, graph.cleanupRoots())
	}
	lookupEnv := seams.envLookup()
	rawGrant, hasGrant := lookupEnv("HAEPARI_LOCK_GRANT")
	lockTransport := seams.lockTransport
	if lockTransport == nil {
		rawHome, _ := lookupEnv("HAEPARI_HOME")
		rawParentContext, _ := lookupEnv("HAEPARI_PARENT_CONTEXT")
		lockTransport = haepari.NewClient(haepari.Config{RawHome: rawHome, RawParentContext: rawParentContext, RawLockGrant: rawGrant, HasLockGrant: hasGrant})
	}
	coordination, err := reviewrun.NewReviewCoordinator(filesystem.NewCoordinationIntentStore(), lockTransport, clock, rawGrant, hasGrant)
	if err != nil {
		return nil, errors.Join(err, graph.cleanupRoots())
	}
	coordination.SetWarningWriter(warningWriter)
	var resume *reviewrun.ResumeExecutionDependencies
	if store, ok := publicationStore.(*filesystem.PublicationStore); ok {
		admission, err := composeResumeAdmission(store, validator, catalog, projectReader)
		if err != nil {
			return nil, errors.Join(err, graph.cleanupRoots())
		}
		resume = &reviewrun.ResumeExecutionDependencies{Admission: admission, Pins: resumeParentReader{store, validator}, Publisher: graph.publisher}
	}
	service, err := reviewrun.NewLiveService(reviewrun.LiveDependencies{
		Resume:             resume,
		Coordination:       coordination,
		ProjectIdentity:    gittarget.ProjectBindingObserver{},
		RecoverySettings:   configuredRecoverySettings(graph.policy.config),
		RequirementsPrompt: requirementsPrompt, PublicationWriter: writer,
		Sources: graph.liveSources, ReviewerHome: graph.reviewerHome, CredentialRoots: graph.credentialRoots,
		ControlPlaneRoots:    graph.controlPlaneRoots,
		ControlPlaneLiterals: graph.controlPlaneLiterals,
		Admission:            productionLiveRequestAdmission{policy: graph.policy}, Clock: clock, IDs: ids, Build: build,
		Authority: graph.authority, Validator: graph.reviewValidator, Publication: graph.publisher,
		Templates: graph.templates, Common: graph.liveCommon, Diagnostics: graph.diagnostics, Detector: graph.detector, ProjectContext: []byte(graph.policy.config.Project.Context),
	})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("review composition: service: %w", err), graph.cleanupRoots())
	}
	artistInputs := graph.policy.config.Roles.Artist.Inputs
	if graph.policy.config.Project.Kind != appconfig.ProjectKindUI {
		artistInputs = nil
	}
	reviewService, err := reviewrun.NewLiveReviewRunService(service, reviewrun.NewRolePolicy(graph.policy.enabledRoles, artistInputs))
	if err != nil {
		return nil, errors.Join(fmt.Errorf("review composition: artist inputs: %w", err), graph.cleanupRoots())
	}
	return &rootCleaningReviewRunService{inner: reviewService, graph: graph}, nil
}

type rootCleaningReviewRunService struct {
	inner reviewrun.RunService
	graph *productionRuntimeGraph
}

type rootCleaningReviewPreflightService struct {
	inner         reviewrun.PreflightService
	workspaceRoot ports.AnchoredRoot
}

func (service *rootCleaningReviewPreflightService) PreflightReview(ctx context.Context, request reviewrun.Request, root ports.AnchoredRoot) (result reviewrun.PreflightResult, err error) {
	if service == nil || service.inner == nil || !service.workspaceRoot.Valid() {
		return reviewrun.PreflightResult{}, fmt.Errorf("review preflight composition: unavailable service")
	}
	defer func() {
		if cleanupErr := os.RemoveAll(service.workspaceRoot.String()); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("review preflight composition: remove temporary root: %w", cleanupErr))
		}
	}()
	return service.inner.PreflightReview(ctx, request, root)
}

func composeReviewPreflight(ctx context.Context, catalog ports.ContractCatalog, root ports.AnchoredRoot, projectReader ports.TrustedProjectReader) (reviewrun.PreflightService, error) {
	if ctx == nil || !root.Valid() || projectReader == nil || catalog == nil {
		return nil, fmt.Errorf("review preflight composition: invalid dependencies")
	}
	policy, err := resolveProductionRunPolicy(ctx, root, projectReader)
	if err != nil {
		return nil, err
	}
	sources, _, err := productionLiveSources(policy.config, root)
	if err != nil {
		return nil, err
	}
	return reviewrun.NewConfiguredPreflightService(
		sources, productionLiveRequestAdmission{policy: policy},
		reviewrun.NewRolePolicy(policy.enabledRoles, policy.config.Roles.Artist.Inputs),
		policy.planner, policy.providerTimeouts, policy.configurationSHA256,
	), nil
}

func (service *rootCleaningReviewRunService) StartReviewRun(ctx context.Context, request reviewrun.Request, root ports.AnchoredRoot) (result reviewrun.RunResult, err error) {
	if service == nil || service.inner == nil || service.graph == nil {
		if err := reviewrun.RejectResumeExecution(request); err != nil {
			return result, err
		}
		return reviewrun.RunResult{}, fmt.Errorf("review composition: unavailable composed service")
	}
	defer func() {
		if _, retained := reviewrun.LiveCleanupFromError(err); retained {
			// Stop the isolated herdr-core daemon and holder immediately even
			// when namespace/workspace/source leases are retained for caller
			// retry, preventing background daemon leaks in CLI and MCP modes.
			err = errors.Join(err, service.graph.closeTerminalSession(context.Background()))
			return
		}
		err = errors.Join(err, service.graph.cleanupRoots())
	}()
	return service.inner.StartReviewRun(ctx, request, root)
}
func cleanupReviewCompositionRoots(cleanup bool, namespaceRoot, workspaceRoot ports.AnchoredRoot) error {
	if !cleanup {
		return nil
	}
	if err := removeDrainedNamespaceParent(namespaceRoot); err != nil {
		return err
	}
	if workspaceRoot.Valid() {
		if err := os.RemoveAll(workspaceRoot.String()); err != nil {
			return fmt.Errorf("remove private workspace root: %w", err)
		}
	}
	return nil
}

func removeDrainedNamespaceParent(root ports.AnchoredRoot) error {
	if !root.Valid() {
		return nil
	}
	info, err := os.Lstat(root.String())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect namespace parent: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("unsafe namespace parent")
	}
	// Leases retain their children when process drain is unverified. Only an
	// atomic empty-directory removal may release this parent; never sweep it.
	if err := os.Remove(root.String()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("namespace parent is not drained: %w", err)
	}
	return nil
}

type productionRunPolicy struct {
	configurationSHA256 string
	bindingUnsupported  bool
	planner             reviewrun.PlannerPolicy
	enabledRoles        map[domain.Role]bool
	providerTimeouts    map[reviewrun.Family]time.Duration
	config              adapterconfig.Config
	source              ports.ConfigSource
	attestor            ports.ConfigLocalityAttestor
	localityRequest     ports.ConfigLocalityRequest
	locality            ports.ConfigLocalityContext
}

// resolveProductionRunPolicy admits the sole project-local configuration before
// provider discovery. The returned values are copied into downstream authorities.
func resolveProductionRunPolicy(ctx context.Context, root ports.AnchoredRoot, reader ports.TrustedProjectReader) (productionRunPolicy, error) {
	return resolveProductionRunPolicyWithCapabilities(ctx, root, reader, adapterconfig.SourceFactory{}, adapterconfig.YAMLCodec{}, adapterconfig.SelectLocality)
}

func resolveProductionRunPolicyWithCapabilities(ctx context.Context, root ports.AnchoredRoot, reader ports.TrustedProjectReader, sources ports.ConfigSourceFactory, codec appconfig.Codec, selectLocality appconfig.LocalitySelector) (productionRunPolicy, error) {
	bindingUnsupported := false
	attestor, ok := reader.(ports.ConfigLocalityAttestor)
	if !ok {
		return productionRunPolicy{}, reviewCompositionFailure(domain.FailureInternal, "config locality attestor unavailable", nil)
	}
	var selectErr error
	attestor, bindingUnsupported, selectErr = selectLocality(root, attestor)
	if selectErr != nil {
		return productionRunPolicy{}, reviewCompositionFailure(domain.FailureSecurityPolicy, "project locality unavailable", selectErr)
	}

	source, err := sources.OpenConfigSource(root, false)
	if err != nil {
		return productionRunPolicy{}, reviewCompositionFailure(domain.FailureConfiguration, "local configuration unavailable", err)
	}
	proof, err := source.Proof()
	if err != nil {
		return productionRunPolicy{}, reviewCompositionFailure(domain.FailureSecurityPolicy, "local configuration unsafe", err)
	}
	request, err := ports.NewConfigLocalityRequest(root, proof, nil, nil)
	if err != nil {
		return productionRunPolicy{}, reviewCompositionFailure(domain.FailureInternal, "config locality request invalid", err)
	}
	locality, err := attestor.Attest(ctx, request)
	if err != nil {
		return productionRunPolicy{}, reviewCompositionFailure(domain.FailureSecurityPolicy, "config locality rejected", err)
	}
	if err := revalidateProductionLocality(ctx, source, attestor, request, locality); err != nil {
		return productionRunPolicy{}, reviewCompositionFailure(domain.FailureSecurityPolicy, "config locality drifted", err)
	}
	resolution, err := appconfig.NewService(codec).Resolve(ctx, appconfig.ResolveRequest{Source: source})
	if err != nil {
		return productionRunPolicy{}, productionConfigResolutionFailure(err)
	}
	if err := revalidateProductionLocality(ctx, source, attestor, request, locality); err != nil {
		return productionRunPolicy{}, reviewCompositionFailure(domain.FailureSecurityPolicy, "config locality drifted", err)
	}
	policy, err := deriveProductionRunPolicy(resolution.Config())
	if err != nil {
		return productionRunPolicy{}, err
	}
	policy.source, policy.attestor, policy.localityRequest, policy.locality = source, attestor, request, locality
	policy.configurationSHA256 = resolution.SHA256()
	policy.bindingUnsupported = bindingUnsupported
	return policy, nil
}

func productionConfigResolutionFailure(cause error) error {
	if admission, ok := adapterconfig.AsAdmissionError(cause); ok && (admission.Reason() == adapterconfig.ReasonCredentialKeyDetected || admission.Reason() == adapterconfig.ReasonCredentialValueDetected) {
		return reviewCompositionFailure(domain.FailureSecurityPolicy, string(admission.Reason()), cause)
	}
	return reviewCompositionFailure(domain.FailureConfiguration, "local configuration rejected", cause)
}

type reviewLocalityBinding struct {
	source   ports.ConfigSource
	attestor ports.ConfigLocalityAttestor
	request  ports.ConfigLocalityRequest
	expected ports.ConfigLocalityContext
}

type reviewLocalityContextKey struct{}

type localitySpawnVerifier struct {
	inner    providercli.SpawnVerifier
	source   ports.ConfigSource
	attestor ports.ConfigLocalityAttestor
	request  ports.ConfigLocalityRequest
	expected ports.ConfigLocalityContext
}

func (verifier localitySpawnVerifier) VerifyProviderSpawn(ctx context.Context, definition providercli.RuntimeDefinition) error {
	if verifier.inner == nil || verifier.source == nil || verifier.attestor == nil {
		return fmt.Errorf("provider spawn locality verifier unavailable")
	}
	if err := revalidateProductionLocality(ctx, verifier.source, verifier.attestor, verifier.request, verifier.expected); err != nil {
		return fmt.Errorf("provider spawn locality drift: %w", err)
	}
	return verifier.inner.VerifyProviderSpawn(ctx, definition)
}

type contextLocalitySpawnVerifier struct{ inner providercli.SpawnVerifier }

func (verifier contextLocalitySpawnVerifier) VerifyProviderSpawn(ctx context.Context, definition providercli.RuntimeDefinition) error {
	bound, err := boundLocalitySpawnVerifier(ctx, verifier.inner)
	if err != nil {
		return err
	}
	return bound.VerifyProviderSpawn(ctx, definition)
}

func boundLocalitySpawnVerifier(ctx context.Context, inner providercli.SpawnVerifier) (providercli.SpawnVerifier, error) {
	if ctx == nil || inner == nil {
		return nil, fmt.Errorf("provider spawn locality verifier unavailable")
	}
	binding, ok := ctx.Value(reviewLocalityContextKey{}).(reviewLocalityBinding)
	if !ok || binding.source == nil || binding.attestor == nil {
		return nil, fmt.Errorf("provider spawn target locality unavailable")
	}
	return localitySpawnVerifier{inner: inner, source: binding.source, attestor: binding.attestor, request: binding.request, expected: binding.expected}, nil
}

type configuredProductionCandidateSource struct {
	zcodeExclusions  []string
	inspector        ports.EnvironmentInspector
	config           adapterconfig.Config
	policyIdentities map[reviewrun.Family]string
	providerTimeouts map[reviewrun.Family]time.Duration
	source           ports.ConfigSource
	attestor         ports.ConfigLocalityAttestor
	staticRequest    ports.ConfigLocalityRequest
	staticContext    ports.ConfigLocalityContext
}

func (source *configuredProductionCandidateSource) bindSyntheticQualifiedRunContext(ctx context.Context) (context.Context, error) {
	if source == nil || ctx == nil || source.source == nil || source.attestor == nil {
		return nil, fmt.Errorf("configured provider locality: invalid synthetic request")
	}
	if err := revalidateProductionLocality(ctx, source.source, source.attestor, source.staticRequest, source.staticContext); err != nil {
		return nil, fmt.Errorf("configured provider locality: synthetic request drift: %w", err)
	}
	binding := reviewLocalityBinding{
		source: source.source, attestor: source.attestor,
		request: source.staticRequest, expected: source.staticContext,
	}
	return context.WithValue(ctx, reviewLocalityContextKey{}, binding), nil
}

func (source *configuredProductionCandidateSource) BindLiveQualifiedRunContext(ctx context.Context, execution ports.LiveReviewExecution) (context.Context, error) {
	if source == nil || ctx == nil || !execution.Valid() {
		return nil, fmt.Errorf("configured provider locality: invalid live request")
	}
	if err := execution.Revalidate(ctx); err != nil {
		return nil, err
	}
	commits := make([]ports.GitObjectID, 0, 2)
	if base := execution.Target().Base(); base.Valid() {
		commits = append(commits, base)
	}
	if head := execution.Target().Head(); head.Valid() {
		commits = append(commits, head)
	}
	bound, err := bindProductionLocality(ctx, source.source, source.attestor, source.staticRequest, source.staticContext, source.config, commits, nil)
	if err != nil {
		return nil, err
	}
	return context.WithValue(ctx, reviewLocalityContextKey{}, bound), nil
}

func bindProductionLocality(ctx context.Context, source ports.ConfigSource, attestor ports.ConfigLocalityAttestor, staticRequest ports.ConfigLocalityRequest, staticContext ports.ConfigLocalityContext, config adapterconfig.Config, commits []ports.GitObjectID, target []byte) (reviewLocalityBinding, error) {
	if ctx == nil || source == nil || attestor == nil {
		return reviewLocalityBinding{}, fmt.Errorf("configured provider locality: invalid request")
	}
	if err := revalidateProductionLocality(ctx, source, attestor, staticRequest, staticContext); err != nil {
		return reviewLocalityBinding{}, fmt.Errorf("configured provider locality: checkout drift: %w", err)
	}
	data, _, err := source.Read()
	if err != nil {
		return reviewLocalityBinding{}, fmt.Errorf("configured provider locality: config read: %w", err)
	}
	decoded, err := adapterconfig.Decode(data)
	if err != nil || !reflect.DeepEqual(decoded, config) {
		return reviewLocalityBinding{}, fmt.Errorf("configured provider locality: admitted config drift")
	}
	proof, err := source.Proof()
	if err != nil {
		return reviewLocalityBinding{}, fmt.Errorf("configured provider locality: config proof: %w", err)
	}
	request, err := ports.NewConfigLocalityRequest(staticRequest.Root(), proof, commits, target)
	if err != nil {
		return reviewLocalityBinding{}, fmt.Errorf("configured provider locality: target request: %w", err)
	}
	expected, err := attestor.Attest(ctx, request)
	if err != nil {
		return reviewLocalityBinding{}, fmt.Errorf("configured provider locality: target rejected: %w", err)
	}
	if err := revalidateProductionLocality(ctx, source, attestor, request, expected); err != nil {
		return reviewLocalityBinding{}, fmt.Errorf("configured provider locality: target drift: %w", err)
	}
	return reviewLocalityBinding{source: source, attestor: attestor, request: request, expected: expected}, nil
}

func revalidateProductionLocality(ctx context.Context, source ports.ConfigSource, attestor ports.ConfigLocalityAttestor, request ports.ConfigLocalityRequest, expected ports.ConfigLocalityContext) error {
	if source == nil || attestor == nil {
		return fmt.Errorf("config locality unavailable")
	}
	return appconfig.ConfirmLocality(ctx, source, attestor, request, expected)
}

func (source *configuredProductionCandidateSource) NewLiveQualifiedRunCandidates(ctx context.Context, target ports.LiveSourceTarget, selection reviewrun.RunSelection) ([]reviewrun.QualifiedRunCandidate, error) {
	if source == nil || source.inspector == nil || ctx == nil {
		return nil, fmt.Errorf("configured provider discovery unavailable")
	}
	if _, ok := ctx.Value(reviewLocalityContextKey{}).(reviewLocalityBinding); !ok {
		return nil, fmt.Errorf("configured provider live locality unavailable")
	}
	selected := *source
	for _, family := range reviewrun.Families() {
		roles, _ := configuredQualificationRoles(source.config.Roles, selection.Roles(), family)
		if len(roles) != 0 {
			continue
		}
		switch family {
		case reviewrun.FamilyZCode:
			selected.config.Providers.ZCode = nil
		case reviewrun.FamilyGrok:
			selected.config.Providers.Grok = nil
		}
	}
	production, err := selected.productionCandidateSource(ctx)
	if err != nil {
		return nil, err
	}
	candidates, err := production.NewLiveQualifiedRunCandidates(target, selection)
	if err != nil {
		return nil, err
	}
	filtered, err := source.filterAssignedCandidates(candidates, selection)
	if err != nil {
		return nil, err
	}
	return filtered, nil
}

func (source *configuredProductionCandidateSource) filterAssignedCandidates(candidates []reviewrun.QualifiedRunCandidate, selection reviewrun.RunSelection) ([]reviewrun.QualifiedRunCandidate, error) {
	filtered := make([]reviewrun.QualifiedRunCandidate, 0, len(candidates))
	for _, candidate := range candidates {
		roles, base := configuredQualificationRoles(source.config.Roles, selection.Roles(), candidate.Profile.Family())
		roles = intersectConfiguredCandidateRoles(roles, candidate.SupportedRoles)
		if len(roles) == 0 {
			continue
		}
		if !rolePresent(roles, base) {
			base = roles[0]
		}
		candidate.SupportedRoles = roles
		candidate.BaseRole = base
		filtered = append(filtered, candidate)
	}
	if len(filtered) == 0 {
		return nil, fmt.Errorf("configured provider discovery produced no assigned candidate")
	}
	return filtered, nil
}

func (source *configuredProductionCandidateSource) productionCandidateSource(ctx context.Context) (*reviewrun.ProductionQualifiedRunCandidateSource, error) {
	configured := make(map[reviewrun.Family][]string, source.config.Providers.Count())
	if provider := source.config.Providers.ZCode; provider != nil {
		configured[reviewrun.FamilyZCode] = []string{provider.AppBundle}
	}
	if provider := source.config.Providers.Grok; provider != nil {
		configured[reviewrun.FamilyGrok] = []string{provider.Executable}
	}
	profiles, err := reviewrun.DiscoverConfiguredProviderProfiles(ctx, source.inspector, configured, source.zcodeExclusions...)
	if err != nil {
		return nil, err
	}
	zcodeModel, zcodeReasoningEffort, grokModel, grokReasoningEffort := source.providerSettings()
	return reviewrun.NewProductionQualifiedRunCandidateSourceWithPolicyIdentitiesAndProviderSettingsAndTimeouts(
		providercli.RuntimeBuilder{}, profiles, source.policyIdentities,
		zcodeModel, zcodeReasoningEffort,
		grokModel, grokReasoningEffort,
		source.providerTimeouts,
	)
}

func (source *configuredProductionCandidateSource) providerSettings() (zcodeModel, zcodeReasoningEffort, grokModel, grokReasoningEffort string) {
	if source == nil {
		return "", "", "", ""
	}
	settings := configuredRecoverySettings(source.config)
	zcode, grok := settings[reviewrun.FamilyZCode], settings[reviewrun.FamilyGrok]
	return zcode.Model, zcode.Effort, grok.Model, grok.Effort
}

func (source *configuredProductionCandidateSource) newHeartbeatCandidate(ctx context.Context, workspace ports.WorkspaceSnapshotIdentity, family reviewrun.Family) (reviewrun.QualifiedRunCandidate, error) {
	if source == nil || ctx == nil || !workspace.Valid() || !family.Valid() || !source.config.Providers.HasFamily(string(family)) {
		return reviewrun.QualifiedRunCandidate{}, fmt.Errorf("heartbeat provider is not configured")
	}
	if err := revalidateProductionLocality(ctx, source.source, source.attestor, source.staticRequest, source.staticContext); err != nil {
		return reviewrun.QualifiedRunCandidate{}, err
	}
	selection, err := reviewrun.NewRunSelection(domain.FixedRoleOrder(), nil)
	if err != nil {
		return reviewrun.QualifiedRunCandidate{}, err
	}
	heartbeatSource := *source
	if family == reviewrun.FamilyZCode {
		heartbeatSource.config.Providers.Grok = nil
	} else {
		heartbeatSource.config.Providers.ZCode = nil
	}
	const heartbeatProbeTimeoutCap = 2 * time.Minute
	heartbeatSource.providerTimeouts = cloneProviderTimeouts(source.providerTimeouts)
	for configuredFamily, configuredTimeout := range heartbeatSource.providerTimeouts {
		if configuredTimeout > heartbeatProbeTimeoutCap {
			heartbeatSource.providerTimeouts[configuredFamily] = heartbeatProbeTimeoutCap
		}
	}
	production, err := heartbeatSource.productionCandidateSource(ctx)
	if err != nil {
		return reviewrun.QualifiedRunCandidate{}, err
	}
	candidates, err := production.NewSyntheticQualifiedRunCandidates(workspace, selection)
	if err != nil {
		return reviewrun.QualifiedRunCandidate{}, err
	}
	for _, candidate := range candidates {
		if reviewrun.Family(candidate.Definition.Family()) != family {
			continue
		}
		candidate.SupportedRoles = []domain.Role{candidate.BaseRole}
		return candidate, nil
	}
	return reviewrun.QualifiedRunCandidate{}, fmt.Errorf("heartbeat provider identity is unavailable")
}

func intersectConfiguredCandidateRoles(configured, supported []domain.Role) []domain.Role {
	supportedSet := make(map[domain.Role]struct{}, len(supported))
	for _, role := range supported {
		supportedSet[role] = struct{}{}
	}
	result := make([]domain.Role, 0, len(configured))
	for _, role := range configured {
		if _, ok := supportedSet[role]; ok {
			result = append(result, role)
		}
	}
	return result
}

func rolePresent(roles []domain.Role, expected domain.Role) bool {
	for _, role := range roles {
		if role == expected {
			return true
		}
	}
	return false
}

func configuredQualificationRoles(config adapterconfig.RolesConfig, selected []domain.Role, family reviewrun.Family) ([]domain.Role, domain.Role) {
	selectedSet := make(map[domain.Role]struct{}, len(selected))
	for _, role := range selected {
		selectedSet[role] = struct{}{}
	}
	configured := config.Ordered()
	roles := make([]domain.Role, 0, len(selected))
	var primaryBase domain.Role
	for index, role := range domain.FixedRoleOrder() {
		if _, ok := selectedSet[role]; !ok || index >= len(configured) {
			continue
		}
		assignment := configured[index]
		if !assignment.Enabled {
			continue
		}
		if reviewrun.Family(assignment.PrimaryProvider) != family {
			continue
		}
		roles = append(roles, role)
		if primaryBase == "" && reviewrun.Family(assignment.PrimaryProvider) == family {
			primaryBase = role
		}
	}
	if primaryBase == "" && len(roles) > 0 {
		primaryBase = roles[0]
	}
	return roles, primaryBase
}

func deriveProductionRunPolicy(resolved appconfig.ResolvedConfig) (productionRunPolicy, error) {
	requestChanges := resolved.RequestChangesOn()
	if len(requestChanges) == 0 {
		return productionRunPolicy{}, reviewCompositionFailure(domain.FailureConfiguration, "production policy has no review threshold", nil)
	}
	defaults := review.DefaultHarnessCeilings()
	ceilings, err := review.NewHarnessCeilings(
		defaults.MaxTimeout(),
		defaults.MaxRolePathDeadline(), defaults.MaxRunDeadline(),
		resolved.RoleMaxInvocations(), resolved.RunMaxInvocations(),
	)
	if err != nil {
		return productionRunPolicy{}, reviewCompositionFailure(domain.FailureConfiguration, "production limits are invalid", err)
	}
	enabled := make(map[domain.Role]bool, len(domain.FixedRoleOrder()))
	assignments := make([]reviewrun.RoleProviderAssignment, 0, len(domain.FixedRoleOrder()))
	for _, role := range domain.FixedRoleOrder() {
		definition, present := resolved.Role(role)
		if !present {
			return productionRunPolicy{}, reviewCompositionFailure(domain.FailureConfiguration, "production role policy is incomplete", nil)
		}
		enabled[role] = definition.Enabled()
		if !definition.Enabled() {
			continue
		}
		if role == domain.RoleArtist && reviewrun.Family(definition.PrimaryProvider()) == reviewrun.FamilyGrok {
			return productionRunPolicy{}, reviewCompositionFailure(domain.FailureProviderUnavailable, "provider_capability_unsupported", nil)
		}
		assignment, err := reviewrun.NewRoleProviderAssignment(role, reviewrun.Family(definition.PrimaryProvider()))
		if err != nil {
			return productionRunPolicy{}, reviewCompositionFailure(domain.FailureConfiguration, "production role provider assignment is invalid", err)
		}
		assignments = append(assignments, assignment)
	}
	ci := domain.CIPolicy{
		RequestChangesFails:   true,
		DegradedReviewFails:   resolved.DegradedReviewFails(),
		IncompleteReviewFails: true,
	}
	providerTimeouts := make(map[reviewrun.Family]time.Duration, len(reviewrun.Families()))
	for _, family := range reviewrun.Families() {
		providerTimeouts[family] = appconfig.DefaultProviderTimeout
		if timeout, ok := resolved.ProviderTimeout(string(family)); ok {
			providerTimeouts[family] = timeout
		}
	}
	return productionRunPolicy{
		planner: reviewrun.PlannerPolicy{
			Ceilings: ceilings, Threshold: requestChanges[0], Policy: &ci, MaxWorkers: resolved.Runtime().MaxActiveLanes, Assignments: assignments, RequiredRoles: resolved.RequiredRoles(),
			Extraction: resolved.ExtractionEnabled(),
		},
		enabledRoles:     enabled,
		providerTimeouts: providerTimeouts,
		config:           resolved.Raw(),
	}, nil
}

func cloneProviderTimeouts(timeouts map[reviewrun.Family]time.Duration) map[reviewrun.Family]time.Duration {
	cloned := make(map[reviewrun.Family]time.Duration, len(timeouts))
	for family, timeout := range timeouts {
		cloned[family] = timeout
	}
	return cloned
}

func reviewCompositionFailure(class domain.FailureClass, reason string, cause error) error {
	if localityReason, ok := ports.ConfigLocalityReasonFromError(cause); ok {
		reason = string(localityReason)
	}
	failure, err := domain.NewFailure("review.composition", class, reason, cause)
	if err != nil {
		return fmt.Errorf("review composition failure")
	}
	return failure
}

func unavailableBuildMetadata(cause error) error {
	return reviewCompositionFailure(domain.FailureArtifact, "production build provenance is unavailable", cause)
}

func startupTempRoot(lookupEnv func(string) (string, bool)) (string, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	tempRoot, _ := lookupEnv("TMPDIR")
	if tempRoot == "" {
		return "", nil
	}
	resolved, err := filepath.EvalSymlinks(filepath.Clean(tempRoot))
	if err != nil {
		return "", err
	}
	return filepath.Clean(resolved), nil
}

func privateReviewRoot(tempRoot, prefix string) (ports.AnchoredRoot, error) {
	path, err := os.MkdirTemp(tempRoot, prefix)
	if err != nil {
		return ports.AnchoredRoot{}, fmt.Errorf("review composition: create private root: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		_ = os.RemoveAll(path)
		return ports.AnchoredRoot{}, fmt.Errorf("review composition: resolve private root: %w", err)
	}
	root, err := ports.NewAnchoredRoot(filepath.Clean(resolved))
	if err != nil {
		_ = os.RemoveAll(path)
		return ports.AnchoredRoot{}, fmt.Errorf("review composition: anchor private root: %w", err)
	}
	return root, nil
}
