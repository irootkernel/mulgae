//go:build darwin && arm64

package reviewrun

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	"github.com/irootkernel/mulgae/internal/adapters/providercli"
	adapterruntime "github.com/irootkernel/mulgae/internal/adapters/runtime"
	"github.com/irootkernel/mulgae/internal/app/publication"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type registryTerminalTrace struct {
	authorityProbeTerminalRunner
	fixture         providercli.ProbeFixtureLease
	probes, reviews [][2]string
	drains          [][2]string
	failLabel       [2]string
	drainErr        error
	closes          int
}

func (terminal *registryTerminalTrace) RunTerminal(_ context.Context, req ports.TerminalExecutionRequest) (ports.TerminalExecutionObservation, error) {
	labels := req.Labels()
	if len(labels) != 1 {
		terminal.t.Fatalf("pane launch omitted its registry label: %v", labels)
	}
	var label [2]string
	for key, value := range labels {
		label = [2]string{key, value}
	}
	if strings.Contains(req.InitialInput(), "/probe.json") {
		terminal.probes = append(terminal.probes, label)
		f := terminal.fixture
		body := fmt.Sprintf("{\"root\":%q,\"link\":%q,\"role\":%q}", f.Nonce(), f.Link(), f.Role())
		return terminal.complete(req, "probe.json", body)
	}
	terminal.reviews = append(terminal.reviews, label)
	terminal.failLabel = label
	return terminal.complete(req, "role-report.md", "# Fixture review\n\nThe selected review completed.")
}

func (terminal *registryTerminalTrace) DrainLabeledPanes(ctx context.Context, key, value string) error {
	if _, bounded := ctx.Deadline(); ctx.Err() != nil || !bounded {
		terminal.t.Errorf("terminal drain lost its fresh bounded context: %v", ctx.Err())
	}
	label := [2]string{key, value}
	terminal.drains = append(terminal.drains, label)
	if label == terminal.failLabel {
		return terminal.drainErr
	}
	return nil
}

func (terminal *registryTerminalTrace) Close(context.Context) error {
	terminal.closes++
	return nil
}

type tracedRegistryProbe struct {
	*providercli.QualificationProbeAdapter
	calls []string
}

func (probe *tracedRegistryProbe) AdmitProviderOffline(ctx context.Context, request ports.ProviderOfflineProbeRequest) (ports.ProviderOfflineProbeResult, error) {
	probe.calls = append(probe.calls, request.Definition.Instance())
	return probe.QualificationProbeAdapter.AdmitProviderOffline(ctx, request)
}

func (probe *tracedRegistryProbe) QualifyProviderCurrent(ctx context.Context, request ports.ProviderCurrentProbeRequest) (ports.ProviderCurrentProbeResult, error) {
	probe.calls = append(probe.calls, request.Definition.Instance())
	return probe.QualificationProbeAdapter.QualifyProviderCurrent(ctx, request)
}

type registryVersionRunner struct{ authorityProbeRunner }

func (r registryVersionRunner) Run(ctx context.Context, request ports.ProcessRequest) (ports.ProcessObservation, error) {
	return r.authorityProbeRunner.Run(ctx, request)
}

type tracedQualificationRegistry struct {
	*providercli.Registry
	generation, root string
}

type tracedQualificationRegistries struct {
	*providercli.QualificationRegistryFactory
	t          *testing.T
	byInstance map[string]*tracedQualificationRegistry
}

func (factory tracedQualificationRegistries) NewProviderQualificationRegistry(ctx context.Context, definitions []ports.ProviderRuntimeDefinition) (ports.ProviderQualificationRegistry, error) {
	wrapped, err := factory.QualificationRegistryFactory.NewProviderQualificationRegistry(ctx, definitions)
	if err != nil {
		return nil, err
	}
	registry := &tracedQualificationRegistry{Registry: wrapped.(*providercli.Registry)}
	instance := definitions[0].Instance()
	registry.generation, registry.root = registryNamespace(factory.t, registry, instance)
	factory.byInstance[instance] = registry
	return registry, nil
}

type registryBoundaryFixture struct {
	factory    *QualifiedRunFactory
	candidates *ProductionQualifiedRunCandidateSource
	registries map[string]*tracedQualificationRegistry
	terminal   *registryTerminalTrace
	probe      *tracedRegistryProbe
	nativeHome ports.AnchoredRoot
	credential ports.AnchoredRoot
	timeouts   map[Family]time.Duration
}

func registryFixtureRoot(t *testing.T, path string) ports.AnchoredRoot {
	t.Helper()
	root, err := ports.NewAnchoredRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func registryFixtureDirectory(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func newRegistryBoundaryFixture(t *testing.T, family Family) registryBoundaryFixture {
	t.Helper()
	root := registryFixtureDirectory(t)
	native := registryFixtureRoot(t, filepath.Join(root, "native"))
	credential := registryFixtureRoot(t, filepath.Join(native.String(), "."+string(family)))
	managed := registryFixtureRoot(t, filepath.Join(root, "managed"))
	for _, path := range []string{credential.String(), filepath.Join(native.String(), "Library", "Keychains"), managed.String()} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if family == FamilyGrok {
		if err := os.WriteFile(filepath.Join(credential.String(), "auth.json"), []byte("fixture-only"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base, err := providercli.NewManagedNamespaceFactory(filepath.Join(managed.String(), "namespaces"), managed)
	if err != nil {
		t.Fatal(err)
	}
	credentialFamily := providercli.CredentialSourceFamily(family)
	policy, err := providercli.RuntimeSafetyPolicyForFamily(credentialFamily)
	if err != nil {
		t.Fatal(err)
	}
	logic, security := string(family)+"-logic", string(family)+"-security"
	namespaces, err := providercli.NewCredentialProjectingNamespaceFactoryWithPolicies(base, native.String(),
		map[string]providercli.CredentialSourceFamily{logic: credentialFamily, security: credentialFamily},
		map[string]providercli.RuntimeSafetyPolicy{logic: policy, security: policy},
	)
	if err != nil {
		t.Fatal(err)
	}
	terminal := &registryTerminalTrace{authorityProbeTerminalRunner: authorityProbeTerminalRunner{t: t}}
	guide, ok := Guidance(family)
	if !ok {
		t.Fatal("invalid fixture provider family")
	}
	runner := &registryVersionRunner{authorityProbeRunner{t: t, family: family, version: guide.VerifiedLatest}}
	verifier := authorityProbeVerifier{}
	probe, err := providercli.NewCurrentProbeWithTerminalRunner(runner, verifier, terminal)
	if err != nil {
		t.Fatal(err)
	}
	probePort, err := providercli.NewQualificationProbeAdapter(probe, providercli.NativeProbeInvocation{})
	if err != nil {
		t.Fatal(err)
	}
	tracedProbe := &tracedRegistryProbe{QualificationProbeAdapter: probePort}
	qualifier, err := NewProviderOfflineQualifier(tracedProbe)
	if err != nil {
		t.Fatal(err)
	}
	rawRegistries, err := providercli.NewQualificationRegistryFactoryWithTerminalRunner(runner, terminal, namespaces, verifier, nil)
	if err != nil {
		t.Fatal(err)
	}
	registries := make(map[string]*tracedQualificationRegistry)
	t.Cleanup(func() {
		terminal.drainErr = nil
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		for _, registry := range registries {
			if receipt, err := registry.Close(ctx); err != nil || !receipt.Valid() {
				t.Errorf("cleanup fixture registry: %v (receipt valid: %t)", err, receipt.Valid())
			}
		}
	})
	factory, err := NewQualifiedRunFactory(qualifier, tracedQualificationRegistries{rawRegistries, t, registries}, adapterruntime.SystemClock{})
	if err != nil {
		t.Fatal(err)
	}
	profile, _ := authorityProbeDefinition(t, family, logic, guide.VerifiedLatest)
	builder := providercli.RuntimeBuilder{}
	identities, err := defaultProductionPolicyIdentities(builder)
	if err != nil {
		t.Fatal(err)
	}
	timeouts := map[Family]time.Duration{FamilyZCode: time.Minute, FamilyGrok: time.Minute}
	candidates, err := NewProductionQualifiedRunCandidateSourceWithPolicyIdentitiesAndProviderSettingsAndTimeouts(
		builder, []DiscoveredProviderProfile{testDiscoveredProfile(profile)}, identities, "", "", "", "", timeouts,
	)
	if err != nil {
		t.Fatal(err)
	}
	return registryBoundaryFixture{factory, candidates, registries, terminal, tracedProbe, native, credential, timeouts}
}

func registryNamespace(t *testing.T, registry *tracedQualificationRegistry, instance string) (string, string) {
	t.Helper()
	if registry == nil {
		t.Fatalf("registry for %s was never created", instance)
	}
	namespace, ok := registry.QualificationNamespace(instance)
	if !ok || namespace.ProviderInstance() != instance || namespace.Generation() == "" {
		t.Fatalf("missing retained namespace for %s", instance)
	}
	for _, env := range namespace.Environment() {
		if env.Name() == "MULGAE_PROVIDER_SCRATCH" {
			return namespace.Generation(), filepath.Dir(env.Value())
		}
	}
	t.Fatalf("missing retained namespace scratch for %s", instance)
	return "", ""
}

func TestIntegrationQualifiedFamilySharesRealSiblingAuthorities(t *testing.T) {
	for _, family := range Families() {
		t.Run(string(family), func(t *testing.T) {
			fixture := newRegistryBoundaryFixture(t, family)
			roles := []domain.Role{domain.RoleLogic, domain.RoleSecurity}
			selection, err := NewRunSelection(roles, nil)
			if err != nil {
				t.Fatal(err)
			}
			candidates, err := fixture.candidates.NewLiveQualifiedRunCandidates(authorityLiveExecution(t).Target(), selection)
			if err != nil {
				t.Fatal(err)
			}
			run, err := fixture.factory.NewQualifiedRun(t.Context(), candidates)
			if err != nil {
				t.Fatalf("qualify real sibling routes: %v", err)
			}
			routes := run.Routes()
			if len(routes) != 2 || len(fixture.terminal.probes) != 0 || len(run.QualificationFailures()) != 0 ||
				!reflect.DeepEqual(fixture.probe.calls, []string{string(family) + "-logic"}) {
				t.Fatalf("one offline family probe must admit two routes with zero probe.json panes: routes=%d probe calls=%v capability panes=%d failures=%v",
					len(routes), fixture.probe.calls, len(fixture.terminal.probes), run.QualificationFailures())
			}
			var generations, roots [2]string
			for index, role := range roles {
				instance := string(family) + "-" + string(role)
				registry := fixture.registries[instance]
				generations[index], roots[index] = registryNamespace(t, registry, instance)
				if routes[index].Route().ProviderInstance() != instance ||
					routes[index].Qualification().Identity().NamespaceGeneration != generations[index] ||
					!reflect.DeepEqual(routes[index].SupportedRoles(), []domain.Role{role}) {
					t.Fatalf("route %s did not retain its real bound qualification", instance)
				}
			}
			if generations[0] == generations[1] || roots[0] == roots[1] {
				t.Fatal("sibling routes share namespace")
			}
			drainCtx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			if receipt, err := run.DrainTerminal(drainCtx); err != nil || !receipt.Drained() || len(receipt.NamespaceReceipts()) != 2 {
				t.Fatalf("drain both admitted sibling namespaces: %v", err)
			}
		})
	}
}

type registryBoundaryPublisher struct{ calls int }

func (publisher *registryBoundaryPublisher) PublishLiveNextObserved(context.Context, ports.AnchoredRoot, publication.PreparedLiveCandidate, publication.LifecycleObserver) (publication.PublicationResult, error) {
	publisher.calls++
	return publication.PublicationResult{}, errors.New("protected cleanup failure reached publication")
}

func TestIntegrationLiveServiceRetriesRetainedRegistryLabel(t *testing.T) {
	for _, family := range Families() {
		t.Run(string(family), func(t *testing.T) {
			ctx := t.Context()
			fixture := newRegistryBoundaryFixture(t, family)
			project := registryFixtureRoot(t, registryFixtureDirectory(t))
			if err := os.WriteFile(filepath.Join(project.String(), "source.go"), []byte("package fixture\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			selector, err := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
			if err != nil {
				t.Fatal(err)
			}
			sourceAdapter, err := gittarget.NewLiveSourceAdapter(gittarget.NewExecRunner(), []ports.AnchoredRoot{fixture.credential})
			if err != nil {
				t.Fatal(err)
			}
			reader, err := sourceAdapter.OpenLiveSource(ctx, project, selector)
			if err != nil {
				t.Fatal(err)
			}
			source := &integratedLiveSource{LiveSourceReader: reader}
			t.Cleanup(func() {
				if !source.closed {
					_ = source.Close()
				}
			})
			home, err := providercli.OpenReviewerHome(fixture.nativeHome, []byte("fixture guide"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = home.Close() })

			roles := []domain.Role{domain.RoleLogic}
			selection, err := NewRunSelection(roles, nil)
			if err != nil {
				t.Fatal(err)
			}
			candidates, err := fixture.candidates.NewLiveQualifiedRunCandidates(source.Target(), selection)
			if err != nil {
				t.Fatal(err)
			}
			// Use a different instance on the same terminal runner, outside the service run.
			// Its pane and namespace must survive the retained owner's retry.
			peer, err := NewRunSelection([]domain.Role{domain.RoleSecurity}, nil)
			if err != nil {
				t.Fatal(err)
			}
			peerCandidates, err := fixture.candidates.NewLiveQualifiedRunCandidates(source.Target(), peer)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fixture.factory.NewQualifiedRun(ctx, peerCandidates); err != nil {
				t.Fatalf("qualify peer registry: %v", err)
			}
			if len(fixture.terminal.probes) != 0 {
				t.Fatalf("expected zero peer probe.json panes during offline admission, got %d", len(fixture.terminal.probes))
			}
			peerInstance := peerCandidates[0].Definition.Instance()
			peerGeneration, peerRoot := registryNamespace(t, fixture.registries[peerInstance], peerInstance)

			policy := DefaultPlannerPolicy()
			assignment, err := NewRoleProviderAssignment(domain.RoleLogic, family)
			if err != nil {
				t.Fatal(err)
			}
			policy.Assignments = []RoleProviderAssignment{assignment}
			plan, _, err := PreflightConfiguredPlan(policy, fixture.timeouts, roles)
			if err != nil {
				t.Fatal(err)
			}
			build := BuildIdentity{Product: "mulgae", Version: "1.0.0", Module: "github.com/irootkernel/mulgae", VCSRevision: strings.Repeat("a", 40)}
			authority, err := NewRunAuthorityAdapter(fixture.factory, authorityCandidateSource{candidates: candidates}, policy, build)
			if err != nil {
				t.Fatal(err)
			}
			catalog, schema := mustSharedReviewRunTestAssets(t)
			wire, err := ports.ParseAssetID(validation.ProviderReviewSchemaID)
			if err != nil {
				t.Fatal(err)
			}
			validator, err := validation.NewReviewValidator(schema, wire)
			if err != nil {
				t.Fatal(err)
			}
			common, err := LoadLiveReviewCommon(ctx, catalog)
			if err != nil {
				t.Fatal(err)
			}
			coordination, store, transport := newOwnerTestCoordinator(t)
			publisher := &registryBoundaryPublisher{}
			trace := []string{}
			diagnostics := &serviceDiagnosticFactory{calls: &trace}
			service, err := NewLiveService(LiveDependencies{
				Coordination: coordination, Sources: integratedLiveOpener{source}, ReviewerHome: home,
				CredentialRoots: []ports.AnchoredRoot{fixture.credential}, Admission: serviceLiveAdmission{plan},
				Clock: adapterruntime.SystemClock{}, IDs: adapterruntime.NewUUIDv7Generator(), Build: build,
				Authority: authority, Validator: validator, Publication: publisher,
				Templates: mustServiceTemplates(t), Common: common, Diagnostics: diagnostics, Detector: filesystem.NewContentDetector(),
			})
			if err != nil {
				t.Fatal(err)
			}
			request := LiveRequest{ProjectRoot: project, ArtifactRoot: project, Target: selector, Selection: selection}
			drainErr := errors.New("fixture terminal label cannot drain yet")
			fixture.terminal.drainErr = drainErr
			result, runErr := service.Execute(ctx, request)
			cause, classified := CoordinationFailureReason(runErr)
			if !errors.Is(runErr, drainErr) || runtimeDiagnosticFailureClass(runErr) != domain.FailureArtifact ||
				!classified || cause != domain.DiagnosticCauseCoordinationDrainUnverified ||
				result.Final().Valid() || publisher.calls != 0 || source.closed ||
				store.record.LocalDrainState != ports.ReviewLocalDrainUnverified || transport.releases != 0 {
				t.Fatalf("live service lost the protected cleanup failure, source or grant: %v", runErr)
			}
			if len(diagnostics.finalizeRequests) != 1 {
				t.Fatal("expected one terminal diagnostic")
			}
			_, completed, _ := diagnostics.finalizeRequests[0].Status().RolePathCounts()
			terminal := fixture.terminal
			if completed != 1 || len(terminal.probes) != 0 || len(terminal.reviews) != 1 ||
				terminal.closes != 0 || !reflect.DeepEqual(terminal.drains, [][2]string{terminal.failLabel, terminal.failLabel}) {
				t.Fatalf("expected a completed role with zero probe.json turns and two automatic drain attempts on the exact review label: completed=%d probes=%v reviews=%v drains=%v",
					completed, terminal.probes, terminal.reviews, terminal.drains)
			}
			cleanup, retained := LiveCleanupFromError(runErr)
			owner, hasOwner := CleanupOwnerFromError(runErr)
			partial, hasPartial := PartialProviderRunTerminalReceiptFromError(runErr)
			if !retained || !hasOwner || cleanup.provider != owner || cleanup.source != source || !hasPartial || partial.Valid() {
				t.Fatalf("caller error lost retained ownership or claimed unverified terminal proof: %v", runErr)
			}
			target := candidates[0].Definition.Instance()
			targetRegistry := fixture.registries[target]
			// The registry is closed to new calls after the failed drain. The
			// successful qualification probe recorded its actual namespace root.
			if _, err := os.Stat(targetRegistry.root); err != nil {
				t.Fatalf("failed drain destroyed the retained target namespace: %v", err)
			}
			terminal.drainErr = nil
			if err := cleanup.DrainAndClose(ctx); err != nil {
				t.Fatalf("retry through returned live cleanup owner: %v", err)
			}
			receipt, err := owner.DrainTerminal(ctx)
			nsReceipts := receipt.NamespaceReceipts()
			if err != nil || !receipt.Drained() || len(nsReceipts) != 1 || !nsReceipts[0].Valid() ||
				nsReceipts[0].ProviderInstance() != target || nsReceipts[0].Generation() != targetRegistry.generation {
				t.Fatalf("returned owner did not retain an exact terminal receipt: %v", err)
			}
			if !reflect.DeepEqual(terminal.drains, [][2]string{terminal.failLabel, terminal.failLabel, terminal.failLabel}) ||
				terminal.closes != 0 || len(terminal.probes) != 0 || len(terminal.reviews) != 1 || publisher.calls != 0 || !source.closed ||
				store.record.LocalDrainState != ports.ReviewLocalDrainVerified || transport.releases != 1 {
				t.Fatalf("retry disturbed the peer, replayed work or left the source/grant open: drains=%v", terminal.drains)
			}
			if _, err := os.Stat(targetRegistry.root); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("target namespace still exists after verified retry: %v", err)
			}
			if generation, path := registryNamespace(t, fixture.registries[peerInstance], peerInstance); generation != peerGeneration || path != peerRoot {
				t.Fatal("peer namespace changed during target cleanup")
			}
			if _, err := os.Stat(peerRoot); err != nil {
				t.Fatalf("target cleanup removed its peer namespace: %v", err)
			}
		})
	}
}
