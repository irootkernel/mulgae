//go:build darwin && arm64

package providercli

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	gittargetadapter "github.com/irootkernel/mulgae/internal/adapters/gittarget"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func runtimeSpecForTest(t *testing.T, family, instance string) ports.ProviderRuntimeSpec {
	t.Helper()
	policy, err := (RuntimeBuilder{}).RuntimeSafetyPolicyIdentity(family)
	if err != nil {
		t.Fatal(err)
	}
	executable, digest := "/private/bin/"+family, "sha256:"+strings.Repeat("a", 64)
	spec := ports.ProviderRuntimeSpec{
		Family: family, Instance: instance, Executable: executable, ExecutableSHA256: digest,
		Launcher: executable, LauncherSHA256: digest, ProfileID: instance,
		ProfileGeneration: "test-v1", RuntimeSafetyPolicyIdentity: policy, Timeout: time.Minute,
	}
	if family == FamilyZcode {
		spec.ZCodeCompanion = ports.ZCodeCompanionObservation{
			Executable: executable, ExecutableSHA256: digest, PackageSHA256: strings.Repeat("b", 64),
			Version: "0.2.0", AppVersion: "4.0.0", AppBundle: "/Applications/ZCode.app", MinimumAppVersion: "3.18.2",
		}
		spec.ApplicationVersion = spec.ZCodeCompanion.AppVersion
	}
	return spec
}

func testBuildRuntime(t *testing.T, spec ports.ProviderRuntimeSpec) RuntimeDefinition {
	t.Helper()
	definition, err := (RuntimeBuilder{}).BuildProductionRuntime(spec)
	if err != nil {
		t.Fatal(err)
	}
	return definition.(RuntimeDefinition)
}

func TestRuntimeBuilderProductionLaunchShape(t *testing.T) {
	for _, family := range []string{FamilyZcode, FamilyGrok} {
		t.Run(family, func(t *testing.T) {
			spec := runtimeSpecForTest(t, family, family+"-logic")
			if family == FamilyZcode {
				spec.ZCodeModel, spec.ZCodeReasoningEffort = "account:zai-individual-coding-plan/GLM-5.3", "high"
			} else {
				spec.GrokModel, spec.GrokReasoningEffort = "grok-4.5", "low"
			}
			definition := testBuildRuntime(t, spec)
			_, lifecycle := definition.PostOutputLifecycle()
			if !reflect.DeepEqual(definition.BaseArgv(), []string{spec.Executable}) ||
				definition.TransportChannel() != ports.ProviderPacketChannelTerminal ||
				definition.TransportArgvIndex() != -1 || definition.TransportReference() != "" ||
				definition.WorkingDirectory() != "/private/var/empty" || len(definition.Environment()) != 0 ||
				lifecycle || definition.Timeout() != spec.Timeout ||
				definition.ZCodeModel() != spec.ZCodeModel || definition.ZCodeReasoningEffort() != spec.ZCodeReasoningEffort ||
				definition.GrokModel() != spec.GrokModel || definition.GrokReasoningEffort() != spec.GrokReasoningEffort ||
				!definition.requiresWorkspaceAuthority || !definition.requiresSpawnVerification || !definition.productionExplicitTransport {
				t.Fatalf("unexpected production runtime definition: %+v", definition)
			}
		})
	}
}

func TestRuntimeBuilderRejectsEmptyRuntimeSafetyPolicyIdentity(t *testing.T) {
	for _, family := range []string{FamilyZcode, FamilyGrok} {
		t.Run(family, func(t *testing.T) {
			spec := runtimeSpecForTest(t, family, family+"-logic")
			testBuildRuntime(t, spec)
			spec.RuntimeSafetyPolicyIdentity = ""
			definition, err := (RuntimeBuilder{}).BuildProductionRuntime(spec)
			if err == nil || definition != nil || !strings.Contains(err.Error(), "runtime safety policy identity is required") {
				t.Fatalf("empty runtime safety policy: definition=%v err=%v", definition, err)
			}
		})
	}
}

func TestRuntimeDefinitionValidatesEnvironmentWithoutCanonicalizing(t *testing.T) {
	const cwd = "/private/work"
	alpha := mustEnvironment(t, "ALPHA", "value")
	beta := mustEnvironment(t, "BETA", "value")
	pwd := mustEnvironment(t, "PWD", cwd)
	for _, tc := range []struct {
		name      string
		env       []ports.EnvironmentVariable
		wantError string
	}{
		{name: "unsorted without PWD", env: []ports.EnvironmentVariable{beta, alpha}},
		{name: "unsorted with PWD", env: []ports.EnvironmentVariable{pwd, beta, alpha}},
		{name: "duplicate name", env: []ports.EnvironmentVariable{alpha, beta, alpha}, wantError: "unique names"},
		{name: "duplicate PWD", env: []ports.EnvironmentVariable{pwd, alpha, pwd}, wantError: "unique names"},
		{name: "mismatched PWD", env: []ports.EnvironmentVariable{mustEnvironment(t, "PWD", "/private/other")}, wantError: "PWD must exactly equal working directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const executable = "/private/bin/grok"
			definition, err := NewRuntimeDefinition(FamilyGrok, "grok-logic", "", executable, "", "", []string{executable}, tc.env, cwd, time.Second)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("environment validation = %v, want %s", err, tc.wantError)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(definition.Environment(), tc.env) {
				t.Fatalf("definition changed environment order: %v, %v", definition.Environment(), err)
			}
			argv := definition.BaseArgv()
			env := definition.Environment()
			argv[0], env[0] = "/private/other", mustEnvironment(t, "OTHER", "value")
			request, err := ports.NewProcessRequest(definition.Executable(), definition.BaseArgv(), definition.Environment(), cwd, nil, definition.Timeout())
			if err != nil || !reflect.DeepEqual(request.Environment(), []ports.EnvironmentVariable{alpha, beta, pwd}) {
				t.Fatalf("request lost canonical environment: %v, %v", request.Environment(), err)
			}
		})
	}
	executable := "/private/bin/grok\\other"
	if _, err := NewRuntimeDefinition(FamilyGrok, "grok-logic", "", executable, "", "", []string{executable}, nil, cwd, time.Second); err == nil {
		t.Fatal("definition admitted backslash in executable")
	}
}

func qualifiedRuntimeFixture(t *testing.T, f terminalTestFixture, spec ports.ProviderRuntimeSpec, terminal *fakeTerminalSessionRunner, roles ...domain.Role) (*Registry, RuntimeDefinition, CurrentProbeResult) {
	t.Helper()
	definition := testBuildRuntime(t, spec)
	managed := testRuntimeRoot(t, filepath.Join(f.root, "managed"))
	if err := os.MkdirAll(managed.String(), 0o700); err != nil {
		t.Fatal(err)
	}
	base, err := NewManagedNamespaceFactory(filepath.Join(managed.String(), "namespaces"), managed)
	if err != nil {
		t.Fatal(err)
	}
	family := CredentialSourceFamily(spec.Family)
	policy, err := RuntimeSafetyPolicyForFamily(family)
	if err != nil {
		t.Fatal(err)
	}
	if family == CredentialSourceGrok {
		if err := os.WriteFile(filepath.Join(f.credRoot.String(), "auth.json"), []byte("fixture-only"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	factory, err := NewCredentialProjectingNamespaceFactoryWithPolicies(base, f.nativeHome.String(),
		map[string]CredentialSourceFamily{spec.Instance: family}, map[string]RuntimeSafetyPolicy{spec.Instance: policy})
	if err != nil {
		t.Fatal(err)
	}
	runner := &neutralVersionProbeRunner{observations: []ports.ProcessObservation{
		testProcessObservation(t, []byte("grok 1.0.89 (abcdef123456)\n"), nil, ports.ProcessTerminationExited, 0),
	}}
	verifier := testSpawnVerifier{}
	ctx := t.Context()
	registry, err := NewProductionRegistryWithTerminalRunner(ctx, runner, terminal, factory, verifier, definition)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if receipt, err := registry.Close(context.Background()); err != nil || !receipt.Valid() {
			t.Errorf("cleanup fixture registry: %v", err)
		}
	})
	ns, ok := registry.QualificationNamespace(spec.Instance)
	if !ok {
		t.Fatal("qualification namespace missing")
	}
	if len(roles) == 0 {
		roles = []domain.Role{domain.RoleLogic}
	}
	fixtures := make([]ProbeFixtureLease, 0, len(roles))
	for index, role := range roles {
		dir := filepath.Join(f.root, fmt.Sprintf("snapshot-%032x", index))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		identity, err := ports.NewWorkspaceSnapshotIdentity(dir, filepath.Base(dir), "sha256:"+strings.Repeat("a", 64), "fixture-policy", 1, 1, 10, 1)
		if err != nil {
			t.Fatal(err)
		}
		root, err := ports.NewValidatedWorkspaceRoot(dir, identity)
		if err != nil {
			t.Fatal(err)
		}
		fixtures = append(fixtures, &currentProbeFixture{root: root, identity: identity, role: role})
	}
	invocations := 0
	terminal.runFunc = func(_ context.Context, req ports.TerminalExecutionRequest) (ports.TerminalExecutionObservation, error) {
		fixture := fixtures[invocations]
		invocations++
		boundary, _ := req.Process().LiveReadOnlyBoundary()
		path := findStagedOutputPath(t, boundary.WritableRoot().String(), stagedProbeOutputFilename)
		body := fmt.Sprintf("{\"root\":\"nonce\",\"link\":\"linked\",\"role\":%q}", fixture.Role())
		if family == CredentialSourceZCode {
			body += "\n" + terminalCompletionNoncePrefix + extractPromptNonce(t, req.PromptFilePath().String()) + "\n"
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return makeTerminalSessionObservation(t, terminal, req, ports.TerminalExecutionObservationInput{
			ProgramStatus: ports.TerminalProgramStatusDone, TurnCount: 1,
		}, ports.ProcessTerminationExited, 0, true, nil, nil), nil
	}
	probe, err := NewCurrentProbeWithTerminalRunner(runner, verifier, terminal)
	if err != nil {
		t.Fatal(err)
	}
	request := CurrentProbeRequest{Definition: definition, Namespace: ns, Fixture: fixtures[0], Invocation: NativeProbeInvocation{}, Now: time.Now().UTC(), TTL: time.Minute}
	if len(fixtures) > 1 {
		request.RoleFixtures = fixtures[1:]
	}
	result, err := probe.QualifyCurrent(ctx, request)
	if err != nil || invocations != 1 {
		t.Fatalf("qualify %s: %v, terminal calls=%d", spec.Instance, err, invocations)
	}
	if err := registry.BindProviderQualification(definition, runtimeFixtureAuthority(t, result), result.Version, roles[:1]); err != nil {
		t.Fatal(err)
	}
	return registry, definition, result
}

func runtimeFixtureAuthority(t *testing.T, result CurrentProbeResult) CurrentProbeDirectExecutionAuthorityReceipt {
	t.Helper()
	for _, receipt := range result.Receipts {
		if receipt.DirectExecutionAuthority != nil {
			return *receipt.DirectExecutionAuthority
		}
	}
	t.Fatal("current probe did not mint authority")
	return CurrentProbeDirectExecutionAuthorityReceipt{}
}

func testRuntimeRoot(t *testing.T, path string) ports.AnchoredRoot {
	t.Helper()
	root, err := ports.NewAnchoredRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func runtimeFixtureInvocation(t *testing.T, f terminalTestFixture, instance string) ports.ProviderInvocation {
	t.Helper()
	home, err := OpenReviewerHome(f.nativeHome, []byte("fixture guide"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = home.Close() })
	sourceAdapter, err := gittargetadapter.NewLiveSourceAdapter(gittargetadapter.NewExecRunner(), []ports.AnchoredRoot{f.credRoot})
	if err != nil {
		t.Fatal(err)
	}
	selector, err := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	if err != nil {
		t.Fatal(err)
	}
	source, err := sourceAdapter.OpenLiveSource(t.Context(), f.sourceRoot, selector)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = source.Close() })
	execution, err := ports.NewLiveReviewExecution(t.Context(), source, home, []ports.AnchoredRoot{f.credRoot})
	if err != nil {
		t.Fatal(err)
	}
	invocation, err := ports.NewProviderInvocationInLiveSource(testInvocation(t, instance), execution)
	if err != nil {
		t.Fatal(err)
	}
	return invocation
}

func runtimeFixtureZCodeSpec(t *testing.T, f terminalTestFixture, drift string) ports.ProviderRuntimeSpec {
	t.Helper()
	spec := runtimeSpecForTest(t, FamilyZcode, "zcode-logic")
	app := filepath.Join(f.root, "ZCode.app")
	if err := os.Mkdir(app, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, relative := range []string{".zcode", "Library/Keychains"} {
		if err := os.MkdirAll(filepath.Join(f.nativeHome.String(), relative), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	script := strings.ReplaceAll(fixtureZCodePreparationScript(), "/Applications/Fixture ZCode.app", app)
	script = strings.Replace(script, "umask 077\n", "umask 077\n/bin/rm -f \"$3/auth.json\" \"$3/catalog.json\"\n", 1)
	if drift == "account" || drift == "catalog" {
		changed := script
		if drift == "account" {
			changed = strings.ReplaceAll(changed, "synthetic", "another-fixture-account")
			changed = strings.ReplaceAll(changed, zcodeFixtureReceipt(f.root).AccountIdentitySHA256, fmt.Sprintf("%x", sha256.Sum256([]byte("another-fixture-account"))))
		} else {
			catalog := strings.ReplaceAll(zcodeFixtureCatalog, "48", "49")
			changed = strings.ReplaceAll(changed, zcodeFixtureCatalog, catalog)
			changed = strings.ReplaceAll(changed, "catalogRevision\":48", "catalogRevision\":49")
			changed = strings.ReplaceAll(changed, zcodeFixtureReceipt(f.root).CatalogSHA256, fmt.Sprintf("%x", sha256.Sum256([]byte(catalog))))
		}
		script = "#!/bin/sh\nif [ -f \"$HOME/task107-drift\" ]; then\n" + changed + "else\n" + script + "fi\n"
	}
	pkg := fixtureZCodePackage(t, script)
	spec.Executable, spec.ExecutableSHA256 = pkg.Launcher.Path, pkg.Launcher.SHA256
	spec.Launcher, spec.LauncherSHA256 = spec.Executable, spec.ExecutableSHA256
	spec.ZCodeCompanion.Executable, spec.ZCodeCompanion.ExecutableSHA256 = spec.Executable, spec.ExecutableSHA256
	spec.ZCodeCompanion.PackageSHA256, spec.ZCodeCompanion.AppBundle, spec.ZCodeCompanion.BundleOverride = pkg.PackageSHA256, app, app
	return spec
}

func TestZCodeRegistryRejectsPostQualificationDesktopDrift(t *testing.T) {
	for _, drift := range []string{"bundle", "account", "catalog"} {
		t.Run(drift, func(t *testing.T) {
			f := newTerminalTestFixture(t)
			spec := runtimeFixtureZCodeSpec(t, f, drift)
			terminal := &fakeTerminalSessionRunner{identity: defaultFakeTerminalIdentity(t)}
			registry, definition, _ := qualifiedRuntimeFixture(t, f, spec, terminal)
			key := definition.FamilyQualificationKey()
			if drift == "bundle" {
				if err := os.Chmod(spec.ZCodeCompanion.AppBundle, 0o777); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(filepath.Join(f.nativeHome.String(), "task107-drift"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			calls := len(terminal.requests)
			terminal.runFunc = func(context.Context, ports.TerminalExecutionRequest) (ports.TerminalExecutionObservation, error) {
				t.Fatal("Desktop drift reached review pane")
				return ports.TerminalExecutionObservation{}, nil
			}
			_, err := registry.Observe(t.Context(), runtimeFixtureInvocation(t, f, spec.Instance))
			requireProviderDiagnosticCause(t, err, domain.DiagnosticCauseProviderOwnershipViolation)
			if len(terminal.requests) != calls || definition.FamilyQualificationKey() != key {
				t.Fatal("runtime drift altered the qualification group or started a pane")
			}
			if drift != "bundle" {
				cause := err
				for cause != nil && !strings.Contains(cause.Error(), "qualified desktop account or catalog identity drift") {
					cause = errors.Unwrap(cause)
				}
				if cause == nil {
					t.Fatalf("valid changed preparation stopped at the wrong check: %v", err)
				}
			}
		})
	}
}

func TestGrokRegistryRejectsPostQualificationCredentialDrift(t *testing.T) {
	for _, drift := range []string{"original source", "projected mode"} {
		t.Run(drift, func(t *testing.T) {
			f := newTerminalTestFixture(t)
			spec := runtimeSpecForTest(t, FamilyGrok, "grok-logic")
			terminal := &fakeTerminalSessionRunner{identity: defaultFakeTerminalIdentity(t)}
			registry, _, _ := qualifiedRuntimeFixture(t, f, spec, terminal)
			lease := registry.namespaces[spec.Instance].(*namespaceLease)
			projected := filepath.Join(lease.root, "home", ".grok", "auth.json")
			if drift == "original source" {
				if err := os.WriteFile(filepath.Join(f.credRoot.String(), "auth.json"), []byte("changed-only"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Chmod(projected, 0o644); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(projected, 0o600) })
			}
			calls := len(terminal.requests)
			terminal.runFunc = func(context.Context, ports.TerminalExecutionRequest) (ports.TerminalExecutionObservation, error) {
				t.Fatal("credential drift reached review pane")
				return ports.TerminalExecutionObservation{}, nil
			}
			_, err := registry.Observe(t.Context(), runtimeFixtureInvocation(t, f, spec.Instance))
			requireProviderDiagnosticCause(t, err, domain.DiagnosticCauseWorkspaceRevalidationFailed)
			if len(terminal.requests) != calls {
				t.Fatal("credential drift started a review pane")
			}
		})
	}
}

func TestRegistryRetriesOnlyFailedTerminalLabel(t *testing.T) {
	for _, family := range []string{FamilyZcode, FamilyGrok} {
		t.Run(family, func(t *testing.T) {
			f := newTerminalTestFixture(t)
			spec := runtimeSpecForTest(t, family, family+"-logic")
			if family == FamilyZcode {
				spec = runtimeFixtureZCodeSpec(t, f, "")
			}
			terminal := &fakeTerminalSessionRunner{identity: defaultFakeTerminalIdentity(t)}
			registry, _, _ := qualifiedRuntimeFixture(t, f, spec, terminal)
			peerFixture := newTerminalTestFixture(t)
			peerSpec := runtimeSpecForTest(t, FamilyGrok, "grok-security")
			peer, _, _ := qualifiedRuntimeFixture(t, peerFixture, peerSpec, terminal)
			target := [2]string{terminalRegistryLabelKey, registry.terminalGeneration}
			peerRoot := peer.namespaces[peerSpec.Instance].(*namespaceLease).root
			targetRoot := registry.namespaces[spec.Instance].(*namespaceLease).root
			if registry.terminalGeneration == peer.terminalGeneration {
				t.Fatal("peer shares target label")
			}
			drainErr := errors.New("fixture label drain unavailable")
			terminal.drainErr = drainErr
			receipt, err := registry.Close(t.Context())
			terminal.drainErr = nil
			if !errors.Is(err, drainErr) || receipt.Valid() || !registry.closed || registry.terminalDrained {
				t.Fatalf("close lost failed drain state or error: %v", err)
			}
			if _, err := os.Stat(targetRoot); err != nil {
				t.Fatalf("drain failure removed its owned namespace: %v", err)
			}
			receipt, err = registry.Close(t.Context())
			if err != nil || !receipt.Valid() || !reflect.DeepEqual(terminal.drainCalls, [][2]string{target, target}) || terminal.closeCalls != 0 {
				t.Fatalf("unexpected retry: receipt=%v err=%v calls=%v close=%d", receipt.Valid(), err, terminal.drainCalls, terminal.closeCalls)
			}
			if _, err := os.Stat(peerRoot); err != nil {
				t.Fatalf("target drained its peer namespace: %v", err)
			}
		})
	}
}

func TestRuntimeFamilyQualificationSharing(t *testing.T) {
	for _, family := range []string{FamilyZcode, FamilyGrok} {
		t.Run(family, func(t *testing.T) {
			f := newTerminalTestFixture(t)
			spec := runtimeSpecForTest(t, family, family+"-logic")
			if family == FamilyZcode {
				spec = runtimeFixtureZCodeSpec(t, f, "")
			}
			terminal := &fakeTerminalSessionRunner{identity: defaultFakeTerminalIdentity(t)}
			roles := []domain.Role{domain.RoleLogic, domain.RoleSecurity}
			registry, source, result := qualifiedRuntimeFixture(t, f, spec, terminal, roles...)
			destinationSpec := spec
			destinationSpec.Instance, destinationSpec.ProfileID, destinationSpec.Timeout = family+"-security", family+"-security", 2*time.Minute
			destination := testBuildRuntime(t, destinationSpec)
			key := source.FamilyQualificationKey()
			ns, _ := registry.QualificationNamespace(spec.Instance)
			authority := runtimeFixtureAuthority(t, result)
			destinationRoles := []domain.Role{domain.RoleSecurity}
			calls := len(terminal.requests)
			derive := func(to RuntimeDefinition) (ports.ProviderDirectExecutionAuthority, error) {
				return DeriveEquivalentRouteDirectExecutionAuthority(authority, source, to, result.Version, ns.Generation(), "sibling-generation", roles[:1], destinationRoles)
			}
			derived, err := derive(destination)
			if key == "" || key != destination.FamilyQualificationKey() || err != nil ||
				derived.AuthorityID() == authority.AuthorityID() ||
				!derived.Matches(destination, result.Version, "sibling-generation", destinationRoles) ||
				derived.Matches(destination, result.Version, ns.Generation(), destinationRoles) ||
				derived.Matches(source, result.Version, "sibling-generation", destinationRoles) ||
				derived.Matches(destination, result.Version, "sibling-generation", []domain.Role{domain.RoleLogic}) ||
				len(terminal.requests) != calls {
				t.Fatalf("equivalent sibling did not derive independent authority from one family probe: %v", err)
			}
			mutations := map[string]func(*ports.ProviderRuntimeSpec){}
			if family == FamilyZcode {
				mutations["model"] = func(s *ports.ProviderRuntimeSpec) { s.ZCodeModel = "account:zai-individual-coding-plan/GLM-5.3" }
				mutations["effort"] = func(s *ports.ProviderRuntimeSpec) { s.ZCodeReasoningEffort = "high" }
				mutations["package"] = func(s *ports.ProviderRuntimeSpec) { s.ZCodeCompanion.PackageSHA256 = strings.Repeat("e", 64) }
			} else {
				mutations["model"] = func(s *ports.ProviderRuntimeSpec) { s.GrokModel = "grok-4.5" }
				mutations["effort"] = func(s *ports.ProviderRuntimeSpec) { s.GrokReasoningEffort = "low" }
			}
			for name, change := range mutations {
				t.Run(name, func(t *testing.T) {
					changed := destinationSpec
					change(&changed)
					definition := testBuildRuntime(t, changed)
					if definition.FamilyQualificationKey() == key {
						t.Fatal("changed definition shares qualification key")
					}
					if _, err := derive(definition); err == nil {
						t.Fatal("adapter derived authority across distinct profiles")
					}
				})
			}
		})
	}
}
func TestFamilyRuntimeProfileKeyRejectsCapabilityRelevantMutations(t *testing.T) {
	base := testBuildRuntime(t, runtimeSpecForTest(t, FamilyZcode, "zcode-logic"))
	baseKey := base.FamilyQualificationKey()
	sibling := base
	sibling.instance, sibling.profileID, sibling.version, sibling.timeout = "zcode-security", "zcode-security", "0.2.1", 2*time.Minute
	if sibling.FamilyQualificationKey() != baseKey {
		t.Fatal("equivalent ZCode siblings did not share the family profile key")
	}

	for name, mutate := range map[string]func(*RuntimeDefinition){
		"companion-package-digest":    func(d *RuntimeDefinition) { d.zcodeCompanion.PackageSHA256 = strings.Repeat("d", 64) },
		"companion-bundle":            func(d *RuntimeDefinition) { d.zcodeCompanion.AppBundle = "/private/Other.app" },
		"transport-index":             func(d *RuntimeDefinition) { d.transport.argvIndex++ },
		"base-argv":                   func(d *RuntimeDefinition) { d.baseArgv = append(append([]string(nil), d.baseArgv...), "--other") },
		"transport-ref":               func(d *RuntimeDefinition) { d.transport.reference = "@other.md" },
		"working-dir":                 func(d *RuntimeDefinition) { d.workingDirectory = "/private/other" },
		"executable":                  func(d *RuntimeDefinition) { d.executable = "/private/bin/other-node" },
		"launcher":                    func(d *RuntimeDefinition) { d.launcher = "/private/bin/other-launcher" },
		"zcode-model":                 func(d *RuntimeDefinition) { d.zcodeModel = "account:zai-individual-coding-plan/GLM-5.3-Flash" },
		"zcode-reasoning-effort":      func(d *RuntimeDefinition) { d.zcodeReasoningEffort = "high" },
		"zcode-provider-config":       func(d *RuntimeDefinition) { d.zcodeProviderConfig = "/private/other/zcode-builtin.json" },
		"zcode-provider-config-sha":   func(d *RuntimeDefinition) { d.zcodeProviderConfigSHA256 = "sha256:" + strings.Repeat("d", 64) },
		"application-version":         func(d *RuntimeDefinition) { d.applicationVersion = "3.19.0" },
		"application-metadata":        func(d *RuntimeDefinition) { d.applicationMetadata = "/private/other/Info.plist" },
		"application-metadata-sha256": func(d *RuntimeDefinition) { d.applicationMetadataSHA256 = "sha256:" + strings.Repeat("e", 64) },
		"safety-policy":               func(d *RuntimeDefinition) { d.runtimeSafetyPolicyIdentity = "other-policy" },
		"lifecycle": func(d *RuntimeDefinition) {
			lifecycle, err := ports.NewBoundedPostOutputLifecycle(ports.ProcessOutputFramingTerminalJSONObject, time.Second, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			d.postOutputLifecycle = lifecycle
			d.hasPostOutputLifecycle = true
		},
		"environment": func(d *RuntimeDefinition) {
			d.environment = append(append([]ports.EnvironmentVariable(nil), d.environment...), mustEnvironment(t, "MULGAE_TEST", "1"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			mutated := base
			mutate(&mutated)
			if mutated.FamilyQualificationKey() == baseKey {
				t.Fatalf("family profile key ignored %s mutation", name)
			}
		})
	}
}
