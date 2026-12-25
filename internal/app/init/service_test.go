package init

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

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"

	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type testClock struct{}

func (testClock) Now() time.Time { return time.Date(2026, 7, 20, 0, 0, 0, 0, time.UTC) }

type testResultPrevalidator struct{ err error }

func (validator testResultPrevalidator) PrevalidateInitOutcome(_ context.Context, outcome PrevalidatedOutcome) error {
	if validator.err != nil {
		return validator.err
	}
	return outcome.Result.Validate()
}

type testInspector struct{ absent bool }

type kimiHomeInspector struct {
	testInspector
	home string
}

func (inspector kimiHomeInspector) KimiCodeHome() (string, error) { return inspector.home, nil }

func (testInspector) ObservePlatform(context.Context) (ports.PlatformObservation, error) {
	return ports.NewPlatformObservation("darwin", "arm64")
}
func (inspector testInspector) ObserveExecutable(_ context.Context, name string) (ports.ExecutableObservation, error) {
	if inspector.absent || name == "kimi" || name == "node" || name == "grok" || !filepath.IsAbs(name) {
		return ports.NewExecutableObservation(name, false, "", "", "")
	}
	return ports.NewExecutableObservation(name, true, name, "", "")
}
func (inspector testInspector) ObserveExecutableIdentity(ctx context.Context, name string) (ports.ExecutableObservation, error) {
	return inspector.ObserveExecutable(ctx, name)
}
func (inspector testInspector) ObserveReadableFileIdentity(_ context.Context, name string) (ports.FileIdentityObservation, error) {
	if inspector.absent || !filepath.IsAbs(name) {
		return ports.NewFileIdentityObservation(name, false, "", "")
	}
	return ports.NewFileIdentityObservation(name, true, name, "")
}
func (inspector testInspector) ObserveZCodeCompanion(_ context.Context, bundle string, _ ...string) (ports.ZCodeCompanionObservation, error) {
	if inspector.absent {
		return ports.ZCodeCompanionObservation{}, nil
	}
	override := bundle
	if bundle == "" {
		bundle = reviewrun.ZCodeAppBundle
	}
	return ports.ZCodeCompanionObservation{
		Executable: "/private/bin/herdr-zcode", ExecutableSHA256: "sha256:" + strings.Repeat("a", 64), PackageSHA256: strings.Repeat("b", 64),
		Version: "0.2.0", AppVersion: "4.0.0", AppBundle: bundle, BundleOverride: override, MinimumAppVersion: "3.18.2",
	}, nil
}

func (testInspector) ObserveNativeHomeIdentity(context.Context, string) (ports.NativeHomeLaunchAuthority, error) {
	return ports.NativeHomeLaunchAuthority{}, nil
}
func (testInspector) ObservePermission(context.Context, ports.AnchoredRoot, ports.SafeRelativePath) (ports.PermissionObservation, error) {
	return ports.PermissionObservation{}, errors.New("unused")
}

type scopedDiscoveryInspector struct {
	desktopVersion   string
	calls            []string
	readableCalls    []string
	legacyCalls      []string
	observations     map[string]ports.ExecutableObservation
	fileObservations map[string]ports.FileIdentityObservation
	errors           map[string]error
	kimiHomeErr      error
}

func (inspector *scopedDiscoveryInspector) ObservePlatform(context.Context) (ports.PlatformObservation, error) {
	return ports.NewPlatformObservation("darwin", "arm64")
}
func (inspector *scopedDiscoveryInspector) ObserveExecutable(_ context.Context, name string) (ports.ExecutableObservation, error) {
	inspector.legacyCalls = append(inspector.legacyCalls, name)
	return ports.ExecutableObservation{}, errors.New("legacy executable observation must not run")
}
func (inspector *scopedDiscoveryInspector) ObserveExecutableIdentity(_ context.Context, name string) (ports.ExecutableObservation, error) {
	inspector.calls = append(inspector.calls, name)
	if err := inspector.errors[name]; err != nil {
		return ports.ExecutableObservation{}, err
	}
	if observation, ok := inspector.observations[name]; ok {
		return observation, nil
	}
	return ports.NewExecutableObservation(name, false, "", "", "")
}
func (inspector *scopedDiscoveryInspector) ObserveReadableFileIdentity(_ context.Context, name string) (ports.FileIdentityObservation, error) {
	inspector.readableCalls = append(inspector.readableCalls, name)
	if err := inspector.errors[name]; err != nil {
		return ports.FileIdentityObservation{}, err
	}
	if observation, ok := inspector.fileObservations[name]; ok {
		return observation, nil
	}
	return ports.NewFileIdentityObservation(name, false, "", "")
}
func (inspector *scopedDiscoveryInspector) ObserveZCodeCompanion(ctx context.Context, bundle string, excluded ...string) (ports.ZCodeCompanionObservation, error) {
	inspector.calls = append(inspector.calls, "herdr-zcode:"+bundle)
	if err := inspector.errors[bundle]; err != nil {
		return ports.ZCodeCompanionObservation{}, err
	}
	observed, err := testInspector{}.ObserveZCodeCompanion(ctx, bundle, excluded...)
	if inspector.desktopVersion != "" {
		observed.AppVersion = inspector.desktopVersion
		observed.DesktopBelowMinimum = true
	}
	return observed, err
}

func (*scopedDiscoveryInspector) ObserveNativeHomeIdentity(context.Context, string) (ports.NativeHomeLaunchAuthority, error) {
	return ports.NativeHomeLaunchAuthority{}, nil
}
func (inspector *scopedDiscoveryInspector) KimiCodeHome() (string, error) {
	return "", inspector.kimiHomeErr
}
func (*scopedDiscoveryInspector) ObservePermission(context.Context, ports.AnchoredRoot, ports.SafeRelativePath) (ports.PermissionObservation, error) {
	return ports.PermissionObservation{}, errors.New("unused")
}

type testAttestor struct{}

func (testAttestor) Attest(_ context.Context, request ports.ConfigLocalityRequest) (ports.ConfigLocalityContext, error) {
	device, inode, uid, mode := request.Config().RootIdentity()
	return ports.NewConfigLocalityContext("repo", device, inode, uid, mode, "head", "tree", "sha256:index", 0, false, []string{"head"}, request.Config(), ports.ParsedTargetProof{SHA256: "sha256:target", PrivatePathFree: true})
}

type scriptedAttestor struct {
	attestCalls      int
	revalidateCalls  int
	failAttestAt     int
	failRevalidateAt int
}

type finalConfigMutatingAttestor struct {
	path    string
	mutated bool
}

func (attestor *finalConfigMutatingAttestor) Attest(ctx context.Context, request ports.ConfigLocalityRequest) (ports.ConfigLocalityContext, error) {
	return (testAttestor{}).Attest(ctx, request)
}
func (attestor *finalConfigMutatingAttestor) Revalidate(ctx context.Context, request ports.ConfigLocalityRequest, expected ports.ConfigLocalityContext) error {
	if err := (testAttestor{}).Revalidate(ctx, request, expected); err != nil {
		return err
	}
	if request.Config().Present() && !attestor.mutated {
		attestor.mutated = true
		return os.WriteFile(attestor.path, []byte("version: 3\n"), 0o600)
	}
	return nil
}

func (attestor *scriptedAttestor) Attest(ctx context.Context, request ports.ConfigLocalityRequest) (ports.ConfigLocalityContext, error) {
	attestor.attestCalls++
	if attestor.attestCalls == attestor.failAttestAt {
		return ports.ConfigLocalityContext{}, errors.New("injected attest failure")
	}
	return (testAttestor{}).Attest(ctx, request)
}
func (attestor *scriptedAttestor) Revalidate(ctx context.Context, request ports.ConfigLocalityRequest, expected ports.ConfigLocalityContext) error {
	attestor.revalidateCalls++
	if attestor.revalidateCalls == attestor.failRevalidateAt {
		return errors.New("injected revalidation failure")
	}
	return (testAttestor{}).Revalidate(ctx, request, expected)
}
func (attestor testAttestor) Revalidate(ctx context.Context, request ports.ConfigLocalityRequest, expected ports.ConfigLocalityContext) error {
	actual, err := attestor.Attest(ctx, request)
	if err != nil {
		return err
	}
	if !actual.Equal(expected) {
		return errors.New("drift")
	}
	return nil
}

type testInstaller struct {
	rootError         bool
	existing          bool
	installError      error
	localInstallError error
	prepareCalls      int
	installCalls      int
}

type afterInstallTestInstaller struct {
	delegate *testInstaller
	after    func(ports.AnchoredRoot, []byte) error
}

type afterPrepareTestInstaller struct {
	delegate *testInstaller
	after    func(ports.AnchoredRoot) error
}

func (installer *afterPrepareTestInstaller) PrepareConfigDirectory(ctx context.Context, root ports.AnchoredRoot) (ports.ConfigDirectoryReceipt, error) {
	receipt, err := installer.delegate.PrepareConfigDirectory(ctx, root)
	if err == nil && installer.after != nil {
		err = installer.after(root)
	}
	return receipt, err
}
func (installer *afterPrepareTestInstaller) InstallConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	return installer.delegate.InstallConfig(ctx, root, prepared, data)
}
func (installer *afterPrepareTestInstaller) InstallConfigBundle(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, project, local []byte) (ports.ConfigInstallReceipt, error) {
	return installer.delegate.InstallConfigBundle(ctx, root, prepared, project, local)
}
func (installer *afterPrepareTestInstaller) InstallLocalConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	return installer.delegate.InstallLocalConfig(ctx, root, prepared, data)
}
func (installer *afterPrepareTestInstaller) RefreshLocalConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	return installer.delegate.RefreshLocalConfig(ctx, root, prepared, data)
}

func (installer *afterInstallTestInstaller) PrepareConfigDirectory(ctx context.Context, root ports.AnchoredRoot) (ports.ConfigDirectoryReceipt, error) {
	return installer.delegate.PrepareConfigDirectory(ctx, root)
}
func (installer *afterInstallTestInstaller) InstallConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	receipt, err := installer.delegate.InstallConfig(ctx, root, prepared, data)
	if err == nil && installer.after != nil {
		err = installer.after(root, data)
	}
	return receipt, err
}
func (installer *afterInstallTestInstaller) InstallConfigBundle(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, project, local []byte) (ports.ConfigInstallReceipt, error) {
	receipt, err := installer.delegate.InstallConfigBundle(ctx, root, prepared, project, local)
	if err == nil && installer.after != nil {
		err = installer.after(root, local)
	}
	return receipt, err
}
func (installer *afterInstallTestInstaller) InstallLocalConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	receipt, err := installer.delegate.InstallLocalConfig(ctx, root, prepared, data)
	if err == nil && installer.after != nil {
		err = installer.after(root, data)
	}
	return receipt, err
}
func (installer *afterInstallTestInstaller) RefreshLocalConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	return installer.delegate.RefreshLocalConfig(ctx, root, prepared, data)
}

func (installer *testInstaller) PrepareConfigDirectory(_ context.Context, root ports.AnchoredRoot) (ports.ConfigDirectoryReceipt, error) {
	installer.prepareCalls++
	created := !installer.existing
	if created {
		if err := os.Mkdir(filepath.Join(root.String(), ".mulgae"), 0o700); err != nil {
			return ports.ConfigDirectoryReceipt{}, err
		}
	}
	source, err := adapterconfig.NewLocalConfigSource(root, true)
	if err != nil {
		return ports.ConfigDirectoryReceipt{}, err
	}
	identity, err := source.Observation().DirectoryIdentity()
	if err != nil {
		return ports.ConfigDirectoryReceipt{}, err
	}
	receipt, err := ports.NewVerifiedConfigDirectoryReceipt(created, identity)
	if err != nil {
		return ports.ConfigDirectoryReceipt{}, err
	}
	if installer.rootError {
		return receipt, ports.NewConfigInstallError(ports.ConfigInstallStageRootSync, ports.ConfigDestinationAbsent, errors.New("sync"))
	}
	return receipt, nil
}
func (installer *testInstaller) InstallConfig(_ context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	installer.installCalls++
	expected, ok := prepared.Identity()
	if !ok {
		return ports.ConfigInstallReceipt{}, errors.New("missing prepared identity")
	}
	source, err := adapterconfig.NewLocalConfigSource(root, true)
	if err != nil {
		return ports.ConfigInstallReceipt{}, err
	}
	actual, err := source.Observation().DirectoryIdentity()
	if err != nil || !actual.Equal(expected) {
		return ports.ConfigInstallReceipt{}, errors.New("prepared identity changed")
	}
	if installer.installError != nil {
		return ports.ConfigInstallReceipt{}, installer.installError
	}
	path := filepath.Join(root.String(), ".mulgae", "config.yaml")
	if _, err := os.Lstat(path); err == nil {
		return ports.ConfigInstallReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStageCollision, ports.ConfigDestinationPresent, os.ErrExist)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return ports.ConfigInstallReceipt{}, err
	}
	installed, err := adapterconfig.NewLocalConfigSource(root, false)
	if err != nil {
		return ports.ConfigInstallReceipt{}, err
	}
	configIdentity, err := installed.Observation().InstalledConfigIdentity()
	if err != nil {
		return ports.ConfigInstallReceipt{}, err
	}
	return ports.NewVerifiedConfigInstallReceipt(expected, configIdentity)
}

func (installer *testInstaller) InstallConfigBundle(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, project, local []byte) (ports.ConfigInstallReceipt, error) {
	if installer.installError != nil {
		return ports.ConfigInstallReceipt{}, installer.installError
	}
	if err := os.WriteFile(filepath.Join(root.String(), ".mulgae", "config.yaml"), project, 0o600); err != nil {
		return ports.ConfigInstallReceipt{}, err
	}
	directory, ok := prepared.Identity()
	if !ok {
		return ports.ConfigInstallReceipt{}, errors.New("missing prepared identity")
	}
	_, _, uid, _ := directory.PrivateDirectory()
	sum := sha256.Sum256(project)
	projectIdentity, err := ports.NewConfigFileIdentity(1, 1, uid, 0o600, 1, int64(len(project)), fmt.Sprintf("sha256:%x", sum))
	if err != nil {
		return ports.ConfigInstallReceipt{}, err
	}
	projectReceipt, err := ports.NewVerifiedConfigInstallReceipt(directory, projectIdentity)
	if err != nil {
		return ports.ConfigInstallReceipt{}, err
	}
	localReceipt, err := installer.InstallLocalConfig(ctx, root, prepared, local)
	if err == nil || localReceipt.Installed() {
		return localReceipt, err
	}
	return projectReceipt, ports.NewConfigInstallError(ports.ConfigInstallStageBundlePartial, ports.ConfigDestinationPresent, err)
}

func (installer *testInstaller) InstallLocalConfig(_ context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	installer.installCalls++
	if installer.localInstallError != nil {
		return ports.ConfigInstallReceipt{}, installer.localInstallError
	}
	if installer.installError != nil {
		return ports.ConfigInstallReceipt{}, installer.installError
	}
	path := filepath.Join(root.String(), ".mulgae", "local.yaml")
	if _, err := os.Lstat(path); err == nil {
		return ports.ConfigInstallReceipt{}, ports.NewConfigInstallError(ports.ConfigInstallStageCollision, ports.ConfigDestinationPresent, os.ErrExist)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return ports.ConfigInstallReceipt{}, err
	}
	installed, err := adapterconfig.NewLocalConfigSource(root, false)
	if err != nil {
		return ports.ConfigInstallReceipt{}, err
	}
	identity, err := installed.Observation().InstalledConfigIdentity()
	if err != nil {
		return ports.ConfigInstallReceipt{}, err
	}
	expected, _ := prepared.Identity()
	return ports.NewVerifiedConfigInstallReceipt(expected, identity)
}

func (installer *testInstaller) RefreshLocalConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	if err := os.Remove(filepath.Join(root.String(), ".mulgae", "local.yaml")); err != nil {
		return ports.ConfigInstallReceipt{}, err
	}
	return installer.InstallLocalConfig(ctx, root, prepared, data)
}

func TestInitializeProjectReportsAndRecoversSharedOnlyPartialInstall(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.Chmod(rootPath, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := ports.NewAnchoredRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	installer := &testInstaller{localInstallError: ports.NewConfigInstallError(ports.ConfigInstallStagePreinstall, ports.ConfigDestinationAbsent, errors.New("injected local write failure"))}
	service, err := NewService(installer, testInspector{}, testAttestor{}, testResultPrevalidator{}, testClock{}, adapterconfig.SourceFactory{}, adapterconfig.YAMLCodec{}, builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	result, initErr := service.InitializeProject(context.Background(), grokInitRequest(root))
	var failure *Failure
	if initErr == nil || !errors.As(initErr, &failure) || failure.Code() != "init_local_write_failed" || failure.Class() != domain.FailureArtifact || !failure.Retryable() {
		t.Fatalf("failure = %#v, %v", failure, initErr)
	}
	if result.WriteState != "project_committed_local_missing" || result.DestinationState != ports.ConfigDestinationPresent || result.Committed {
		t.Fatalf("partial result = %#v", result)
	}
	if _, err := os.Stat(filepath.Join(rootPath, ".mulgae", "config.yaml")); err != nil {
		t.Fatalf("shared project policy missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(rootPath, ".mulgae", "local.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("local config exists after partial install: %v", err)
	}

	installer.localInstallError = nil
	installer.existing = true
	recovered, recoverErr := service.InitializeProject(context.Background(), grokInitRequest(root))
	if recoverErr != nil || !recovered.Committed || recovered.WriteState != "committed" {
		t.Fatalf("shared-only recovery = %#v, %v", recovered, recoverErr)
	}
	if _, err := os.Stat(filepath.Join(rootPath, ".mulgae", "local.yaml")); err != nil {
		t.Fatalf("recovered local config missing: %v", err)
	}
}

func TestInitializeProjectPrevalidationFailureDoesNotMutateFilesystem(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.Chmod(rootPath, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := ports.NewAnchoredRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	installer := &testInstaller{}
	service, err := NewService(installer, testInspector{}, testAttestor{}, testResultPrevalidator{err: errors.New("schema rejected result")}, testClock{}, adapterconfig.SourceFactory{}, adapterconfig.YAMLCodec{}, builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	result, initErr := service.InitializeProject(context.Background(), InitializeProjectRequest{
		ProjectRoot: root,
		ProjectName: "project",
		NativeHome:  "/Users/test",
		Selection:   Selection{Mode: SelectionSelected, ProviderIDs: []string{"grok"}},
		Overrides:   Overrides{GrokExecutable: "/bin/grok"},
	})
	if initErr == nil {
		t.Fatal("prevalidation failure was accepted")
	}
	var failure *Failure
	if !errors.As(initErr, &failure) || failure.Code() != "init_result_prevalidation_failed" {
		t.Fatalf("error = %v", initErr)
	}
	if result.WriteState != "not_attempted" || result.DestinationState != ports.ConfigDestinationNotObserved {
		t.Fatalf("result = %#v", result)
	}
	if installer.prepareCalls != 0 || installer.installCalls != 0 {
		t.Fatalf("installer calls = prepare %d install %d", installer.prepareCalls, installer.installCalls)
	}
	if _, err := os.Lstat(filepath.Join(rootPath, ".mulgae")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("prevalidation mutated .mulgae: %v", err)
	}
}

func TestInitializeProjectSupportsAllThreeSelectedSubsets(t *testing.T) {
	appBundle := filepath.Join(t.TempDir(), "ZCode.app")
	for mask := 1; mask < 4; mask++ {
		rootPath := t.TempDir()
		_ = os.Chmod(rootPath, 0o700)
		root, _ := ports.NewAnchoredRoot(rootPath)
		ids := []string{}
		overrides := Overrides{}
		if mask&1 != 0 {
			ids = append(ids, "zcode")
			overrides.ZCodeAppBundle = appBundle
		}
		if mask&2 != 0 {
			ids = append(ids, "grok")
			overrides.GrokExecutable = "/bin/grok"
		}
		service, err := NewService(&testInstaller{}, testInspector{}, testAttestor{}, testResultPrevalidator{}, testClock{}, adapterconfig.SourceFactory{}, adapterconfig.YAMLCodec{}, builtin.NewCatalog())
		if err != nil {
			t.Fatal(err)
		}
		result, err := service.InitializeProject(context.Background(), InitializeProjectRequest{ProjectRoot: root, ProjectName: "project", NativeHome: "/Users/test", Selection: Selection{Mode: SelectionSelected, ProviderIDs: ids}, Overrides: overrides})
		if err != nil {
			t.Fatalf("mask %d: %v", mask, err)
		}
		if !result.Committed || result.WriteState != "committed" || !reflect.DeepEqual(result.ConfiguredProviderIDs, ids) {
			t.Fatalf("mask %d result=%#v", mask, result)
		}
		decoded, err := readInstalledConfig(rootPath)
		if err != nil || decoded.Version != adapterconfig.ConfigVersion {
			t.Fatalf("mask %d decode config: version=%d err=%v", mask, decoded.Version, err)
		}
		wantRoles, _ := adapterconfig.CanonicalRolesConfigForSelection(testRoleDefaults(), ids, []string{"logic"})
		if !reflect.DeepEqual(decoded.Roles, wantRoles) {
			t.Fatalf("mask %d roles=%#v, want %#v", mask, decoded.Roles, wantRoles)
		}
		for _, family := range ids {
			var timeout string
			switch family {
			case "zcode":
				timeout = decoded.Providers.ZCode.Timeout
			case "grok":
				timeout = decoded.Providers.Grok.Timeout
			}
			if timeout != "60m" {
				t.Fatalf("mask %d %s timeout=%q", mask, family, timeout)
			}
		}
		if decoded.Providers.Grok != nil && (decoded.Providers.Grok.Model != defaultGrokModel || decoded.Providers.Grok.ReasoningEffort != defaultGrokReasoningEffort) {
			t.Fatalf("mask %d Grok defaults=%#v", mask, decoded.Providers.Grok)
		}
	}
}

func TestInitializeProjectDefaultsNewGrokPolicyIndependently(t *testing.T) {
	tests := []struct {
		name         string
		overrides    Overrides
		wantModel    string
		wantEffort   string
		modelSource  string
		effortSource string
	}{
		{name: "both defaults", overrides: Overrides{GrokExecutable: "/bin/grok"}, wantModel: defaultGrokModel, wantEffort: defaultGrokReasoningEffort, modelSource: "mulgae_default", effortSource: "mulgae_default"},
		{name: "model override", overrides: Overrides{GrokExecutable: "/bin/grok", GrokModel: "custom-model", GrokModelSet: true}, wantModel: "custom-model", wantEffort: defaultGrokReasoningEffort, modelSource: "override", effortSource: "mulgae_default"},
		{name: "effort override", overrides: Overrides{GrokExecutable: "/bin/grok", GrokReasoningEffort: "low", GrokReasoningEffortSet: true}, wantModel: defaultGrokModel, wantEffort: "low", modelSource: "mulgae_default", effortSource: "override"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rootPath := t.TempDir()
			_ = os.Chmod(rootPath, 0o700)
			root, _ := ports.NewAnchoredRoot(rootPath)
			service, err := NewService(&testInstaller{}, testInspector{}, testAttestor{}, testResultPrevalidator{}, testClock{}, adapterconfig.SourceFactory{}, adapterconfig.YAMLCodec{}, builtin.NewCatalog())
			if err != nil {
				t.Fatal(err)
			}
			result, err := service.InitializeProject(context.Background(), InitializeProjectRequest{
				ProjectRoot: root, ProjectName: "project", NativeHome: "/Users/test",
				Selection: Selection{Mode: SelectionSelected, ProviderIDs: []string{"grok"}}, Overrides: test.overrides,
			})
			if err != nil {
				t.Fatal(err)
			}
			config, err := readInstalledConfig(rootPath)
			if err != nil {
				t.Fatal(err)
			}
			if config.Providers.Grok.Model != test.wantModel || config.Providers.Grok.ReasoningEffort != test.wantEffort {
				t.Fatalf("Grok policy=%#v", config.Providers.Grok)
			}
			row := result.Discovery[1]
			if row.ModelSource != test.modelSource || row.ReasoningEffortSource != test.effortSource {
				t.Fatalf("Grok provenance=%#v", row)
			}
		})
	}
}

func TestInitializeProjectDefaultsNewZCodePolicyIndependently(t *testing.T) {
	const defaultModel = "account:zai-individual-coding-plan/GLM-5.4"
	const explicitModel = "account:zai-individual-coding-plan/GLM-5.3"
	for _, test := range []struct {
		name, model, effort, modelSource, effortSource string
		overrides                                      Overrides
		auto                                           bool
	}{
		{name: "explicit selection", model: defaultModel, effort: "max", modelSource: "mulgae_default", effortSource: "mulgae_default"},
		{name: "model only", model: explicitModel, effort: "max", modelSource: "override", effortSource: "mulgae_default",
			overrides: Overrides{ZCodeModel: explicitModel, ZCodeModelSet: true}},
		{name: "effort only", model: defaultModel, effort: "high", modelSource: "mulgae_default", effortSource: "override",
			overrides: Overrides{ZCodeReasoningEffort: "high", ZCodeReasoningEffortSet: true}},
		{name: "both overrides", model: explicitModel, effort: "low", modelSource: "override", effortSource: "override",
			overrides: Overrides{ZCodeModel: explicitModel, ZCodeModelSet: true, ZCodeReasoningEffort: "low", ZCodeReasoningEffortSet: true}},
		{name: "automatic selection", model: defaultModel, effort: "max", modelSource: "mulgae_default", effortSource: "mulgae_default", auto: true,
			overrides: Overrides{GrokExecutable: "/bin/grok"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := t.TempDir()
			root, err := ports.NewAnchoredRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			service, err := NewService(&testInstaller{}, testInspector{}, testAttestor{}, testResultPrevalidator{}, testClock{}, adapterconfig.SourceFactory{}, adapterconfig.YAMLCodec{}, builtin.NewCatalog())
			if err != nil {
				t.Fatal(err)
			}
			selection := Selection{Mode: SelectionSelected, ProviderIDs: []string{"zcode"}}
			if test.auto {
				selection = Selection{Mode: SelectionAuto}
			}
			result, err := service.InitializeProject(t.Context(), InitializeProjectRequest{
				ProjectRoot: root, ProjectName: "project", NativeHome: "/Users/test", Selection: selection, Overrides: test.overrides,
			})
			if err != nil || !result.Committed {
				t.Fatalf("fresh init did not commit: %+v / %v", result, err)
			}
			config, err := readInstalledConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			policy := config.Providers.ZCode
			row := result.Discovery[0]
			if policy == nil || policy.Model != test.model || policy.ReasoningEffort != test.effort ||
				row.ModelSource != test.modelSource || row.ReasoningEffortSource != test.effortSource {
				t.Fatalf("fresh ZCode policy = %+v, discovery row = %+v", policy, row)
			}
		})
	}
}

func TestInitializeProjectWritesSelectedProjectRolesAndScalesResourceDefaults(t *testing.T) {
	t.Parallel()
	selections := [][]string{
		{"logic"},
		{"logic", "security"},
		{"logic", "security", "documentation"},
		{"logic", "security", "maintainability", "product", "testing"},
	}
	for _, selected := range selections {
		selected := selected
		t.Run(strings.Join(selected, "-"), func(t *testing.T) {
			rootPath := t.TempDir()
			if err := os.Chmod(rootPath, 0o700); err != nil {
				t.Fatal(err)
			}
			root, err := ports.NewAnchoredRoot(rootPath)
			if err != nil {
				t.Fatal(err)
			}
			service, err := NewService(&testInstaller{}, testInspector{}, testAttestor{}, testResultPrevalidator{}, testClock{}, adapterconfig.SourceFactory{}, adapterconfig.YAMLCodec{}, builtin.NewCatalog())
			if err != nil {
				t.Fatal(err)
			}
			result, err := service.InitializeProject(context.Background(), InitializeProjectRequest{
				ProjectRoot: root, ProjectName: "project", NativeHome: "/Users/test", RoleIDs: selected,
				Selection: Selection{Mode: SelectionSelected, ProviderIDs: []string{"grok"}},
				Overrides: Overrides{GrokExecutable: "/bin/grok"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(result.ConfiguredRoleIDs, selected) {
				t.Fatalf("configured roles = %v, want %v", result.ConfiguredRoleIDs, selected)
			}
			config, err := readInstalledConfig(rootPath)
			if err != nil {
				t.Fatal(err)
			}
			if config.Resources.MaxActiveLanes != len(selected) || config.Resources.RoleMaxInvocations != 2 || config.Resources.RunMaxInvocations != 2*len(selected) {
				t.Fatalf("resource defaults = %#v", config.Resources)
			}
			selectedSet := make(map[string]bool, len(selected))
			for _, role := range selected {
				selectedSet[role] = true
			}
			for index, role := range domain.CoreRoleOrder() {
				if got, want := config.Roles.Ordered()[index].Enabled, selectedSet[string(role)]; got != want {
					t.Errorf("role %s enabled = %t, want %t", role, got, want)
				}
			}
		})
	}
}

func TestCandidateUIConfigUsesArtistBriefDefaultAndExplicitPath(t *testing.T) {
	selectedRoles := []string{"logic", "security", "maintainability", "product", "documentation", "testing", "artist"}
	providers := candidates{zcode: &adapterconfig.ZCodeProviderConfig{AppBundle: reviewrun.ZCodeAppBundle}}
	defaults := testRoleDefaults()
	artistDefault, ok := defaults.Role(domain.RoleArtist)
	if !ok {
		t.Fatal("artist defaults are absent")
	}
	configured, err := candidateConfig(InitializeProjectRequest{ProjectName: "project", NativeHome: "/Users/test", ProjectKind: adapterconfig.ProjectKindUI, RoleIDs: selectedRoles}, defaults, providers)
	if err != nil {
		t.Fatalf("candidate config: %v", err)
	}
	if configured.Roles.Artist.Inputs == nil || configured.Roles.Artist.Inputs.TaskPath != artistDefault.ArtistTaskPath {
		t.Fatalf("default artist inputs = %#v, want task path %q", configured.Roles.Artist.Inputs, artistDefault.ArtistTaskPath)
	}
	if !reflect.DeepEqual(configured.Roles.Artist.Inputs.DesignSpecGlobs, artistDefault.ArtistDesignSpecGlobs) {
		t.Fatalf("default artist globs = %#v, want %#v", configured.Roles.Artist.Inputs.DesignSpecGlobs, artistDefault.ArtistDesignSpecGlobs)
	}
	explicit, err := candidateConfig(InitializeProjectRequest{ProjectName: "project", NativeHome: "/Users/test", ProjectKind: adapterconfig.ProjectKindUI, RoleIDs: selectedRoles, ArtistBriefPath: "docs/artist-brief.md"}, defaults, providers)
	if err != nil {
		t.Fatalf("candidate config with explicit brief: %v", err)
	}
	if explicit.Roles.Artist.Inputs == nil || explicit.Roles.Artist.Inputs.TaskPath != "docs/artist-brief.md" {
		t.Fatalf("explicit artist brief path = %#v", explicit.Roles.Artist.Inputs)
	}
}

func TestCandidateUIConfigDoesNotConfigureUnselectedArtist(t *testing.T) {
	providers := candidates{zcode: &adapterconfig.ZCodeProviderConfig{AppBundle: reviewrun.ZCodeAppBundle}}
	configured, err := candidateConfig(InitializeProjectRequest{
		ProjectName: "project", NativeHome: "/Users/test", ProjectKind: adapterconfig.ProjectKindUI,
		RoleIDs: []string{"logic"},
	}, testRoleDefaults(), providers)
	if err != nil {
		t.Fatalf("candidate config: %v", err)
	}
	if configured.Roles.Artist.Enabled || configured.Roles.Artist.PrimaryProvider != "" || configured.Roles.Artist.Inputs != nil {
		t.Fatalf("unselected UI artist role = %#v", configured.Roles.Artist)
	}
	if _, _, err := adapterconfig.EncodeSplit(configured); err != nil {
		t.Fatalf("render UI config without artist: %v", err)
	}
}

func TestInitializeProjectZCodeAppBundleDiscovery(t *testing.T) {
	const overrideBundle = "/opt/custom/ZCode.app"
	for _, test := range []struct {
		name             string
		overrides        Overrides
		bundle           string
		wantBundleSource string
	}{
		{name: "standard bundle", bundle: reviewrun.ZCodeAppBundle, wantBundleSource: "standard"},
		{name: "override bundle", overrides: Overrides{ZCodeAppBundle: overrideBundle}, bundle: overrideBundle, wantBundleSource: "override"},
	} {
		t.Run(test.name, func(t *testing.T) {
			rootPath := t.TempDir()
			_ = os.Chmod(rootPath, 0o700)
			root, _ := ports.NewAnchoredRoot(rootPath)
			inspector := &scopedDiscoveryInspector{}
			service, err := NewService(&testInstaller{}, inspector, testAttestor{}, testResultPrevalidator{}, testClock{}, adapterconfig.SourceFactory{}, adapterconfig.YAMLCodec{}, builtin.NewCatalog())
			if err != nil {
				t.Fatal(err)
			}
			result, err := service.InitializeProject(context.Background(), InitializeProjectRequest{
				ProjectRoot: root, ProjectName: "project", NativeHome: "/Users/test",
				Selection: Selection{Mode: SelectionSelected, ProviderIDs: []string{"zcode"}}, Overrides: test.overrides,
			})
			if err != nil {
				t.Fatal(err)
			}
			row := result.Discovery[0]
			if !result.Committed || !reflect.DeepEqual(inspector.calls, []string{"herdr-zcode:" + test.overrides.ZCodeAppBundle}) || len(inspector.readableCalls) != 0 || row.AppBundleSource != test.wantBundleSource {
				t.Fatalf("result=%#v calls=%v readable=%v", result, inspector.calls, inspector.readableCalls)
			}
		})
	}
}

func TestInitializeProjectDoesNotAdmitIneligibleZCodeApplication(t *testing.T) {
	inspector := &scopedDiscoveryInspector{desktopVersion: "3.18.1"}
	service, err := NewService(&testInstaller{}, inspector, testAttestor{}, testResultPrevalidator{}, testClock{}, adapterconfig.SourceFactory{}, adapterconfig.YAMLCodec{}, builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	found, rows, err := service.discover(context.Background(), InitializeProjectRequest{Selection: Selection{Mode: SelectionSelected, ProviderIDs: []string{"zcode"}}})
	if err == nil {
		t.Fatal("ineligible selected ZCode application was accepted")
	}
	if found.zcode != nil || len(rows) != len(familyOrder) || rows[0].Candidate || rows[0].Status != "unavailable" {
		t.Fatalf("ineligible ZCode discovery = found %#v rows %#v", found.zcode, rows)
	}
}

func readInstalledConfig(root string) (adapterconfig.Config, error) {
	project, err := os.ReadFile(filepath.Join(root, ".mulgae", "config.yaml"))
	if err != nil {
		return adapterconfig.Config{}, err
	}
	local, err := os.ReadFile(filepath.Join(root, ".mulgae", "local.yaml"))
	if err != nil {
		return adapterconfig.Config{}, err
	}
	return adapterconfig.DecodeSplit(project, local)
}

type recordingPrevalidator struct{ outcomes []PrevalidatedOutcome }

func (validator *recordingPrevalidator) PrevalidateInitOutcome(_ context.Context, outcome PrevalidatedOutcome) error {
	validator.outcomes = append(validator.outcomes, outcome)
	return outcome.Result.Validate()
}

func grokInitRequest(root ports.AnchoredRoot) InitializeProjectRequest {
	return InitializeProjectRequest{ProjectRoot: root, ProjectName: "project", NativeHome: "/Users/test", Selection: Selection{Mode: SelectionSelected, ProviderIDs: []string{"grok"}}, Overrides: Overrides{GrokExecutable: "/bin/grok"}}
}
