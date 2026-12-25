//go:build darwin && arm64

package mulgae

import (
	"bytes"
	"context"

	"encoding/json"
	"errors"

	appreport "github.com/irootkernel/mulgae/internal/app/report"
	"github.com/irootkernel/mulgae/internal/app/runstatus"
	"os"
	"os/exec"

	"path/filepath"

	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/cli"
	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/adapters/environment"
	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/app"

	"github.com/irootkernel/mulgae/internal/app/doctor"
	appexport "github.com/irootkernel/mulgae/internal/app/export"
	appheartbeat "github.com/irootkernel/mulgae/internal/app/heartbeat"
	appinit "github.com/irootkernel/mulgae/internal/app/init"

	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	appschema "github.com/irootkernel/mulgae/internal/app/schema"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/livefixture"
)

const (
	foundationRequestID           = "i_019f596a-cf80-7c67-b265-f37053d51ccf"
	commandSchemaID               = "https://mulgae.local/schemas/mulgae-command-result.v27.schema.json"
	foundationProviderEvidenceURI = "https://evidence.example.test/providers/authority.json"
)

type foundationFixture struct {
	application *Application
	catalog     *builtin.Catalog
	validator   *jsonschema.Validator
	writer      *receiptCapturingFoundationWriter
}

type fixedFoundationClock struct{ now time.Time }

func (clock fixedFoundationClock) Now() time.Time { return clock.now }

type fixedFoundationRequestIDs struct{}

func (fixedFoundationRequestIDs) NewRequestID(time.Time) (string, error) {
	return foundationRequestID, nil
}

type rejectOnceSchemaValidator struct {
	delegate cli.SchemaValidator
	reject   bool
}

func (validator *rejectOnceSchemaValidator) Validate(ctx context.Context, schemaID ports.AssetID, raw []byte) error {
	if validator.reject {
		validator.reject = false
		return errors.New("injected envelope validation failure")
	}
	return validator.delegate.Validate(ctx, schemaID, raw)
}

type doctorIdentityInspector struct {
	companionMissing  bool
	companionErr      error
	delegate          ports.EnvironmentInspector
	executableErrors  map[string]error
	executableMissing map[string]bool
	fileErrors        map[string]error
	fileMissing       map[string]bool
	nativeHomeErr     error
	nativeHomeErrors  []error
	nativeHomeCalls   int
}

type doctorVersionObserver struct{}

func (doctorVersionObserver) ObserveProviderVersion(_ context.Context, family string, _ []string, _ ports.ProviderVersionIdentity) (ports.ProviderVersionObservation, error) {
	versions := map[string]string{"zcode": "0.16.5", "grok": "1.0.89"}
	return ports.NewProviderVersionObservation(ports.ProviderVersionObserved, versions[family])
}

type doctorTerminalRuntimeObserver struct{}

func (doctorTerminalRuntimeObserver) ObserveTerminalRuntime(_ context.Context, _ string, _ ...string) (ports.TerminalRuntimeExecutableObservation, error) {
	return ports.NewTerminalRuntimeExecutableObservation(
		ports.TerminalRuntimeAvailable,
		"/opt/homebrew/bin/hc",
		"sha256:"+strings.Repeat("d", 64),
	)
}

type doctorVersionObserverFunc func(context.Context, string, []string, ports.ProviderVersionIdentity) (ports.ProviderVersionObservation, error)

func (observer doctorVersionObserverFunc) ObserveProviderVersion(ctx context.Context, family string, argv []string, identity ports.ProviderVersionIdentity) (ports.ProviderVersionObservation, error) {
	return observer(ctx, family, argv, identity)
}

type heartbeatServiceStub struct {
	calls  int
	result appheartbeat.Result
	err    error
}

func (service *heartbeatServiceStub) ProbeProvider(_ context.Context, _ ports.AnchoredRoot, _ appheartbeat.Request) (appheartbeat.Result, error) {
	service.calls++
	return service.result, service.err
}

func (inspector *doctorIdentityInspector) ObservePlatform(ctx context.Context) (ports.PlatformObservation, error) {
	return inspector.delegate.ObservePlatform(ctx)
}
func (inspector *doctorIdentityInspector) ObserveExecutable(ctx context.Context, name string) (ports.ExecutableObservation, error) {
	return inspector.delegate.ObserveExecutable(ctx, name)
}
func (inspector *doctorIdentityInspector) ObserveExecutableIdentity(ctx context.Context, name string) (ports.ExecutableObservation, error) {
	if inspector.executableMissing[name] {
		return ports.NewExecutableObservation(name, false, "", "", "")
	}
	if err := inspector.executableErrors[name]; err != nil {
		return ports.ExecutableObservation{}, err
	}
	return inspector.delegate.ObserveExecutableIdentity(ctx, name)
}
func (inspector *doctorIdentityInspector) ObserveReadableFileIdentity(ctx context.Context, name string) (ports.FileIdentityObservation, error) {
	if inspector.fileMissing[name] {
		return ports.NewFileIdentityObservation(name, false, "", "")
	}
	if err := inspector.fileErrors[name]; err != nil {
		return ports.FileIdentityObservation{}, err
	}
	return inspector.delegate.ObserveReadableFileIdentity(ctx, name)
}
func (inspector *doctorIdentityInspector) ObserveZCodeCompanion(ctx context.Context, bundle string, excluded ...string) (ports.ZCodeCompanionObservation, error) {
	if inspector.companionErr != nil || inspector.companionMissing {
		return ports.ZCodeCompanionObservation{}, inspector.companionErr
	}
	return inspector.delegate.(ports.ZCodeCompanionObserver).ObserveZCodeCompanion(ctx, bundle, excluded...)
}
func (inspector *doctorIdentityInspector) ObserveNativeHomeIdentity(ctx context.Context, path string) (ports.NativeHomeLaunchAuthority, error) {
	inspector.nativeHomeCalls++
	if inspector.nativeHomeCalls <= len(inspector.nativeHomeErrors) {
		if err := inspector.nativeHomeErrors[inspector.nativeHomeCalls-1]; err != nil {
			return ports.NativeHomeLaunchAuthority{}, err
		}
	}
	if inspector.nativeHomeErr != nil {
		return ports.NativeHomeLaunchAuthority{}, inspector.nativeHomeErr
	}
	return inspector.delegate.ObserveNativeHomeIdentity(ctx, path)
}
func (inspector *doctorIdentityInspector) ObservePermission(ctx context.Context, root ports.AnchoredRoot, path ports.SafeRelativePath) (ports.PermissionObservation, error) {
	return inspector.delegate.ObservePermission(ctx, root, path)
}

type receiptCapturingFoundationWriter struct {
	delegate    ports.SecureFileWriter
	requests    []ports.SecureWriteRequest
	receipts    []ports.SecureWriteReceipt
	afterWrite  func()
	ensureCalls int
}

func (writer *receiptCapturingFoundationWriter) EnsurePrivateDir(root ports.AnchoredRoot, directory ports.SafeRelativePath) error {
	writer.ensureCalls++
	return writer.delegate.EnsurePrivateDir(root, directory)
}

func (writer *receiptCapturingFoundationWriter) Write(ctx context.Context, request ports.SecureWriteRequest) (ports.SecureWriteReceipt, *ports.DropMetadata, error) {
	writer.requests = append(writer.requests, request)
	receipt, drop, err := writer.delegate.Write(ctx, request)
	if drop == nil && err == nil {
		writer.receipts = append(writer.receipts, receipt)
	}
	if writer.afterWrite != nil {
		writer.afterWrite()
	}
	return receipt, drop, err
}

func (writer *receiptCapturingFoundationWriter) PrepareConfigDirectory(ctx context.Context, root ports.AnchoredRoot) (ports.ConfigDirectoryReceipt, error) {
	installer, ok := writer.delegate.(ports.ConfigInstaller)
	if !ok {
		return ports.ConfigDirectoryReceipt{}, errors.New("config installer unavailable")
	}
	return installer.PrepareConfigDirectory(ctx, root)
}

func (writer *receiptCapturingFoundationWriter) InstallConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	installer, ok := writer.delegate.(ports.ConfigInstaller)
	if !ok {
		return ports.ConfigInstallReceipt{}, errors.New("config installer unavailable")
	}
	receipt, err := installer.InstallConfig(ctx, root, prepared, data)
	if writer.afterWrite != nil {
		writer.afterWrite()
	}
	return receipt, err
}
func (writer *receiptCapturingFoundationWriter) InstallConfigBundle(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, project, local []byte) (ports.ConfigInstallReceipt, error) {
	installer := writer.delegate.(ports.SplitConfigInstaller)
	receipt, err := installer.InstallConfigBundle(ctx, root, prepared, project, local)
	if writer.afterWrite != nil {
		writer.afterWrite()
	}
	return receipt, err
}
func (writer *receiptCapturingFoundationWriter) InstallLocalConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	return writer.delegate.(ports.SplitConfigInstaller).InstallLocalConfig(ctx, root, prepared, data)
}
func (writer *receiptCapturingFoundationWriter) RefreshLocalConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	return writer.delegate.(ports.SplitConfigInstaller).RefreshLocalConfig(ctx, root, prepared, data)
}

func (writer *receiptCapturingFoundationWriter) reset() {
	writer.requests = nil
	writer.receipts = nil
}

type foundationEvidenceReader struct {
	providerCalls            []string
	providerEvidenceURIs     map[string]string
	providerEvidenceStatuses map[string]doctor.EvidenceStatus
	platformCalls            []doctor.PlatformCell
	toolsCalls               int
}

func (reader *foundationEvidenceReader) ProviderEvidence(_ context.Context, providerID string) (doctor.ProviderEvidenceRecord, error) {
	reader.providerCalls = append(reader.providerCalls, providerID)
	probes := []doctor.ProbeObservation{
		{ID: "PV-VERSION", Status: doctor.EvidenceStatusPass},
		{ID: "PV-NONINTERACTIVE", Status: doctor.EvidenceStatusPass},
		{ID: "PV-PROMPT-TRANSPORT", Status: doctor.EvidenceStatusPass},
		{ID: "PV-JSON-ONLY", Status: doctor.EvidenceStatusPass},
		{ID: "PV-STDOUT-STDERR", Status: doctor.EvidenceStatusPass},
		{ID: "PV-CANCELLATION", Status: doctor.EvidenceStatusPass},
		{ID: "PV-OUTPUT-PRESERVATION", Status: doctor.EvidenceStatusPass},
		{ID: "PV-AUTH-CACHE-CONCURRENCY", Status: doctor.EvidenceStatusPass},
		{ID: "PV-EXIT-CLASSIFICATION", Status: doctor.EvidenceStatusPass},
		{ID: "PV-CWD-ISOLATION", Status: doctor.EvidenceStatusPass},
		{ID: "PV-ROLE-FIT-logic", Status: doctor.EvidenceStatusPass},
		{ID: "PV-ROLE-FIT-security", Status: doctor.EvidenceStatusPass},
		{ID: "PV-ROLE-FIT-maintainability", Status: doctor.EvidenceStatusPass},
		{ID: "PV-ROLE-FIT-product", Status: doctor.EvidenceStatusPass},
		{ID: "PV-ROLE-FIT-documentation", Status: doctor.EvidenceStatusPass},
		{ID: "PV-ROLE-FIT-testing", Status: doctor.EvidenceStatusPass},
	}
	uri := foundationProviderEvidenceURI
	if configuredURI, configured := reader.providerEvidenceURIs[providerID]; configured {
		uri = configuredURI
	}
	if configuredStatus, configured := reader.providerEvidenceStatuses[providerID]; configured {
		probes[0].Status = configuredStatus
	}
	return doctor.ProviderEvidenceRecord{
		SchemaID:                "https://mulgae.local/schemas/mulgae-provider-contract-evidence.v4.schema.json",
		ProviderID:              providerID,
		URI:                     uri,
		SHA256:                  strings.Repeat("a", 64),
		Probes:                  probes,
		SecureWriterIndexStatus: doctor.EvidenceStatusPass,
		AssignmentStatus:        doctor.EvidenceStatusPass,
	}, nil
}

func (reader *foundationEvidenceReader) PlatformEvidence(_ context.Context, cell doctor.PlatformCell) (doctor.PlatformEvidenceRecord, error) {
	reader.platformCalls = append(reader.platformCalls, cell)
	return doctor.PlatformEvidenceRecord{}, errors.New("platform evidence was not injected")
}

func (reader *foundationEvidenceReader) ToolsLock(context.Context) (doctor.ToolsLockObservation, error) {
	reader.toolsCalls++
	return doctor.ToolsLockObservation{}, errors.New("tools lock was not injected")
}

type typedNilFoundationEvidenceReader struct{}

func (*typedNilFoundationEvidenceReader) ProviderEvidence(context.Context, string) (doctor.ProviderEvidenceRecord, error) {
	return doctor.ProviderEvidenceRecord{}, nil
}

func (*typedNilFoundationEvidenceReader) PlatformEvidence(context.Context, doctor.PlatformCell) (doctor.PlatformEvidenceRecord, error) {
	return doctor.PlatformEvidenceRecord{}, nil
}

func (*typedNilFoundationEvidenceReader) ToolsLock(context.Context) (doctor.ToolsLockObservation, error) {
	return doctor.ToolsLockObservation{}, nil
}

type controlledFoundationWriter struct {
	drop        *ports.DropMetadata
	writeErr    error
	abortCause  error
	invokeAbort bool
	abortCalls  int
}

type configFaultWriter struct {
	writer             ports.SecureFileWriter
	installer          ports.SplitConfigInstaller
	failPrepare        bool
	failInstall        bool
	failLocalInstall   bool
	prepareCalls       int
	installCalls       int
	lastPrepareReceipt ports.ConfigDirectoryReceipt
}

func newConfigFaultWriter() *configFaultWriter {
	writer := filesystem.NewSecureWriter()
	return &configFaultWriter{writer: writer, installer: writer}
}

func (writer *configFaultWriter) EnsurePrivateDir(root ports.AnchoredRoot, directory ports.SafeRelativePath) error {
	return writer.writer.EnsurePrivateDir(root, directory)
}

func (writer *configFaultWriter) Write(ctx context.Context, request ports.SecureWriteRequest) (ports.SecureWriteReceipt, *ports.DropMetadata, error) {
	return writer.writer.Write(ctx, request)
}

func (writer *configFaultWriter) PrepareConfigDirectory(ctx context.Context, root ports.AnchoredRoot) (ports.ConfigDirectoryReceipt, error) {
	writer.prepareCalls++
	receipt, err := writer.installer.PrepareConfigDirectory(ctx, root)
	writer.lastPrepareReceipt = receipt
	if err == nil && writer.failPrepare {
		writer.failPrepare = false
		return receipt, ports.NewConfigInstallError(ports.ConfigInstallStageRootSync, ports.ConfigDestinationAbsent, errors.New("injected root sync failure"))
	}
	return receipt, err
}

func (writer *configFaultWriter) InstallConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	writer.installCalls++
	receipt, err := writer.installer.InstallConfig(ctx, root, prepared, data)
	if err == nil && writer.failInstall {
		writer.failInstall = false
		return receipt, ports.NewConfigInstallError(ports.ConfigInstallStageDirectorySync, ports.ConfigDestinationPresent, errors.New("injected private directory sync failure"))
	}
	return receipt, err
}
func (writer *configFaultWriter) InstallConfigBundle(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, project, local []byte) (ports.ConfigInstallReceipt, error) {
	writer.installCalls++
	if writer.failLocalInstall {
		writer.failLocalInstall = false
		receipt, err := writer.installer.InstallConfig(ctx, root, prepared, project)
		if err != nil {
			return receipt, err
		}
		return receipt, ports.NewConfigInstallError(ports.ConfigInstallStageBundlePartial, ports.ConfigDestinationPresent, errors.New("injected local write failure"))
	}
	receipt, err := writer.installer.InstallConfigBundle(ctx, root, prepared, project, local)
	if err == nil && writer.failInstall {
		writer.failInstall = false
		return receipt, ports.NewConfigInstallError(ports.ConfigInstallStageDirectorySync, ports.ConfigDestinationPresent, errors.New("injected private directory sync failure"))
	}
	return receipt, err
}
func (writer *configFaultWriter) InstallLocalConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	return writer.installer.InstallLocalConfig(ctx, root, prepared, data)
}
func (writer *configFaultWriter) RefreshLocalConfig(ctx context.Context, root ports.AnchoredRoot, prepared ports.ConfigDirectoryReceipt, data []byte) (ports.ConfigInstallReceipt, error) {
	return writer.installer.RefreshLocalConfig(ctx, root, prepared, data)
}

func (writer *controlledFoundationWriter) EnsurePrivateDir(ports.AnchoredRoot, ports.SafeRelativePath) error {
	return nil
}

func (writer *controlledFoundationWriter) Write(_ context.Context, request ports.SecureWriteRequest) (ports.SecureWriteReceipt, *ports.DropMetadata, error) {
	if writer.invokeAbort {
		writer.abortCalls++
		request.Abort()(writer.abortCause)
	}
	return ports.SecureWriteReceipt{}, writer.drop, writer.writeErr
}

func TestNewApplicationRejectsMissingDependencies(t *testing.T) {
	if _, err := NewApplication(Dependencies{}); err == nil {
		t.Fatal("NewApplication accepted missing dependencies")
	}
}
func TestApplicationCommandHandlersMatchCanonicalRegistry(t *testing.T) {
	specs := cli.CommandSpecs()
	handlers := applicationCommandHandlers()

	if len(specs) != 20 {
		t.Fatalf("canonical registry has %d commands, want 20", len(specs))
	}
	if err := validateApplicationCommandHandlers(specs, handlers); err != nil {
		t.Fatalf("application handler map is not complete: %v", err)
	}
}

func TestNewApplicationRejectsIncompleteOrDriftedCommandComposition(t *testing.T) {
	tests := []struct {
		name     string
		specs    []cli.CommandSpec
		handlers map[app.CommandName]applicationCommandHandler
	}{
		{
			name:  "missing handler",
			specs: cli.CommandSpecs(),
			handlers: func() map[app.CommandName]applicationCommandHandler {
				handlers := applicationCommandHandlers()
				delete(handlers, app.CommandReview)
				return handlers
			}(),
		},
		{
			name: "registry metadata order drift",
			specs: func() []cli.CommandSpec {
				specs := cli.CommandSpecs()
				specs[0], specs[1] = specs[1], specs[0]
				return specs
			}(),
			handlers: applicationCommandHandlers(),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := newApplication(Dependencies{}, test.specs, test.handlers); err == nil {
				t.Fatal("newApplication accepted invalid command composition")
			}
		})
	}
}

func TestApplicationExecuteDispatchesEveryCanonicalCommand(t *testing.T) {
	specs := cli.CommandSpecs()
	called := make(map[app.CommandName]int, len(specs))
	handlers := make(map[app.CommandName]applicationCommandHandler, len(specs))
	for _, spec := range specs {
		command := spec.Command()
		handlers[command] = func(_ *Application, _ context.Context, invocation Invocation, _ string) execution {
			called[command]++
			if invocation.Command() != command {
				t.Fatalf("handler for %q received %q", command, invocation.Command())
			}
			return execution{}
		}
	}
	application := &Application{handlers: handlers}
	for _, spec := range specs {
		command := spec.Command()
		result := application.execute(context.Background(), Invocation{command: command}, "/canonical/root")
		if result.failure != nil {
			t.Fatalf("execute %q failed: %v", command, result.failure)
		}
	}
	for _, spec := range specs {
		if called[spec.Command()] != 1 {
			t.Fatalf("handler %q calls = %d, want 1", spec.Command(), called[spec.Command()])
		}
	}
}

func TestApplicationHelpAndUsageOutput(t *testing.T) {
	fixture := newFoundationFixture(t)
	root := testAnchoredRoot(t)
	ctx := context.Background()

	human := fixture.application.Run(ctx, nil, root)
	if human.ExitCode() != app.ExitCodeSuccess || len(human.Stderr()) != 0 {
		t.Fatalf("no-argument help result = exit %d stderr %q", human.ExitCode(), human.Stderr())
	}
	helpID := mustFoundationAssetID(t, "help:quickstart")
	_, rendered, err := fixture.catalog.Read(ctx, helpID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(human.Stdout(), expectedTextOutput(rendered)) {
		t.Fatal("no-argument help did not render the embedded help asset")
	}

	discovery := fixture.application.Run(ctx, []string{"help", "workflows"}, root)
	if discovery.ExitCode() != app.ExitCodeSuccess || !bytes.Contains(discovery.Stdout(), []byte("--resume-run")) ||
		!bytes.Contains(discovery.Stdout(), []byte("4,096 UTF-8 bytes for ordinary and resume requests")) {
		t.Fatalf("workflow help omitted selective recovery or the MCP objective limit: %s", discovery.Stdout())
	}
	machine := fixture.application.Run(ctx, []string{"help", "security", "--output", "json"}, root)
	assertFoundationEnvelope(t, fixture, machine, app.ExitCodeSuccess)
	if len(machine.Stderr()) != 0 {
		t.Fatalf("JSON help stderr = %q, want empty", machine.Stderr())
	}
	machineOutput := machine.Stdout()
	machineOutput[0] = '!'
	if machine.Stdout()[0] == '!' {
		t.Fatal("Result.Stdout exposed mutable application-owned bytes")
	}

	malformed := fixture.application.Run(ctx, []string{"help", "unsupported-topic"}, root)
	if malformed.ExitCode() != app.ExitCodeUsage || len(malformed.Stdout()) != 0 || !bytes.Equal(malformed.Stderr(), []byte("mulgae: invalid command usage\nhint: run mulgae help workflows\n")) {
		t.Fatalf("malformed usage result = %#v", malformed)
	}
	removedRolesTopic := fixture.application.Run(ctx, []string{"help", "roles"}, root)
	if removedRolesTopic.ExitCode() != app.ExitCodeUsage || len(removedRolesTopic.Stdout()) != 0 {
		t.Fatalf("removed help roles result = %#v", removedRolesTopic)
	}

	unavailable := fixture.application.Run(ctx, []string{"review", "--workspace"}, root)
	if unavailable.ExitCode() != app.ExitCodeReadiness || len(unavailable.Stdout()) != 0 || len(unavailable.Stderr()) == 0 {
		t.Fatalf("authority-absent review result = %#v", unavailable)
	}
}

func TestResultWriteToDeliversOwnedStreams(t *testing.T) {
	result := newResult([]byte("result\n"), []byte("diagnostic\n"), app.ExitCodePolicy)
	var stdout, stderr bytes.Buffer
	if err := result.WriteTo(&stdout, &stderr); err != nil {
		t.Fatalf("WriteTo() error = %v", err)
	}
	if stdout.String() != "result\n" || stderr.String() != "diagnostic\n" || result.ExitCode() != app.ExitCodePolicy {
		t.Fatalf("delivered stdout=%q stderr=%q exit=%d", stdout.String(), stderr.String(), result.ExitCode())
	}
	if err := result.WriteTo(nil, &stderr); err == nil {
		t.Fatal("nil stdout writer accepted")
	} else {
		var writeErr *ResultWriteError
		if !errors.As(err, &writeErr) || writeErr.Stream() != ResultStreamStdout {
			t.Fatalf("nil stdout error = %v", err)
		}
	}
}

func TestApplicationRolesListsStaticInventory(t *testing.T) {
	fixture := newFoundationFixture(t)
	root := testAnchoredRoot(t)

	human := fixture.application.Run(context.Background(), []string{"roles"}, root)
	wantHuman := "Roles:\n- logic (mandatory)\n- security\n- maintainability\n- product\n- documentation\n- testing\n- artist (UI only)\n"
	if human.ExitCode() != app.ExitCodeSuccess || string(human.Stdout()) != wantHuman || len(human.Stderr()) != 0 {
		t.Fatalf("roles human result = exit %d stdout %q stderr %q", human.ExitCode(), human.Stdout(), human.Stderr())
	}

	machine := fixture.application.Run(context.Background(), []string{"roles", "--output", "json"}, root)
	assertFoundationEnvelope(t, fixture, machine, app.ExitCodeSuccess)
	var envelope struct {
		Result struct {
			Kind  string `json:"kind"`
			Roles []struct {
				ID           string `json:"id"`
				Mandatory    bool   `json:"mandatory"`
				Availability string `json:"availability"`
			} `json:"roles"`
		} `json:"result"`
	}
	if err := json.Unmarshal(machine.Stdout(), &envelope); err != nil {
		t.Fatal(err)
	}
	wantIDs := []string{"logic", "security", "maintainability", "product", "documentation", "testing", "artist"}
	if envelope.Result.Kind != "roles_listed" || len(envelope.Result.Roles) != len(wantIDs) {
		t.Fatalf("roles JSON result = %#v", envelope.Result)
	}
	for index, role := range envelope.Result.Roles {
		wantAvailability := "all_projects"
		if role.ID == "artist" {
			wantAvailability = "ui_projects"
		}
		if role.ID != wantIDs[index] || role.Mandatory != (role.ID == "logic") || role.Availability != wantAvailability {
			t.Fatalf("roles JSON row %d = %#v", index, role)
		}
	}
}

func TestApplicationSchemaListShowAndExport(t *testing.T) {
	fixture := newFoundationFixture(t)
	root := testAnchoredRoot(t)
	ctx := context.Background()

	listed := fixture.application.Run(ctx, []string{"schema", "list"}, root)
	if listed.ExitCode() != app.ExitCodeSuccess || len(listed.Stderr()) != 0 {
		t.Fatalf("schema list result = exit %d stderr %q", listed.ExitCode(), listed.Stderr())
	}
	service := appschema.NewService(fixture.catalog, filesystem.NewSecureWriter())
	metadata, err := service.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var expected strings.Builder
	for _, schema := range metadata {
		expected.WriteString(schema.Source().String())
		expected.WriteByte('\n')
	}
	if !bytes.Equal(listed.Stdout(), expectedTextOutput([]byte(expected.String()))) {
		t.Fatalf("schema list = %q, want exact embedded source names", listed.Stdout())
	}

	listJSON := fixture.application.Run(ctx, []string{"schema", "list", "--output", "json"}, root)
	if listJSON.ExitCode() != app.ExitCodeUsage || len(listJSON.Stdout()) != 0 || !bytes.Equal(listJSON.Stderr(), []byte("mulgae: invalid command usage\nhint: run mulgae help workflows\n")) {
		t.Fatalf("schema list JSON result = %#v; want usage rejection without a fabricated command-result envelope", listJSON)
	}

	show := fixture.application.Run(ctx, []string{"schema", "show", commandSchemaID}, root)
	if show.ExitCode() != app.ExitCodeSuccess || len(show.Stderr()) != 0 {
		t.Fatalf("schema show result = exit %d stderr %q", show.ExitCode(), show.Stderr())
	}
	id := mustFoundationAssetID(t, commandSchemaID)
	_, raw, err := fixture.catalog.Read(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(show.Stdout(), expectedTextOutput(raw)) {
		t.Fatal("schema show did not preserve embedded schema bytes")
	}
	showJSON := fixture.application.Run(ctx, []string{"schema", "show", commandSchemaID, "--output", "json"}, root)
	assertFoundationEnvelope(t, fixture, showJSON, app.ExitCodeSuccess)

	export := fixture.application.Run(ctx, []string{"schema", "export", commandSchemaID, "contracts/result.schema.json", "--output", "json"}, root)
	assertFoundationEnvelope(t, fixture, export, app.ExitCodeSuccess)
	persisted, err := os.ReadFile(filepath.Join(root, "contracts", "result.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(persisted, raw) {
		t.Fatal("schema export bytes differ from the embedded schema")
	}
}

func TestIntegrationApplicationInitRootBarrierFailureRetryAndDirectorySync(t *testing.T) {
	for _, test := range []struct {
		name        string
		preexisting bool
		wantState   string
		wantReason  string
		wantCreated bool
	}{
		{name: "new private directory", wantState: "private_dir_created_unconfirmed", wantReason: "init_private_dir_commit_unconfirmed", wantCreated: true},
		{name: "existing private directory", preexisting: true, wantState: "private_dir_existing_unconfirmed", wantReason: "init_existing_private_dir_commit_unconfirmed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			writer := newConfigFaultWriter()
			writer.failPrepare = true
			fixture := newFoundationFixtureWithWriter(t, writer)
			root := testAnchoredRoot(t)
			if test.preexisting {
				if err := os.Mkdir(filepath.Join(root, ".mulgae"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			argv := []string{"init", "--providers", "grok", "--grok-executable", "/bin/sh", "--output", "json"}
			failed := fixture.application.Run(context.Background(), argv, root)
			assertFoundationEnvelope(t, fixture, failed, app.ExitCodeArtifact)
			var envelope struct {
				Reasons []struct {
					Code string `json:"code"`
				} `json:"reasons"`
				Result appinit.InitializeProjectResult `json:"result"`
			}
			if err := json.Unmarshal(failed.Stdout(), &envelope); err != nil {
				t.Fatal(err)
			}
			if len(envelope.Reasons) != 1 || envelope.Reasons[0].Code != test.wantReason || envelope.Result.WriteState != test.wantState || envelope.Result.DestinationState != ports.ConfigDestinationAbsent || envelope.Result.Committed || writer.installCalls != 0 || writer.prepareCalls != 1 || writer.lastPrepareReceipt.CreatedByInvocation() != test.wantCreated {
				t.Fatalf("root barrier failure = reasons %#v result %#v prepare=%d install=%d created=%t", envelope.Reasons, envelope.Result, writer.prepareCalls, writer.installCalls, writer.lastPrepareReceipt.CreatedByInvocation())
			}
			entries, err := os.ReadDir(filepath.Join(root, ".mulgae"))
			if err != nil || len(entries) != 0 {
				t.Fatalf("root barrier failure left config or temp entries: %v err=%v", entries, err)
			}

			retried := fixture.application.Run(context.Background(), argv, root)
			assertFoundationEnvelope(t, fixture, retried, app.ExitCodeSuccess)
			if writer.prepareCalls != 2 || writer.installCalls != 1 {
				t.Fatalf("retry barriers = prepare %d install %d", writer.prepareCalls, writer.installCalls)
			}
			if _, err := os.Stat(filepath.Join(root, ".mulgae", "config.yaml")); err != nil {
				t.Fatalf("retry did not commit config: %v", err)
			}
		})
	}

	t.Run("private directory sync remains installed unconfirmed", func(t *testing.T) {
		writer := newConfigFaultWriter()
		writer.failInstall = true
		fixture := newFoundationFixtureWithWriter(t, writer)
		root := testAnchoredRoot(t)
		result := fixture.application.Run(context.Background(), []string{"init", "--providers", "grok", "--grok-executable", "/bin/sh", "--output", "json"}, root)
		assertFoundationEnvelope(t, fixture, result, app.ExitCodeArtifact)
		var envelope struct {
			Reasons []struct {
				Code string `json:"code"`
			} `json:"reasons"`
			Result appinit.InitializeProjectResult `json:"result"`
		}
		if err := json.Unmarshal(result.Stdout(), &envelope); err != nil {
			t.Fatal(err)
		}
		if len(envelope.Reasons) != 1 || envelope.Reasons[0].Code != "init_commit_unconfirmed" || envelope.Result.WriteState != "installed_unconfirmed" || envelope.Result.DestinationState != ports.ConfigDestinationPresent || envelope.Result.Committed || writer.installCalls != 1 {
			t.Fatalf("directory sync failure = reasons %#v result %#v", envelope.Reasons, envelope.Result)
		}
		if _, err := os.Stat(filepath.Join(root, ".mulgae", "config.yaml")); err != nil {
			t.Fatalf("installed-unconfirmed config was removed: %v", err)
		}
	})

	t.Run("shared-only partial install is reported and recoverable", func(t *testing.T) {
		writer := newConfigFaultWriter()
		writer.failLocalInstall = true
		fixture := newFoundationFixtureWithWriter(t, writer)
		root := testAnchoredRoot(t)
		argv := []string{"init", "--providers", "grok", "--grok-executable", "/bin/sh", "--output", "json"}
		result := fixture.application.Run(context.Background(), argv, root)
		assertFoundationEnvelope(t, fixture, result, app.ExitCodeArtifact)
		var envelope struct {
			Reasons []struct {
				Code string `json:"code"`
			} `json:"reasons"`
			Result appinit.InitializeProjectResult `json:"result"`
		}
		if err := json.Unmarshal(result.Stdout(), &envelope); err != nil {
			t.Fatal(err)
		}
		if len(envelope.Reasons) != 1 || envelope.Reasons[0].Code != "init_local_write_failed" || envelope.Result.WriteState != "project_committed_local_missing" || envelope.Result.DestinationState != ports.ConfigDestinationPresent || envelope.Result.Committed {
			t.Fatalf("partial bundle failure = reasons %#v result %#v", envelope.Reasons, envelope.Result)
		}
		if _, err := os.Stat(filepath.Join(root, ".mulgae", "config.yaml")); err != nil {
			t.Fatalf("partial install lost shared config: %v", err)
		}
		if _, err := os.Stat(filepath.Join(root, ".mulgae", "local.yaml")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("partial install created local config: %v", err)
		}

		retried := fixture.application.Run(context.Background(), []string{"init", "--refresh-local", "--grok-executable", "/bin/sh", "--output", "json"}, root)
		assertFoundationEnvelope(t, fixture, retried, app.ExitCodeSuccess)
		if _, err := os.Stat(filepath.Join(root, ".mulgae", "local.yaml")); err != nil {
			t.Fatalf("retry did not create local config: %v", err)
		}
	})
}

type reviewRunFake struct {
	result          reviewrun.RunResult
	err             error
	calls           int
	preflightResult reviewrun.PreflightResult
	preflightErr    error
	preflightCalls  int
	ctx             context.Context
	request         ReviewRequest
	root            ports.AnchoredRoot
}

func (fake *reviewRunFake) StartReviewRun(ctx context.Context, request ReviewRequest, root ports.AnchoredRoot) (reviewrun.RunResult, error) {
	fake.calls++
	fake.ctx = ctx
	fake.request = request
	fake.root = root
	if fake.err != nil {
		return reviewrun.RunResult{}, fake.err
	}
	return fake.result, nil
}

func (fake *reviewRunFake) PreflightReview(ctx context.Context, request ReviewRequest, root ports.AnchoredRoot) (reviewrun.PreflightResult, error) {
	fake.preflightCalls++
	fake.ctx = ctx
	fake.request = request
	fake.root = root
	return fake.preflightResult, fake.preflightErr
}

const (
	g006SessionID         = "s_019f596a-cfe4-7c9c-b82e-7149158243ba"
	g006ReviewArtifactURI = ".mulgae/s_019f596a-cfe4-7c9c-b82e-7149158243ba/r_019f596a-cf80-7c67-b265-f37053d51ccf/review_019f596a-d048-79e7-b2b7-59822f012273.json"
)

type g006QueryFake struct {
	status       RunStatusView
	statusErr    error
	findings     FindingsView
	findingsErr  error
	excerpt      []byte
	excerptErr   error
	resolveErr   error
	resolveRoots []ports.AnchoredRoot
}

type diagnosticQueryFake struct {
	status      ports.RuntimeDiagnosticRunStatus
	err         error
	readSession func(ports.AnchoredRoot, domain.SessionID, domain.RunID) (ports.RuntimeDiagnosticRunStatus, error)
}

func (fake diagnosticQueryFake) ReadRunStatus(context.Context, ports.AnchoredRoot, domain.RunID) (ports.RuntimeDiagnosticRunStatus, error) {
	return fake.status, fake.err
}

func (fake diagnosticQueryFake) ReadSessionRunStatus(_ context.Context, root ports.AnchoredRoot, sessionID domain.SessionID, runID domain.RunID) (ports.RuntimeDiagnosticRunStatus, error) {
	if fake.readSession != nil {
		return fake.readSession(root, sessionID, runID)
	}
	return fake.status, fake.err
}

func g008Dependencies() (RetentionService, RedactedExportService) {
	return RetentionServiceFunc(func(context.Context, RetentionRequest) (RetentionResult, error) {
			return RetentionResult{}, errors.New("unexpected clean call")
		}),
		RedactedExportServiceFunc(func(context.Context, RedactedExportRequest) (RedactedExportResult, error) {
			return RedactedExportResult{}, errors.New("unexpected export call")
		})
}

type g008ResolverFake struct {
	runCalls     []string
	attemptCalls []g008AttemptResolution
	targetCalls  int
	err          error
	attemptErr   error
}

type g008AttemptResolution struct {
	runID    string
	role     string
	provider string
}

func (fake *g008ResolverFake) ResolveRun(_ context.Context, selector string) (string, error) {
	fake.runCalls = append(fake.runCalls, selector)
	if fake.err != nil {
		return "", fake.err
	}
	return testRunID, nil
}

func (fake *g008ResolverFake) ResolveAttempt(_ context.Context, runID, role, provider string) (string, error) {
	fake.attemptCalls = append(fake.attemptCalls, g008AttemptResolution{runID: runID, role: role, provider: provider})
	if fake.attemptErr != nil {
		return "", fake.attemptErr
	}
	if fake.err != nil {
		return "", fake.err
	}
	return testAttemptID, nil
}

func (fake *g008ResolverFake) CaptureTarget(context.Context) (string, error) {
	fake.targetCalls++
	if fake.err != nil {
		return "", fake.err
	}
	return "stdin-capture-v1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", nil
}

type g008RetentionE2EFake struct {
	requests []RetentionRequest
	err      error
}

func (fake *g008RetentionE2EFake) CleanRuns(_ context.Context, request RetentionRequest) (RetentionResult, error) {
	fake.requests = append(fake.requests, request)
	if fake.err != nil {
		return RetentionResult{}, fake.err
	}
	return RetentionResult{
		DryRun:           request.DryRun,
		AffectedRunCount: 3,
		AffectedBytes:    8192,
	}, nil
}

type g008ExportE2EFake struct {
	requests []RedactedExportRequest
	err      error
}

func (fake *g008ExportE2EFake) ExportRedactedRun(_ context.Context, request RedactedExportRequest) (RedactedExportResult, error) {
	fake.requests = append(fake.requests, request)
	if fake.err != nil {
		return RedactedExportResult{}, fake.err
	}
	return RedactedExportResult{
		ExportManifestURI: ".mulgae/exports/manifest.json",
		BundleURI:         request.OutputPath,
		Redacted:          true,
	}, nil
}

type g008WorkflowFakes struct {
	resolver  *g008ResolverFake
	retention *g008RetentionE2EFake
	export    *g008ExportE2EFake
}

func newG008WorkflowFakes(t *testing.T) g008WorkflowFakes {
	t.Helper()
	return g008WorkflowFakes{
		resolver:  &g008ResolverFake{},
		retention: &g008RetentionE2EFake{},
		export:    &g008ExportE2EFake{},
	}
}

func g008CommittedTerminalExit(t *testing.T, code domain.OperationalExitCode) domain.OperationalExitDecision {
	t.Helper()
	reasonCode := "policy_evaluated"
	switch code {
	case domain.ExitCommittedCIRejected:
		reasonCode = "request_changes_threshold"
	case domain.ExitIncompleteCoverage:
		reasonCode = "required_role_incomplete"
	}
	reason, err := domain.NewExitReason(code, reasonCode)
	if err != nil {
		t.Fatal(err)
	}
	input, err := domain.NewOperationalExitInput([]domain.ExitReason{reason})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := domain.ReduceOperationalExit(input)
	if err != nil {
		t.Fatal(err)
	}
	return decision
}

type g008RequestResolver struct{}

func (g008RequestResolver) ResolveRun(context.Context, string) (string, error) {
	return testRunID, nil
}

func (g008RequestResolver) ResolveAttempt(context.Context, string, string, string) (string, error) {
	return "a_019f596a-cf80-7c67-b265-f37053d51ccf", nil
}

func (g008RequestResolver) CaptureTarget(context.Context) (string, error) {
	return "stdin-capture-v1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", nil
}

func (fake *g006QueryFake) ResolveRun(_ context.Context, root ports.AnchoredRoot, runID domain.RunID) (ports.PublicationRun, error) {
	fake.resolveRoots = append(fake.resolveRoots, root)
	if fake.resolveErr != nil {
		return ports.PublicationRun{}, fake.resolveErr
	}
	sessionID, err := domain.ParseSessionID(g006SessionID)
	if err != nil {
		return ports.PublicationRun{}, err
	}
	return ports.NewPublicationRun(root, sessionID, runID)
}

func (fake *g006QueryFake) ReadRunStatus(_ context.Context, _ ports.PublicationRun) (RunStatusView, error) {
	return fake.status, fake.statusErr
}

func (fake *g006QueryFake) ListFindings(_ context.Context, _ ports.PublicationRun, _ domain.Severity) (FindingsView, error) {
	return fake.findings, fake.findingsErr
}

func (fake *g006QueryFake) RenderExcerpt(_ context.Context, _ ports.PublicationRun, _ string, _ string) ([]byte, error) {
	return cloneApplicationBytes(fake.excerpt), fake.excerptErr
}

type g006ReportFake struct {
	rendered appreport.RenderedReport
	err      error
	calls    int
}

func (fake *g006ReportFake) Render(_ context.Context, _ ports.PublicationRun) (appreport.RenderedReport, error) {
	fake.calls++
	return appreport.RenderedReport{
		Markdown:  cloneApplicationBytes(fake.rendered.Markdown),
		RunID:     fake.rendered.RunID,
		SourceIDs: cloneApplicationStrings(fake.rendered.SourceIDs),
	}, fake.err
}

func mustRuntimeDiagnosticSummary(t *testing.T) ports.RuntimeDiagnosticSummary {
	t.Helper()
	attempt, _ := domain.ParseAttemptID("a_019f596a-d048-79e7-b2b7-59822f012273")
	summary, err := ports.NewRuntimeDiagnosticSummary(ports.RuntimeDiagnosticSummaryInput{
		InvariantID: ports.ProviderObservationInvariantRejected, Component: "provider_registry", Phase: "provider_observation",
		Provider: "zcode_default", AttemptID: attempt, InvocationID: "i_019f596a-d04a-7a7a-8b3c-123456789abc",
		ProtocolTerminal: "failed", ProviderSessionFingerprint: "sha256:" + strings.Repeat("a", 64),
		ProviderTurnFingerprint: "sha256:" + strings.Repeat("b", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	return summary
}

func TestIntegrationApplicationG008FakeWorkflow(t *testing.T) {
	tests := []struct {
		name   string
		argv   []string
		human  string
		kind   string
		exit   app.ExitCode
		json   bool
		reason string
	}{
		{name: "clean human", argv: []string{"clean", "--older-than", "30d"}, human: "clean completed: removed 3 runs and 8192 bytes", kind: "clean_completed"},
		{name: "clean JSON", argv: []string{"clean", "--all", "--dry-run", "--output", "json"}, kind: "clean_completed", json: true},
		{name: "export human", argv: []string{"export", "--run", "latest"}, human: "export created: .mulgae/exports/" + testRunID + ".zip", kind: "export_created"},
		{name: "export JSON", argv: []string{"export", "--run", "latest", "--output", "json"}, kind: "export_created", json: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fakes := newG008WorkflowFakes(t)
			fixture := newG008Fixture(t, fakes)
			canonicalRoot := testAnchoredRoot(t)
			result := fixture.application.Run(context.Background(), test.argv, canonicalRoot)
			if test.json {
				assertFoundationEnvelope(t, fixture, result, test.exit)
				if got := commandResultKind(t, result.Stdout()); got != test.kind {
					t.Fatalf("JSON result kind = %q, want %q", got, test.kind)
				}
				if test.reason != "" {
					assertCommittedOutcomeEnvelope(t, result, test.exit, test.reason)
				}
			} else if result.ExitCode() != test.exit || len(result.Stderr()) != 0 || !bytes.Equal(result.Stdout(), expectedTextOutput([]byte(test.human))) {
				t.Fatalf("human result = exit %d stdout %q stderr %q", result.ExitCode(), result.Stdout(), result.Stderr())
			}
			output := result.Stdout()
			output[0] = '!'
			if result.Stdout()[0] == '!' {
				t.Fatal("Result.Stdout exposed mutable application-owned bytes")
			}
			assertG008FakeRequest(t, test.name, fakes)
			if strings.HasPrefix(test.name, "export") && fakes.export.requests[0].ProjectRoot.String() != canonicalRoot {
				t.Fatalf("export project root = %q, want %q", fakes.export.requests[0].ProjectRoot.String(), canonicalRoot)
			}
		})
	}
}

func assertG008FakeRequest(t *testing.T, name string, fakes g008WorkflowFakes) {
	t.Helper()
	switch {
	case strings.HasPrefix(name, "clean"), strings.HasPrefix(name, "typed artifact clean"):
		if len(fakes.retention.requests) != 1 {
			t.Fatalf("clean requests = %#v", fakes.retention.requests)
		}
		request := fakes.retention.requests[0]
		if strings.HasPrefix(name, "typed artifact") {
			if !request.All || !request.DryRun || request.OlderThanDays != 0 {
				t.Fatalf("clean failure request = %#v", request)
			}
			return
		}
		if name == "clean JSON" {
			if !request.All || !request.DryRun || request.OlderThanDays != 0 {
				t.Fatalf("clean dry-run request = %#v", request)
			}
			return
		}
		if request.OlderThanDays != 30 || request.All || request.DryRun {
			t.Fatalf("clean request = %#v", request)
		}
	case strings.HasPrefix(name, "export"):
		if len(fakes.export.requests) != 1 || len(fakes.resolver.runCalls) != 1 || fakes.resolver.runCalls[0] != "latest" {
			t.Fatalf("export calls = requests %#v runs %#v", fakes.export.requests, fakes.resolver.runCalls)
		}
		request := fakes.export.requests[0]
		if request.RunID != testRunID || request.OutputPath != ".mulgae/exports/"+testRunID+".zip" || !request.Redacted ||
			!request.ProjectRoot.Valid() || request.ArtifactRoot.String() != filepath.Join(request.ProjectRoot.String(), ".mulgae") {
			t.Fatalf("export request = %#v", request)
		}
	default:
		t.Fatalf("uncovered G008 fake assertion %q", name)
	}
}
func newG008Fixture(t *testing.T, fakes g008WorkflowFakes) foundationFixture {
	t.Helper()
	catalog, validator := mustSharedFoundationAssets(t)
	reader, err := gittarget.New(gittarget.NewExecRunner())
	if err != nil {
		t.Fatal(err)
	}
	writer := &receiptCapturingFoundationWriter{delegate: filesystem.NewSecureWriter()}
	application, err := NewApplication(Dependencies{
		NewLocalDoctor:          doctor.NewLocalService,
		DoctorPlatform:          doctor.LocalPlatformEvidence{Cell: "darwin-arm64", Native: true},
		ConfigSources:           adapterconfig.SourceFactory{},
		ConfigCodec:             adapterconfig.YAMLCodec{},
		Accounts:                environment.AccountObserver{},
		SelectConfigLocality:    adapterconfig.SelectLocality,
		NewInitService:          appinit.NewService,
		Clock:                   fixedFoundationClock{now: time.Date(2026, time.July, 14, 12, 0, 0, 0, time.UTC)},
		RequestIDGenerator:      fixedFoundationRequestIDs{},
		Catalog:                 catalog,
		JSONSchemaValidator:     validator,
		SecureWriter:            writer,
		TrustedProjectReader:    reader,
		EnvironmentInspector:    environment.NewInspector(),
		ProviderVersionObserver: doctorVersionObserver{},
		TerminalRuntimeObserver: doctorTerminalRuntimeObserver{},
		RequestResolver:         fakes.resolver,
		Retention:               fakes.retention,
		Exports:                 fakes.export,
	})
	if err != nil {
		t.Fatal(err)
	}
	return foundationFixture{application: application, catalog: catalog, validator: validator, writer: writer}
}
func TestIntegrationProductionMulgaeCompositionFailsClosedAtLiveBoundaries(t *testing.T) {
	repositoryRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	binary := os.Getenv("MULGAE_E2E_BINARY")
	if binary == "" {
		binary = filepath.Join(t.TempDir(), "mulgae")
		build := exec.Command(
			"go", "build", "-trimpath",
			"-ldflags", "-X main.buildVersion=v1.4.2 -X main.buildRevision=0123456789abcdef0123456789abcdef01234567",
			"-o", binary, ".",
		)
		build.Dir = repositoryRoot
		if output, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build production mulgae: %v: %s", err, output)
		}
	}

	fixture := newFoundationFixture(t)
	runAt := func(root string, argv ...string) ([]byte, []byte, app.ExitCode) {
		command := exec.Command(binary, argv...)
		command.Dir = root
		stdout, err := command.Output()
		if err == nil {
			return stdout, nil, app.ExitCodeSuccess
		}
		exitError, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run production mulgae %v: %v", argv, err)
		}
		return stdout, exitError.Stderr, app.ExitCode(exitError.ExitCode())
	}
	run := func(argv ...string) ([]byte, []byte, app.ExitCode) {
		return runAt(t.TempDir(), argv...)
	}
	for _, argv := range [][]string{
		{"help", "security", "--output", "json"},
		{"schema", "show", commandSchemaID},
	} {
		if _, stderr, exit := run(argv...); exit != app.ExitCodeSuccess {
			t.Fatalf("production G001-G007 command %v exit = %d stderr %q", argv, exit, stderr)
		}
	}
	for _, test := range []struct {
		name string
		argv []string
		exit app.ExitCode
	}{
		{name: "review", argv: []string{"review", "--workspace", "--output", "json"}, exit: app.ExitCodeUsage},
	} {
		if stdout, stderr, exit := run(test.argv...); exit != test.exit || len(stdout) == 0 || len(stderr) != 0 {
			t.Fatalf("production fail-closed command %s = exit %d stdout %q stderr %q", test.name, exit, stdout, stderr)
		} else {
			schema := mustFoundationAssetID(t, commandSchemaID)
			if err := fixture.validator.Validate(context.Background(), schema, stdout); err != nil {
				t.Fatalf("production fail-closed envelope %s is invalid: %v", test.name, err)
			}
		}
	}
	if stdout, stderr, exit := run("prompt", "--run", testRunID, "--attempt", testAttemptID); exit != app.ExitCodeUsage || len(stdout) != 0 || !bytes.Equal(stderr, []byte("mulgae: invalid command usage\nhint: run mulgae help workflows\n")) {
		t.Fatalf("removed production prompt command = exit %d stdout %q stderr %q", exit, stdout, stderr)
	}
	for _, argv := range [][]string{
		{"followup", "--run", testRunID, "--finding", "F001", "--dirty", "--output", "json"},
		{"delta", "--since-run", testRunID, "--dirty", "--roles", "logic", "--output", "json"},
		{"rerun", "--run", testRunID, "--attempt", testAttemptID, "--output", "json"},
	} {
		stdout, stderr, exit := run(argv...)
		if exit != app.ExitCodeUsage || len(stdout) != 0 || !bytes.Equal(stderr, []byte("mulgae: invalid command usage\nhint: run mulgae help workflows\n")) {
			t.Fatalf("retired production command %v = exit %d stdout %q stderr %q", argv, exit, stdout, stderr)
		}
	}
	exportRoot := t.TempDir()
	if err := os.Mkdir(filepath.Join(exportRoot, ".mulgae"), 0o700); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, exit := runAt(exportRoot, "export", "--run", testRunID, "--output-path", "exports/redacted.zip", "--output", "json")
	if exit != app.ExitCodeArtifact || len(stderr) != 0 {
		t.Fatalf("production export = exit %d stderr %q", exit, stderr)
	}
	assertFoundationEnvelope(t, fixture, newResult(stdout, stderr, exit), app.ExitCodeArtifact)
	if _, err := os.Lstat(filepath.Join(exportRoot, "store")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("production export project-root store stat error = %v, want not exist", err)
	}
	if _, err := os.Stat(filepath.Join(exportRoot, ".mulgae", "store", "locks", "store.lock")); err != nil {
		t.Fatalf("production export artifact-root publication lock: %v", err)
	}
	cleanRoot := t.TempDir()
	if err := os.Mkdir(filepath.Join(cleanRoot, ".mulgae"), 0o700); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, exit = runAt(cleanRoot, "clean", "--all", "--dry-run", "--output", "json")
	if exit != app.ExitCodeSuccess || len(stderr) != 0 {
		t.Fatalf("production clean = exit %d stderr %q", exit, stderr)
	}
	assertFoundationEnvelope(t, fixture, newResult(stdout, stderr, exit), app.ExitCodeSuccess)
	if entries, err := os.ReadDir(filepath.Join(cleanRoot, ".mulgae")); err != nil || len(entries) != 0 {
		t.Fatalf("production clean dry-run mutated .mulgae: entries=%#v err=%v", entries, err)
	}
}
func TestIntegrationProductionRedactedExportAcceptsCommittedNoFindingsAndRejectsUnboundSource(t *testing.T) {
	fixture := newG008RealE2EFixture(t)
	info := livefixture.MustMaterializeOrdinary(t, fixture.root.String(), livefixture.WithNoChange())
	var root g008RealE2ERootResult
	var err error
	root.SessionID, err = domain.ParseSessionID(info.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	root.RunID, err = domain.ParseRunID(info.RunID)
	if err != nil {
		t.Fatal(err)
	}
	root.ReviewID, err = domain.ParseReviewID(info.ReviewID)
	if err != nil {
		t.Fatal(err)
	}
	run, err := fixture.queries.ResolveRun(context.Background(), fixture.root, root.RunID)
	if err != nil {
		t.Fatal(err)
	}
	committed, err := fixture.queries.ReadCommitted(context.Background(), run)
	if err != nil || committed.ContentVerdict() != domain.ContentNoFindings || len(committed.Findings()) != 0 {
		t.Fatalf("fixed no-findings positive control: %v", err)
	}
	if root.RunID.String() == "" {
		t.Fatal("fixed no-change export source absent")
	}
	installer := mustG008RealExportInstaller(t, fixture)
	service, err := NewRedactedExportService(fixture.queries, installer, fixture.clock, fixture.ids)
	if err != nil {
		t.Fatal(err)
	}
	projectRoot, err := ports.NewAnchoredRoot(filepath.Dir(fixture.root.String()))
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.ExportRedactedRun(context.Background(), RedactedExportRequest{
		ProjectRoot: projectRoot, ArtifactRoot: fixture.root, RunID: root.RunID.String(), OutputPath: ".mulgae/exports/" + root.RunID.String() + ".zip", Redacted: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Redacted || result.BundleURI != ".mulgae/exports/"+root.RunID.String()+".zip" || result.ExportManifestURI != ".mulgae/exports/"+root.RunID.String()+".manifest.json" {
		t.Fatalf("no-findings export result = %#v", result)
	}
	if _, err := os.Stat(filepath.Join(projectRoot.String(), result.BundleURI)); err != nil {
		t.Fatalf("read no-findings export bundle: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fixture.root.String(), "store", "locks", "export-install.lock")); err != nil {
		t.Fatalf("artifact-root export lock: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(projectRoot.String(), "store")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("project-root store stat error = %v, want not exist", err)
	}
	manifestBytes, err := os.ReadFile(filepath.Join(projectRoot.String(), result.ExportManifestURI))
	if err != nil {
		t.Fatalf("read no-findings export manifest: %v", err)
	}
	exportManifestSchema := mustFoundationAssetID(t, "https://mulgae.local/schemas/mulgae-export-manifest.v2.schema.json")
	if err := fixture.validator.Validate(context.Background(), exportManifestSchema, manifestBytes); err != nil {
		t.Fatalf("no-findings export manifest is not schema-valid: %v", err)
	}
	var manifest appexport.ExportManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatalf("decode no-findings export manifest: %v", err)
	}
	if manifest.ImmutableSource.SessionID != root.SessionID.String() ||
		manifest.ImmutableSource.RunID != root.RunID.String() ||
		manifest.ImmutableSource.ReviewID != root.ReviewID.String() {
		t.Fatalf("no-findings selected immutable source = %#v", manifest.ImmutableSource)
	}
	var manifestFields struct {
		SourceIdentity  map[string]json.RawMessage `json:"source_identity"`
		CurrentIdentity map[string]json.RawMessage `json:"current_identity"`
	}
	if err := json.Unmarshal(manifestBytes, &manifestFields); err != nil {
		t.Fatalf("decode no-findings export identity fields: %v", err)
	}
	if manifest.SourceIdentity.FindingID != "" ||
		manifest.SourceIdentity.SourceExcerptSHA256 != "" ||
		manifest.CurrentIdentity.SourceIdentitySHA256 == "" ||
		manifest.CurrentIdentity.CurrentExcerptSHA256 != "" ||
		manifest.CurrentIdentity.Path != "" ||
		manifest.CurrentIdentity.Side != "" ||
		manifest.CurrentIdentity.LineStart != 0 ||
		manifest.CurrentIdentity.LineEnd != 0 ||
		manifest.CurrentIdentity.Verification != "" ||
		manifestFields.SourceIdentity["finding_id"] != nil ||
		manifestFields.SourceIdentity["source_excerpt_sha256"] != nil {
		t.Fatalf("no-findings manifest identities = %#v/%#v", manifest.SourceIdentity, manifest.CurrentIdentity)
	}
	if manifest.SourceIdentity.SourceIdentitySHA256 != committed.SourceIdentitySHA256() ||
		manifest.CurrentIdentity.SourceIdentitySHA256 != committed.SourceIdentitySHA256() {
		t.Fatalf("no-findings manifest source identities = %#v/%#v", manifest.SourceIdentity, manifest.CurrentIdentity)
	}
	projection, err := (p2ExportProjectionReader{committed: committed}).ReadCommittedProjection(context.Background(), appexport.ExportSource{
		SessionID: root.SessionID.String(), RunID: root.RunID.String(), ReviewID: root.ReviewID.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Findings) != 0 || len(projection.Evidence) != 0 || projection.SourceIdentity.SourceIdentitySHA256 != committed.SourceIdentitySHA256() || projection.CurrentIdentity.SourceIdentitySHA256 != committed.SourceIdentitySHA256() {
		t.Fatalf("no-findings projection = %#v", projection)
	}
	_, err = (p2ExportProjectionReader{committed: committed}).ReadCommittedProjection(context.Background(), appexport.ExportSource{
		SessionID: root.SessionID.String(), RunID: root.RunID.String(), ReviewID: "malformed",
	})
	if err == nil {
		t.Fatal("unbound export source was accepted")
	}
}

func newG006QueryFake() *g006QueryFake {
	return &g006QueryFake{
		status: RunStatusView{FailedRunRecovery: domain.UnavailableFailedRunRecovery("published_review"),
			SessionID: g006SessionID, RunID: testRunID, RunState: domain.RunCompleted, HasRunState: true,
			PublicationState: domain.PublicationCommitted,
			RecoveryAction:   domain.RecoveryActionReconstructCompletedStatus,
			FinalArtifactURI: g006ReviewArtifactURI, HasFinalArtifact: true,
			ContentVerdict: domain.ContentRequestChanges, CoverageStatus: domain.CoverageComplete,
			CIDecision: domain.CIFail, HasAxes: true, RoleReportURIs: []RoleReportURI{},
		},
		findings: FindingsView{
			RunID:             testRunID,
			ReviewArtifactURI: g006ReviewArtifactURI,
			Findings: []FindingView{
				{ID: "F002", Severity: domain.SeverityHigh, Title: "Second in query order"},
				{ID: "F001", Severity: domain.SeverityCritical, Title: "First in query order"},
			},
		},
		excerpt: []byte("line one\nline two\n\n"),
	}
}

func newG006ReportFake() *g006ReportFake {
	return &g006ReportFake{
		rendered: appreport.RenderedReport{
			Markdown: []byte("# Review report\n"),
			RunID:    testRunID,
			SourceIDs: []string{
				"report:review:019f596a-d048-79e7-b2b7-59822f012273",
				"report:final:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"report:manifest:sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				"report:lineage:sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
				"report:epoch:1",
			},
		},
	}
}

var (
	sharedFoundationAssetsOnce sync.Once
	sharedFoundationCatalog    *builtin.Catalog
	sharedFoundationValidator  *jsonschema.Validator
	sharedFoundationAssetsErr  error
)

func sharedFoundationAssets() (*builtin.Catalog, *jsonschema.Validator, error) {
	sharedFoundationAssetsOnce.Do(func() {
		catalog := builtin.NewCatalog()
		validator, err := jsonschema.New(context.Background(), catalog)
		if err != nil {
			sharedFoundationAssetsErr = err
			return
		}
		sharedFoundationCatalog = catalog
		sharedFoundationValidator = validator
	})
	return sharedFoundationCatalog, sharedFoundationValidator, sharedFoundationAssetsErr
}

func mustSharedFoundationAssets(t *testing.T) (*builtin.Catalog, *jsonschema.Validator) {
	t.Helper()
	catalog, validator, err := sharedFoundationAssets()
	if err != nil {
		t.Fatal(err)
	}
	return catalog, validator
}

func newG006Fixture(t *testing.T, query runstatus.PublicationQueries, report appreport.PublicationReportService) foundationFixture {
	t.Helper()
	return newG006FixtureWithWriter(t, query, report, filesystem.NewSecureWriter())
}

func newG006FixtureWithWriter(
	t *testing.T,
	query runstatus.PublicationQueries,
	report appreport.PublicationReportService,
	secureWriter ports.SecureFileWriter,
) foundationFixture {
	t.Helper()
	catalog, validator := mustSharedFoundationAssets(t)
	reader, err := gittarget.New(gittarget.NewExecRunner())
	if err != nil {
		t.Fatal(err)
	}
	writer := &receiptCapturingFoundationWriter{delegate: secureWriter}
	retention, exports := g008Dependencies()
	resolver := g008RequestResolver{}
	application, err := NewApplication(Dependencies{
		NewLocalDoctor:       doctor.NewLocalService,
		DoctorPlatform:       doctor.LocalPlatformEvidence{Cell: "darwin-arm64", Native: true},
		ConfigSources:        adapterconfig.SourceFactory{},
		ConfigCodec:          adapterconfig.YAMLCodec{},
		Accounts:             environment.AccountObserver{},
		SelectConfigLocality: adapterconfig.SelectLocality,
		NewInitService:       appinit.NewService,
		Clock:                fixedFoundationClock{now: time.Date(2026, time.July, 14, 12, 0, 0, 0, time.UTC)},
		RequestIDGenerator:   fixedFoundationRequestIDs{},
		Catalog:              catalog,
		JSONSchemaValidator:  validator,
		SecureWriter:         writer,
		TrustedProjectReader: reader,
		EnvironmentInspector: environment.NewInspector(),
		RequestResolver:      resolver,
		PublicationQueries:   query,
		ProjectContexts:      mustVerifiedReadContexts(t),
		PublicationReports:   report,
		Retention:            retention,
		Exports:              exports,
	})
	if err != nil {
		t.Fatal(err)
	}
	return foundationFixture{application: application, catalog: catalog, validator: validator, writer: writer}
}

func commandResultKind(t *testing.T, envelope []byte) string {
	t.Helper()
	var document struct {
		Result struct {
			Kind string `json:"kind"`
		} `json:"result"`
	}
	if err := json.Unmarshal(envelope, &document); err != nil {
		t.Fatal(err)
	}
	return document.Result.Kind
}

func newFoundationFixture(t *testing.T) foundationFixture {
	t.Helper()
	return newFoundationFixtureWithWriter(t, filesystem.NewSecureWriter())
}

func newFoundationFixtureWithWriter(t *testing.T, secureWriter ports.SecureFileWriter) foundationFixture {
	t.Helper()
	catalog, validator := mustSharedFoundationAssets(t)
	reader, err := gittarget.New(gittarget.NewExecRunner())
	if err != nil {
		t.Fatal(err)
	}
	writer := &receiptCapturingFoundationWriter{delegate: secureWriter}
	retention, exports := g008Dependencies()
	resolver := g008RequestResolver{}
	application, err := NewApplication(Dependencies{
		NewLocalDoctor:          doctor.NewLocalService,
		DoctorPlatform:          doctor.LocalPlatformEvidence{Cell: "darwin-arm64", Native: true},
		ConfigSources:           adapterconfig.SourceFactory{},
		ConfigCodec:             adapterconfig.YAMLCodec{},
		Accounts:                environment.AccountObserver{},
		SelectConfigLocality:    adapterconfig.SelectLocality,
		NewInitService:          appinit.NewService,
		Clock:                   fixedFoundationClock{now: time.Date(2026, time.July, 14, 12, 0, 0, 0, time.UTC)},
		RequestIDGenerator:      fixedFoundationRequestIDs{},
		Catalog:                 catalog,
		JSONSchemaValidator:     validator,
		SecureWriter:            writer,
		TrustedProjectReader:    reader,
		EnvironmentInspector:    environment.NewInspector(),
		ProviderVersionObserver: doctorVersionObserver{},
		TerminalRuntimeObserver: doctorTerminalRuntimeObserver{},
		RequestResolver:         resolver,
		Retention:               retention,
		Exports:                 exports,
	})
	if err != nil {
		t.Fatal(err)
	}
	return foundationFixture{application: application, catalog: catalog, validator: validator, writer: writer}
}

func testAnchoredRoot(t *testing.T) string {
	t.Helper()
	return cloneCommittedBaselineGitRepo(t)
}

func assertFoundationEnvelope(t *testing.T, fixture foundationFixture, result Result, wantExit app.ExitCode) {
	t.Helper()
	if result.ExitCode() != wantExit {
		t.Fatalf("exit = %d, want %d; stdout = %q; stderr = %q", result.ExitCode(), wantExit, result.Stdout(), result.Stderr())
	}
	if len(result.Stdout()) == 0 {
		t.Fatalf("exit %d omitted JSON envelope; stderr = %q", wantExit, result.Stderr())
	}
	if !bytes.HasSuffix(result.Stdout(), []byte("\n")) || bytes.HasSuffix(result.Stdout(), []byte("\n\n")) {
		t.Fatalf("JSON output does not have exactly one terminal LF: %q", result.Stdout())
	}
	schema := mustFoundationAssetID(t, commandSchemaID)
	if err := fixture.validator.Validate(context.Background(), schema, result.Stdout()); err != nil {
		t.Fatalf("command envelope is not schema-valid: %v", err)
	}
}
func assertCommittedOutcomeEnvelope(t *testing.T, result Result, wantExit app.ExitCode, wantReason string) {
	t.Helper()
	var envelope struct {
		Exit struct {
			Code int    `json:"code"`
			Kind string `json:"kind"`
		} `json:"exit"`
		Reasons []struct {
			Code string `json:"code"`
		} `json:"reasons"`
	}
	if err := json.Unmarshal(result.Stdout(), &envelope); err != nil {
		t.Fatal(err)
	}
	wantKind := "policy"
	if wantExit == app.ExitCodeReadiness {
		wantKind = "readiness"
	}
	if envelope.Exit.Code != int(wantExit) || envelope.Exit.Kind != wantKind {
		t.Fatalf("committed envelope exit = %#v, want code %d kind %q", envelope.Exit, wantExit, wantKind)
	}
	if len(envelope.Reasons) != 1 || envelope.Reasons[0].Code != wantReason {
		t.Fatalf("committed envelope reasons = %#v, want %q", envelope.Reasons, wantReason)
	}
}

func expectedTextOutput(value []byte) []byte {
	trimmed := bytes.TrimRight(value, "\n")
	return append(append([]byte(nil), trimmed...), '\n')
}

func mustFoundationAssetID(t *testing.T, value string) ports.AssetID {
	t.Helper()
	id, err := ports.ParseAssetID(value)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func runFoundationGit(t *testing.T, root string, arguments ...string) {
	t.Helper()
	command := exec.Command("git", arguments...)
	command.Dir = root
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v: %s", arguments, err, output)
	}
}
func foundationGitOutput(t *testing.T, root string, arguments ...string) string {
	t.Helper()
	command := exec.Command("git", arguments...)
	command.Dir = root
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v: %s", arguments, err, output)
	}
	return strings.TrimSpace(string(output))
}

func testRunResult(session, run, manifest, final string, decision domain.OperationalExitDecision, coverage domain.CoverageStatus, failures []reviewrun.TerminalProviderFailure, reports []reviewrun.RoleReportURI) reviewrun.RunResult {
	sessionID, _ := domain.ParseSessionID(session)
	runID, _ := domain.ParseRunID(run)
	manifestURI, _ := ports.NewSafeRelativePath(manifest)
	finalURI, _ := ports.NewSafeRelativePath(final)
	binding, _ := domain.ParseProjectBinding(testCurrentTargetSHA256)
	return reviewrun.NewRunResult(reviewrun.RunResultInput{
		SessionID: sessionID, RunID: runID, RunManifestURI: manifestURI, ReviewArtifactURI: finalURI,
		TerminalExit: decision, Coverage: coverage, TerminalFailures: failures, RoleReports: reports,
		Binding: binding, SourceIdentitySHA256: testCurrentTargetSHA256,
	})
}
