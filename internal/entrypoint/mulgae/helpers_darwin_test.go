//go:build darwin && arm64

package mulgae

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/adapters/environment"
	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	"github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/doctor"
	appinit "github.com/irootkernel/mulgae/internal/app/init"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const byteIdenticalCaptureEnv = "MULGAE_GOLDEN_CAPTURE_DIR"

type byteIdenticalGoldens struct {
	group   string
	capture string
	mu      sync.Mutex
	seen    map[string]bool
}

func newByteIdenticalGoldens(t *testing.T, group string) *byteIdenticalGoldens {
	t.Helper()
	capture := os.Getenv(byteIdenticalCaptureEnv)
	if capture != "" && (!filepath.IsAbs(capture) || filepath.Clean(capture) != capture) {
		t.Fatalf("%s must be an absolute clean path", byteIdenticalCaptureEnv)
	}
	return &byteIdenticalGoldens{group: group, capture: capture, seen: map[string]bool{}}
}

func (goldens *byteIdenticalGoldens) check(t *testing.T, name string, got []byte) {
	t.Helper()
	goldens.mu.Lock()
	duplicate := goldens.seen[name]
	goldens.seen[name] = true
	goldens.mu.Unlock()
	if duplicate {
		t.Fatalf("golden %s checked twice", name)
	}
	if goldens.capture != "" {
		directory := filepath.Join(goldens.capture, goldens.group)
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, name), got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(filepath.Join("testdata", "byte-identical", goldens.group, name))
	if err != nil {
		t.Fatalf("golden %s: %v", name, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("golden %s differs\n got: %q\nwant: %q", name, got, want)
	}
}

func (goldens *byteIdenticalGoldens) complete(t *testing.T) {
	t.Helper()
	if goldens.capture != "" {
		return
	}
	entries, err := os.ReadDir(filepath.Join("testdata", "byte-identical", goldens.group))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !goldens.seen[entry.Name()] {
			t.Errorf("golden directory %s holds unchecked file %s", goldens.group, entry.Name())
		}
	}
}

type byteIdenticalObserver struct {
	observation ports.ProjectBindingObservation
	unbound     bool
	mu          sync.Mutex
	roots       []string
}

func (observer *byteIdenticalObserver) ObserveProjectBinding(_ context.Context, root ports.AnchoredRoot) (ports.ProjectBindingLease, error) {
	observer.mu.Lock()
	observer.roots = append(observer.roots, root.String())
	observer.mu.Unlock()
	if observer.unbound {
		return nil, errors.New("fixture root is not a Git worktree")
	}
	return byteIdenticalLease{observation: observer.observation}, nil
}

type byteIdenticalLease struct {
	observation ports.ProjectBindingObservation
}

func (lease byteIdenticalLease) Observation() ports.ProjectBindingObservation {
	return lease.observation
}
func (byteIdenticalLease) Revalidate(ctx context.Context) error { return ctx.Err() }
func (byteIdenticalLease) Close() error                         { return nil }

func byteIdenticalObservation(t *testing.T) ports.ProjectBindingObservation {
	t.Helper()
	anchor := func(value string) ports.AnchoredRoot {
		root, err := ports.NewAnchoredRoot(value)
		if err != nil {
			t.Fatal(err)
		}
		return root
	}
	identity := ports.ProjectDirectoryIdentity{Device: 1, Inode: 2, BirthSeconds: 3}
	git := anchor("/golden/project/.git")
	return ports.ProjectBindingObservation{
		Root: anchor("/golden/project"), GitDirectory: git, CommonDirectory: git,
		RootIdentity: identity, GitIdentity: identity, CommonIdentity: identity,
	}
}

type byteIdenticalQueries struct{ *g006QueryFake }

func (byteIdenticalQueries) ReadFinding(_ context.Context, run ports.PublicationRun, _ domain.ProjectBinding, findingID string, _ query.ContentContinuation) (query.ContentChunk, error) {
	chunk := byteIdenticalChunk(run, "application/json", `{"id":"F001","severity":"critical","title":"First in query order"}`)
	chunk.FindingID = findingID
	return chunk, nil
}

func (byteIdenticalQueries) ReadReport(_ context.Context, run ports.PublicationRun, _ domain.ProjectBinding, role string, _ query.ContentContinuation) (query.ContentChunk, error) {
	chunk := byteIdenticalChunk(run, "text/markdown", "# Logic report\n\nNo blocking issues.\n")
	chunk.Role = role
	return chunk, nil
}

func byteIdenticalChunk(run ports.PublicationRun, mediaType, content string) query.ContentChunk {
	sum := sha256.Sum256([]byte(content))
	size := int64(len(content))
	return query.ContentChunk{
		PublicationReceipt: "sha256:" + hex.EncodeToString(bytes.Repeat([]byte{0x5a}, 32)),
		ContentSHA256:      "sha256:" + hex.EncodeToString(sum[:]),
		MediaType:          mediaType,
		Encoding:           "utf8",
		TotalBytes:         size,
		ReturnedBytes:      size,
		Content:            content,
		RunID:              run.RunID().String(),
	}
}

type byteIdenticalDiagnostics struct {
	status ports.RuntimeDiagnosticRunStatus
	mu     sync.Mutex
	roots  []string
}

func (fake *byteIdenticalDiagnostics) ReadRunStatus(_ context.Context, root ports.AnchoredRoot, _ domain.RunID) (ports.RuntimeDiagnosticRunStatus, error) {
	fake.record(root)
	return fake.status, nil
}

func (fake *byteIdenticalDiagnostics) ReadSessionRunStatus(_ context.Context, root ports.AnchoredRoot, _ domain.SessionID, _ domain.RunID) (ports.RuntimeDiagnosticRunStatus, error) {
	fake.record(root)
	return fake.status, nil
}

func (fake *byteIdenticalDiagnostics) record(root ports.AnchoredRoot) {
	fake.mu.Lock()
	fake.roots = append(fake.roots, root.String())
	fake.mu.Unlock()
}

type byteIdenticalReadVariant string

const (
	byteIdenticalPublished     byteIdenticalReadVariant = "published"
	byteIdenticalDiagnostic    byteIdenticalReadVariant = "diagnostic"
	byteIdenticalUnbound       byteIdenticalReadVariant = "unbound"
	byteIdenticalLiveComposite byteIdenticalReadVariant = "live-composite"
)

type byteIdenticalReadFixture struct {
	application *Application
	queries     *g006QueryFake
	diagnostics *byteIdenticalDiagnostics
	observer    *byteIdenticalObserver
}

func (fixture byteIdenticalReadFixture) recordedRoots() []string {
	var roots []string
	for _, root := range fixture.queries.resolveRoots {
		roots = append(roots, root.String())
	}
	if fixture.diagnostics != nil {
		roots = append(roots, fixture.diagnostics.roots...)
	}
	return append(roots, fixture.observer.roots...)
}

func byteIdenticalReadApplication(t *testing.T, variant byteIdenticalReadVariant, mutate func(*Dependencies)) byteIdenticalReadFixture {
	t.Helper()
	catalog, validator := mustSharedFoundationAssets(t)
	reader, err := gittarget.New(gittarget.NewExecRunner())
	if err != nil {
		t.Fatal(err)
	}
	observer := &byteIdenticalObserver{observation: byteIdenticalObservation(t), unbound: variant == byteIdenticalUnbound}
	contexts, err := query.NewProjectContextService(observer)
	if err != nil {
		t.Fatal(err)
	}
	queries := newG006QueryFake()
	if variant == byteIdenticalLiveComposite {
		queries.status.SelectedRoles = []domain.Role{domain.RoleLogic, domain.RoleSecurity}
		queries.status.CompositeAttempts = byteIdenticalCompositeAttempts()
	}
	var diagnostics *byteIdenticalDiagnostics
	if variant == byteIdenticalDiagnostic {
		queries = &g006QueryFake{resolveErr: ports.ErrPublicationRunNotFound}
		sessionID, _ := domain.ParseSessionID(g006SessionID)
		runID, _ := domain.ParseRunID(testRunID)
		now := time.Date(2026, time.July, 23, 6, 0, 0, 0, time.UTC)
		status, err := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{
			SessionID: sessionID, RunID: runID, State: domain.RunFailed, StartedAt: now, UpdatedAt: now.Add(time.Second),
			CompletedAt: now.Add(time.Second), HasCompletedAt: true, SelectedRoles: []domain.Role{domain.RoleTesting},
			RolePathTotal: 1, RolePathFailed: 1, LastSequence: 12, TerminalCause: domain.DiagnosticCauseProviderSpawnFailed,
			DiagnosticSummary: mustRuntimeDiagnosticSummary(t), HasDiagnosticSummary: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		diagnostics = &byteIdenticalDiagnostics{status: status}
	}
	retention, exports := g008Dependencies()
	dependencies := Dependencies{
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
		SecureWriter:         filesystem.NewSecureWriter(),
		TrustedProjectReader: reader,
		EnvironmentInspector: environment.NewInspector(),
		RequestResolver:      g008RequestResolver{},
		PublicationQueries:   byteIdenticalQueries{queries},
		ProjectContexts:      contexts,
		PublicationReports:   newG006ReportFake(),
		Retention:            retention,
		Exports:              exports,
	}
	if diagnostics != nil {
		dependencies.DiagnosticQueries = diagnostics
	}
	if mutate != nil {
		mutate(&dependencies)
	}
	application, err := NewApplication(dependencies)
	if err != nil {
		t.Fatal(err)
	}
	return byteIdenticalReadFixture{application: application, queries: queries, diagnostics: diagnostics, observer: observer}
}

type byteIdenticalReadCase struct {
	golden    string
	variant   byteIdenticalReadVariant
	arguments []string
	exit      app.ExitCode
}

func byteIdenticalReadCases() []byteIdenticalReadCase {
	var cases []byteIdenticalReadCase
	for _, read := range []struct {
		name      string
		variant   byteIdenticalReadVariant
		arguments []string
	}{
		{"status", byteIdenticalPublished, []string{"status", "--run", testRunID}},
		{"status-diagnostic", byteIdenticalDiagnostic, []string{"status", "--run", testRunID}},
		{"status-live-composite", byteIdenticalLiveComposite, []string{"status", "--run", testRunID}},
		{"inspect", byteIdenticalPublished, []string{"inspect", "--run", testRunID}},
		{"findings", byteIdenticalPublished, []string{"findings", "--run", testRunID, "--severity", "low"}},
		{"read-finding", byteIdenticalPublished, []string{"read-finding", "--run", testRunID, "--finding", "F001"}},
		{"read-report", byteIdenticalPublished, []string{"read-report", "--run", testRunID, "--role", "logic"}},
		{"context", byteIdenticalPublished, []string{"context"}},
	} {
		for _, format := range []struct{ output, suffix string }{{"json", ".json"}, {"human", ".txt"}} {
			arguments := append(append([]string{}, read.arguments...), "--output", format.output)
			cases = append(cases, byteIdenticalReadCase{read.name + format.suffix, read.variant, arguments, app.ExitCodeSuccess})
		}
	}
	return append(cases, byteIdenticalReadCase{"context-unbound.json", byteIdenticalUnbound, []string{"context", "--output", "json"}, app.ExitCodeSecurity})
}

func byteIdenticalCompositeAttempts() []artifactwire.CompositeAttempt {
	digest := func(fill byte) string {
		return "sha256:" + hex.EncodeToString(bytes.Repeat([]byte{fill}, 32))
	}
	return []artifactwire.CompositeAttempt{
		{Role: "logic", SessionID: "s_019f596a-cfe4-7c9c-b82e-7149158243b1", RunID: "r_019f596a-cf80-7c67-b265-f37053d51cc1",
			ReviewID: "019f596a-d048-79e7-b2b7-59822f012271", AttemptID: "a_019f596a-d0a0-7d11-8a11-3c1f0e2d4b51",
			PublicationReceipt: digest(0x11), SourceSHA256: digest(0x21), Reused: true, Availability: "verified"},
		{Role: "security", SessionID: g006SessionID, RunID: testRunID,
			ReviewID: "019f596a-d048-79e7-b2b7-59822f012272", AttemptID: "a_019f596a-d0a0-7d11-8a11-3c1f0e2d4b52",
			PublicationReceipt: digest(0x12), SourceSHA256: digest(0x21), Reused: false, Availability: "verified"},
	}
}

func byteIdenticalTempRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(root)
}

func assertByteIdenticalReadRoots(t *testing.T, fixture byteIdenticalReadFixture, root string) {
	t.Helper()
	roots := fixture.recordedRoots()
	if len(roots) == 0 {
		t.Fatal("no read root was recorded")
	}
	for _, recorded := range roots {
		if recorded != root && recorded != filepath.Join(root, ".mulgae") {
			t.Fatalf("read used root %q, want %q", recorded, root)
		}
	}
}

type doctorBeforeFixture struct {
	foundationFixture
	root    string
	spy     *doctorBeforeSpy
	reader  *doctorBeforeReader
	live    *heartbeatServiceStub
	reviews *reviewRunFake
}

type doctorBeforeSpy struct {
	trace                []string
	nativeCalls          int
	nativeErrors         map[int]error
	replaceNative        bool
	identityErrors       map[string]error
	missing              map[string]bool
	appVersion           string
	desktopMinimum       string
	companionFailedStage string
	versionState         ports.ProviderVersionState
	version              string
	versionErr           error
	afterVersion         func()
	discoveryErr         error
	realExecutable       bool
}

func (spy *doctorBeforeSpy) record(value string) { spy.trace = append(spy.trace, value) }

func (spy *doctorBeforeSpy) ObserveNativeHomeIdentity(_ context.Context, path string) (ports.NativeHomeLaunchAuthority, error) {
	spy.nativeCalls++
	spy.record(fmt.Sprintf("native.%d", spy.nativeCalls))
	if err := spy.nativeErrors[spy.nativeCalls]; err != nil {
		return ports.NativeHomeLaunchAuthority{}, err
	}
	inode := uint64(10)
	if spy.replaceNative && spy.nativeCalls == 2 {
		inode++
	}
	return ports.NewNativeHomeLaunchAuthority(path, 1, inode, uint32(os.Geteuid()))
}

func (spy *doctorBeforeSpy) ObserveExecutableIdentity(ctx context.Context, name string) (ports.ExecutableObservation, error) {
	spy.record("binary." + filepath.Base(name))
	if spy.realExecutable {
		return environment.NewInspector().ObserveExecutableIdentity(ctx, name)
	}
	if spy.discoveryErr != nil {
		return ports.ExecutableObservation{}, spy.discoveryErr
	}
	if err := spy.identityErrors[filepath.Base(name)]; err != nil {
		return ports.ExecutableObservation{}, err
	}
	if spy.missing[filepath.Base(name)] {
		return ports.NewExecutableObservation(name, false, "", "", "")
	}
	return ports.NewExecutableObservation(name, true, name, "", "sha256:"+strings.Repeat("a", 64))
}

func (spy *doctorBeforeSpy) ObserveExecutable(ctx context.Context, name string) (ports.ExecutableObservation, error) {
	spy.record("discover." + filepath.Base(name))
	return ports.NewExecutableObservation(name, true, name, "2.0.25", "sha256:"+strings.Repeat("a", 64))
}

func (spy *doctorBeforeSpy) ObserveReadableFileIdentity(_ context.Context, name string) (ports.FileIdentityObservation, error) {
	spy.record("file." + filepath.Base(name))
	if err := spy.identityErrors[filepath.Base(name)]; err != nil {
		return ports.FileIdentityObservation{}, err
	}
	if spy.missing[filepath.Base(name)] {
		return ports.NewFileIdentityObservation(name, false, "", "")
	}
	return ports.NewFileIdentityObservation(name, true, name, "sha256:"+strings.Repeat("a", 64))
}

func (spy *doctorBeforeSpy) ObserveZCodeCompanion(ctx context.Context, bundle string, _ ...string) (ports.ZCodeCompanionObservation, error) {
	spy.record("companion.zcode")
	if err := ctx.Err(); err != nil {
		return ports.ZCodeCompanionObservation{}, err
	}
	if err := spy.identityErrors["herdr-zcode"]; err != nil {
		return ports.ZCodeCompanionObservation{}, err
	}
	if spy.missing["herdr-zcode"] {
		return ports.ZCodeCompanionObservation{}, nil
	}
	desktop := spy.appVersion
	minimum := spy.desktopMinimum
	if minimum == "" {
		minimum = "3.18.2"
	}
	observation := ports.ZCodeCompanionObservation{
		Executable: "/synthetic/herdr-zcode", ExecutableSHA256: "sha256:" + strings.Repeat("a", 64), PackageSHA256: strings.Repeat("b", 64),
		Version: "0.2.0", AppVersion: desktop, AppBundle: bundle, BundleOverride: bundle, MinimumAppVersion: minimum,
		DesktopBelowMinimum: desktop == "4.0.0" && minimum == "4.1.0",
	}
	if spy.companionFailedStage == "" {
		return observation, nil
	}
	if spy.companionFailedStage == "version" {
		observation.Version = ""
	}
	observation.AppVersion, observation.AppBundle, observation.MinimumAppVersion = "", "", ""
	return observation, ports.NewIdentityObservationError(ports.IdentityObservationUnavailable, "test companion diagnostic failed")
}

func (spy *doctorBeforeSpy) ObservePlatform(context.Context) (ports.PlatformObservation, error) {
	spy.record("platform")
	return ports.NewPlatformObservation("darwin", "arm64")
}

func (spy *doctorBeforeSpy) ObservePermission(_ context.Context, _ ports.AnchoredRoot, path ports.SafeRelativePath) (ports.PermissionObservation, error) {
	spy.record("permission")
	return ports.NewPermissionObservation(path, true, true, true)
}

func (spy *doctorBeforeSpy) ObserveProviderVersion(_ context.Context, family string, argv []string, identity ports.ProviderVersionIdentity) (ports.ProviderVersionObservation, error) {
	spy.record("version." + family)
	if len(argv) < 2 || argv[len(argv)-1] != "--version" || identity.ExecutableSHA256 != "sha256:"+strings.Repeat("a", 64) {
		return ports.ProviderVersionObservation{}, errors.New("unexpected version authority")
	}
	if spy.afterVersion != nil {
		spy.afterVersion()
	}
	if spy.versionErr != nil {
		return ports.ProviderVersionObservation{}, spy.versionErr
	}
	return ports.NewProviderVersionObservation(spy.versionState, spy.version)
}

type doctorBeforeReader struct {
	ports.TrustedProjectReader
	spy        *doctorBeforeSpy
	attests    int
	rechecks   int
	onAttest   func()
	onRecheck  func(int)
	attestErr  error
	recheckErr map[int]error
}

type doctorBeforeEvidence struct {
	foundationEvidenceReader
	spy *doctorBeforeSpy
}

func (reader *doctorBeforeEvidence) ProviderEvidence(ctx context.Context, family string) (doctor.ProviderEvidenceRecord, error) {
	reader.spy.record("evidence." + family)
	return reader.foundationEvidenceReader.ProviderEvidence(ctx, family)
}

func (reader *doctorBeforeEvidence) PlatformEvidence(ctx context.Context, cell doctor.PlatformCell) (doctor.PlatformEvidenceRecord, error) {
	reader.spy.record("evidence.platform")
	return reader.foundationEvidenceReader.PlatformEvidence(ctx, cell)
}

func (reader *doctorBeforeEvidence) ToolsLock(ctx context.Context) (doctor.ToolsLockObservation, error) {
	reader.spy.record("evidence.tools")
	return reader.foundationEvidenceReader.ToolsLock(ctx)
}

func (reader *doctorBeforeReader) Attest(_ context.Context, request ports.ConfigLocalityRequest) (ports.ConfigLocalityContext, error) {
	reader.attests++
	reader.spy.record(fmt.Sprintf("attest.%d", reader.attests))
	if reader.attestErr != nil {
		return ports.ConfigLocalityContext{}, reader.attestErr
	}
	device, inode, uid, mode := request.Config().RootIdentity()
	result, err := ports.NewConfigLocalityContext("synthetic-before", device, inode, uid, mode, "", "", "sha256:"+strings.Repeat("b", 64), 0, false, nil, request.Config(), ports.ParsedTargetProof{SHA256: "sha256:" + strings.Repeat("c", 64), PrivatePathFree: true})
	if reader.onAttest != nil {
		reader.onAttest()
	}
	return result, err
}

func (reader *doctorBeforeReader) Revalidate(_ context.Context, _ ports.ConfigLocalityRequest, _ ports.ConfigLocalityContext) error {
	reader.rechecks++
	reader.spy.record(fmt.Sprintf("locality.%d", reader.rechecks))
	if reader.onRecheck != nil {
		reader.onRecheck(reader.rechecks)
	}
	return reader.recheckErr[reader.rechecks]
}

func (fixture *doctorBeforeFixture) reset() {
	fixture.spy.trace = []string{}
	fixture.spy.nativeCalls, fixture.reader.attests, fixture.reader.rechecks = 0, 0, 0
	fixture.writer.requests, fixture.writer.receipts = nil, nil
	fixture.writer.ensureCalls = 0
	faults := fixture.writer.delegate.(*configFaultWriter)
	faults.prepareCalls, faults.installCalls = 0, 0
}

func (fixture *doctorBeforeFixture) projectPath() string {
	return filepath.Join(fixture.root, ".mulgae", "config.yaml")
}

type statusDiagnosticCapture struct {
	status              ports.RuntimeDiagnosticRunStatus
	err                 error
	calls, sessionCalls int
}

func (fake *statusDiagnosticCapture) ReadRunStatus(context.Context, ports.AnchoredRoot, domain.RunID) (ports.RuntimeDiagnosticRunStatus, error) {
	fake.calls++
	return fake.status, fake.err
}
func (fake *statusDiagnosticCapture) ReadSessionRunStatus(context.Context, ports.AnchoredRoot, domain.SessionID, domain.RunID) (ports.RuntimeDiagnosticRunStatus, error) {
	fake.sessionCalls++
	return fake.status, fake.err
}
