//go:build darwin && arm64

package mulgae

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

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
)

// This file is a byte-identical baseline (EPIC-021). It must compile and pass
// against production code at 522dbbc, so it uses no API added by EPIC-021.
// Committed goldens change only by copying a capture made at that commit.
// The sole exception is status-live-composite.json, a recorded defect
// correction (decision record settlement "Status live-composite correction"):
// before TASK-113 that read exited 10; its human golden is unchanged.

// byteIdenticalCaptureEnv names an absolute directory. When it is set, the
// baseline tests write observed stdout there instead of comparing it.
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

// complete fails when the committed directory holds a file no case checked.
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

// byteIdenticalObserver returns one fixed observation for every root, so the
// project binding and receipts do not depend on the temporary directory. It
// records each requested root.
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

// byteIdenticalQueries serves fixed content chunks on top of the G006 fake.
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

// byteIdenticalDiagnostics records the artifact roots it is asked to read.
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

// recordedRoots lists every root the fakes were asked to read.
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

// byteIdenticalReadApplication builds the read application with fixed time,
// request identity, project binding, and query results. mutate may adjust the
// dependencies before construction.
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

// byteIdenticalCompositeAttempts is the attempt list of a committed live
// composite: one verified attempt per selected role.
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

// assertByteIdenticalReadRoots requires every recorded read root to be the
// requested project root or its artifact root.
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

func TestByteIdenticalReadGoldens(t *testing.T) {
	goldens := newByteIdenticalGoldens(t, "reads")
	for _, test := range byteIdenticalReadCases() {
		t.Run(test.golden, func(t *testing.T) {
			root := byteIdenticalTempRoot(t)
			fixture := byteIdenticalReadApplication(t, test.variant, nil)
			result := fixture.application.Run(context.Background(), test.arguments, root)
			if result.ExitCode() != test.exit {
				t.Fatalf("exit = %d, want %d; stdout %q stderr %q", result.ExitCode(), test.exit, result.Stdout(), result.Stderr())
			}
			if test.exit == app.ExitCodeSuccess && len(result.Stderr()) != 0 {
				t.Fatalf("stderr = %q", result.Stderr())
			}
			assertByteIdenticalReadRoots(t, fixture, root)
			goldens.check(t, test.golden, result.Stdout())
		})
	}
	goldens.complete(t)
}

// TestStatusLiveCompositeJSONRegression is the entrypoint regression for the
// recorded status live-composite correction: the committed live-composite
// status read returns its composite_attempts under v27 instead of exiting 10.
func TestStatusLiveCompositeJSONRegression(t *testing.T) {
	root := byteIdenticalTempRoot(t)
	fixture := byteIdenticalReadApplication(t, byteIdenticalLiveComposite, nil)
	result := fixture.application.Run(context.Background(), []string{"status", "--run", testRunID, "--output", "json"}, root)
	if result.ExitCode() != app.ExitCodeSuccess {
		t.Fatalf("exit = %d, want 0; stdout %q stderr %q", result.ExitCode(), result.Stdout(), result.Stderr())
	}
	if !bytes.Contains(result.Stdout(), []byte(`"composite_attempts":[`)) || len(result.Stderr()) != 0 {
		t.Fatalf("stdout %q stderr %q", result.Stdout(), result.Stderr())
	}
}
