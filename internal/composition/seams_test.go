//go:build darwin && arm64

package composition

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/environment"
	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	runtimeadapter "github.com/irootkernel/mulgae/internal/adapters/runtime"
	appconfig "github.com/irootkernel/mulgae/internal/app/config"
	appdoctor "github.com/irootkernel/mulgae/internal/app/doctor"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/entrypoint/mulgae"
	"github.com/irootkernel/mulgae/internal/ports"
)

func envLookupMap(values map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

func sharedTestSeams(t *testing.T, workingDir string) runtimeSeams {
	t.Helper()
	catalog, validator := mustSharedCompositionTestAssets(t)
	return runtimeSeams{
		ctx:        t.Context(),
		workingDir: workingDir,
		ambientSet: true,
		catalog:    catalog,
		validator:  validator,
	}
}

type seamAccountObserver struct {
	mu          sync.Mutex
	calls       int
	observation appconfig.AccountObservation
}

func (observer *seamAccountObserver) ObserveAccount() appconfig.AccountObservation {
	observer.mu.Lock()
	observer.calls++
	obs := observer.observation
	observer.mu.Unlock()
	return obs
}

func (observer *seamAccountObserver) count() int {
	observer.mu.Lock()
	defer observer.mu.Unlock()
	return observer.calls
}

type seamEnvironmentInspector struct {
	mu       sync.Mutex
	calls    int
	delegate ports.EnvironmentInspector
}

func (inspector *seamEnvironmentInspector) ObservePlatform(ctx context.Context) (ports.PlatformObservation, error) {
	inspector.mu.Lock()
	inspector.calls++
	inspector.mu.Unlock()
	return inspector.delegate.ObservePlatform(ctx)
}

func (inspector *seamEnvironmentInspector) ObserveExecutable(ctx context.Context, name string) (ports.ExecutableObservation, error) {
	inspector.mu.Lock()
	inspector.calls++
	inspector.mu.Unlock()
	return inspector.delegate.ObserveExecutable(ctx, name)
}

func (inspector *seamEnvironmentInspector) ObserveExecutableIdentity(ctx context.Context, name string) (ports.ExecutableObservation, error) {
	inspector.mu.Lock()
	inspector.calls++
	inspector.mu.Unlock()
	return inspector.delegate.ObserveExecutableIdentity(ctx, name)
}

func (inspector *seamEnvironmentInspector) ObserveReadableFileIdentity(ctx context.Context, path string) (ports.FileIdentityObservation, error) {
	inspector.mu.Lock()
	inspector.calls++
	inspector.mu.Unlock()
	return inspector.delegate.ObserveReadableFileIdentity(ctx, path)
}

func (inspector *seamEnvironmentInspector) ObserveNativeHomeIdentity(ctx context.Context, path string) (ports.NativeHomeLaunchAuthority, error) {
	inspector.mu.Lock()
	inspector.calls++
	inspector.mu.Unlock()
	return inspector.delegate.ObserveNativeHomeIdentity(ctx, path)
}

func (inspector *seamEnvironmentInspector) ObservePermission(ctx context.Context, root ports.AnchoredRoot, path ports.SafeRelativePath) (ports.PermissionObservation, error) {
	inspector.mu.Lock()
	inspector.calls++
	inspector.mu.Unlock()
	return inspector.delegate.ObservePermission(ctx, root, path)
}

type seamProviderVersionObserver struct {
	mu    sync.Mutex
	calls int
}

func (observer *seamProviderVersionObserver) ObserveProviderVersion(_ context.Context, _ string, _ []string, _ ports.ProviderVersionIdentity) (ports.ProviderVersionObservation, error) {
	observer.mu.Lock()
	observer.calls++
	observer.mu.Unlock()
	return ports.NewProviderVersionObservation(ports.ProviderVersionObserved, "1.0.89")
}

type seamTerminalObserver struct {
	mu    sync.Mutex
	calls int
}

func (observer *seamTerminalObserver) ObserveTerminalRuntime(_ context.Context, _ string, _ ...string) (ports.TerminalRuntimeExecutableObservation, error) {
	observer.mu.Lock()
	observer.calls++
	observer.mu.Unlock()
	return ports.NewTerminalRuntimeExecutableObservation(ports.TerminalRuntimeAvailable, "/usr/local/bin/hc", "sha256:"+strings.Repeat("b", 64))
}

type seamLocalityProjectReader struct {
	mu          sync.Mutex
	attestCalls int
	revalCalls  int
}

func (reader *seamLocalityProjectReader) ResolveCommit(context.Context, ports.AnchoredRoot, string) (ports.GitObjectID, error) {
	return ports.GitObjectID{}, errors.New("seam: commit unavailable")
}

func (reader *seamLocalityProjectReader) ReadFileAtCommit(context.Context, ports.AnchoredRoot, ports.GitObjectID, ports.SafeRelativePath) ([]byte, error) {
	return nil, errors.New("seam: file unavailable")
}

func (reader *seamLocalityProjectReader) Attest(context.Context, ports.ConfigLocalityRequest) (ports.ConfigLocalityContext, error) {
	reader.mu.Lock()
	reader.attestCalls++
	reader.mu.Unlock()
	return ports.ConfigLocalityContext{}, nil
}

func (reader *seamLocalityProjectReader) Revalidate(context.Context, ports.ConfigLocalityRequest, ports.ConfigLocalityContext) error {
	reader.mu.Lock()
	reader.revalCalls++
	reader.mu.Unlock()
	return nil
}

type seamLockTransport struct {
	mu         sync.Mutex
	helloCalls int
}

func (transport *seamLockTransport) Hello(context.Context) (ports.ReviewLockInstallation, error) {
	transport.mu.Lock()
	transport.helloCalls++
	transport.mu.Unlock()
	return ports.ReviewLockInstallation{}, errors.New("seam lock transport")
}

func (transport *seamLockTransport) count() int {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	return transport.helloCalls
}

func (transport *seamLockTransport) InspectResource(context.Context, string) (ports.ReviewLockResource, error) {
	return ports.ReviewLockResource{}, errors.New("seam lock transport")
}

func (transport *seamLockTransport) Acquire(context.Context, []byte, domain.ConstrainedContextRefs) (ports.ReviewLockReply, error) {
	return ports.ReviewLockReply{}, errors.New("seam lock transport")
}

func (transport *seamLockTransport) Wait(context.Context, string, time.Duration) (ports.ReviewLockReply, error) {
	return ports.ReviewLockReply{}, errors.New("seam lock transport")
}

func (transport *seamLockTransport) Renew(context.Context, string) (ports.ReviewLockReply, error) {
	return ports.ReviewLockReply{}, errors.New("seam lock transport")
}

func (transport *seamLockTransport) Release(context.Context, string) (ports.ReviewLockReply, error) {
	return ports.ReviewLockReply{}, errors.New("seam lock transport")
}

func (transport *seamLockTransport) Cancel(context.Context, string) (ports.ReviewLockReply, error) {
	return ports.ReviewLockReply{}, errors.New("seam lock transport")
}

func (transport *seamLockTransport) ListLocks(context.Context, string, string, int) (ports.ReviewLockList, error) {
	return ports.ReviewLockList{}, errors.New("seam lock transport")
}

type seamReviewRunService struct {
	mu             sync.Mutex
	runRequests    []reviewrun.Request
	preflightCalls int
}

func (service *seamReviewRunService) StartReviewRun(_ context.Context, request reviewrun.Request, _ ports.AnchoredRoot) (reviewrun.RunResult, error) {
	service.mu.Lock()
	service.runRequests = append(service.runRequests, request)
	service.mu.Unlock()
	failure, _ := domain.NewFailure("seam.review", domain.FailureProviderUnavailable, "seam_review_stub", nil)
	return reviewrun.RunResult{}, failure
}

func (service *seamReviewRunService) PreflightReview(_ context.Context, _ reviewrun.Request, _ ports.AnchoredRoot) (reviewrun.PreflightResult, error) {
	service.mu.Lock()
	service.preflightCalls++
	service.mu.Unlock()
	failure, _ := domain.NewFailure("seam.preflight", domain.FailureConfiguration, "seam_preflight_stub", nil)
	return reviewrun.PreflightResult{}, failure
}

func seamMCPCall(t *testing.T, seams runtimeSeams, args []string, method string, params any) map[string]any {
	t.Helper()
	reader, input := io.Pipe()
	stdoutReader, stdoutWriter := io.Pipe()
	done := make(chan int, 1)
	var stderr bytes.Buffer
	go func() {
		defer stdoutWriter.Close()
		done <- runWithSeams(append([]string{"mulgae", "mcp"}, args...), reader, stdoutWriter, &stderr, BuildOverrides{Version: "test"}, seams)
	}()
	lines := bufio.NewReader(stdoutReader)
	rpc := func(id int, rpcMethod string, rpcParams any) map[string]any {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": rpcMethod, "params": rpcParams})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintln(input, string(raw)); err != nil {
			t.Fatal(err)
		}
		line, err := lines.ReadBytes('\n')
		if err != nil {
			t.Fatalf("MCP %s read: %v (stderr=%q)", rpcMethod, err, stderr.String())
		}
		var decoded map[string]any
		if err := json.Unmarshal(line, &decoded); err != nil {
			t.Fatalf("MCP %s decode %q: %v", rpcMethod, line, err)
		}
		return decoded
	}
	initResp := rpc(1, "initialize", map[string]any{
		"protocolVersion": "2025-11-25",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "seam-test", "version": "1"},
	})
	if initResp["error"] != nil {
		t.Fatalf("MCP initialize failed: %#v", initResp)
	}
	if _, err := fmt.Fprintln(input, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); err != nil {
		t.Fatal(err)
	}
	response := rpc(2, method, params)
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	if exit := <-done; exit != 0 {
		t.Fatalf("MCP exit = %d, stderr = %q", exit, stderr.String())
	}
	return response
}

func TestRuntimeSeamsZeroValueParity(t *testing.T) {
	// Zero runtimeSeams selects the exact production fallback defaults:
	// os.LookupEnv for envLookup(), environment.AccountObserver{} for
	// accountObserver(), and live CLI/MCP wiring with nil ctx/catalog/validator.
	var zero runtimeSeams
	if _, ok := zero.accountObserver().(environment.AccountObserver); !ok {
		t.Fatalf("zero.accountObserver() = %T, want environment.AccountObserver", zero.accountObserver())
	}
	fakeHome := canonicalTestTempDir(t)
	fakeTmp := canonicalTestTempDir(t)
	socketDir := filepath.Join(fakeHome, "zero-seam-herdr")
	if err := os.Mkdir(socketDir, 0o700); err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(socketDir, "hc.sock")
	t.Setenv("TMPDIR", fakeTmp)
	t.Setenv("HC_SOCKET", socketPath)
	t.Setenv("HC_TERMINAL_SOCKET", "")
	gotTmp, err := startupTempRoot(zero.envLookup())
	if err != nil || gotTmp != fakeTmp {
		t.Fatalf("startupTempRoot(zero.envLookup()) = (%q, %v), want (%q, nil)", gotTmp, err, fakeTmp)
	}
	_, literals, err := productionLiveControlPlanePaths(fakeHome, zero.envLookup())
	if err != nil {
		t.Fatalf("productionLiveControlPlanePaths(zero.envLookup()): %v", err)
	}
	literalStrings := make([]string, 0, len(literals))
	for _, literal := range literals {
		literalStrings = append(literalStrings, literal.String())
	}
	if !slices.Contains(literalStrings, socketPath) {
		t.Fatalf("productionLiveControlPlanePaths(zero.envLookup()) literals %v missing %q", literalStrings, socketPath)
	}

	var zeroStdout, zeroStderr, prodStdout, prodStderr bytes.Buffer
	zeroExit := runWithSeams([]string{"mulgae", "version", "--json"}, strings.NewReader(""), &zeroStdout, &zeroStderr, BuildOverrides{Version: "v1.2.3"}, runtimeSeams{})
	prodExit := Run([]string{"mulgae", "version", "--json"}, strings.NewReader(""), &prodStdout, &prodStderr, BuildOverrides{Version: "v1.2.3"})
	if zeroExit != 0 || zeroExit != prodExit || !bytes.Equal(zeroStdout.Bytes(), prodStdout.Bytes()) || !bytes.Equal(zeroStderr.Bytes(), prodStderr.Bytes()) {
		t.Fatalf("version parity mismatch: zero=(%d,%q,%q) prod=(%d,%q,%q)", zeroExit, zeroStdout.String(), zeroStderr.String(), prodExit, prodStdout.String(), prodStderr.String())
	}

	root := canonicalTestTempDir(t)
	if raw, err := exec.Command("/usr/bin/git", "-C", root, "init", "--quiet").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, raw)
	}
	var cliOut, cliErr bytes.Buffer
	exit := runWithSeams([]string{"mulgae", "context", "--project-root", root, "--output", "json"}, strings.NewReader(""), &cliOut, &cliErr, BuildOverrides{Version: "v1.2.3"}, runtimeSeams{})
	if exit != 0 || cliErr.Len() != 0 || !bytes.Contains(cliOut.Bytes(), []byte(`"project_binding":"sha256:`)) {
		t.Fatalf("zero-seam context failed: exit=%d stdout=%q stderr=%q", exit, cliOut.String(), cliErr.String())
	}

	mcpResp := seamMCPCall(t, runtimeSeams{}, []string{"--project-root", root}, "tools/list", map[string]any{})
	tools := mcpResp["result"].(map[string]any)["tools"].([]any)
	if len(tools) == 0 {
		t.Fatalf("zero-seam MCP tools/list returned empty tool set: %#v", mcpResp)
	}
}

func TestRuntimeSeamsInjectedBoundariesParallelCLIAndMCP(t *testing.T) {
	t.Parallel()

	t.Run("CLI doctor and init use injected observers, accounts, and PATH without process env mutation", func(t *testing.T) {
		t.Parallel()
		project := canonicalTestTempDir(t)
		if raw, err := exec.Command("/usr/bin/git", "-C", project, "init", "--quiet").CombinedOutput(); err != nil {
			t.Fatalf("git init: %v %s", err, raw)
		}
		fakeHome := canonicalTestTempDir(t)
		fakeBinDir := canonicalTestTempDir(t)
		grokBin := filepath.Join(fakeBinDir, "grok")
		if err := os.WriteFile(grokBin, []byte("#!/bin/sh\necho 'grok 1.0.89 (seam)'\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		uid := os.Geteuid()
		accounts := &seamAccountObserver{observation: appconfig.AccountObservation{
			Available:    true,
			Home:         fakeHome,
			UID:          strconv.Itoa(uid),
			EffectiveUID: uid,
		}}
		initSeams := sharedTestSeams(t, project)
		initSeams.lookupEnv = envLookupMap(map[string]string{"PATH": fakeBinDir})
		initSeams.accounts = accounts

		var stdout, stderr bytes.Buffer
		exit := runWithSeams([]string{"mulgae", "init", "--providers", "grok", "--roles", "logic", "--output", "json"}, strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "v1.4.2"}, initSeams)
		if exit != 0 || stderr.Len() != 0 {
			t.Fatalf("init with injected seams failed: exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
		}
		if accounts.count() == 0 {
			t.Fatal("init did not invoke injected AccountObserver")
		}
		localYAML, err := os.ReadFile(filepath.Join(project, ".mulgae", "local.yaml"))
		if err != nil || !bytes.Contains(localYAML, []byte(fakeHome)) || !bytes.Contains(localYAML, []byte(grokBin)) {
			t.Fatalf("init local.yaml did not record injected home/PATH: %q (%v)", localYAML, err)
		}

		inspector := &seamEnvironmentInspector{delegate: environment.NewInspector()}
		versions := &seamProviderVersionObserver{}
		terminal := &seamTerminalObserver{}
		doctorSeams := sharedTestSeams(t, project)
		doctorSeams.accounts = accounts
		doctorSeams.environmentInspector = inspector
		doctorSeams.providerVersions = versions
		doctorSeams.terminalObserver = terminal

		stdout.Reset()
		stderr.Reset()
		exit = runWithSeams([]string{"mulgae", "doctor", "--output", "json"}, strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "v1.4.2"}, doctorSeams)
		var doctorEnvelope struct {
			Result struct {
				Doctor *appdoctor.LocalDoctorResult `json:"doctor"`
			} `json:"result"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &doctorEnvelope); err != nil || doctorEnvelope.Result.Doctor == nil {
			t.Fatalf("doctor decode failed: exit=%d stdout=%q stderr=%q err=%v", exit, stdout.String(), stderr.String(), err)
		}
		if inspector.calls == 0 || versions.calls == 0 || terminal.calls == 0 {
			t.Fatalf("doctor bypassed injected observers: inspector=%d versions=%d terminal=%d", inspector.calls, versions.calls, terminal.calls)
		}
	})

	t.Run("CLI review and stdio MCP share injected reviewRuns and ambient context value", func(t *testing.T) {
		t.Parallel()
		project := canonicalTestTempDir(t)
		if raw, err := exec.Command("/usr/bin/git", "-C", project, "init", "--quiet").CombinedOutput(); err != nil {
			t.Fatalf("git init: %v %s", err, raw)
		}
		reviews := &seamReviewRunService{}
		seams := sharedTestSeams(t, project)
		seams.ambient = mulgae.NewAmbientContext(`{"v":1,"refs":["aq:test:seam:1"]}`, true)
		seams.reviewRuns = reviews

		var stdout, stderr bytes.Buffer
		exit := runWithSeams([]string{"mulgae", "review", "--workspace", "--roles", "logic", "--output", "json"}, strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "v1.4.2"}, seams)
		if exit != 4 || stderr.Len() != 0 {
			t.Fatalf("CLI review with injected reviewRuns: exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
		}
		if len(reviews.runRequests) != 1 || !slices.Equal(reviews.runRequests[0].ContextRefs().RawValues(), []string{"aq:test:seam:1"}) {
			t.Fatalf("injected ambient context did not reach review service: %#v", reviews.runRequests)
		}

		mcpRun := seamMCPCall(t, seams, nil, "tools/call", map[string]any{
			"name": "run_review",
			"arguments": map[string]any{
				"target":       map[string]any{"kind": "workspace"},
				"roles":        []string{"logic"},
				"context_refs": []string{"aq:test:seam:mcp"},
			},
		})
		structured := mcpRun["result"].(map[string]any)["structuredContent"].(map[string]any)
		if structured["outcome"] != "error" {
			t.Fatalf("MCP run_review with injected reviewRuns: %#v", structured)
		}
		mcpPreflight := seamMCPCall(t, seams, nil, "tools/call", map[string]any{
			"name": "preflight_review",
			"arguments": map[string]any{
				"target": map[string]any{"kind": "workspace"},
				"roles":  []string{"logic"},
			},
		})
		preflightStructured := mcpPreflight["result"].(map[string]any)["structuredContent"].(map[string]any)
		if preflightStructured["outcome"] != "error" || reviews.preflightCalls != 1 {
			t.Fatalf("MCP preflight_review with injected reviewRuns: %#v calls=%d", preflightStructured, reviews.preflightCalls)
		}
		if len(reviews.runRequests) != 2 || !slices.Equal(reviews.runRequests[1].ContextRefs().RawValues(), []string{"aq:test:seam:mcp"}) {
			t.Fatalf("MCP run_review did not forward context_refs: %#v", reviews.runRequests)
		}
	})

	t.Run("preflight uses injected TrustedProjectReader satisfying ConfigLocalityAttestor", func(t *testing.T) {
		t.Parallel()
		project := canonicalTestTempDir(t)
		if raw, err := exec.Command("/usr/bin/git", "-C", project, "init", "--quiet").CombinedOutput(); err != nil {
			t.Fatalf("git init: %v %s", err, raw)
		}
		if err := os.Mkdir(filepath.Join(project, ".mulgae"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, ".mulgae", "config.yaml"), []byte(compositionProjectConfig), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, ".mulgae", "local.yaml"), []byte(compositionLocalConfig), 0o600); err != nil {
			t.Fatal(err)
		}
		reader := &seamLocalityProjectReader{}
		seams := sharedTestSeams(t, project)
		seams.projectReader = reader

		var stdout, stderr bytes.Buffer
		exit := runWithSeams([]string{"mulgae", "review", "--workspace", "--roles", "logic", "--preflight", "--output", "json"}, strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "v1.4.2"}, seams)
		if exit != 0 || stderr.Len() != 0 {
			t.Fatalf("preflight with injected projectReader: exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
		}
		if reader.attestCalls == 0 || reader.revalCalls == 0 {
			t.Fatalf("injected projectReader/attestor not exercised: attest=%d reval=%d", reader.attestCalls, reader.revalCalls)
		}
	})
}

// TestRuntimeSeamsProductionGraphAndReviewComposition runs sequentially because
// composeProductionRuntimeGraph allocates a per-instance directory beneath the
// host-shared /private/tmp/mulgae-provider-namespaces-<uid> root.
func TestRuntimeSeamsProductionGraphAndReviewComposition(t *testing.T) {
	project := canonicalTestTempDir(t)
	if raw, err := exec.Command("/usr/bin/git", "-C", project, "init", "--quiet").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, raw)
	}
	if err := os.WriteFile(filepath.Join(project, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeHome := canonicalTestTempDir(t)
	fakeTmp := canonicalTestTempDir(t)
	fakeHerdrBase := canonicalTestTempDir(t)
	customSocketDir := filepath.Join(fakeHome, "seam-herdr")
	if err := os.Mkdir(customSocketDir, 0o700); err != nil {
		t.Fatal(err)
	}
	customSocket := filepath.Join(customSocketDir, "hc.sock")
	terminalSocket := filepath.Join(customSocketDir, "term.sock")
	if err := os.Mkdir(filepath.Join(project, ".mulgae"), 0o700); err != nil {
		t.Fatal(err)
	}
	localCfg := strings.Replace(compositionLocalConfig, "/Users/test", fakeHome, 1)
	if err := os.WriteFile(filepath.Join(project, ".mulgae", "config.yaml"), []byte(compositionProjectConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, ".mulgae", "local.yaml"), []byte(localCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	uid := os.Geteuid()
	accounts := &seamAccountObserver{observation: appconfig.AccountObservation{
		Available:    true,
		Home:         fakeHome,
		UID:          strconv.Itoa(uid),
		EffectiveUID: uid,
	}}
	lockTransport := &seamLockTransport{}
	seams := runtimeSeams{
		ctx:           t.Context(),
		accounts:      accounts,
		herdrBaseDir:  fakeHerdrBase,
		lockTransport: lockTransport,
		lookupEnv: envLookupMap(map[string]string{
			"TMPDIR":             fakeTmp,
			"HC_SOCKET":          customSocket,
			"HC_TERMINAL_SOCKET": terminalSocket,
		}),
	}
	catalog, validator := mustSharedCompositionTestAssets(t)
	reader, err := gittarget.New(gittarget.NewExecRunner())
	if err != nil {
		t.Fatal(err)
	}
	clock := runtimeadapter.SystemClock{}
	ids := runtimeadapter.NewUUIDv7Generator()
	writer := filesystem.NewSecureWriter()
	store, err := filesystem.NewPublicationStore(validator, clock, ids, writer)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ports.NewAnchoredRoot(project)
	if err != nil {
		t.Fatal(err)
	}
	build := reviewrun.BuildIdentity{
		Product:     productName,
		Version:     "v1.4.2",
		Module:      modulePath,
		VCSRevision: "0123456789abcdef0123456789abcdef01234567",
	}

	// Prove seams.herdrBaseDir reaches herdr.NewSession by verifying that a
	// relative base directory is rejected at session construction.
	invalidHerdrSeams := seams
	invalidHerdrSeams.herdrBaseDir = "relative-herdr-base"
	if _, err := composeProductionRuntimeGraph(t.Context(), build, root, catalog, validator, reader, clock, ids, writer, store, invalidHerdrSeams); err == nil || !strings.Contains(err.Error(), "herdr session: invalid base directory") {
		t.Fatalf("composeProductionRuntimeGraph with relative herdrBaseDir = %v, want invalid base directory error", err)
	}

	graph, err := composeProductionRuntimeGraph(t.Context(), build, root, catalog, validator, reader, clock, ids, writer, store, seams)
	if err != nil {
		t.Fatalf("composeProductionRuntimeGraph with seams: %v", err)
	}
	defer func() {
		if cleanupErr := graph.cleanupRoots(); cleanupErr != nil {
			t.Errorf("cleanup graph: %v", cleanupErr)
		}
	}()
	if accounts.count() != 2 {
		t.Fatalf("graph AccountObserver calls = %d, want 2", accounts.count())
	}
	if !strings.HasPrefix(graph.workspaceRoot.String(), fakeTmp+string(filepath.Separator)) {
		t.Fatalf("workspaceRoot = %q, want under injected TMPDIR %q", graph.workspaceRoot.String(), fakeTmp)
	}
	if err := graph.openLiveReview(t.Context(), catalog); err != nil {
		t.Fatalf("openLiveReview with seams: %v", err)
	}
	gotRoots := make([]string, 0, len(graph.controlPlaneRoots))
	for _, r := range graph.controlPlaneRoots {
		gotRoots = append(gotRoots, r.String())
	}
	if !slices.Contains(gotRoots, customSocketDir) {
		t.Fatalf("controlPlaneRoots %v did not include injected HC_SOCKET dir %q", gotRoots, customSocketDir)
	}
	gotLiterals := make([]string, 0, len(graph.controlPlaneLiterals))
	for _, l := range graph.controlPlaneLiterals {
		gotLiterals = append(gotLiterals, l.String())
	}
	for _, wantLit := range []string{customSocket, terminalSocket} {
		if !slices.Contains(gotLiterals, wantLit) {
			t.Fatalf("controlPlaneLiterals %v did not include injected socket %q", gotLiterals, wantLit)
		}
	}

	// Verify composeReviewRuns threads accounts (3rd site) and lockTransport,
	// and prove lockTransport is actually invoked during review coordination.
	service, err := composeReviewRuns(t.Context(), build, root, catalog, validator, reader, clock, ids, writer, store, io.Discard, seams)
	if err != nil {
		t.Fatalf("composeReviewRuns with seams: %v", err)
	}
	cleaning, ok := service.(*rootCleaningReviewRunService)
	if !ok || cleaning.graph == nil {
		t.Fatalf("composeReviewRuns returned unexpected service type %T", service)
	}
	defer func() {
		if cleanupErr := cleaning.graph.cleanupRoots(); cleanupErr != nil {
			t.Errorf("cleanup review graph: %v", cleanupErr)
		}
	}()
	if accounts.count() != 3 {
		t.Fatalf("composeReviewRuns AccountObserver calls = %d, want 3", accounts.count())
	}
	if !reflect.DeepEqual(cleaning.graph.controlPlaneLiterals, graph.controlPlaneLiterals) {
		t.Fatalf("review graph controlPlaneLiterals = %v, want %v", cleaning.graph.controlPlaneLiterals, graph.controlPlaneLiterals)
	}

	selector, err := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	if err != nil {
		t.Fatal(err)
	}
	req := reviewrun.NewRequest(reviewrun.RequestInput{
		Target:        selector,
		Roles:         []string{"logic"},
		RolesExplicit: true,
	})
	_, startErr := service.StartReviewRun(t.Context(), req, root)
	if lockTransport.count() == 0 {
		t.Fatalf("injected lockTransport was not invoked during review coordination (err=%v)", startErr)
	}
}
