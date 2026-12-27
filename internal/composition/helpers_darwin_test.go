//go:build darwin && arm64

package composition

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	appconfig "github.com/irootkernel/mulgae/internal/app/config"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/app/roleassets"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	mcpentry "github.com/irootkernel/mulgae/internal/entrypoint/mcp"
	mulgaeentry "github.com/irootkernel/mulgae/internal/entrypoint/mulgae"
	"github.com/irootkernel/mulgae/internal/ports"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type beforeReviewLocality struct {
	ports.TrustedProjectReader
	trace    []string
	rechecks int
	onCheck  func(int)
}

func (reader *beforeReviewLocality) Attest(_ context.Context, request ports.ConfigLocalityRequest) (ports.ConfigLocalityContext, error) {
	reader.trace = append(reader.trace, "attest")
	device, inode, uid, mode := request.Config().RootIdentity()
	return ports.NewConfigLocalityContext("before-review", device, inode, uid, mode, "", "", "sha256:"+strings.Repeat("b", 64), 0, false, nil, request.Config(), ports.ParsedTargetProof{SHA256: "sha256:" + strings.Repeat("c", 64), PrivatePathFree: true})
}

func (reader *beforeReviewLocality) Revalidate(_ context.Context, _ ports.ConfigLocalityRequest, _ ports.ConfigLocalityContext) error {
	reader.trace = append(reader.trace, "locality")
	reader.rechecks++
	if reader.onCheck != nil {
		reader.onCheck(reader.rechecks)
	}
	return nil
}

type byteIdenticalGoldens struct {
	group   string
	capture string
	mu      sync.Mutex
	seen    map[string]bool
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
}

func (observer byteIdenticalObserver) ObserveProjectBinding(context.Context, ports.AnchoredRoot) (ports.ProjectBindingLease, error) {
	return byteIdenticalLease(observer), nil
}

type byteIdenticalLease struct {
	observation ports.ProjectBindingObservation
}

func (lease byteIdenticalLease) Observation() ports.ProjectBindingObservation {
	return lease.observation
}
func (byteIdenticalLease) Revalidate(ctx context.Context) error { return ctx.Err() }
func (byteIdenticalLease) Close() error                         { return nil }

type byteIdenticalReviewHarness struct {
	application *mulgaeentry.Application
	backend     *mcpBackend
	root        string
	binding     string
}

func (harness byteIdenticalReviewHarness) cli(t *testing.T, goldens *byteIdenticalGoldens, golden string, exit int, arguments ...string) {
	t.Helper()
	for _, format := range []struct{ output, suffix string }{{"json", ".json"}, {"human", ".txt"}} {
		argv := append(append([]string{}, arguments...), "--output", format.output)
		result := harness.application.Run(t.Context(), argv, harness.root)
		if int(result.ExitCode()) != exit {
			t.Fatalf("%v: exit = %d, want %d; stdout %q stderr %q", argv, result.ExitCode(), exit, result.Stdout(), result.Stderr())
		}
		goldens.check(t, golden+format.suffix, result.Stdout())
	}
}

type requestCaptureService struct {
	calls, preflightCalls, resumePreflightCalls int
	request                                     reviewrun.Request
}

func (service *requestCaptureService) capture(request reviewrun.Request) error {
	service.request = request
	failure, _ := domain.NewFailure("test.capture", domain.FailureArtifact, "captured review request", nil)
	return failure
}
func (service *requestCaptureService) StartReviewRun(_ context.Context, request reviewrun.Request, _ ports.AnchoredRoot) (reviewrun.RunResult, error) {
	service.calls++
	return reviewrun.RunResult{}, service.capture(request)
}
func (service *requestCaptureService) PreflightReview(_ context.Context, request reviewrun.Request, _ ports.AnchoredRoot) (reviewrun.PreflightResult, error) {
	service.preflightCalls++
	return reviewrun.PreflightResult{}, service.capture(request)
}

func (service *requestCaptureService) PreflightResume(_ context.Context, request reviewrun.Request, _ ports.AnchoredRoot) (reviewrun.ResumePreflightResult, error) {
	service.resumePreflightCalls++
	return reviewrun.ResumePreflightResult{}, service.capture(request)
}

type countingStartupLease struct {
	ports.ProjectBindingLease
	calls int
}

func (lease *countingStartupLease) Revalidate(ctx context.Context) error {
	lease.calls++
	return lease.ProjectBindingLease.Revalidate(ctx)
}

type typedWorkflowFixture struct {
	response     reviewrun.RunResult
	runErr       error
	preflight    reviewrun.PreflightResult
	preflightErr error
	requests     []reviewrun.Request
	roots        []ports.AnchoredRoot
}

func (fixture *typedWorkflowFixture) StartReviewRun(_ context.Context, request reviewrun.Request, root ports.AnchoredRoot) (reviewrun.RunResult, error) {
	fixture.requests = append(fixture.requests, request)
	fixture.roots = append(fixture.roots, root)
	return fixture.response, fixture.runErr
}

func (fixture *typedWorkflowFixture) PreflightReview(_ context.Context, request reviewrun.Request, root ports.AnchoredRoot) (reviewrun.PreflightResult, error) {
	fixture.requests = append(fixture.requests, request)
	fixture.roots = append(fixture.roots, root)
	return fixture.preflight, fixture.preflightErr
}

func reviewWireObject(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("wire JSON: %v: %s", err, raw)
	}
	return value
}

func assertMCPReviewWire(t *testing.T, raw []byte, tool, outcome string, data, failure any) {
	t.Helper()
	want := map[string]any{
		"schema_version": "mulgae-mcp-tool-result.v1", "request_id": rejectionRequestID,
		"tool": tool, "outcome": outcome, "data": data, "error": failure,
	}
	if got := reviewWireObject(t, raw); !reflect.DeepEqual(got, want) {
		t.Fatalf("MCP %s envelope = %s, want %+v", tool, raw, want)
	}
}

const rejectionRequestID = "i_019f596a-cf80-7c67-b265-f37053d51ccf"

type rejectionCapture struct{ calls int }

func (capture *rejectionCapture) failure() error {
	capture.calls++
	failure, _ := domain.NewFailure("test.capture", domain.FailureArtifact, "captured review request", nil)
	return failure
}
func (capture *rejectionCapture) StartReviewRun(context.Context, reviewrun.Request, ports.AnchoredRoot) (reviewrun.RunResult, error) {
	return reviewrun.RunResult{}, capture.failure()
}
func (capture *rejectionCapture) PreflightReview(context.Context, reviewrun.Request, ports.AnchoredRoot) (reviewrun.PreflightResult, error) {
	return reviewrun.PreflightResult{}, capture.failure()
}

type reviewToolCall func(string, any) json.RawMessage

func withReviewToolClient(t *testing.T, backend mcpentry.Backend, use func(reviewToolCall), requestIDs ...string) {
	t.Helper()
	schema, err := os.ReadFile(filepath.Join("..", "builtin", "assets", "schemas", "mulgae-mcp-tool-result.v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	serverInput, input := io.Pipe()
	output, serverOutput := io.Pipe()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	defer output.Close()
	done := make(chan error, 1)
	var mu sync.Mutex
	next := 0
	newRequestID := func() (string, error) {
		if len(requestIDs) == 0 {
			return rejectionRequestID, nil
		}
		mu.Lock()
		defer mu.Unlock()
		if next == len(requestIDs) {
			return "", errors.New("review fixture ran out of request IDs")
		}
		next++
		return requestIDs[next-1], nil
	}
	go func() {
		defer serverOutput.Close()
		defer serverInput.Close()
		done <- mcpentry.Serve(ctx, serverInput, serverOutput, mcpentry.Config{Name: "mulgae", Version: "test", ProjectRoot: "/fixture", Backend: backend, NewRequestID: newRequestID, ToolResultSchema: schema})
	}()
	defer func() {
		_ = input.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	decoder := json.NewDecoder(output)
	id := 0
	use(func(tool string, inputFields any) json.RawMessage {
		t.Helper()
		id++
		fields, err := json.Marshal(inputFields)
		if err != nil {
			t.Fatal(err)
		}
		request := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"%s","arguments":%s,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}`+"\n", id, tool, fields)
		if _, err := io.WriteString(input, request); err != nil {
			t.Fatal(err)
		}
		var response struct {
			Error  json.RawMessage
			Result struct {
				StructuredContent json.RawMessage
				IsError           bool
				Content           []struct{ Text string }
			}
		}
		if err := decoder.Decode(&response); err != nil {
			t.Fatal(err)
		}
		var projected mcpentry.ToolResult
		expectedID := rejectionRequestID
		if id <= len(requestIDs) {
			expectedID = requestIDs[id-1]
		}
		if len(response.Error) != 0 || json.Unmarshal(response.Result.StructuredContent, &projected) != nil ||
			response.Result.IsError != (projected.Outcome == "error") || projected.SchemaVersion != "mulgae-mcp-tool-result.v1" ||
			projected.Tool != tool || projected.RequestID != expectedID || len(response.Result.Content) != 1 ||
			!reflect.DeepEqual(reviewWireObject(t, []byte(response.Result.Content[0].Text)), reviewWireObject(t, response.Result.StructuredContent)) {
			t.Fatalf("SDK envelope: error=%s content=%s", response.Error, response.Result.StructuredContent)
		}
		return response.Result.StructuredContent
	})
}

type rejectionProjectionBackend struct {
	*mcpBackend
	failure error
	calls   int
}

func (backend *rejectionProjectionBackend) RunReview(context.Context, string, mcpentry.RunReviewInput) (mcpentry.BackendResult, error) {
	backend.calls++
	return mcpentry.BackendResult{}, backend.failure
}
func (backend *rejectionProjectionBackend) PreflightReview(context.Context, string, mcpentry.RunReviewInput) (mcpentry.BackendResult, error) {
	backend.calls++
	return mcpentry.BackendResult{}, backend.failure
}

func testRoleDefaults() adapterconfig.RoleDefaults {
	definitions, err := roleassets.Load(context.Background(), builtin.NewCatalog())
	if err != nil {
		panic(err)
	}
	defaults, err := roleassets.Defaults(definitions)
	if err != nil {
		panic(err)
	}
	return defaults
}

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
	return ports.NewProviderVersionObservation(ports.ProviderVersionObserved, "2.0.25")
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
