package mcpentry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"

	"strings"
	"sync"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestServeAdvertisesExplicitClientProtocolRange(t *testing.T) {
	request := `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}` + "\n"
	output := serveRequest(t, request)
	response := decodeResponse(t, output)
	result := response["result"].(map[string]any)
	versions := result["supportedVersions"].([]any)
	wantVersions := []string{"2026-07-28", "2025-11-25", "2025-06-18"}
	if len(versions) != len(wantVersions) {
		t.Fatalf("supported versions = %#v, want %v", versions, wantVersions)
	}
	for index, want := range wantVersions {
		if versions[index] != want {
			t.Fatalf("supported versions = %#v, want %v", versions, wantVersions)
		}
	}
	if _, present := result["capabilities"].(map[string]any)["logging"]; present {
		t.Fatal("latest server unexpectedly advertises deprecated logging capability")
	}
	if strings.Contains(string(output), "level=") {
		t.Fatalf("stdout contains non-protocol logging: %q", output)
	}
}

func TestServeNegotiatesSupportedLegacyInitialize(t *testing.T) {
	for _, version := range []string{"2025-11-25", "2025-06-18"} {
		t.Run(version, func(t *testing.T) {
			request := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + version + `","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}` + "\n"
			response := decodeResponse(t, serveRequest(t, request))
			result := response["result"].(map[string]any)
			if result["protocolVersion"] != version {
				t.Fatalf("initialize result = %#v, want protocol %q", result, version)
			}
		})
	}
}

func TestServeFallsBackWhenLegacyInitializeNamesDiscoveryProtocol(t *testing.T) {
	request := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}` + "\n"
	response := decodeResponse(t, serveRequest(t, request))
	result := response["result"].(map[string]any)
	if result["protocolVersion"] != "2025-11-25" {
		t.Fatalf("legacy initialize result = %#v, want protocol %q", result, "2025-11-25")
	}
}

func TestServeAcceptsInitializedNotificationWithoutParams(t *testing.T) {
	reader, input := io.Pipe()
	output := make(chan []byte, 2)
	done := make(chan error, 1)
	go func() {
		done <- Serve(context.Background(), reader, channelWriter{output: output}, testConfig())
	}()
	write := func(message string) {
		t.Helper()
		if _, err := io.WriteString(input, message+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"codex-mcp-client","version":"0.147.0"}}}`)
	_ = receiveMCPMessage(t, output)
	write(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	write(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"progressToken":0}}}`)
	if response := decodeResponse(t, receiveMCPMessage(t, output)); response["error"] != nil {
		t.Fatalf("tools/list after initialized notification = %#v", response)
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestServeRejectsProtocolBelowClientCompatibilityFloor(t *testing.T) {
	request := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}` + "\n"
	response := decodeResponse(t, serveRequest(t, request))
	errorValue := response["error"].(map[string]any)
	if errorValue["code"] != float64(mcpsdk.CodeUnsupportedProtocolVersion) {
		t.Fatalf("error code = %v, want %d; response %#v", errorValue["code"], mcpsdk.CodeUnsupportedProtocolVersion, response)
	}
	data := errorValue["data"].(map[string]any)
	versions := data["supported"].([]any)
	if len(versions) != 3 || versions[0] != ProtocolVersion || versions[2] != "2025-06-18" || data["requested"] != "2025-03-26" {
		t.Fatalf("unsupported version data = %#v", data)
	}
}

func TestServeRejectsOlderPerRequestProtocol(t *testing.T) {
	discover := `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}` + "\n"
	older := `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}` + "\n"
	responses := serveRequests(t, discover, older)
	response := decodeResponse(t, responses[1])
	errorValue := response["error"].(map[string]any)
	if errorValue["code"] != float64(mcpsdk.CodeUnsupportedProtocolVersion) {
		t.Fatalf("error code = %v, want %d; response %#v", errorValue["code"], mcpsdk.CodeUnsupportedProtocolVersion, response)
	}
	data := errorValue["data"].(map[string]any)
	if data["requested"] != "2025-11-25" {
		t.Fatalf("requested version = %v, want 2025-11-25", data["requested"])
	}
}

func TestServeTreatsEOFAsCleanAndMalformedInputAsFailure(t *testing.T) {
	var output bytes.Buffer
	if err := Serve(context.Background(), strings.NewReader(""), &output, testConfig()); err != nil {
		t.Fatalf("empty input: %v", err)
	}
	if output.Len() != 0 {
		t.Fatalf("empty input wrote %q", output.String())
	}

	if err := Serve(context.Background(), strings.NewReader("{\n"), &output, testConfig()); err == nil {
		t.Fatal("malformed input was accepted")
	}
}

func TestBoundedMCPReaderRejectsUnterminatedFrameAtEOF(t *testing.T) {
	reader := newBoundedMCPReader(io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0"}`)))
	data, err := io.ReadAll(reader)
	if !errors.Is(err, errMCPFrameTruncated) {
		t.Fatalf("unterminated frame = %q, %v; want %v", data, err, errMCPFrameTruncated)
	}
	if len(data) != 0 {
		t.Fatalf("unterminated frame leaked %q", data)
	}
}

func TestServeRejectsUnterminatedRunReviewBeforeDispatch(t *testing.T) {
	backend := &toolBackendFake{}
	discover := latestRequest(1, "server/discover", `{}`)
	call := strings.TrimSuffix(latestRequest(2, "tools/call", `{"name":"run_review","arguments":{"target":{"kind":"workspace"}}}`), "\n")
	var output bytes.Buffer
	err := Serve(context.Background(), strings.NewReader(discover+call), &output, toolTestConfig(t, backend))
	if !errors.Is(err, errMCPFrameTruncated) {
		t.Fatalf("unterminated run_review error = %v, want %v", err, errMCPFrameTruncated)
	}
	if backend.runReviewCalls != 0 {
		t.Fatalf("unterminated run_review calls = %d, want 0", backend.runReviewCalls)
	}
}

func TestServeRejectsOversizedFrameBeforeDispatch(t *testing.T) {
	base := `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}`
	for _, terminator := range []string{"\n", ""} {
		name := "unterminated"
		if terminator != "" {
			name = "newline"
		}
		t.Run(name, func(t *testing.T) {
			request := strings.Repeat(" ", maxMCPFrameBytes+1) + base + terminator
			var output bytes.Buffer
			err := Serve(context.Background(), strings.NewReader(request), &output, testConfig())
			if !errors.Is(err, errMCPFrameTooLarge) {
				t.Fatalf("oversized MCP frame error = %v, want %v", err, errMCPFrameTooLarge)
			}
			if output.Len() != 0 {
				t.Fatalf("oversized MCP frame wrote %q", output.String())
			}
		})
	}
}

func TestServeAcceptsMaximumSizedFrameAndCRLF(t *testing.T) {
	base := `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}`
	for _, terminator := range []string{"\n", "\r\n"} {
		t.Run(fmt.Sprintf("terminator-%q", terminator), func(t *testing.T) {
			padding := maxMCPFrameBytes - len(base) - len(terminator)
			if padding < 0 {
				t.Fatal("test request exceeds the MCP frame limit")
			}
			request := strings.Repeat(" ", padding) + base + terminator
			if len(request) != maxMCPFrameBytes {
				t.Fatalf("request length = %d, want %d", len(request), maxMCPFrameBytes)
			}
			response := decodeResponse(t, serveRequest(t, request))
			if response["error"] != nil {
				t.Fatalf("maximum-sized MCP frame = %#v", response)
			}
		})
	}
}

func TestServeCancellationClosesBlockingInput(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	reader, input := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, reader, io.Discard, testConfig())
	}()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation error = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cancelled MCP shutdown")
	}
	_ = input.Close()
}

func TestServeRegistersBoundedToolSurfaceAndReturnsCommonEnvelope(t *testing.T) {
	backend := &toolBackendFake{getRunData: map[string]any{
		"run_id":             "r_019f596a-cf80-7c67-b265-f37053d51ccf",
		"run_state":          "failed",
		"publication_status": "not_published",
		"recovery_action":    "resume_collection",
		"failed_run_recovery": map[string]any{
			"available":       true,
			"source_kind":     "failed_run_recovery",
			"run_id":          "r_019f596a-cf80-7c67-b265-f37053d51ccf",
			"manifest_sha256": "sha256:" + strings.Repeat("a", 64),
			"accepted_roles":  []any{"logic"},
			"retry_attempts": []any{map[string]any{
				"role": "documentation", "attempt_id": "a_019f596a-cf81-7c67-b265-f37053d51ccf",
			}},
			"unavailable_reason": nil,
		},
	}}
	discover := latestRequest(1, "server/discover", `{}`)
	list := latestRequest(2, "tools/list", `{}`)
	call := latestRequest(3, "tools/call", `{"name":"get_run","arguments":{"run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf"}}`)
	responses := serveRequestsWithConfig(t, toolTestConfig(t, backend), discover, list, call)

	listed := decodeResponse(t, responses[1])["result"].(map[string]any)["tools"].([]any)
	names := make([]string, 0, len(listed))
	for _, raw := range listed {
		tool := raw.(map[string]any)
		names = append(names, tool["name"].(string))
		if tool["outputSchema"].(map[string]any)["$id"] != "https://mulgae.local/schemas/mulgae-mcp-tool-result.v1.schema.json" {
			t.Fatalf("tool output schema = %#v", tool["outputSchema"])
		}

		switch tool["name"] {
		case "preflight_review", toolRunReview, toolStartReview:
			if !strings.Contains(tool["description"].(string), "4,096 UTF-8 bytes") {
				t.Fatalf("tool description = %v", tool["description"])
			}
			branches := tool["inputSchema"].(map[string]any)["oneOf"].([]any)
			if len(branches) != 2 {
				t.Fatalf("review input branches = %v", branches)
			}
			for i, key := range []string{"target", "resume_run_id"} {
				entry := branches[i].(map[string]any)
				required := entry["required"].([]any)
				objective := entry["properties"].(map[string]any)["objective"].(map[string]any)
				if !reflect.DeepEqual(required, []any{key}) || objective["type"] != "string" || objective["maxLength"] != float64(4096) ||
					!strings.Contains(objective["description"].(string), "4,096 UTF-8 bytes") {
					t.Fatalf("%s %s review schema = %v", tool["name"], key, entry)
				}
			}
		}
	}
	if strings.Join(names, ",") != "await_review,cancel_review,get_context,get_run,inspect_review,list_findings,list_runs,preflight_review,run_review,start_review" {
		t.Fatalf("tool names = %v", names)
	}

	result := decodeResponse(t, responses[2])["result"].(map[string]any)
	structured := result["structuredContent"].(map[string]any)
	if structured["schema_version"] != toolResultSchemaVersion || structured["tool"] != toolGetRun ||
		structured["request_id"] != "i_019f596a-cf80-7c67-b265-f37053d51ccf" || structured["outcome"] != toolOutcomeSuccess {
		t.Fatalf("structured tool result = %#v", structured)
	}
	data := structured["data"].(map[string]any)
	recovery := data["failed_run_recovery"].(map[string]any)
	if recovery["available"] != true || recovery["manifest_sha256"] != "sha256:"+strings.Repeat("a", 64) ||
		len(recovery["retry_attempts"].([]any)) != 1 {
		t.Fatalf("get_run recovery transport = %#v", recovery)
	}
	if result["isError"] != nil {
		t.Fatalf("successful tool call has isError = %v", result["isError"])
	}
	if backend.getRunCalls != 1 {
		t.Fatalf("get_run calls = %d, want 1", backend.getRunCalls)
	}
}

func TestServeLifecycleToolsReuseOneTerminalReview(t *testing.T) {
	backend := &toolBackendFake{}
	config := toolTestConfigWithIDs(t, backend,
		"i_019f596a-cf80-7c67-b265-f37053d51ccf",
		"i_019f596a-cf81-7c67-b265-f37053d51ccf",
		"i_019f596a-cf82-7c67-b265-f37053d51ccf",
	)
	discover := latestRequest(1, "server/discover", `{}`)
	start := latestRequest(2, "tools/call", `{"name":"start_review","arguments":{"target":{"kind":"workspace"},"roles":["logic"]}}`)
	await := latestRequest(3, "tools/call", `{"name":"await_review","arguments":{"invocation_id":"i_019f596a-cf80-7c67-b265-f37053d51ccf"}}`)
	repeat := latestRequest(4, "tools/call", `{"name":"await_review","arguments":{"invocation_id":"i_019f596a-cf80-7c67-b265-f37053d51ccf"}}`)
	responses := serveRequestsWithConfig(t, config, discover, start, await, repeat)

	started := decodeResponse(t, responses[1])["result"].(map[string]any)["structuredContent"].(map[string]any)
	startData := started["data"].(map[string]any)
	if started["tool"] != toolStartReview || startData["invocation_id"] != "i_019f596a-cf80-7c67-b265-f37053d51ccf" || startData["state"] != string(invocationRunning) {
		t.Fatalf("start_review result = %#v", started)
	}
	for _, raw := range responses[2:] {
		terminal := decodeResponse(t, raw)["result"].(map[string]any)["structuredContent"].(map[string]any)
		data := terminal["data"].(map[string]any)
		if terminal["tool"] != toolAwaitReview || terminal["outcome"] != toolOutcomeSuccess ||
			data["invocation_id"] != "i_019f596a-cf80-7c67-b265-f37053d51ccf" ||
			data["run_id"] != "r_019f596a-cf80-7c67-b265-f37053d51ccf" {
			t.Fatalf("await_review result = %#v", terminal)
		}
	}
	if backend.runReviewCalls != 1 {
		t.Fatalf("lifecycle review executions = %d, want 1", backend.runReviewCalls)
	}
}

func testConfig() Config {
	return Config{Name: "mulgae", Version: "test", ProjectRoot: "/work/project"}
}

func serveRequest(t *testing.T, request string) []byte {
	t.Helper()
	return serveRequests(t, request)[0]
}

func serveRequests(t *testing.T, requests ...string) [][]byte {
	t.Helper()
	return serveRequestsWithConfig(t, testConfig(), requests...)
}

func serveRequestsWithConfig(t *testing.T, config Config, requests ...string) [][]byte {
	t.Helper()
	return serveRequestsWithConfigResponseWait(t, config, 5*time.Second, requests...)
}

func serveRequestsWithConfigResponseWait(t *testing.T, config Config, responseWait time.Duration, requests ...string) [][]byte {
	t.Helper()
	reader, input := io.Pipe()
	output := make(chan []byte, len(requests))
	done := make(chan error, 1)
	go func() {
		done <- Serve(context.Background(), reader, channelWriter{output: output}, config)
	}()
	responses := make([][]byte, 0, len(requests))
	for _, request := range requests {
		if _, err := io.WriteString(input, request); err != nil {
			t.Fatal(err)
		}
		select {
		case raw := <-output:
			responses = append(responses, raw)
		case <-time.After(responseWait):
			t.Fatal("timed out waiting for MCP response")
		}
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for MCP shutdown")
	}
	return responses
}

func latestRequest(id int, method, params string) string {
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}`
	if params == `{}` {
		params = `{` + meta + `}`
	} else {
		params = strings.TrimSuffix(params, `}`) + `,` + meta + `}`
	}
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`+"\n", id, method, params)
}

func receiveMCPMessage(t *testing.T, output <-chan []byte) []byte {
	t.Helper()
	select {
	case message := <-output:
		return message
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for MCP message")
		return nil
	}
}

func toolTestConfig(t *testing.T, backend Backend) Config {
	return toolTestConfigWithIDs(t, backend, "i_019f596a-cf80-7c67-b265-f37053d51ccf")
}

func toolTestConfigWithIDs(t *testing.T, backend Backend, ids ...string) Config {
	t.Helper()
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate test source")
	}
	schema, err := os.ReadFile(filepath.Join(filepath.Dir(filename), "..", "..", "builtin", "assets", "schemas", "mulgae-mcp-tool-result.v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	config := testConfig()
	config.Backend = backend
	var mu sync.Mutex
	next := 0
	config.NewRequestID = func() (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(ids) == 1 {
			return ids[0], nil
		}
		if next >= len(ids) {
			return "", errors.New("test request IDs exhausted")
		}
		id := ids[next]
		next++
		return id, nil
	}
	config.ToolResultSchema = schema
	return config
}

type toolBackendFake struct {
	listRunsCalls      int
	listRunsInput      ListRunsInput
	findingCalls       int
	findingInput       ListFindingsInput
	runReviewOutcome   string
	runReviewErr       error
	runReviewCalls     int
	runReviewInput     RunReviewInput
	runReviewStarted   chan struct{}
	runReviewRelease   chan struct{}
	runReviewCancelled chan error
	runReviewFinished  chan struct{}
	preflightCalls     int
	preflightInput     RunReviewInput
	getRunData         map[string]any
	getRunErr          error
	getRunCalls        int
	resource           ResourceContent
	resourceErr        error
	resourceCalls      int
}

func (fake *toolBackendFake) RunReview(ctx context.Context, _ string, input RunReviewInput) (BackendResult, error) {
	fake.runReviewCalls++
	fake.runReviewInput = input
	if fake.runReviewStarted != nil {
		close(fake.runReviewStarted)
		if fake.runReviewRelease != nil {
			select {
			case <-fake.runReviewRelease:
				return BackendResult{Outcome: toolOutcomeSuccess, Data: map[string]any{"run_id": "r_019f596a-cf80-7c67-b265-f37053d51ccf"}}, nil
			case <-ctx.Done():
			}
		} else {
			<-ctx.Done()
		}
		if fake.runReviewCancelled != nil {
			fake.runReviewCancelled <- ctx.Err()
		}
		if fake.runReviewFinished != nil {
			<-fake.runReviewFinished
		}
		return BackendResult{}, ctx.Err()
	}
	if fake.runReviewErr != nil {
		return BackendResult{}, fake.runReviewErr
	}
	outcome := fake.runReviewOutcome
	if outcome == "" {
		outcome = toolOutcomeSuccess
	}
	return BackendResult{Outcome: outcome, Data: map[string]any{"run_id": "r_019f596a-cf80-7c67-b265-f37053d51ccf"}}, nil
}

func (fake *toolBackendFake) PreflightReview(_ context.Context, _ string, input RunReviewInput) (BackendResult, error) {
	fake.preflightCalls++
	fake.preflightInput = input
	return BackendResult{Outcome: toolOutcomeSuccess, Data: map[string]any{"status": "eligible"}}, nil
}

func (fake *toolBackendFake) ListRuns(_ context.Context, input ListRunsInput) (map[string]any, error) {
	fake.listRunsCalls++
	fake.listRunsInput = input
	return map[string]any{"runs": []any{}, "next_cursor": nil, "omitted_count": 0}, nil
}

func (fake *toolBackendFake) GetRun(context.Context, GetRunInput) (map[string]any, error) {
	fake.getRunCalls++
	return cloneMap(fake.getRunData), fake.getRunErr
}

func (fake *toolBackendFake) ListFindings(_ context.Context, input ListFindingsInput) (map[string]any, error) {
	fake.findingCalls++
	fake.findingInput = input
	return map[string]any{"findings": []any{}}, nil
}

func (fake *toolBackendFake) ReadResource(context.Context, ResourceRequest) (ResourceContent, error) {
	fake.resourceCalls++
	return fake.resource, fake.resourceErr
}

type channelWriter struct {
	output chan<- []byte
}

func (writer channelWriter) Write(value []byte) (int, error) {
	writer.output <- append([]byte(nil), value...)
	return len(value), nil
}

func decodeResponse(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var response map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(raw), &response); err != nil {
		t.Fatalf("decode response %q: %v", raw, err)
	}
	return response
}

func (*toolBackendFake) GetContext(context.Context) (map[string]any, error) {
	return map[string]any{"project_binding": "sha256:" + strings.Repeat("1", 64)}, nil
}
