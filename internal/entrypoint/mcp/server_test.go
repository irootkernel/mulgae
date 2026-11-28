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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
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

func TestServeCancelReviewAcknowledgesBeforeTerminalAwait(t *testing.T) {
	backend := &toolBackendFake{
		runReviewStarted: make(chan struct{}), runReviewCancelled: make(chan error, 1),
	}
	config := toolTestConfigWithIDs(t, backend,
		"i_019f596a-cf80-7c67-b265-f37053d51ccf",
		"i_019f596a-cf81-7c67-b265-f37053d51ccf",
		"i_019f596a-cf82-7c67-b265-f37053d51ccf",
	)
	discover := latestRequest(1, "server/discover", `{}`)
	start := latestRequest(2, "tools/call", `{"name":"start_review","arguments":{"target":{"kind":"workspace"}}}`)
	cancel := latestRequest(3, "tools/call", `{"name":"cancel_review","arguments":{"invocation_id":"i_019f596a-cf80-7c67-b265-f37053d51ccf"}}`)
	await := latestRequest(4, "tools/call", `{"name":"await_review","arguments":{"invocation_id":"i_019f596a-cf80-7c67-b265-f37053d51ccf"}}`)
	responses := serveRequestsWithConfig(t, config, discover, start, cancel, await)

	acknowledgement := decodeResponse(t, responses[2])["result"].(map[string]any)["structuredContent"].(map[string]any)
	ackData := acknowledgement["data"].(map[string]any)
	if acknowledgement["tool"] != toolCancelReview || ackData["cancellation_accepted"] != true || ackData["cancellation_requested"] != true {
		t.Fatalf("cancel_review acknowledgement = %#v", acknowledgement)
	}
	terminal := decodeResponse(t, responses[3])["result"].(map[string]any)["structuredContent"].(map[string]any)
	failure := terminal["error"].(map[string]any)
	if terminal["tool"] != toolAwaitReview || terminal["outcome"] != toolOutcomeError || failure["class"] != "cancellation" || failure["retryable"] != false {
		t.Fatalf("cancelled await_review = %#v", terminal)
	}
	if backend.runReviewCalls != 1 || !errors.Is(<-backend.runReviewCancelled, context.Canceled) {
		t.Fatal("explicit cancellation did not reach the single review execution")
	}
}

func TestServeAwaitCancellationDoesNotCancelReviewExecution(t *testing.T) {
	backend := &toolBackendFake{
		runReviewStarted:   make(chan struct{}),
		runReviewRelease:   make(chan struct{}),
		runReviewCancelled: make(chan error, 1),
	}
	reader, input := io.Pipe()
	t.Cleanup(func() { _ = input.Close() })
	output := make(chan []byte, 5)
	done := make(chan error, 1)
	config := toolTestConfigWithIDs(t, backend,
		"i_019f596a-cf80-7c67-b265-f37053d51ccf",
		"i_019f596a-cf81-7c67-b265-f37053d51ccf",
		"i_019f596a-cf82-7c67-b265-f37053d51ccf",
	)
	awaitStarted := make(chan struct{})
	newRequestID := config.NewRequestID
	config.NewRequestID = func() (string, error) {
		id, err := newRequestID()
		if id == "i_019f596a-cf81-7c67-b265-f37053d51ccf" {
			close(awaitStarted)
		}
		return id, err
	}
	go func() {
		done <- Serve(context.Background(), reader, channelWriter{output: output}, config)
	}()

	writeMCPMessage(t, input, latestRequest(1, "server/discover", `{}`))
	_ = receiveMCPMessage(t, output)
	writeMCPMessage(t, input, latestRequest(2, "tools/call", `{"name":"start_review","arguments":{"target":{"kind":"workspace"}}}`))
	started := decodeResponse(t, receiveMCPMessage(t, output))["result"].(map[string]any)["structuredContent"].(map[string]any)
	invocationID := started["data"].(map[string]any)["invocation_id"].(string)
	select {
	case <-backend.runReviewStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for lifecycle review start")
	}

	writeMCPMessage(t, input, latestRequest(3, "tools/call", `{"name":"await_review","arguments":{"invocation_id":"`+invocationID+`"}}`))
	select {
	case <-awaitStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for await_review handler admission")
	}
	writeMCPMessage(t, input, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3,"reason":"observer timeout"}}`+"\n")
	cancelled := decodeResponse(t, receiveMCPMessage(t, output))["result"].(map[string]any)["structuredContent"].(map[string]any)
	failure := cancelled["error"].(map[string]any)
	if failure["code"] != "await_cancelled" || failure["retryable"] != true {
		t.Fatalf("cancelled await_review = %#v", cancelled)
	}
	select {
	case err := <-backend.runReviewCancelled:
		t.Fatalf("observer cancellation reached review execution: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	close(backend.runReviewRelease)
	writeMCPMessage(t, input, latestRequest(4, "tools/call", `{"name":"await_review","arguments":{"invocation_id":"`+invocationID+`"}}`))
	terminal := decodeResponse(t, receiveMCPMessage(t, output))["result"].(map[string]any)["structuredContent"].(map[string]any)
	if terminal["outcome"] != toolOutcomeSuccess || terminal["data"].(map[string]any)["invocation_id"] != invocationID {
		t.Fatalf("terminal await_review = %#v", terminal)
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if backend.runReviewCalls != 1 {
		t.Fatalf("lifecycle review executions = %d, want 1", backend.runReviewCalls)
	}
}

func TestServeEOFDrainsActiveLifecycleReview(t *testing.T) {
	backend := &toolBackendFake{
		runReviewStarted:   make(chan struct{}),
		runReviewCancelled: make(chan error, 1),
		runReviewFinished:  make(chan struct{}),
	}
	reader, input := io.Pipe()
	output := make(chan []byte, 2)
	done := make(chan error, 1)
	go func() {
		done <- Serve(context.Background(), reader, channelWriter{output: output}, toolTestConfig(t, backend))
	}()

	writeMCPMessage(t, input, latestRequest(1, "server/discover", `{}`))
	_ = receiveMCPMessage(t, output)
	writeMCPMessage(t, input, latestRequest(2, "tools/call", `{"name":"start_review","arguments":{"target":{"kind":"workspace"}}}`))
	_ = receiveMCPMessage(t, output)
	select {
	case <-backend.runReviewStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for lifecycle review start")
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-backend.runReviewCancelled:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("shutdown cancellation = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("MCP shutdown did not cancel the active lifecycle review")
	}
	select {
	case err := <-done:
		t.Fatalf("MCP shutdown returned before the lifecycle review finished: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(backend.runReviewFinished)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("MCP shutdown did not drain the active lifecycle review")
	}
	if backend.runReviewCalls != 1 {
		t.Fatalf("lifecycle review executions = %d, want 1", backend.runReviewCalls)
	}
}

func TestServeAwaitReviewRejectsUnknownInvocation(t *testing.T) {
	backend := &toolBackendFake{}
	discover := latestRequest(1, "server/discover", `{}`)
	await := latestRequest(2, "tools/call", `{"name":"await_review","arguments":{"invocation_id":"i_019f596a-cf80-7c67-b265-f37053d51ccf"}}`)
	response := decodeResponse(t, serveRequestsWithConfig(t, toolTestConfig(t, backend), discover, await)[1])
	structured := response["result"].(map[string]any)["structuredContent"].(map[string]any)
	failure := structured["error"].(map[string]any)
	if failure["code"] != "invocation_not_found" || failure["retryable"] != false || backend.runReviewCalls != 0 {
		t.Fatalf("unknown await_review = %#v", structured)
	}
}

func TestServeToolFailuresAreTypedAndRedacted(t *testing.T) {
	secret := "private native path /Users/example/secret"
	failure, err := domain.NewFailure("query.read", domain.FailureArtifact, secret, errors.New(secret))
	if err != nil {
		t.Fatal(err)
	}
	backend := &toolBackendFake{getRunErr: failure}
	discover := latestRequest(1, "server/discover", `{}`)
	invalid := latestRequest(2, "tools/call", `{"name":"get_run","arguments":{"run_id":"invalid"}}`)
	failed := latestRequest(3, "tools/call", `{"name":"get_run","arguments":{"run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf"}}`)
	responses := serveRequestsWithConfig(t, toolTestConfig(t, backend), discover, invalid, failed)

	assertToolFailure := func(raw []byte, class, code string) {
		t.Helper()
		result := decodeResponse(t, raw)["result"].(map[string]any)
		if result["isError"] != true {
			t.Fatalf("tool failure isError = %v", result["isError"])
		}
		structured := result["structuredContent"].(map[string]any)
		failure := structured["error"].(map[string]any)
		if structured["outcome"] != toolOutcomeError || failure["class"] != class || failure["code"] != code {
			t.Fatalf("tool failure = %#v", structured)
		}
		if strings.Contains(string(raw), secret) {
			t.Fatalf("tool failure leaks private error: %s", raw)
		}
	}
	assertToolFailure(responses[1], "usage", "invalid_arguments")
	assertToolFailure(responses[2], "artifact", "artifact_unavailable")
	if backend.getRunCalls != 1 {
		t.Fatalf("get_run calls = %d, want only the admitted call", backend.getRunCalls)
	}
}

func TestServeRunReviewPreservesRequestChangesOutcome(t *testing.T) {
	backend := &toolBackendFake{runReviewOutcome: toolOutcomeRequestChanges}
	discover := latestRequest(1, "server/discover", `{}`)
	call := latestRequest(2, "tools/call", `{"name":"run_review","arguments":{"target":{"kind":"workspace"},"roles":["logic"]}}`)
	responses := serveRequestsWithConfig(t, toolTestConfig(t, backend), discover, call)

	result := decodeResponse(t, responses[1])["result"].(map[string]any)
	structured := result["structuredContent"].(map[string]any)
	if structured["outcome"] != toolOutcomeRequestChanges || result["isError"] != nil || backend.runReviewCalls != 1 {
		t.Fatalf("run_review result = %#v, calls = %d", result, backend.runReviewCalls)
	}
}

func TestServeRunReviewFailurePreservesAllocatedIdentityWithoutRetry(t *testing.T) {
	sessionID, err := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	if err != nil {
		t.Fatal(err)
	}
	runID, err := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	if err != nil {
		t.Fatal(err)
	}
	timeout, err := domain.NewFailure("provider.execute", domain.FailureTimeout, "private provider failure", errors.New("private provider output"))
	if err != nil {
		t.Fatal(err)
	}
	backend := &toolBackendFake{runReviewErr: reviewrun.NewAllocatedRunIdentityError(sessionID, runID, timeout)}
	discover := latestRequest(1, "server/discover", `{}`)
	call := latestRequest(2, "tools/call", `{"name":"run_review","arguments":{"target":{"kind":"workspace"},"roles":["logic"]}}`)
	response := decodeResponse(t, serveRequestsWithConfig(t, toolTestConfig(t, backend), discover, call)[1])
	result := response["result"].(map[string]any)
	structured := result["structuredContent"].(map[string]any)
	failure := structured["error"].(map[string]any)
	if failure["session_id"] != sessionID.String() || failure["run_id"] != runID.String() || failure["retryable"] != false {
		t.Fatalf("run_review failure = %#v", structured)
	}
	if strings.Contains(string(response["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)), "private") {
		t.Fatalf("run_review failure leaked private details: %#v", structured)
	}
}

func TestServeReviewExecutionLoginProjection(t *testing.T) {
	const invocationID = "i_019f596a-cf80-7c67-b265-f37053d51ccf"
	session, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	run, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	assertWire := func(t *testing.T, err error, async bool, wantMessage string) {
		t.Helper()
		backend := &toolBackendFake{runReviewErr: reviewrun.NewAllocatedRunIdentityError(session, run, err)}
		discover := latestRequest(1, "server/discover", `{}`)
		requests := []string{discover, latestRequest(2, "tools/call", `{"name":"run_review","arguments":{"target":{"kind":"workspace"}}}`)}
		if async {
			requests[1] = latestRequest(2, "tools/call", `{"name":"start_review","arguments":{"target":{"kind":"workspace"}}}`)
			requests = append(requests, latestRequest(3, "tools/call", `{"name":"await_review","arguments":{"invocation_id":"`+invocationID+`"}}`))
		}
		config := toolTestConfigWithIDs(t, backend, invocationID, "i_019f596a-cf81-7c67-b265-f37053d51ccf")
		responses := serveRequestsWithConfig(t, config, requests...)
		response := decodeResponse(t, responses[len(responses)-1])
		result := response["result"].(map[string]any)
		structured := result["structuredContent"].(map[string]any)
		failure := structured["error"].(map[string]any)
		if result["isError"] != true || structured["outcome"] != "error" || structured["data"] != nil ||
			failure["code"] != "provider_login_required" || failure["class"] != "readiness" || failure["stage"] != "execution" ||
			failure["retryable"] != false || failure["session_id"] != session.String() || failure["run_id"] != run.String() ||
			failure["message"] != wantMessage || backend.runReviewCalls != 1 {
			t.Fatalf("login response = %v", result)
		}
		if async && failure["invocation_id"] != invocationID || !async && failure["invocation_id"] != nil {
			t.Fatalf("login invocation identity = %v", failure)
		}
	}
	login, err := reviewrun.NewProviderExecutionFailure("zcode-security", domain.RoleSecurity, "login_required", domain.FailureAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	quota, err := reviewrun.NewProviderExecutionFailure("grok-logic", domain.RoleLogic, "quota", domain.FailureQuota)
	if err != nil {
		t.Fatal(err)
	}
	for index, facts := range [][]reviewrun.TerminalProviderFailure{{login, quota}, {quota, login}} {
		auth, err := domain.NewFailure("reviewrun.execute", domain.FailureAuthentication, "provider login required", reviewrun.NewProviderExecutionFailuresError(facts))
		if err != nil {
			t.Fatal(err)
		}
		assertWire(t, auth, index == 1, "Authenticate outside Mulgae, then rerun: zcode-security")
		allocated := reviewrun.NewAllocatedRunIdentityError(session, run, auth)
		for _, protected := range []struct {
			class domain.FailureClass
			code  string
		}{
			{domain.FailureCancelled, "request_cancelled"},
			{domain.FailureConfiguration, "configuration_rejected"},
			{domain.FailureArtifact, "artifact_unavailable"},
			{domain.FailureSecurityPolicy, "security_rejected"},
			{domain.FailureInternal, "internal_failure"},
		} {
			stronger, err := domain.NewFailure("reviewrun.settle", protected.class, "protected fixture outcome", nil)
			if err != nil {
				t.Fatal(err)
			}
			got := publicToolError(errors.Join(allocated, stronger), toolRunReview)
			if got.Code != protected.code || got.RunID == nil || *got.RunID != run.String() {
				t.Fatalf("protected %s outcome = %+v", protected.class, got)
			}
		}
	}
	probe, err := domain.NewFailure("capability", domain.FailureAuthentication, "provider login required", ports.ErrProviderLoginRequired)
	if err != nil {
		t.Fatal(err)
	}
	qualified := reviewrun.NewProviderLoginRequiredError([]string{"zcode-logic"}, probe)
	assertWire(t, qualified, false, "Authenticate outside Mulgae, then rerun: zcode-logic")
	var providers []string
	for initial := 'a'; initial <= 'g'; initial++ {
		providers = append(providers, string(initial)+strings.Repeat("z", 63))
	}
	want := "Authenticate outside Mulgae, then rerun: " + strings.Join(providers, ", ")
	if len(want) != 501 {
		t.Fatalf("maximum guidance bytes = %d", len(want))
	}
	slices.Reverse(providers)
	providers = append(providers, providers[0])
	assertWire(t, reviewrun.NewProviderLoginRequiredError(providers, probe), true, want)
}

func TestPublicToolErrorProjectsReviewPreparationFailure(t *testing.T) {
	sessionID, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	runID, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	private := errors.New("/Users/private/.codex/auth.json")
	preparation := reviewrun.NewReviewPreparationFailure(reviewrun.ReviewPreparationCoordinatorAdmission, private)
	allocated := reviewrun.NewAllocatedRunIdentityError(sessionID, runID, preparation)

	for _, tool := range []string{toolRunReview, toolAwaitReview} {
		failure := publicToolError(allocated, tool)
		if failure.Class != "internal" || failure.Code != "review_preparation_failed" ||
			failure.Stage != "execution" || failure.Retryable ||
			failure.SessionID == nil || *failure.SessionID != sessionID.String() ||
			failure.RunID == nil || *failure.RunID != runID.String() ||
			!strings.Contains(failure.Message, "review.prepare.coordinator_admission") ||
			strings.Contains(failure.Message, "private") || strings.Contains(failure.Message, ".codex") {
			t.Fatalf("%s preparation failure = %#v", tool, failure)
		}
	}
}

func TestPublicToolErrorIndependentCleanupFailureDoesNotSuppressReviewPreparationFailure(t *testing.T) {
	sessionID, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	runID, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	preparation := reviewrun.NewReviewPreparationFailure(
		reviewrun.ReviewPreparationProviderRuntime,
		errors.New("/Users/private/.codex/auth.json"),
	)
	typed, err := domain.NewFailure("review.composition", domain.FailureArtifact, "temporary root cleanup failed", errors.New("injected"))
	if err != nil {
		t.Fatal(err)
	}
	for name, competing := range map[string]error{"artifact": typed, "deadline": context.DeadlineExceeded} {
		t.Run(name, func(t *testing.T) {
			joined := reviewrun.NewAllocatedRunIdentityError(sessionID, runID, errors.Join(preparation, competing))
			failure := publicToolError(joined, toolRunReview)
			if failure.Class != "internal" || failure.Code != "review_preparation_failed" || failure.Stage != "execution" || failure.Retryable {
				t.Fatalf("joined MCP failure projection = %#v", failure)
			}
		})
	}
}

func TestServeRunReviewPreparationFailurePreservesEnvelopeAndIdentity(t *testing.T) {
	sessionID, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	runID, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	private := errors.New("/Users/private/.codex/auth.json")
	preparation := reviewrun.NewReviewPreparationFailure(reviewrun.ReviewPreparationProviderRuntime, private)
	backend := &toolBackendFake{runReviewErr: reviewrun.NewAllocatedRunIdentityError(sessionID, runID, preparation)}
	discover := latestRequest(1, "server/discover", `{}`)
	call := latestRequest(2, "tools/call", `{"name":"run_review","arguments":{"target":{"kind":"workspace"},"roles":["logic"]}}`)
	response := decodeResponse(t, serveRequestsWithConfig(t, toolTestConfig(t, backend), discover, call)[1])
	result := response["result"].(map[string]any)
	structured := result["structuredContent"].(map[string]any)
	failure := structured["error"].(map[string]any)
	if failure["class"] != "internal" || failure["code"] != "review_preparation_failed" ||
		failure["stage"] != "execution" || failure["retryable"] != false ||
		failure["session_id"] != sessionID.String() || failure["run_id"] != runID.String() {
		t.Fatalf("run_review preparation failure = %#v", structured)
	}
	if strings.Contains(fmt.Sprint(result), "private") || strings.Contains(fmt.Sprint(result), ".codex") {
		t.Fatalf("run_review preparation failure leaked private details: %#v", result)
	}
}

func TestServeAwaitReviewPreparationFailurePreservesEnvelopeAndIdentity(t *testing.T) {
	sessionID, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	runID, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	private := errors.New("/Users/private/.codex/auth.json")
	preparation := reviewrun.NewReviewPreparationFailure(reviewrun.ReviewPreparationProviderRuntime, private)
	backend := &toolBackendFake{runReviewErr: reviewrun.NewAllocatedRunIdentityError(sessionID, runID, preparation)}
	config := toolTestConfigWithIDs(t, backend,
		"i_019f596a-cf80-7c67-b265-f37053d51ccf",
		"i_019f596a-cf81-7c67-b265-f37053d51ccf",
	)
	discover := latestRequest(1, "server/discover", `{}`)
	start := latestRequest(2, "tools/call", `{"name":"start_review","arguments":{"target":{"kind":"workspace"}}}`)
	await := latestRequest(3, "tools/call", `{"name":"await_review","arguments":{"invocation_id":"i_019f596a-cf80-7c67-b265-f37053d51ccf"}}`)
	response := decodeResponse(t, serveRequestsWithConfig(t, config, discover, start, await)[2])
	result := response["result"].(map[string]any)
	structured := result["structuredContent"].(map[string]any)
	failure := structured["error"].(map[string]any)
	if failure["class"] != "internal" || failure["code"] != "review_preparation_failed" ||
		failure["stage"] != "execution" || failure["retryable"] != false ||
		failure["session_id"] != sessionID.String() || failure["run_id"] != runID.String() ||
		failure["invocation_id"] != "i_019f596a-cf80-7c67-b265-f37053d51ccf" {
		t.Fatalf("await_review preparation failure = %#v", structured)
	}
	if strings.Contains(fmt.Sprint(result), "private") || strings.Contains(fmt.Sprint(result), ".codex") {
		t.Fatalf("await_review preparation failure leaked private details: %#v", result)
	}
}

func TestServeAwaitReviewPreservesTerminalFailureIdentity(t *testing.T) {
	sessionID, err := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	if err != nil {
		t.Fatal(err)
	}
	runID, err := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	if err != nil {
		t.Fatal(err)
	}
	timeout, err := domain.NewFailure("provider.execute", domain.FailureTimeout, "private", errors.New("private provider output"))
	if err != nil {
		t.Fatal(err)
	}
	backend := &toolBackendFake{runReviewErr: reviewrun.NewAllocatedRunIdentityError(sessionID, runID, timeout)}
	config := toolTestConfigWithIDs(t, backend,
		"i_019f596a-cf80-7c67-b265-f37053d51ccf",
		"i_019f596a-cf81-7c67-b265-f37053d51ccf",
	)
	discover := latestRequest(1, "server/discover", `{}`)
	start := latestRequest(2, "tools/call", `{"name":"start_review","arguments":{"target":{"kind":"workspace"}}}`)
	await := latestRequest(3, "tools/call", `{"name":"await_review","arguments":{"invocation_id":"i_019f596a-cf80-7c67-b265-f37053d51ccf"}}`)
	response := decodeResponse(t, serveRequestsWithConfig(t, config, discover, start, await)[2])
	structured := response["result"].(map[string]any)["structuredContent"].(map[string]any)
	failure := structured["error"].(map[string]any)
	if failure["class"] != "readiness" || failure["session_id"] != sessionID.String() ||
		failure["run_id"] != runID.String() || failure["invocation_id"] != "i_019f596a-cf80-7c67-b265-f37053d51ccf" ||
		failure["retryable"] != false {
		t.Fatalf("terminal await failure = %#v", structured)
	}
	if strings.Contains(string(response["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)), "private") {
		t.Fatalf("terminal await leaked private details: %#v", structured)
	}
}

func TestServeQualificationRateLimitUsesStablePublicCode(t *testing.T) {
	sessionID, err := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	if err != nil {
		t.Fatal(err)
	}
	runID, err := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	if err != nil {
		t.Fatal(err)
	}
	qualificationFailure := func(t *testing.T, provider string, family reviewrun.Family, class domain.FailureClass) reviewrun.ProviderQualificationFailure {
		t.Helper()
		cause, err := domain.NewFailure("provider.qualify", class, "private provider response", errors.New("private provider output"))
		if err != nil {
			t.Fatal(err)
		}
		failure, err := reviewrun.NewProviderQualificationFailure(provider, family, string(class), cause)
		if err != nil {
			t.Fatal(err)
		}
		return failure
	}
	readinessError := func(t *testing.T, failures ...reviewrun.ProviderQualificationFailure) error {
		t.Helper()
		aggregate := reviewrun.NewProviderQualificationFailuresError(failures)
		failure, err := domain.NewFailure(
			"reviewrun.qualification",
			domain.FailureProviderUnavailable,
			"configured provider qualification failed",
			aggregate,
		)
		if err != nil {
			t.Fatal(err)
		}
		return failure
	}
	rateLimit := readinessError(
		t,
		qualificationFailure(t, "zcode-default", reviewrun.FamilyZCode, domain.FailureRateLimit),
		qualificationFailure(t, "grok-default", reviewrun.FamilyGrok, domain.FailureRateLimit),
	)
	allocated := reviewrun.NewAllocatedRunIdentityError(sessionID, runID, rateLimit)
	assertFailure := func(t *testing.T, response map[string]any, wantInvocationID string) {
		t.Helper()
		result := response["result"].(map[string]any)
		structured := result["structuredContent"].(map[string]any)
		failure := structured["error"].(map[string]any)
		if failure["class"] != "readiness" || failure["code"] != "provider_rate_limited" ||
			failure["stage"] != "execution" || failure["retryable"] != false ||
			failure["session_id"] != sessionID.String() || failure["run_id"] != runID.String() {
			t.Fatalf("rate-limit error = %#v", structured)
		}
		if wantInvocationID == "" {
			if _, ok := failure["invocation_id"]; ok {
				t.Fatalf("run_review rate-limit error has invocation identity = %#v", structured)
			}
		} else if failure["invocation_id"] != wantInvocationID {
			t.Fatalf("await rate-limit invocation identity = %#v", structured)
		}
		content := result["content"].([]any)[0].(map[string]any)["text"].(string)
		if strings.Contains(content, "private") {
			t.Fatalf("rate-limit response leaked private details: %q", content)
		}
	}

	for _, selection := range []struct {
		name, arguments string
		resume          bool
	}{
		{"ordinary", `{"target":{"kind":"workspace"}}`, false},
		{"resume", `{"resume_run_id":"` + mcpResumeFixtureID + `"}`, true},
	} {
		t.Run(selection.name, func(t *testing.T) {
			assertSelection := func(t *testing.T, backend *toolBackendFake) {
				t.Helper()
				if backend.runReviewCalls != 1 || (backend.runReviewInput.resume != nil) != selection.resume {
					t.Fatalf("backend calls = %d, resume = %t", backend.runReviewCalls, backend.runReviewInput.resume != nil)
				}
			}
			t.Run(toolRunReview, func(t *testing.T) {
				backend := &toolBackendFake{runReviewErr: allocated}
				discover := latestRequest(1, "server/discover", `{}`)
				call := latestRequest(2, "tools/call", `{"name":"run_review","arguments":`+selection.arguments+`}`)
				response := decodeResponse(t, serveRequestsWithConfig(t, toolTestConfig(t, backend), discover, call)[1])
				assertFailure(t, response, "")
				assertSelection(t, backend)
			})
			t.Run(toolAwaitReview, func(t *testing.T) {
				const invocationID = "i_019f596a-cf80-7c67-b265-f37053d51ccf"
				backend := &toolBackendFake{runReviewErr: allocated}
				config := toolTestConfigWithIDs(t, backend, invocationID)
				discover := latestRequest(1, "server/discover", `{}`)
				start := latestRequest(2, "tools/call", `{"name":"start_review","arguments":`+selection.arguments+`}`)
				await := latestRequest(3, "tools/call", `{"name":"await_review","arguments":{"invocation_id":"`+invocationID+`"}}`)
				response := decodeResponse(t, serveRequestsWithConfig(t, config, discover, start, await)[2])
				assertFailure(t, response, invocationID)
				assertSelection(t, backend)
			})
		})
	}

	t.Run("mixed qualification failure", func(t *testing.T) {
		mixed := readinessError(
			t,
			qualificationFailure(t, "zcode-default", reviewrun.FamilyZCode, domain.FailureRateLimit),
			qualificationFailure(t, "grok-default", reviewrun.FamilyGrok, domain.FailureTimeout),
		)
		failure := publicToolError(reviewrun.NewAllocatedRunIdentityError(sessionID, runID, mixed), toolRunReview)
		if failure.Class != "readiness" || failure.Code != "review_unavailable" || failure.Retryable ||
			failure.SessionID == nil || *failure.SessionID != sessionID.String() ||
			failure.RunID == nil || *failure.RunID != runID.String() || failure.InvocationID != nil {
			t.Fatalf("mixed qualification error = %#v", failure)
		}
	})

	t.Run("operational precedence", func(t *testing.T) {
		tests := []struct {
			class     domain.FailureClass
			wantClass string
			wantCode  string
		}{
			{domain.FailureInternal, "internal", "internal_failure"},
			{domain.FailureArtifact, "artifact", "artifact_unavailable"},
			{domain.FailureSecurityPolicy, "security", "security_rejected"},
			{domain.FailureCancelled, "cancellation", "request_cancelled"},
			{domain.FailureConfiguration, "usage", "configuration_rejected"},
		}
		for _, test := range tests {
			t.Run(string(test.class), func(t *testing.T) {
				competing, err := domain.NewFailure("reviewrun.cleanup", test.class, "private competing failure", errors.New("private competing cause"))
				if err != nil {
					t.Fatal(err)
				}
				failure := publicToolError(errors.Join(allocated, competing), toolRunReview)
				if failure.Class != test.wantClass || failure.Code != test.wantCode || failure.Retryable ||
					failure.SessionID == nil || *failure.SessionID != sessionID.String() ||
					failure.RunID == nil || *failure.RunID != runID.String() {
					t.Fatalf("precedence failure = %#v", failure)
				}
			})
		}
	})

	t.Run("equal operational precedence", func(t *testing.T) {
		for _, class := range []domain.FailureClass{
			domain.FailureProviderUnavailable,
			domain.FailureTimeout,
			domain.FailureAuthentication,
			domain.FailureQuota,
		} {
			t.Run(string(class), func(t *testing.T) {
				competing, err := domain.NewFailure("reviewrun.cleanup", class, "private competing failure", errors.New("private competing cause"))
				if err != nil {
					t.Fatal(err)
				}
				failure := publicToolError(errors.Join(allocated, competing), toolRunReview)
				if failure.Class != "readiness" || failure.Code != "provider_rate_limited" || failure.Retryable ||
					failure.SessionID == nil || *failure.SessionID != sessionID.String() ||
					failure.RunID == nil || *failure.RunID != runID.String() {
					t.Fatalf("equal-precedence failure = %#v", failure)
				}
			})
		}
	})

	t.Run("unattributed rate limit", func(t *testing.T) {
		direct, err := domain.NewFailure("provider.execute", domain.FailureRateLimit, "private provider response", errors.New("private provider output"))
		if err != nil {
			t.Fatal(err)
		}
		failure := publicToolError(direct, toolRunReview)
		if failure.Class != "readiness" || failure.Code != "review_unavailable" || failure.Retryable ||
			failure.SessionID != nil || failure.RunID != nil || failure.InvocationID != nil {
			t.Fatalf("unattributed rate-limit error = %#v", failure)
		}
	})
}

func TestServeRunReviewSendsProgressOnlyWhenRequested(t *testing.T) {
	backend := &toolBackendFake{}
	reader, input := io.Pipe()
	output := make(chan []byte, 4)
	done := make(chan error, 1)
	config := toolTestConfig(t, backend)
	go func() {
		done <- Serve(context.Background(), reader, channelWriter{output: output}, config)
	}()
	if _, err := io.WriteString(input, latestRequest(1, "server/discover", `{}`)); err != nil {
		t.Fatal(err)
	}
	receiveMCPMessage(t, output)
	call := latestRequestWithProgress(2, "tools/call", `{"name":"run_review","arguments":{"target":{"kind":"workspace"}}}`, "review-progress")
	if _, err := io.WriteString(input, call); err != nil {
		t.Fatal(err)
	}

	first := decodeResponse(t, receiveMCPMessage(t, output))
	second := decodeResponse(t, receiveMCPMessage(t, output))
	response := decodeResponse(t, receiveMCPMessage(t, output))
	for index, notification := range []map[string]any{first, second} {
		if notification["method"] != "notifications/progress" {
			t.Fatalf("message %d = %#v, want progress notification", index, notification)
		}
		params := notification["params"].(map[string]any)
		if params["progressToken"] != "review-progress" || params["progress"] != float64(index) {
			t.Fatalf("progress %d = %#v", index, params)
		}
	}
	if response["id"] != float64(2) || response["result"] == nil || backend.runReviewCalls != 1 {
		t.Fatalf("run_review response = %#v, calls = %d", response, backend.runReviewCalls)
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
}

func TestServeInvalidRunReviewDoesNotClaimProgressAdmission(t *testing.T) {
	backend := &toolBackendFake{}
	discover := latestRequest(1, "server/discover", `{}`)
	call := latestRequestWithProgress(2, "tools/call", `{"name":"run_review","arguments":{"target":{"kind":"stdin"}}}`, "review-progress")
	response := decodeResponse(t, serveRequestsWithConfig(t, toolTestConfig(t, backend), discover, call)[1])
	result := response["result"].(map[string]any)
	if result["isError"] != true || backend.runReviewCalls != 0 {
		t.Fatalf("invalid run_review response = %#v, calls = %d", response, backend.runReviewCalls)
	}
}

func TestServeRunReviewCancellationReachesBackendContext(t *testing.T) {
	backend := &toolBackendFake{runReviewStarted: make(chan struct{}), runReviewCancelled: make(chan error, 1)}
	reader, input := io.Pipe()
	output := make(chan []byte, 4)
	done := make(chan error, 1)
	config := toolTestConfig(t, backend)
	go func() {
		done <- Serve(context.Background(), reader, channelWriter{output: output}, config)
	}()
	if _, err := io.WriteString(input, latestRequest(1, "server/discover", `{}`)); err != nil {
		t.Fatal(err)
	}
	receiveMCPMessage(t, output)
	if _, err := io.WriteString(input, latestRequest(2, "tools/call", `{"name":"run_review","arguments":{"target":{"kind":"workspace"}}}`)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-backend.runReviewStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for review start")
	}
	if _, err := io.WriteString(input, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2,"reason":"operator cancelled"}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-backend.runReviewCancelled:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("backend cancellation = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for backend cancellation")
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
}

func TestServeParentCancellationCancelsActiveRunReview(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	backend := &toolBackendFake{runReviewStarted: make(chan struct{}), runReviewCancelled: make(chan error, 1)}
	reader, input := io.Pipe()
	t.Cleanup(func() { _ = input.Close() })
	output := make(chan []byte, 2)
	done := make(chan error, 1)
	config := toolTestConfig(t, backend)
	go func() {
		done <- Serve(ctx, reader, channelWriter{output: output}, config)
	}()
	if _, err := io.WriteString(input, latestRequest(1, "server/discover", `{}`)); err != nil {
		t.Fatal(err)
	}
	receiveMCPMessage(t, output)
	if _, err := io.WriteString(input, latestRequest(2, "tools/call", `{"name":"run_review","arguments":{"target":{"kind":"workspace"}}}`)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-backend.runReviewStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for review start")
	}

	cancel()
	select {
	case err := <-backend.runReviewCancelled:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("backend cancellation = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("parent cancellation did not reach active review")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("serve cancellation = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for parent-cancelled MCP shutdown")
	}
}

func TestServePreflightAndBoundedResourceTemplates(t *testing.T) {
	uri := "mulgae://runs/r_019f596a-cf80-7c67-b265-f37053d51ccf/report"
	backend := &toolBackendFake{resource: ResourceContent{
		MIMEType: "text/markdown", Bytes: []byte("# Review\n"), Text: true,
	}}
	requests := []string{
		latestRequest(1, "server/discover", `{}`),
		latestRequest(2, "tools/call", `{"name":"preflight_review","arguments":{"target":{"kind":"stage"}}}`),
		latestRequest(3, "resources/templates/list", `{}`),
		latestRequest(4, "resources/read", `{"uri":"`+uri+`"}`),
	}
	responses := serveRequestsWithConfig(t, toolTestConfig(t, backend), requests...)
	preflight := decodeResponse(t, responses[1])["result"].(map[string]any)["structuredContent"].(map[string]any)
	if preflight["tool"] != toolPreflight || preflight["outcome"] != toolOutcomeSuccess || backend.preflightCalls != 1 {
		t.Fatalf("preflight result = %#v, calls = %d", preflight, backend.preflightCalls)
	}
	templates := decodeResponse(t, responses[2])["result"].(map[string]any)["resourceTemplates"].([]any)
	if len(templates) != 5 || templates[1].(map[string]any)["uriTemplate"] != evidenceResourceTemplate ||
		templates[2].(map[string]any)["uriTemplate"] != reportResourceTemplate || templates[3].(map[string]any)["uriTemplate"] != "mulgae://runs/{run_id}/requirements/{requirement_id}{?project_binding,publication_receipt,content_sha256,offset}" {
		t.Fatalf("resource templates = %#v", templates)
	}
	contents := decodeResponse(t, responses[3])["result"].(map[string]any)["contents"].([]any)
	if len(contents) != 1 || contents[0].(map[string]any)["text"] != "# Review\n" || backend.resourceCalls != 1 {
		t.Fatalf("resource contents = %#v, calls = %d", contents, backend.resourceCalls)
	}
}

func TestServeResourceFailureIsTypedBoundedAndNonReflective(t *testing.T) {
	secret := "/Users/private/project?token=secret"
	failure, err := domain.NewFailure("query.resource", domain.FailureArtifact, secret, errors.New(secret))
	if err != nil {
		t.Fatal(err)
	}
	backend := &toolBackendFake{resourceErr: failure}
	discover := latestRequest(1, "server/discover", `{}`)
	read := latestRequest(2, "resources/read", `{"uri":"mulgae://runs/r_019f596a-cf80-7c67-b265-f37053d51ccf/report"}`)
	response := serveRequestsWithConfig(t, toolTestConfig(t, backend), discover, read)[1]
	decoded := decodeResponse(t, response)
	resourceError := decoded["error"].(map[string]any)
	if resourceError["code"] != float64(jsonrpc.CodeInvalidParams) || strings.Contains(string(response), secret) {
		t.Fatalf("resource error = %s", response)
	}
	data := resourceError["data"].(map[string]any)
	if data["class"] != "artifact" || data["code"] != "artifact_unavailable" {
		t.Fatalf("resource error data = %#v", data)
	}
}

func TestServeMalformedResourceURIPreservesConfigurationRejection(t *testing.T) {
	backend := &toolBackendFake{}
	discover := latestRequest(1, "server/discover", `{}`)
	read := latestRequest(2, "resources/read", `{"uri":"mulgae://runs/r_019f596a-cf80-7c67-b265-f37053d51ccf/report?offset=01"}`)
	response := serveRequestsWithConfig(t, toolTestConfig(t, backend), discover, read)[1]
	decoded := decodeResponse(t, response)
	resourceError := decoded["error"].(map[string]any)
	data := resourceError["data"].(map[string]any)
	if resourceError["code"] != float64(jsonrpc.CodeInvalidParams) || data["class"] != "usage" ||
		data["code"] != "configuration_rejected" || backend.resourceCalls != 0 {
		t.Fatalf("malformed resource error = %s, calls = %d", response, backend.resourceCalls)
	}
}

func TestServeReadsEvidenceResourceTemplateWithQueryBinding(t *testing.T) {
	uri := "mulgae://runs/r_019f596a-cf80-7c67-b265-f37053d51ccf/findings/F001/evidence?target_sha256=sha256%3Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	backend := &toolBackendFake{resource: ResourceContent{
		MIMEType: "application/octet-stream", Bytes: []byte{0x00, 0xff, 0x01},
	}}
	discover := latestRequest(1, "server/discover", `{}`)
	read := latestRequest(2, "resources/read", `{"uri":"`+uri+`"}`)
	response := decodeResponse(t, serveRequestsWithConfig(t, toolTestConfig(t, backend), discover, read)[1])
	contents := response["result"].(map[string]any)["contents"].([]any)
	if len(contents) != 1 || contents[0].(map[string]any)["blob"] != "AP8B" {
		t.Fatalf("evidence resource = %#v", contents)
	}
}

func TestResourceResultRejectsAmbiguousOrUnboundedContent(t *testing.T) {
	uri := "mulgae://runs/r_019f596a-cf80-7c67-b265-f37053d51ccf/report"
	base := ResourceResult{URI: uri, MIMEType: "text/markdown", Text: "ok", Meta: map[string]any{"io.mulgae/offset": 0}}
	if err := base.validate(uri); err != nil {
		t.Fatalf("valid resource result = %v", err)
	}
	for name, mutate := range map[string]func(*ResourceResult){
		"URI mismatch": func(result *ResourceResult) { result.URI += "?offset=1" },
		"both forms":   func(result *ResourceResult) { result.Blob = []byte("duplicate") },
		"empty": func(result *ResourceResult) {
			result.Text = ""
		},
		"oversized": func(result *ResourceResult) {
			result.Text = strings.Repeat("x", MaxResourceChunkBytes+1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := base
			mutate(&candidate)
			if err := candidate.validate(uri); err == nil {
				t.Fatal("invalid resource result was accepted")
			}
		})
	}
}

func TestToolAdmissionRejectsAmbiguousOrUnboundedArguments(t *testing.T) {
	tests := []RunReviewInput{
		{Target: ReviewTarget{Kind: "stdin"}},
		{Target: ReviewTarget{Kind: "workspace", Value: "unexpected"}},
		{Target: ReviewTarget{Kind: "diff"}},
		{Target: ReviewTarget{Kind: "patch", Value: "change.patch"}, Roles: []string{"logic", "logic"}},
		{Target: ReviewTarget{Kind: "stage"}, Objective: strings.Repeat("x", 4097)},
	}
	for _, input := range tests {
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeReviewToolInput(raw, false); !errors.Is(err, errInvalidToolArguments) {
			t.Fatalf("decodeReviewToolInput(%s) = %v", raw, err)
		}
	}
	var decoded GetRunInput
	if err := decodeArguments(json.RawMessage(`{"run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf","unknown":true}`), &decoded); !errors.Is(err, errInvalidToolArguments) {
		t.Fatalf("unknown argument error = %v", err)
	}
	if err := decodeArguments(json.RawMessage(`{"run_id":"`+strings.Repeat("x", maxToolArgumentsBytes)+`"}`), &decoded); !errors.Is(err, errInvalidToolArguments) {
		t.Fatalf("oversized argument error = %v", err)
	}
}

func TestPublicToolErrorUsesFailurePrecedenceBeforeCancellation(t *testing.T) {
	unavailable := publicToolError(fmt.Errorf("query failed: %w", ErrRunStatusUnavailable), toolGetRun)
	if unavailable.Class != "artifact" || unavailable.Code != "run_status_unavailable" || unavailable.Stage != "query" || unavailable.Retryable {
		t.Fatalf("unavailable run status failure = %#v", unavailable)
	}
	artifact, err := domain.NewFailure("query.read", domain.FailureArtifact, "artifact failed", errors.New("private"))
	if err != nil {
		t.Fatal(err)
	}
	failure := publicToolError(errors.Join(context.Canceled, artifact), toolGetRun)
	if failure.Class != "artifact" || failure.Code != "artifact_unavailable" || failure.Stage != "query" {
		t.Fatalf("public failure = %#v", failure)
	}
	cancelled := publicToolError(context.Canceled, toolRunReview)
	if cancelled.Class != "cancellation" || cancelled.Stage != "execution" {
		t.Fatalf("cancelled failure = %#v", cancelled)
	}
	awaitCancelled := publicToolError(context.DeadlineExceeded, toolAwaitReview)
	if awaitCancelled.Class != "cancellation" || awaitCancelled.Code != "await_cancelled" ||
		awaitCancelled.Stage != "query" || !awaitCancelled.Retryable {
		t.Fatalf("cancelled await = %#v", awaitCancelled)
	}
	endedAwait := publicToolError(errInvocationRegistryClosed, toolAwaitReview)
	if endedAwait.Code != "invocation_registry_closed" || endedAwait.Stage != "transport" || endedAwait.Retryable {
		t.Fatalf("ended-session await = %#v", endedAwait)
	}
	timeout, err := domain.NewFailure("provider.execute", domain.FailureTimeout, "private", errors.New("private"))
	if err != nil {
		t.Fatal(err)
	}
	runFailure := publicToolError(timeout, toolRunReview)
	if runFailure.Retryable || runFailure.SessionID != nil || runFailure.RunID != nil {
		t.Fatalf("unidentified run failure = %#v", runFailure)
	}
	preflightFailure := publicToolError(timeout, toolPreflight)
	if !preflightFailure.Retryable || preflightFailure.SessionID != nil || preflightFailure.RunID != nil {
		t.Fatalf("read-only preflight failure = %#v", preflightFailure)
	}
}

func TestPublicToolErrorProviderReasonDoesNotOverrideArtifactPrecedence(t *testing.T) {
	fact, err := reviewrun.NewProviderExecutionFailure(
		"zcode-logic", domain.RoleLogic,
		string(review.AttemptConditionProtocolEventDecodeFailed), domain.FailureInvalidOutput,
	)
	if err != nil {
		t.Fatal(err)
	}
	providerFailure, err := domain.NewFailure(
		"reviewrun.execute", domain.FailureInvalidOutput, "private provider failure",
		reviewrun.NewProviderExecutionFailuresError([]reviewrun.TerminalProviderFailure{fact}),
	)
	if err != nil {
		t.Fatal(err)
	}
	artifactFailure, err := domain.NewFailure("reviewrun.cleanup", domain.FailureArtifact, "private cleanup failure", errors.New("private"))
	if err != nil {
		t.Fatal(err)
	}
	projected := publicToolError(errors.Join(providerFailure, artifactFailure), toolRunReview)
	if projected.Class != "artifact" || projected.Code != "artifact_unavailable" ||
		projected.Stage != "execution" || projected.Retryable {
		t.Fatalf("joined provider and artifact failure = %#v", projected)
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

func latestRequestWithProgress(id int, method, params, token string) string {
	meta := `"_meta":{"progressToken":` + fmt.Sprintf("%q", token) + `,"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}`
	params = strings.TrimSuffix(params, `}`) + `,` + meta + `}`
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

func writeMCPMessage(t *testing.T, input io.Writer, message string) {
	t.Helper()
	if _, err := io.WriteString(input, message); err != nil {
		t.Fatal(err)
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

func TestServeFindingPageLimitMatchesSchema(t *testing.T) {
	for _, tool := range []string{toolInspectReview, toolListFindings} {
		for _, test := range []struct {
			name  string
			limit string
			want  int
		}{
			{name: "omitted", want: 100},
			{name: "minimum", limit: `,"limit":1`, want: 1},
			{name: "maximum", limit: `,"limit":1000`, want: 1000},
			{name: "zero", limit: `,"limit":0`},
			{name: "negative", limit: `,"limit":-1`},
			{name: "above maximum", limit: `,"limit":1001`},
		} {
			t.Run(tool+"/"+test.name, func(t *testing.T) {
				backend := &toolBackendFake{}
				params := fmt.Sprintf(`{"name":%q,"arguments":{"run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf"%s}}`, tool, test.limit)
				response := decodeResponse(t, serveRequestsWithConfig(t, toolTestConfig(t, backend), latestRequest(1, "tools/call", params))[0])
				result := response["result"].(map[string]any)["structuredContent"].(map[string]any)
				if test.want == 0 {
					if backend.findingCalls != 0 || result["outcome"] != "error" || result["error"].(map[string]any)["code"] != "invalid_arguments" {
						t.Fatalf("invalid limit reached backend: calls=%d response=%#v", backend.findingCalls, response)
					}
				} else if backend.findingCalls != 1 || backend.findingInput.Limit != test.want || result["outcome"] != "success" {
					t.Fatalf("limit = %d, calls=%d response=%#v", backend.findingInput.Limit, backend.findingCalls, response)
				}
			})
		}
	}
}

func TestPublicToolErrorPreservesPrimaryFailureWithRecoveryDescription(t *testing.T) {
	for _, class := range []domain.FailureClass{domain.FailureCancelled, domain.FailureConfiguration} {
		primary, err := domain.NewFailure("reviewrun.execute", class, "provider execution failed", nil)
		if err != nil {
			t.Fatal(err)
		}
		secondary, err := domain.NewFailure("recovery.persist", domain.FailureArtifact, "private retention failure", nil)
		if err != nil {
			t.Fatal(err)
		}
		original := publicToolError(primary, toolRunReview)
		actual := publicToolError(fmt.Errorf("%w; failed-run recovery: %v", primary, secondary), toolRunReview)
		if actual.Class != original.Class || actual.Code != original.Code || actual.Stage != original.Stage || actual.Retryable != original.Retryable || strings.Contains(actual.Message, "retention") {
			t.Fatalf("recovery changed public failure: %+v", actual)
		}
	}
}

func (*toolBackendFake) GetContext(context.Context) (map[string]any, error) {
	return map[string]any{"project_binding": "sha256:" + strings.Repeat("1", 64)}, nil
}

func TestGetContextAcceptsOnlyEmptyArguments(t *testing.T) {
	for _, arguments := range []string{`{}`, `{"project_root":"/foreign"}`, `{"run_id":"latest"}`} {
		t.Run(arguments, func(t *testing.T) {
			requests := []string{latestRequest(1, "server/discover", `{}`), latestRequest(2, "tools/call", `{"name":"get_context","arguments":`+arguments+`}`)}
			responses := serveRequestsWithConfig(t, toolTestConfig(t, &toolBackendFake{}), requests...)
			response := decodeResponse(t, responses[len(responses)-1])
			result, ok := response["result"].(map[string]any)
			if arguments == `{}` {
				if !ok || result["structuredContent"].(map[string]any)["outcome"] != "success" {
					t.Fatalf("context rejected: %#v", response)
				}
			} else if response["error"] == nil && (!ok || result["isError"] != true) {
				t.Fatalf("context admitted selectors: %#v", response)
			}
		})
	}
}

func TestServeRejectsRetiredComposeToolBeforeReviewDispatch(t *testing.T) {
	backend := &toolBackendFake{}
	call := latestRequest(1, "tools/call", `{"name":"compose_review","arguments":{"root_run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf","recovery_run_ids":["r_019f596a-cf81-7c67-b265-f37053d51ccf"]}}`)
	response := decodeResponse(t, serveRequestsWithConfig(t, toolTestConfig(t, backend), call)[0])
	if _, present := response["error"]; !present || backend.runReviewCalls != 0 {
		t.Fatalf("retired tool was admitted: %#v", response)
	}
}

func TestServeRunPageBoundsAndCursor(t *testing.T) {
	const cursor = "s_019f596a-cf80-7c67-b265-f37053d51ccf/r_019f596a-cf80-7c67-b265-f37053d51ccf"
	for _, test := range []struct {
		name, arguments string
		wantLimit       int
		wantCursor      string
	}{
		{name: "omitted", arguments: `{}`, wantLimit: 20},
		{name: "minimum", arguments: `{"limit":1}`, wantLimit: 1},
		{name: "maximum with cursor", arguments: `{"limit":100,"cursor":"` + cursor + `"}`, wantLimit: 100, wantCursor: cursor},
		{name: "zero", arguments: `{"limit":0}`},
		{name: "negative", arguments: `{"limit":-1}`},
		{name: "above maximum", arguments: `{"limit":101}`},
		{name: "malformed cursor", arguments: `{"cursor":"latest"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			backend := &toolBackendFake{}
			params := fmt.Sprintf(`{"name":"list_runs","arguments":%s}`, test.arguments)
			response := decodeResponse(t, serveRequestsWithConfig(t, toolTestConfig(t, backend), latestRequest(1, "tools/call", params))[0])
			result := response["result"].(map[string]any)["structuredContent"].(map[string]any)
			if test.wantLimit == 0 {
				if backend.listRunsCalls != 0 || result["outcome"] != "error" || result["error"].(map[string]any)["code"] != "invalid_arguments" {
					t.Fatalf("invalid page reached backend: calls=%d response=%#v", backend.listRunsCalls, response)
				}
			} else if backend.listRunsCalls != 1 || backend.listRunsInput.Limit != test.wantLimit || backend.listRunsInput.Cursor != test.wantCursor || result["outcome"] != "success" {
				t.Fatalf("page = %+v, calls=%d response=%#v", backend.listRunsInput, backend.listRunsCalls, response)
			}
		})
	}
}

func TestMCPReviewProjectsProtectedQualificationFailureBeforeSecondaryErrors(t *testing.T) {
	for _, tc := range []struct {
		primary, secondary domain.FailureClass
		class, code        string
	}{
		{domain.FailureInternal, domain.FailureSecurityPolicy, "internal", "internal_failure"},
		{domain.FailureInternal, domain.FailureArtifact, "internal", "internal_failure"},
		{domain.FailureSecurityPolicy, domain.FailureArtifact, "security", "security_rejected"},
	} {
		first, err := domain.NewFailure("reviewrun.qualification", tc.primary, "qualification refused", nil)
		if err != nil {
			t.Fatal(err)
		}
		second, err := domain.NewFailure("reviewrun.qualification.boundary", tc.secondary, "independent qualification boundary failed", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range []string{toolRunReview, toolAwaitReview} {
			projected := publicToolError(errors.Join(first, second), tool)
			if projected.Class != tc.class || projected.Code != tc.code || projected.Retryable {
				t.Fatalf("%s qualification %s with secondary %s projected as %+v", tool, tc.primary, tc.secondary, projected)
			}
		}
	}
}
