package mcpentry

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func reviewWireResult(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	reply := decodeResponse(t, raw)
	result, ok := reply["result"].(map[string]any)
	if !ok {
		t.Fatalf("expected a tool result, got %s", raw)
	}
	structured := result["structuredContent"].(map[string]any)
	content := result["content"].([]any)
	if len(content) != 1 || !reflect.DeepEqual(decodeResponse(t, []byte(content[0].(map[string]any)["text"].(string))), structured) {
		t.Fatalf("structured and text results differ: %#v", result)
	}
	if (result["isError"] == true) != (structured["outcome"] == toolOutcomeError) {
		t.Fatalf("isError disagrees with outcome: %#v", result)
	}
	return structured
}

func assertReviewWireRefusal(t *testing.T, tool, id, code string, result map[string]any) {
	t.Helper()
	messages := map[string]string{
		"invalid_arguments":      "The tool arguments are invalid.",
		"guard_invalid":          "Review admission rejected the request.",
		"configuration_rejected": "The project configuration or request is invalid.",
	}
	want := map[string]any{"schema_version": "mulgae-mcp-tool-result.v1", "tool": tool, "request_id": id, "outcome": "error",
		"data": nil, "error": map[string]any{"class": "usage", "stage": "admission", "code": code, "message": messages[code], "retryable": false, "session_id": nil, "run_id": nil}}
	if !reflect.DeepEqual(result, want) {
		t.Fatalf("tool refusal = %#v, want %#v", result, want)
	}
}

type startupStream struct{ calls int }

func (stream *startupStream) Read([]byte) (int, error) {
	stream.calls++
	return 0, errors.New("unexpected read")
}
func (stream *startupStream) Write(data []byte) (int, error) { stream.calls++; return len(data), nil }

type oversizedResultBackend struct {
	toolBackendFake
	calls int
	limit int
}

func (backend *oversizedResultBackend) result() (map[string]any, error) {
	backend.calls++
	return map[string]any{"payload": strings.Repeat("x", backend.limit)}, nil
}

func (backend *oversizedResultBackend) GetContext(context.Context) (map[string]any, error) {
	return backend.result()
}
func (backend *oversizedResultBackend) ListFindings(context.Context, ListFindingsInput) (map[string]any, error) {
	return backend.result()
}
func (backend *oversizedResultBackend) InspectReview(context.Context, ListFindingsInput) (map[string]any, error) {
	return backend.result()
}

type statusFailureBackend struct {
	toolBackendFake
	err   error
	calls int
}

func (backend *statusFailureBackend) GetRun(context.Context, GetRunInput) (map[string]any, error) {
	backend.calls++
	return nil, backend.err
}
