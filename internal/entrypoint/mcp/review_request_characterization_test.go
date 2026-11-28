package mcpentry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

func TestReviewObjectiveWire(t *testing.T) {
	ascii := strings.Repeat("x", 4096)
	hangul := strings.Repeat("가", 1365)
	escapedHangul := strings.Repeat(`\uac00`, 1365) + "x"
	if len(ascii) != 4096 || len(hangul) != 4095 || utf8.RuneCountInString(hangul) != 1365 {
		t.Fatal("invalid boundary fixtures")
	}
	// Both strings fit the advertised schema's character limit.
	for i, objective := range []string{hangul + "xx", hangul + "가"} {
		if len(objective) != 4097+i || utf8.RuneCountInString(objective) > 4096 {
			t.Fatal("invalid multibyte overflow fixture")
		}
	}
	if len(hangul+"x") != 4096 {
		t.Fatal("invalid boundary fixtures")
	}
	badUTF8 := "\"" + string([]byte{0xff}) + "\""
	const startID = "i_019f596a-cf80-7c67-b265-f37053d51ccf"
	const awaitID = "i_019f596a-cf81-7c67-b265-f37053d51ccf"
	for _, branch := range []struct {
		name, selector string
	}{
		{"ordinary", `"target":{"kind":"workspace"}`},
		{"resume", `"resume_run_id":"` + mcpResumeFixtureID + `"`},
	} {
		resume := branch.name == "resume"
		type objectiveCase struct {
			name, fields, objective, code string
		}
		tests := []objectiveCase{
			{"omitted", "", "", ""},
			{"ASCII at", `,"objective":"` + ascii + `"`, ascii, ""},
			{"ASCII over", `,"objective":"` + ascii + `x"`, "", "invalid_arguments"},
			{"Hangul below", `,"objective":"` + hangul + `"`, hangul, ""},
			{"Hangul at", `,"objective":"` + hangul + `x"`, hangul + "x", ""},
			{"Hangul one byte over", `,"objective":"` + hangul + `xx"`, "", "invalid_arguments"},
			{"Hangul three-byte rune over", `,"objective":"` + hangul + `가"`, "", "invalid_arguments"},
			{"escaped Hangul at", `,"objective":"` + escapedHangul + `"`, hangul + "x", ""},
			{"leading flag", `,"objective":"--focus "`, "--focus ", ""},
			{"unpaired surrogate escape", `,"objective":"\ud800"`, "�", ""},
			{"literal replacement character", `,"objective":"�"`, "�", ""},
			{"invalid UTF-8 objective", `,"objective":` + badUTF8, "", "invalid_arguments"},
			{"invalid UTF-8 folded key", `,"Objective":` + badUTF8, "", "invalid_arguments"},
			{"invalid UTF-8 last duplicate", `,"objective":"focus","objective":` + badUTF8, "", "invalid_arguments"},
			{"invalid UTF-8 last folded duplicate", `,"objective":"focus","Objective":` + badUTF8, "", "invalid_arguments"},
			{"valid last duplicate", `,"objective":` + badUTF8 + `,"objective":"focus"`, "focus", ""},
			{"invalid UTF-8 binding", `,"expected_project_binding":` + badUTF8, "", "guard_invalid"},
			{"flag-like binding", `,"expected_project_binding":"--bad"`, "", "guard_invalid"},
		}
		if resume {
			tests = append(tests,
				objectiveCase{"empty", `,"objective":""`, "", "configuration_rejected"},
				objectiveCase{"NUL", `,"objective":"focus\u0000"`, "", "invalid_arguments"},
				objectiveCase{"CR", `,"objective":"focus\r"`, "", "invalid_arguments"},
				objectiveCase{"LF", `,"objective":"focus\n"`, "", "invalid_arguments"},
				objectiveCase{"controls before binding", `,"objective":"focus\n","expected_project_binding":"bad"`, "", "invalid_arguments"},
			)
		} else {
			tests = append(tests,
				objectiveCase{"empty", `,"objective":""`, "", ""},
				objectiveCase{"null retains prior string", `,"objective":"focus","objective":null`, "focus", ""},
				objectiveCase{"null retains prior invalid UTF-8", `,"objective":` + badUTF8 + `,"objective":null`, "", "invalid_arguments"},
			)
		}
		for _, tool := range []string{toolRunReview, toolPreflight, toolStartReview} {
			for _, test := range tests {
				t.Run(branch.name+"/"+tool+"/"+test.name, func(t *testing.T) {
					backend := &toolBackendFake{}
					params := fmt.Sprintf(`{"name":%q,"arguments":{%s%s}}`, tool, branch.selector, test.fields)
					requests := []string{latestRequest(1, "tools/call", params)}
					if tool == toolRunReview && test.code != "" {
						requests[0] = latestRequestWithProgress(1, "tools/call", params, "review")
					}
					if tool == toolStartReview && test.code == "" {
						requests = append(requests, latestRequest(2, "tools/call", fmt.Sprintf(`{"name":"await_review","arguments":{"invocation_id":%q}}`, startID)))
					}
					replies := serveRequestsWithConfig(t, toolTestConfigWithIDs(t, backend, startID, awaitID), requests...)
					result := reviewWireResult(t, replies[0])
					if test.code != "" {
						assertReviewWireRefusal(t, tool, startID, test.code, result)
						if backend.runReviewCalls+backend.preflightCalls != 0 {
							t.Fatal("invalid tool input reached the backend")
						}
						return
					}
					if result["outcome"] != toolOutcomeSuccess || result["error"] != nil {
						t.Fatalf("admission = %#v", result)
					}
					if tool == toolStartReview {
						ack := result["data"].(map[string]any)
						if ack["state"] != "running" || ack["invocation_id"] != startID {
							t.Fatalf("start acknowledgement = %#v", ack)
						}
						if terminal := reviewWireResult(t, replies[1]); terminal["outcome"] != toolOutcomeSuccess {
							t.Fatalf("terminal result = %#v", terminal)
						}
					}
					if backend.runReviewCalls+backend.preflightCalls != 1 {
						t.Fatal("admitted request did not reach the backend exactly once")
					}
					input := backend.runReviewInput
					if tool == toolPreflight {
						input = backend.preflightInput
					}
					request, err := NewReviewRequest(input, "/fixture", startID, tool == toolPreflight)
					if err != nil {
						t.Fatalf("mapping admitted input: %v", err)
					}
					objective, present := request.Objective()
					parent, isResume := request.ResumeParentRunID()
					if objective != test.objective || present != (test.objective != "") || isResume != resume ||
						(resume && parent.String() != mcpResumeFixtureID) || request.Preflight() != (tool == toolPreflight) {
						t.Fatalf("mapped objective = %q/%t, resume parent = %s/%t, preflight = %t", objective, present, parent, isResume, request.Preflight())
					}
				})
			}
		}
	}
}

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

func TestReviewToolTransportCharacterization(t *testing.T) {
	for _, tool := range []string{toolRunReview, toolPreflight, toolStartReview} {
		for _, test := range []struct {
			name, objective, binding, code string
			calls                          int
		}{
			{"at", strings.Repeat("x", 4096), "", "", 1},
			{"multibyte at", strings.Repeat("界", 1365) + "x", "", "", 1},
			{"over", strings.Repeat("x", 4097), "", "invalid_arguments", 0},
			{"multibyte over", strings.Repeat("界", 1366), "", "invalid_arguments", 0},
			{"binding before newline", "\n", "bad", "guard_invalid", 0},
			{"binding before flaglike", "--focus", "bad", "guard_invalid", 0},
			{"size before binding", strings.Repeat("x", 4097), "bad", "invalid_arguments", 0},
			{"empty", "", "", "", 1},
		} {
			t.Run(tool+"/"+test.name, func(t *testing.T) {
				backend := &toolBackendFake{}
				input := map[string]any{"target": map[string]any{"kind": "workspace"}, "objective": test.objective, "roles": []string{}}
				if test.binding != "" {
					input["expected_project_binding"] = test.binding
				}
				raw, err := json.Marshal(map[string]any{"name": tool, "arguments": input})
				if err != nil {
					t.Fatal(err)
				}
				responses := serveRequestsWithConfig(t, toolTestConfig(t, backend), latestRequest(1, "server/discover", `{}`), latestRequest(2, "tools/call", string(raw)))
				response := decodeResponse(t, responses[1])
				result := response["result"].(map[string]any)
				structured := result["structuredContent"].(map[string]any)
				if test.code != "" {
					want := map[string]any{"class": "usage", "code": test.code, "stage": "admission", "message": "The tool arguments are invalid.", "retryable": false, "session_id": nil, "run_id": nil}
					if test.code == "guard_invalid" {
						want["message"] = "Review admission rejected the request."
					}
					if structured["outcome"] != "error" || !reflect.DeepEqual(structured["error"], want) || structured["data"] != nil || result["isError"] != true {
						t.Fatalf("rejection=%#v", structured)
					}
				} else if structured["outcome"] != "success" || structured["error"] != nil {
					t.Fatalf("success=%#v", structured)
				}
				calls := backend.runReviewCalls + backend.preflightCalls
				if calls != test.calls {
					t.Fatalf("backend calls=%d want=%d", calls, test.calls)
				}
				if tool == toolRunReview && test.calls == 1 && (backend.runReviewInput.Target.Kind != "workspace" || backend.runReviewInput.Objective != test.objective || len(backend.runReviewInput.Roles) != 0) {
					t.Fatalf("input=%+v", backend.runReviewInput)
				}
			})
		}
	}
}

type startupStream struct{ calls int }

func (stream *startupStream) Read([]byte) (int, error) {
	stream.calls++
	return 0, errors.New("unexpected read")
}
func (stream *startupStream) Write(data []byte) (int, error) { stream.calls++; return len(data), nil }

func TestServePartialToolConfiguration(t *testing.T) {
	for mask := 1; mask < 7; mask++ {
		t.Run(fmt.Sprint(mask), func(t *testing.T) {
			backend := &toolBackendFake{}
			config := toolTestConfig(t, backend)
			if mask&1 == 0 {
				config.Backend = nil
			}
			if mask&2 == 0 {
				config.NewRequestID = nil
			}
			if mask&4 == 0 {
				config.ToolResultSchema = nil
			}
			stream := &startupStream{}
			err := Serve(context.Background(), stream, stream, config)
			if err == nil || err.Error() != "serve MCP: incomplete tool configuration" || stream.calls != 0 || backend.runReviewCalls+backend.preflightCalls != 0 {
				t.Fatalf("partial startup: err=%v stream=%d", err, stream.calls)
			}
		})
	}
}

func TestMCPRequestIdentityAdmission(t *testing.T) {
	for _, failure := range []bool{false, true} {
		for _, tool := range []string{toolRunReview, toolPreflight, toolStartReview, toolAwaitReview, toolCancelReview} {
			backend := &toolBackendFake{}
			config := toolTestConfig(t, backend)
			config.NewRequestID = func() (string, error) {
				if failure {
					return "", errors.New("private allocation cause")
				}
				return "i_malformed", nil
			}
			responses := serveRequestsWithConfig(t, config, latestRequest(1, "server/discover", `{}`), latestRequest(2, "tools/call", `{"name":"`+tool+`","arguments":{}}`))
			response := decodeResponse(t, responses[1])
			want := map[string]any{"code": float64(jsonrpc.CodeInternalError), "message": "Mulgae request identity is unavailable"}
			if !reflect.DeepEqual(response["error"], want) || backend.runReviewCalls+backend.preflightCalls != 0 {
				t.Fatalf("identity admission: %#v", response)
			}
		}
	}
}

func TestMCPLifecycleAndResultBounds(t *testing.T) {
	t.Run("malformed IDs preserve active execution", testMalformedLifecyclePreservesExecution)
	for _, tool := range []string{toolAwaitReview, toolCancelReview} {
		backend := &toolBackendFake{}
		responses := serveRequestsWithConfig(t, toolTestConfig(t, backend), latestRequest(1, "server/discover", `{}`), latestRequest(2, "tools/call", `{"name":"`+tool+`","arguments":{"invocation_id":"i_malformed"}}`))
		result := decodeResponse(t, responses[1])["result"].(map[string]any)
		structured := result["structuredContent"].(map[string]any)
		failure := structured["error"].(map[string]any)
		if failure["code"] != "invalid_arguments" || failure["stage"] != "admission" || failure["class"] != "usage" || backend.runReviewCalls != 0 {
			t.Fatalf("lifecycle admission: %#v", structured)
		}
	}
	for _, tool := range []string{toolGetContext, toolInspectReview, toolListFindings} {
		limit := maxToolResultBytes
		if tool != toolGetContext {
			limit = maxFindingPageResultBytes
		}
		for _, delta := range []int{-1, 0, 1} {
			result := ToolResult{SchemaVersion: "mulgae-mcp-tool-result.v1", Tool: tool, RequestID: "i_019f596a-cf80-7c67-b265-f37053d51ccf", Outcome: "success", Data: map[string]any{"payload": ""}}
			raw, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			result.Data["payload"] = strings.Repeat("x", limit+delta-len(raw))
			raw, err = json.Marshal(result)
			if err != nil || len(raw) != limit+delta {
				t.Fatalf("boundary fixture len=%d err=%v", len(raw), err)
			}
			projected, err := renderToolResult(result)
			if delta > 0 {
				var rpc *jsonrpc.Error
				if !errors.As(err, &rpc) || rpc.Code != jsonrpc.CodeInternalError || rpc.Message != "Mulgae tool result is unavailable" || projected != nil {
					t.Fatalf("oversized result=%v err=%v", projected, err)
				}
			} else if err != nil || projected == nil {
				t.Fatalf("bounded result rejected: %v", err)
			}
		}
	}
	// Exercise the exact encoded limits through the SDK too. Backend production
	// occurs once for every size, including the rejected oversized result.
	for _, tool := range []string{toolGetContext, toolInspectReview, toolListFindings} {
		limit, arguments := maxToolResultBytes, `{}`
		responseWait := 5 * time.Second
		if tool != toolGetContext {
			limit = maxFindingPageResultBytes
			arguments = `{"run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf"}`
			// F-U1's loaded single-CPU -race replies measured about 6s.
			// Allow 30s for these 32 MiB SDK cases; ordinary waits stay 5s.
			responseWait = 30 * time.Second
		}
		for _, delta := range []int{-1, 0, 1} {
			empty := ToolResult{SchemaVersion: "mulgae-mcp-tool-result.v1", Tool: tool, RequestID: "i_019f596a-cf80-7c67-b265-f37053d51ccf", Outcome: "success", Data: map[string]any{"payload": ""}}
			raw, err := json.Marshal(empty)
			if err != nil {
				t.Fatal(err)
			}
			backend := &oversizedResultBackend{limit: limit + delta - len(raw)}
			responses := serveRequestsWithConfigResponseWait(t, toolTestConfig(t, backend), responseWait, latestRequest(1, "server/discover", `{}`), latestRequest(2, "tools/call", `{"name":"`+tool+`","arguments":`+arguments+`}`))
			response := decodeResponse(t, responses[1])
			if backend.calls != 1 {
				t.Fatalf("SDK backend calls=%d want=1", backend.calls)
			}
			if delta > 0 {
				want := map[string]any{"code": float64(jsonrpc.CodeInternalError), "message": "Mulgae tool result is unavailable"}
				if !reflect.DeepEqual(response["error"], want) {
					t.Fatalf("SDK rendering failure: %#v", response)
				}
			} else {
				result, ok := response["result"].(map[string]any)
				if !ok || response["error"] != nil || result["isError"] == true {
					t.Fatalf("SDK rejected bounded result: %#v", response)
				}
				structured := result["structuredContent"].(map[string]any)
				raw, err := json.Marshal(structured)
				content := result["content"].([]any)[0].(map[string]any)["text"].(string)
				if err != nil || len(raw) != limit+delta || len(content) != limit+delta || structured["outcome"] != "success" || structured["error"] != nil {
					t.Fatalf("SDK boundary %s delta=%d encoded=%d text=%d err=%v", tool, delta, len(raw), len(content), err)
				}
			}
		}
	}
}

func testMalformedLifecyclePreservesExecution(t *testing.T) {
	backend := &toolBackendFake{runReviewStarted: make(chan struct{}), runReviewCancelled: make(chan error, 1)}
	reader, input := io.Pipe()
	output := make(chan []byte, 8)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, reader, channelWriter{output: output}, toolTestConfig(t, backend)) }()
	t.Cleanup(func() { cancel(); _ = input.Close(); _ = reader.Close() })
	writeMCPMessage(t, input, latestRequest(1, "server/discover", `{}`))
	_ = receiveMCPMessage(t, output)
	writeMCPMessage(t, input, latestRequest(2, "tools/call", `{"name":"start_review","arguments":{"target":{"kind":"workspace"}}}`))
	start := decodeResponse(t, receiveMCPMessage(t, output))["result"].(map[string]any)["structuredContent"].(map[string]any)
	id := start["data"].(map[string]any)["invocation_id"].(string)
	select {
	case <-backend.runReviewStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("review did not start")
	}
	for index, tool := range []string{toolAwaitReview, toolCancelReview} {
		writeMCPMessage(t, input, latestRequest(3+index, "tools/call", `{"name":"`+tool+`","arguments":{"invocation_id":"malformed"}}`))
		result := decodeResponse(t, receiveMCPMessage(t, output))["result"].(map[string]any)["structuredContent"].(map[string]any)
		if result["outcome"] != "error" || result["error"].(map[string]any)["code"] != "invalid_arguments" || backend.runReviewCalls != 1 {
			t.Fatalf("malformed lifecycle call changed execution: %#v", result)
		}
		select {
		case err := <-backend.runReviewCancelled:
			t.Fatalf("malformed lifecycle call cancelled execution: %v", err)
		default:
		}
	}
	writeMCPMessage(t, input, latestRequest(5, "tools/call", `{"name":"cancel_review","arguments":{"invocation_id":"`+id+`"}}`))
	_ = receiveMCPMessage(t, output)
	select {
	case <-backend.runReviewCancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("positive cancellation control failed")
	}
	_ = input.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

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
