package mcpentry

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// TestReviewToolContextRefsAdmission covers explicit MCP context_refs
// admission (E1-E4) on the three review tools that accept them.
func TestReviewToolContextRefsAdmission(t *testing.T) {
	refs := func(count int) []any {
		values := make([]any, count)
		for index := range values {
			values[index] = fmt.Sprintf("aq:test:ref:%d", index+1)
		}
		return values
	}
	for _, tool := range []string{toolRunReview, toolPreflight, toolStartReview} {
		for _, test := range []struct {
			name    string
			refs    any
			message string
		}{
			{"fourteen", refs(14), ""},
			{"empty", []any{}, ""},
			{"fifteen", refs(15), "The tool arguments are invalid: context_refs item 15: too_many."},
			{"fifteen with an invalid third", append(append(refs(2), 1), refs(12)...), "The tool arguments are invalid: context_refs item 15: too_many."},
			{"malformed second", []any{"aq:test:ref:1", "AQ:bad"}, "The tool arguments are invalid: context_refs item 2: invalid_grammar."},
			{"non-string first", []any{1}, "The tool arguments are invalid: context_refs item 1: not_a_string."},
			{"null element", []any{nil}, "The tool arguments are invalid: context_refs item 1: not_a_string."},
			{"null second", []any{"aq:test:ref:1", nil}, "The tool arguments are invalid: context_refs item 2: not_a_string."},
			{"boolean second", []any{"aq:test:ref:1", true}, "The tool arguments are invalid: context_refs item 2: not_a_string."},
			{"object second", []any{"aq:test:ref:1", map[string]any{}}, "The tool arguments are invalid: context_refs item 2: not_a_string."},
			{"array second", []any{"aq:test:ref:1", []any{"aq:test:ref:2"}}, "The tool arguments are invalid: context_refs item 2: not_a_string."},
			{"redaction altered", []any{"aq:a:token:1"}, "The tool arguments are invalid: context_refs item 1: redaction_altered."},
			{"null", nil, "The tool arguments are invalid."},
		} {
			t.Run(tool+"/"+test.name, func(t *testing.T) {
				backend := &toolBackendFake{}
				input := map[string]any{"target": map[string]any{"kind": "workspace"}, "roles": []string{}, "context_refs": test.refs}
				raw, err := json.Marshal(map[string]any{"name": tool, "arguments": input})
				if err != nil {
					t.Fatal(err)
				}
				responses := serveRequestsWithConfig(t, toolTestConfig(t, backend), latestRequest(1, "server/discover", `{}`), latestRequest(2, "tools/call", string(raw)))
				structured := decodeResponse(t, responses[1])["result"].(map[string]any)["structuredContent"].(map[string]any)
				calls := backend.runReviewCalls + backend.preflightCalls
				if test.message != "" {
					want := map[string]any{"class": "usage", "code": "invalid_arguments", "stage": "admission", "message": test.message, "retryable": false, "session_id": nil, "run_id": nil}
					if structured["outcome"] != "error" || !reflect.DeepEqual(structured["error"], want) || calls != 0 {
						t.Fatalf("rejection = %#v, backend calls %d", structured["error"], calls)
					}
					return
				}
				if structured["outcome"] != "success" || calls != 1 {
					t.Fatalf("admission = %#v, backend calls %d", structured, calls)
				}
			})
		}
	}
}

// TestReviewToolContextRefsReachBackend checks that admitted refs reach the
// backend in order on ordinary and resume calls, that absent and [] admit
// none, and that preflight receives none (E4).
func TestReviewToolContextRefsReachBackend(t *testing.T) {
	want := []string{"aq:test:ref:2", "aq:test:ref:1"}
	for _, tool := range []string{toolRunReview, toolStartReview, toolPreflight} {
		for _, resume := range []bool{false, true} {
			for name, refs := range map[string]any{"absent": nil, "empty": []any{}, "two": []any{want[0], want[1]}} {
				backend := &toolBackendFake{}
				input := map[string]any{"target": map[string]any{"kind": "workspace"}}
				if resume {
					input = map[string]any{"resume_run_id": mcpResumeFixtureID}
				}
				if name != "absent" {
					input["context_refs"] = refs
				}
				raw, err := json.Marshal(map[string]any{"name": tool, "arguments": input})
				if err != nil {
					t.Fatal(err)
				}
				responses := serveRequestsWithConfig(t, toolTestConfig(t, backend), latestRequest(1, "server/discover", `{}`), latestRequest(2, "tools/call", string(raw)))
				structured := decodeResponse(t, responses[1])["result"].(map[string]any)["structuredContent"].(map[string]any)
				if structured["outcome"] != "success" {
					t.Fatalf("%s resume=%t %s: %#v", tool, resume, name, structured)
				}
				received := backend.runReviewInput
				if tool == toolPreflight {
					received = backend.preflightInput
				}
				var got []string
				switch {
				case received.resume != nil:
					got = received.resume.ContextRefs().RawValues()
				case received.ordinary != nil:
					got = received.ordinary.ContextRefs.RawValues()
				default:
					t.Fatalf("%s resume=%t %s: no request reached the backend", tool, resume, name)
				}
				expected := []string{}
				if name == "two" && tool != toolPreflight {
					expected = want
				}
				if !reflect.DeepEqual(got, expected) {
					t.Fatalf("%s resume=%t %s: backend refs = %d, want %d", tool, resume, name, len(got), len(expected))
				}
			}
		}
	}
}

// TestReviewToolInputSchemaContextRefs checks the published context_refs
// member on both input branches of every review tool.
func TestReviewToolInputSchemaContextRefs(t *testing.T) {
	responses := serveRequestsWithConfig(t, toolTestConfig(t, &toolBackendFake{}), latestRequest(1, "server/discover", `{}`), latestRequest(2, "tools/list", `{}`))
	want := map[string]any{"type": "array", "maxItems": float64(14), "items": map[string]any{
		"type": "string", "maxLength": float64(256),
		"pattern": `^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$`,
	}}
	seen := 0
	for _, raw := range decodeResponse(t, responses[1])["result"].(map[string]any)["tools"].([]any) {
		tool := raw.(map[string]any)
		switch tool["name"] {
		case toolRunReview, toolStartReview, toolPreflight:
			seen++
			for _, branch := range tool["inputSchema"].(map[string]any)["oneOf"].([]any) {
				property := branch.(map[string]any)["properties"].(map[string]any)["context_refs"]
				if !reflect.DeepEqual(property, want) {
					t.Fatalf("%s context_refs schema = %#v", tool["name"], property)
				}
			}
		default:
			if strings.Contains(fmt.Sprint(tool["inputSchema"]), "context_refs") {
				t.Fatalf("%s publishes context_refs", tool["name"])
			}
		}
	}
	if seen != 3 {
		t.Fatalf("saw %d review tools", seen)
	}
}
