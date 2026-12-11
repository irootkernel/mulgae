package composition

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/domain"
	mcpentry "github.com/irootkernel/mulgae/internal/entrypoint/mcp"
)

// contextRefsLeakMarker occurs in every I-7 sentinel ref.
const contextRefsLeakMarker = "zq7sent"

// mcpRawExchange serves backend over stdio and returns each request's whole
// JSON-RPC response line.
func mcpRawExchange(t *testing.T, backend mcpentry.Backend, use func(call func(method, params string) []byte)) {
	t.Helper()
	schema, err := os.ReadFile(filepath.Join("..", "builtin", "assets", "schemas", "mulgae-mcp-tool-result.v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	serverInput, input := io.Pipe()
	output, serverOutput := io.Pipe()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	defer output.Close()
	done := make(chan error, 1)
	go func() {
		defer serverOutput.Close()
		defer serverInput.Close()
		done <- mcpentry.Serve(ctx, serverInput, serverOutput, mcpentry.Config{Name: "mulgae", Version: "test", ProjectRoot: "/fixture", Backend: backend,
			NewRequestID: func() (string, error) { return rejectionRequestID, nil }, ToolResultSchema: schema})
	}()
	defer func() {
		_ = input.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	decoder := json.NewDecoder(output)
	id := 0
	use(func(method, params string) []byte {
		t.Helper()
		id++
		meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}`
		if params == "" {
			params = "{" + meta + "}"
		} else {
			params = strings.TrimSuffix(params, "}") + "," + meta + "}"
		}
		if _, err := io.WriteString(input, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`+"\n", id, method, params)); err != nil {
			t.Fatal(err)
		}
		var response json.RawMessage
		if err := decoder.Decode(&response); err != nil {
			t.Fatal(err)
		}
		return append([]byte(nil), response...)
	})
}

// TestMCPContextRefsLeakScan is I-7. Over the production backend (live review
// service, publication store, run status v5 reader), MCP run_review and
// start_review record sentinel refs, including a 256-byte ref and an
// admissible near-miss of a redaction family. Every one of the ten tools is
// then called on those runs, for its success result and for error results
// (the context_refs position messages included), and tools/list is read. No
// response holds a sentinel marker or any sentinel ref in its JSON-escaped
// form, while the run manifest and run status hold the refs.
func TestMCPContextRefsLeakScan(t *testing.T) {
	root, reader := requirementsProject(t, true)
	if err := os.WriteFile(filepath.Join(root.String(), "requirements.json"), []byte(requirementsFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	_, backend, _, _ := requirementsExecutionApplication(t, root, reader)
	backend.diagnostics = filesystem.NewDiagnosticStatusReader()
	long := "aq:" + contextRefsLeakMarker + strings.Repeat("n", 25) + ":" + strings.Repeat("k", 32) + ":" + strings.Repeat("i", 187)
	sentinels := []string{"aq:" + contextRefsLeakMarker + ":ref:1", long, "aq:" + contextRefsLeakMarker + ":b:sk-0123456789"}
	for _, ref := range sentinels {
		if _, err := domain.AdmitContextRef(ref); err != nil {
			t.Fatalf("sentinel %q is not admissible: %v", ref, err)
		}
	}
	if len(long) != 256 {
		t.Fatalf("long sentinel is %d bytes", len(long))
	}
	fifteen := make([]string, 15)
	for index := range fifteen {
		fifteen[index] = fmt.Sprintf("aq:%s:many:%d", contextRefsLeakMarker, index+1)
	}
	review := func(refs any) string {
		raw, err := json.Marshal(map[string]any{"target": map[string]any{"kind": "stage"}, "roles": []string{"logic"}, "requirements_path": "requirements.json", "context_refs": refs})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	tool := func(name, arguments string) string {
		return fmt.Sprintf(`{"name":%q,"arguments":%s}`, name, arguments)
	}
	type exchange struct {
		label    string
		response []byte
	}
	var exchanges []exchange
	structured := func(t *testing.T, raw []byte) map[string]any {
		t.Helper()
		var response struct {
			Result struct {
				Structured map[string]any `json:"structuredContent"`
			} `json:"result"`
		}
		if err := json.Unmarshal(raw, &response); err != nil || response.Result.Structured == nil {
			t.Fatalf("not a tool result: %s", raw)
		}
		return response.Result.Structured
	}
	var runID string
	mcpRawExchange(t, backend, func(call func(method, params string) []byte) {
		record := func(label, method, params, outcome, message string) map[string]any {
			t.Helper()
			raw := call(method, params)
			exchanges = append(exchanges, exchange{label, raw})
			if method != "tools/call" {
				return nil
			}
			result := structured(t, raw)
			if outcome != "" && result["outcome"] != outcome {
				t.Fatalf("%s: outcome %v, want %s: %s", label, result["outcome"], outcome, raw)
			}
			if message != "" && result["error"].(map[string]any)["message"] != message {
				t.Fatalf("%s: message %v, want %q", label, result["error"].(map[string]any)["message"], message)
			}
			return result
		}
		record("tools/list", "tools/list", "", "", "")
		record("preflight_review", "tools/call", tool("preflight_review", review(sentinels)), "success", "")
		ran := record("run_review", "tools/call", tool("run_review", review(sentinels)), "success", "")
		runID = ran["data"].(map[string]any)["run_id"].(string)
		started := record("start_review", "tools/call", tool("start_review", review(sentinels)), "success", "")
		invocation, _ := json.Marshal(map[string]any{"invocation_id": started["data"].(map[string]any)["invocation_id"]})
		record("await_review", "tools/call", tool("await_review", string(invocation)), "success", "")
		record("cancel_review completed", "tools/call", tool("cancel_review", string(invocation)), "", "")
		run, _ := json.Marshal(map[string]any{"run_id": runID})
		record("get_run", "tools/call", tool("get_run", string(run)), "success", "")
		record("list_runs", "tools/call", tool("list_runs", `{}`), "success", "")
		record("inspect_review", "tools/call", tool("inspect_review", string(run)), "success", "")
		record("list_findings", "tools/call", tool("list_findings", string(run)), "success", "")
		record("get_context", "tools/call", tool("get_context", `{}`), "success", "")

		const prefix = "The tool arguments are invalid: context_refs item "
		for _, name := range []string{"run_review", "start_review", "preflight_review"} {
			record(name+" too_many", "tools/call", tool(name, review(fifteen)), "error", prefix+"15: too_many.")
			record(name+" invalid_grammar", "tools/call", tool(name, review([]string{sentinels[0], "aq:" + contextRefsLeakMarker + ":Bad:1"})), "error", prefix+"2: invalid_grammar.")
			record(name+" redaction_altered", "tools/call", tool(name, review([]string{"aq:" + contextRefsLeakMarker + ":token:1"})), "error", prefix+"1: redaction_altered.")
			record(name+" too_long", "tools/call", tool(name, review([]string{long + "x"})), "error", prefix+"1: too_long.")
			record(name+" not_a_string", "tools/call", tool(name, review([]any{sentinels[0], 1})), "error", prefix+"2: not_a_string.")
		}
		unknown, _ := json.Marshal(map[string]any{"run_id": "r_019f596a-cfe4-7c9c-b82e-7149158243ff"})
		for _, name := range []string{"get_run", "inspect_review", "list_findings"} {
			record(name+" unknown run", "tools/call", tool(name, string(unknown)), "error", "")
		}
		record("list_runs bad cursor", "tools/call", tool("list_runs", `{"cursor":"invalid"}`), "error", "")
		record("await_review unknown", "tools/call", tool("await_review", `{"invocation_id":"i_019f596a-cfe4-7c9c-b82e-7149158243ff"}`), "error", "")
		record("cancel_review unknown", "tools/call", tool("cancel_review", `{"invocation_id":"i_019f596a-cfe4-7c9c-b82e-7149158243ff"}`), "error", "")
	})

	needles := [][]byte{[]byte(contextRefsLeakMarker)}
	for _, ref := range append(append([]string{}, sentinels...), fifteen...) {
		escaped, _ := json.Marshal(ref)
		needles = append(needles, []byte(ref), bytes.Trim(escaped, `"`))
	}
	for _, exchange := range exchanges {
		for _, needle := range needles {
			if bytes.Contains(exchange.response, needle) {
				t.Errorf("%s response holds a context ref: %s", exchange.label, exchange.response)
				break
			}
		}
	}

	// Non-vacuity: the refs were recorded, so the reads above ran over runs
	// that hold them.
	run, err := domain.ParseRunID(runID)
	if err != nil {
		t.Fatal(err)
	}
	var manifests, statuses int
	if err := filepath.Walk(filepath.Join(root.String(), ".mulgae"), func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || (info.Name() != "manifest.json" && info.Name() != "status.json") || !strings.Contains(path, run.String()) {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(raw, []byte(long)) {
			if strings.Contains(path, string(filepath.Separator)+"diagnostics"+string(filepath.Separator)) {
				statuses++
			} else if info.Name() == "manifest.json" {
				manifests++
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if manifests == 0 || statuses == 0 {
		t.Fatalf("run_review did not record the refs: %d manifests, %d statuses", manifests, statuses)
	}
	t.Logf("%d exchanges scanned", len(exchanges))
}
