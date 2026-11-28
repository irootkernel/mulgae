package mcpentry

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/irootkernel/mulgae/internal/testsupport/preflightfixture"
)

func TestMCPPreflightWireMatchesPinnedV14(t *testing.T) {
	for _, input := range preflightfixture.Cases() {
		t.Run(input.Name, func(t *testing.T) {
			const id = "i_019f596a-cf80-7c67-b265-f37053d51ccf"
			backendResult := ProjectReviewPreflight(input.Build(t))
			result := ToolResult{SchemaVersion: "mulgae-mcp-tool-result.v1", Tool: "preflight_review", RequestID: id, Outcome: backendResult.Outcome, Data: backendResult.Data}
			if err := result.Validate(); err != nil {
				t.Fatal(err)
			}
			wire, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(wire, &got); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{
				"schema_version": "mulgae-mcp-tool-result.v1", "tool": "preflight_review", "request_id": id,
				"outcome": "success", "error": nil, "data": input.Expected(t, true),
			}
			if !reflect.DeepEqual(want, got) {
				t.Fatalf("MCP preflight wire differs from pinned v14 data: %s", wire)
			}
		})
	}
}
