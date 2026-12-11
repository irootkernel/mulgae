//go:build darwin && arm64

package filesystem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const runStatusV5TestOID = "0123456789abcdef0123456789abcdef01234567"

// runStatusV5Document returns a terminal runtime run status v5 document for
// the fixture run with the admission members replaced by members. A nil
// member value removes the member.
func runStatusV5Document(t *testing.T, fixture diagnosticStoreFixture, version string, members map[string]any) []byte {
	t.Helper()
	now := fixture.request.StartedAt()
	status, err := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{
		SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), State: domain.RunCompleted,
		StartedAt: now, UpdatedAt: now, CompletedAt: now, HasCompletedAt: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := encodeRuntimeDiagnosticRunStatus(status)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	document["schema_version"] = version
	base := map[string]any{
		"context_refs": []any{"aq:test:ref:1", "aq:test:ref:2"}, "parent_run_id": "r_019f596a-cfe4-7c9c-b82e-7149158243bb",
		"scope": "head", "base_oid": nil, "head_oid": runStatusV5TestOID, "head_state": "resolved",
	}
	for key, value := range base {
		document[key] = value
	}
	for key, value := range members {
		if value == nil {
			delete(document, key)
			continue
		}
		document[key] = value
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// TestRunStatusV5ReadersDecodeAdmission runs each runtime run status v5 case
// through the query and cleanup readers. A v5 status records the admission
// facts; every member is required and checked, and v2 through v4 never carry
// them.
func TestRunStatusV5ReadersDecodeAdmission(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	sessionID, runID := fixture.request.SessionID(), fixture.request.RunID()
	const v5, v4 = "mulgae-runtime-run-status.v5", "mulgae-runtime-run-status.v4"
	seventeen := make([]any, 17)
	for index := range seventeen {
		seventeen[index] = fmt.Sprintf("aq:test:ref:%d", index+1)
	}
	null := json.RawMessage("null")
	validator, err := jsonschema.New(t.Context(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	schemaID, err := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-runtime-run-status.v5.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		version string
		members map[string]any
		accept  bool
	}{
		{"v5 ok", v5, nil, true},
		{"v5 unknown admission", v5, map[string]any{"context_refs": []any{}, "parent_run_id": null, "scope": null, "head_oid": null, "head_state": "unknown"}, true},
		{"v5 workspace", v5, map[string]any{"scope": "workspace", "head_oid": null, "head_state": "not_applicable"}, true},
		{"v5 stage unborn", v5, map[string]any{"scope": "stage", "head_oid": null, "head_state": "unborn"}, true},
		{"v5 diff", v5, map[string]any{"scope": "diff", "base_oid": runStatusV5TestOID}, true},
		{"P1 stored redaction-altered ref readable", v5, map[string]any{"context_refs": []any{"aq:a:token:1"}}, true},
		{"missing context_refs", v5, map[string]any{"context_refs": nil}, false},
		{"null context_refs", v5, map[string]any{"context_refs": null}, false},
		{"seventeen refs", v5, map[string]any{"context_refs": seventeen}, false},
		{"duplicate ref", v5, map[string]any{"context_refs": []any{"aq:test:ref:1", "aq:test:ref:1"}}, false},
		{"malformed ref", v5, map[string]any{"context_refs": []any{"AQ:test:ref:1"}}, false},
		{"non-string ref", v5, map[string]any{"context_refs": []any{1}}, false},
		{"missing parent_run_id", v5, map[string]any{"parent_run_id": nil}, false},
		{"malformed parent_run_id", v5, map[string]any{"parent_run_id": "r_bad"}, false},
		{"missing head_state", v5, map[string]any{"head_state": nil}, false},
		{"unknown head_state", v5, map[string]any{"head_state": "detached"}, false},
		{"unknown scope", v5, map[string]any{"scope": "tree"}, false},
		{"malformed head_oid", v5, map[string]any{"head_oid": "HEAD"}, false},
		{"workspace with head", v5, map[string]any{"scope": "workspace", "head_state": "not_applicable"}, false},
		{"head with base", v5, map[string]any{"base_oid": runStatusV5TestOID}, false},
		{"unknown with scope", v5, map[string]any{"head_oid": null, "head_state": "unknown"}, false},
		{"v4 with admission", v4, nil, false},
		{"v4 with context_refs", v4, map[string]any{"parent_run_id": nil, "scope": nil, "base_oid": nil, "head_oid": nil, "head_state": nil}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := runStatusV5Document(t, fixture, test.version, test.members)
			decoded, queryErr := decodeDiagnosticRunStatus(raw, sessionID, runID)
			_, cleanErr := decodeCleanupDiagnosticStatus(raw, sessionID, runID)
			if test.accept && (queryErr != nil || cleanErr != nil) {
				t.Fatalf("readers rejected %s: query %v, cleanup %v", raw, queryErr, cleanErr)
			}
			if !test.accept && (queryErr == nil || cleanErr == nil) {
				t.Fatalf("readers accepted %s: query %v, cleanup %v", raw, queryErr, cleanErr)
			}
			// The v5 schema and the code agree on every v5 case.
			if test.version == v5 {
				if schemaErr := validator.Validate(t.Context(), schemaID, raw); (schemaErr == nil) != test.accept {
					t.Fatalf("schema and code disagree on %s: schema %v", test.name, schemaErr)
				}
			}
			if !test.accept {
				return
			}
			// The accessor returns what the document recorded.
			var document struct {
				ContextRefs []string `json:"context_refs"`
				Parent      *string  `json:"parent_run_id"`
				HeadState   string   `json:"head_state"`
			}
			if err := json.Unmarshal(raw, &document); err != nil {
				t.Fatal(err)
			}
			admission := decoded.Admission()
			if !slices.Equal(admission.ContextRefs.RawValues(), document.ContextRefs) || admission.Anchors.HeadState != document.HeadState ||
				(admission.ParentRunID == nil) != (document.Parent == nil) || admission.ParentRunID != nil && admission.ParentRunID.String() != *document.Parent {
				t.Fatalf("accessor admission = %+v", admission)
			}
		})
	}
}

// TestRunStatusV5RestartReader is the restart reader of U-9: Open accepts an
// existing running v5 status only with an equal admission and meets a v4
// status with the typed unsupported-contract error, leaving it unchanged.
func TestRunStatusV5RestartReader(t *testing.T) {
	refs, err := domain.ParseContextRefs([]string{"aq:test:ref:1"})
	if err != nil {
		t.Fatal(err)
	}
	admitted := ports.RuntimeDiagnosticAdmission{ContextRefs: refs, Anchors: ports.UnknownRunAnchors()}
	for _, tc := range []struct {
		name     string
		reopen   ports.RuntimeDiagnosticAdmission
		v4       bool
		accepted bool
	}{
		{"equal admission", admitted, false, true},
		{"different refs", ports.UnknownRunAdmission(), false, false},
		{"v4 status", admitted, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newDiagnosticStoreFixture(t)
			request, err := ports.NewRuntimeDiagnosticOpenRequestWithAdmission(fixture.request.Root(), fixture.request.SessionID(), fixture.request.RunID(), fixture.request.StartedAt(), admitted)
			if err != nil {
				t.Fatal(err)
			}
			factory, err := NewDiagnosticStoreFactory(NewSecureWriter(), fixture.clock)
			if err != nil {
				t.Fatal(err)
			}
			// A fresh run directory written with the admitted request.
			if err := os.RemoveAll(diagnosticStorePath(fixture, "")); err != nil {
				t.Fatal(err)
			}
			first, err := factory.Open(context.Background(), request)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := first.Emit(context.Background(), diagnosticStoreDraft(t, fixture, domain.DiagnosticRunStarted)); err != nil {
				t.Fatal(err)
			}
			first.(*DiagnosticStore).closeLog()
			path := diagnosticStorePath(fixture, "status.json")
			if tc.v4 {
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var document map[string]any
				if err := json.Unmarshal(raw, &document); err != nil {
					t.Fatal(err)
				}
				document["schema_version"] = ports.RuntimeDiagnosticRunStatusSchemaV4
				for _, member := range []string{"context_refs", "parent_run_id", "scope", "base_oid", "head_oid", "head_state"} {
					delete(document, member)
				}
				encoded, _ := json.Marshal(document)
				if err := os.WriteFile(path, encoded, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before, _ := os.ReadFile(path)
			reopen, err := ports.NewRuntimeDiagnosticOpenRequestWithAdmission(fixture.request.Root(), fixture.request.SessionID(), fixture.request.RunID(), fixture.request.StartedAt(), tc.reopen)
			if err != nil {
				t.Fatal(err)
			}
			_, err = factory.Open(context.Background(), reopen)
			if tc.accepted != (err == nil) {
				t.Fatalf("re-open = %v", err)
			}
			if tc.v4 && !errors.Is(err, ports.ErrRuntimeDiagnosticContractUnsupported) {
				t.Fatalf("v4 re-open error = %v, want the unsupported-contract error", err)
			}
			if after, _ := os.ReadFile(path); !tc.accepted && string(after) != string(before) {
				t.Fatal("a rejected re-open changed the status")
			}
		})
	}
}
