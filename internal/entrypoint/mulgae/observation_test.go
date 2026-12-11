package mulgae

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/cli"
	"github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// observationErrorJSON is the exact error document of one table code.
func observationErrorJSON(code string, retryable bool) string {
	return fmt.Sprintf(`{"schema":"mulgae.error/v1","tool_version":"(devel)","error":{"code":%q,"retryable":%t}}`+"\n", code, retryable)
}

func decodeObservationJSON(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var document map[string]any
	if err := decoder.Decode(&document); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	if decoder.More() {
		t.Fatalf("trailing JSON after %s", raw)
	}
	return document
}

// requireObservationError checks that result is exactly the error document of
// code with its table exit, and that it echoes none of the given tokens.
func requireObservationError(t *testing.T, result Result, code string, tokens ...string) {
	t.Helper()
	row, ok := observationErrorRow(code)
	if !ok {
		t.Fatalf("code %s is not a table row", code)
	}
	if string(result.Stdout()) != observationErrorJSON(code, row.Retryable) || int(result.ExitCode()) != row.ExitCode {
		t.Fatalf("result = %d %s stderr %q, want %s/%d", result.ExitCode(), result.Stdout(), result.Stderr(), code, row.ExitCode)
	}
	for _, token := range tokens {
		if token != "" && bytes.Contains(result.Stdout(), []byte(token)) {
			t.Fatalf("error document echoes %q", token)
		}
	}
}

// withObservationHook records projector fallbacks for the test's duration.
func withObservationHook(t *testing.T) *[]string {
	t.Helper()
	var fallbacks []string
	observationFallbackHook = func(command app.CommandName, code string, exit app.ExitCode) {
		fallbacks = append(fallbacks, fmt.Sprintf("%s:%s:%d", command, code, exit))
	}
	t.Cleanup(func() { observationFallbackHook = nil })
	return &fallbacks
}

func observationArgs(arguments ...string) []string {
	return append(append([]string{}, arguments...), "--output", "aquarium-json")
}

func TestObservationRequestScan(t *testing.T) {
	for _, test := range []struct {
		arguments      []string
		selected, read bool
	}{
		{[]string{"status", "--run", testRunID, "--output", "aquarium-json"}, true, true},
		{[]string{"runs", "--output", "aquarium-json", "list"}, true, true},
		{[]string{"runs", "--limit", "5", "list", "--output", "aquarium-json"}, true, true},
		{[]string{"runs", "--output", "aquarium-json"}, true, true},
		{[]string{"runs", "list"}, false, true},
		{[]string{"status", "--output=aquarium-json"}, false, true},
		{[]string{"status", "--output", "AQUARIUM-JSON"}, false, true},
		{[]string{"status", "--output"}, false, true},
		{[]string{"review", "--workspace", "--output", "aquarium-json"}, true, false},
		{[]string{"--output", "aquarium-json"}, true, false},
		{[]string{"version", "--output", "aquarium-json"}, true, false},
		{[]string{"aquarium-json", "--output"}, false, false},
		{nil, false, false},
	} {
		selected, read := ObservationRequest(test.arguments)
		if selected != test.selected || read != test.read {
			t.Fatalf("ObservationRequest(%q) = %t, %t", test.arguments, selected, read)
		}
	}
	// Exactly the seven reads accept the mode, and they are the handshake's
	// read_schemas commands.
	var accepted []string
	for _, command := range []app.CommandName{app.CommandInspect, app.CommandReadFinding, app.CommandReadReport, app.CommandContext, app.CommandInit, app.CommandDoctor, app.CommandReview, app.CommandStatus, app.CommandReport, app.CommandFindings, app.CommandExcerpt, app.CommandProviders, app.CommandHeartbeat, app.CommandRoles, app.CommandConfig, app.CommandSchema, app.CommandClean, app.CommandExport, app.CommandHelp, app.CommandRuns} {
		if _, read := ObservationRequest([]string{string(command)}); read != observationReadCommand(command) {
			t.Fatalf("%s: scan and parser disagree", command)
		}
		if observationReadCommand(command) {
			name := string(command)
			if command == app.CommandRuns {
				name = "runs list"
			}
			accepted = append(accepted, name)
		}
	}
	var advertised []string
	for _, entry := range observationReadSchemas() {
		advertised = append(advertised, entry.Command)
	}
	slices.Sort(accepted)
	slices.Sort(advertised)
	if !reflect.DeepEqual(accepted, advertised) {
		t.Fatalf("accepted %v, advertised %v", accepted, advertised)
	}
}

func TestObservationGrammar(t *testing.T) {
	long := strings.Repeat("e", 4097)
	status := []string{"status", "--run", testRunID}
	for _, test := range []struct {
		name      string
		arguments []string
		code      string
	}{
		{"duplicate mode", append(observationArgs(status...), "--output", "aquarium-json"), "invalid_command_usage"},
		{"json then mode", append(append(append([]string{}, status...), "--output", "json"), "--output", "aquarium-json"), "invalid_command_usage"},
		{"mode then json", append(observationArgs(status...), "--output", "json"), "invalid_command_usage"},
		{"unknown flag before", observationArgs(append(append([]string{}, status...), "--bogus")...), "invalid_command_usage"},
		{"unknown flag after", append(observationArgs(status...), "--bogus"), "invalid_command_usage"},
		{"missing value", observationArgs("status", "--run"), "invalid_command_usage"},
		{"oversized cursor", observationArgs("inspect", "--run", testRunID, "--cursor", long), "cursor_invalid"},
		{"relative root", observationArgs("status", "--run", testRunID, "--project-root", "relative"), "invalid_command_usage"},
		{"review", observationArgs("review", "--workspace", "--roles", "logic", "--expected-project-binding", "x"), "invalid_command_usage"},
		{"review resume", observationArgs("review", "--resume-run", testRunID, "--expected-project-binding", "x"), "invalid_command_usage"},
		{"mode alone", []string{"--output", "aquarium-json"}, "invalid_command_usage"},
		{"version", observationArgs("version"), "invalid_command_usage"},
		{"--version", observationArgs("--version"), "invalid_command_usage"},
		{"mcp", observationArgs("mcp"), "invalid_command_usage"},
		{"help", observationArgs("help"), "invalid_command_usage"},
		{"schema", observationArgs("schema", "list"), "invalid_command_usage"},
		{"excerpt", observationArgs("excerpt", "--run", testRunID), "invalid_command_usage"},
		{"init", observationArgs("init"), "invalid_command_usage"},
		{"doctor", observationArgs("doctor"), "invalid_command_usage"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fallbacks := withObservationHook(t)
			root := byteIdenticalTempRoot(t)
			fixture := byteIdenticalReadApplication(t, byteIdenticalPublished, nil)
			result := fixture.application.Run(context.Background(), test.arguments, root)
			requireObservationError(t, result, test.code, testRunID, long, root)
			if len(result.Stderr()) == 0 || len(*fallbacks) != 0 {
				t.Fatalf("stderr %q fallbacks %v", result.Stderr(), *fallbacks)
			}
			if selected, read := ObservationRequest(test.arguments); selected && !read && (len(fixture.queries.resolveRoots) != 0 || len(fixture.observer.roots) != 0) {
				t.Fatal("a rejected non-read reached the project")
			}
		})
	}
	t.Run("native spellings", func(t *testing.T) {
		for _, value := range []string{"--output=aquarium-json", "AQUARIUM-JSON"} {
			arguments := append(append([]string{}, status...), "--output", value)
			if value == "--output=aquarium-json" {
				arguments = append(append([]string{}, status...), value)
			}
			fixture := byteIdenticalReadApplication(t, byteIdenticalPublished, nil)
			result := fixture.application.Run(context.Background(), arguments, byteIdenticalTempRoot(t))
			if result.ExitCode() != app.ExitCodeUsage || bytes.Contains(result.Stdout(), []byte("mulgae.error/v1")) || len(result.Stderr()) == 0 {
				t.Fatalf("%s = %d %q %q", value, result.ExitCode(), result.Stdout(), result.Stderr())
			}
		}
	})
	t.Run("runs", func(t *testing.T) {
		fixture := runsFixture(t)
		root := testAnchoredRoot(t)
		materializeRunsCase(t, root, "ordinary-v2")
		for _, arguments := range [][]string{
			{"runs", "list", "--output", "aquarium-json"},
			{"runs", "--output", "aquarium-json", "list"},
			{"runs", "--limit", "5", "list", "--output", "aquarium-json"},
		} {
			result := fixture.application.Run(context.Background(), arguments, root)
			document := decodeObservationJSON(t, result.Stdout())
			if result.ExitCode() != 0 || document["schema"] != "mulgae.runs-list/v1" {
				t.Fatalf("%q = %d %s %s", arguments, result.ExitCode(), result.Stdout(), result.Stderr())
			}
		}
		for _, arguments := range [][]string{
			{"runs", "--output", "aquarium-json"},
			{"runs", "--limit", "5", "--output", "aquarium-json", "list", "extra"},
		} {
			requireObservationError(t, fixture.application.Run(context.Background(), arguments, root), "invalid_command_usage")
		}
	})
}

// TestObservationErrorTable pins every row's exact document, validates it
// against mulgae.error/v1, and checks the schema's code enum and per-code
// retryable against the table.
func TestObservationErrorTable(t *testing.T) {
	catalog, validator := mustSharedFoundationAssets(t)
	schemaID, err := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-error.v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	fallbacks := withObservationHook(t)
	seen := map[string]bool{}
	for _, row := range observationErrors {
		if seen[row.Code] || (row.ActionClass == observationRetry) != row.Retryable {
			t.Fatalf("row %+v repeats a code or breaks retry => retryable", row)
		}
		seen[row.Code] = true
		document := observationErrorBytes("", row)
		if string(document) != observationErrorJSON(row.Code, row.Retryable) {
			t.Fatalf("row %s bytes = %s", row.Code, document)
		}
		if err := validator.Validate(context.Background(), schemaID, bytes.TrimSuffix(document, []byte("\n"))); err != nil {
			t.Fatalf("row %s is not mulgae.error/v1: %v", row.Code, err)
		}
		if projected := projectObservationFailure(app.CommandStatus, row.Code, app.ExitCode(row.ExitCode)); projected != row {
			t.Fatalf("row %s projected to %+v", row.Code, projected)
		}
	}
	if len(*fallbacks) != 0 {
		t.Fatalf("a table row fell back: %v", *fallbacks)
	}
	for _, mismatch := range []struct {
		code string
		exit app.ExitCode
	}{{"artifact_unavailable", app.ExitCodeUsage}, {"source_replay_unavailable", app.ExitCodeUsage}, {"provider_unavailable", app.ExitCodeInternal}} {
		if projected := projectObservationFailure(app.CommandStatus, mismatch.code, mismatch.exit); projected.Code != observationInternalFailureCode || projected.ExitCode != 10 {
			t.Fatalf("%+v projected to %+v", mismatch, projected)
		}
	}
	if len(*fallbacks) != 3 {
		t.Fatalf("fallbacks = %v", *fallbacks)
	}

	_, raw, err := catalog.Read(context.Background(), schemaID)
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties struct {
			Error struct {
				Properties struct {
					Code struct {
						Enum []string `json:"enum"`
					} `json:"code"`
				} `json:"properties"`
				OneOf []struct {
					Properties struct {
						Code      struct{ Const string } `json:"code"`
						Retryable struct{ Const bool }   `json:"retryable"`
					} `json:"properties"`
				} `json:"oneOf"`
			} `json:"error"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	if len(schema.Properties.Error.Properties.Code.Enum) != len(observationErrors) || len(schema.Properties.Error.OneOf) != len(observationErrors) {
		t.Fatal("error schema and table differ in size")
	}
	for index, row := range observationErrors {
		branch := schema.Properties.Error.OneOf[index].Properties
		if schema.Properties.Error.Properties.Code.Enum[index] != row.Code || branch.Code.Const != row.Code || branch.Retryable.Const != row.Retryable {
			t.Fatalf("error schema row %d differs from %+v", index, row)
		}
	}
	for _, invalid := range []string{
		`{"schema":"mulgae.error/v1","tool_version":"(devel)","error":{"code":"artifact_unavailable","retryable":true}}`,
		`{"schema":"mulgae.error/v1","tool_version":"(devel)","error":{"code":"request_cancelled","retryable":false}}`,
		`{"schema":"mulgae.error/v1","tool_version":"(devel)","error":{"code":"artifact_unavailable","retryable":false,"message":"x"}}`,
		`{"schema":"mulgae.error/v1","tool_version":"(devel)","error":{"code":"artifact_unavailable","retryable":false},"source":{}}`,
		`{"schema":"mulgae.error/v1","tool_version":"(devel)","error":{"code":"run_not_found","retryable":false}}`,
		`{"schema":"mulgae.error/v1","tool_version":"","error":{"code":"internal_failure","retryable":false}}`,
		`{"schema":"mulgae.error/v1","tool_version":"(devel)","error":{"code":"internal_failure"}}`,
	} {
		if err := validator.Validate(context.Background(), schemaID, []byte(invalid)); err == nil {
			t.Fatalf("error schema accepted %s", invalid)
		}
	}
}

// TestObservationHandshakeSchemas checks that every advertised schema is an
// embedded asset whose schema constant names it, and that version --json is a
// valid handshake document.
func TestObservationHandshakeSchemas(t *testing.T) {
	catalog, validator := mustSharedFoundationAssets(t)
	for _, entry := range observationReadSchemas() {
		command := app.CommandName(strings.TrimSuffix(entry.Command, " list"))
		schema, assetURI, ok := observationSchemaFor(command)
		if !ok || schema != entry.Schema {
			t.Fatalf("%s has no schema", entry.Command)
		}
		id, err := ports.ParseAssetID(assetURI)
		if err != nil {
			t.Fatal(err)
		}
		_, raw, err := catalog.Read(context.Background(), id)
		if err != nil {
			t.Fatalf("%s: %v", assetURI, err)
		}
		var asset struct {
			Properties struct {
				Schema struct{ Const string } `json:"schema"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(raw, &asset); err != nil || asset.Properties.Schema.Const != entry.Schema {
			t.Fatalf("%s schema const = %q", assetURI, asset.Properties.Schema.Const)
		}
	}
	var stdout, stderr bytes.Buffer
	handled, exit := HandleVersion([]string{"version", "--json"}, &stdout, &stderr, "mulgae", "(devel)")
	id, _ := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-version-handshake.v1.schema.json")
	if !handled || exit != 0 || validator.Validate(context.Background(), id, bytes.TrimSuffix(stdout.Bytes(), []byte("\n"))) != nil {
		t.Fatalf("version --json = %d %s", exit, stdout.Bytes())
	}
}

// pinnedInspectDiagnosticRevision is the computed revision of the
// status-shaped inspect document of the diagnostic fixture.
const pinnedInspectDiagnosticRevision = "sha256:2c2c86ccf90821382da4192ea8ad062bade35d28aa09b1fcd0159fa60ff6d2f1"

// observationDeclaredNames are the members status and inspect add to the
// native result.
var observationDeclaredNames = []string{"run_ref", "parent_run_id", "parent_run_ref", "scope", "base_oid", "head_oid", "head_state", "context_refs"}

// requireObservationParity checks that the document's data is the native
// result plus reasons plus the named members, with the native "no further
// page" cursor "" as null.
func requireObservationParity(t *testing.T, native, observed []byte, declared []string) map[string]any {
	t.Helper()
	envelope := decodeObservationJSON(t, native)
	document := decodeObservationJSON(t, observed)
	data, _ := document["data"].(map[string]any)
	if data == nil {
		t.Fatalf("document has no data: %s", observed)
	}
	if !reflect.DeepEqual(data["reasons"], envelope["reasons"]) {
		t.Fatalf("reasons = %v, native %v", data["reasons"], envelope["reasons"])
	}
	stripped := map[string]any{}
	for name, value := range data {
		if name != "reasons" && !slices.Contains(declared, name) {
			stripped[name] = value
		}
	}
	result, _ := envelope["result"].(map[string]any)
	if cursor, ok := result["next_cursor"]; ok && cursor == "" {
		result["next_cursor"] = nil
	}
	if !reflect.DeepEqual(stripped, result) {
		t.Fatalf("data differs from the native result\n data: %v\nnative: %v", stripped, result)
	}
	return document
}

func TestObservationDocuments(t *testing.T) {
	_, validator := mustSharedFoundationAssets(t)
	for _, test := range []struct {
		name      string
		variant   byteIdenticalReadVariant
		arguments []string
		schema    string
		declared  []string
		revision  string
		page      bool
	}{
		{"status", byteIdenticalPublished, []string{"status", "--run", testRunID}, "run-status", observationDeclaredNames, "sha256:9b80cabfc66e40edb9d7bf9e225192d6272107a04934a9c28c596270f7002f1d", false},
		{"status live composite", byteIdenticalLiveComposite, []string{"status", "--run", testRunID}, "run-status", observationDeclaredNames, "sha256:36473605d4e01c450797fe65f177347b9bbd3ecd73a228361683e8bb6138d983", false},
		{"status diagnostic", byteIdenticalDiagnostic, []string{"status", "--run", testRunID}, "run-status", observationDeclaredNames, "sha256:c8f5737c478a8325506fd51373f2deba627c61e7f9b8da8f940be10e3a1ad250", false},
		{"inspect", byteIdenticalPublished, []string{"inspect", "--run", testRunID}, "review-inspection", observationDeclaredNames, "receipt", true},
		{"inspect diagnostic", byteIdenticalDiagnostic, []string{"inspect", "--run", testRunID}, "review-inspection", observationDeclaredNames, pinnedInspectDiagnosticRevision, true},
		{"findings", byteIdenticalPublished, []string{"findings", "--run", testRunID, "--severity", "low"}, "review-findings", nil, "receipt", true},
		{"read-finding", byteIdenticalPublished, []string{"read-finding", "--run", testRunID, "--finding", "F001"}, "finding-content", nil, "receipt", false},
		{"read-report", byteIdenticalPublished, []string{"read-report", "--run", testRunID, "--role", "logic"}, "report-content", nil, "receipt", false},
		{"context", byteIdenticalPublished, []string{"context"}, "project-context", nil, "sha256:710edb3eea36de91f97b92568790a6b03f7e5c36738106a8932f4f5d932ec983", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := byteIdenticalReadApplication(t, test.variant, nil)
			root := byteIdenticalTempRoot(t)
			native := fixture.application.Run(context.Background(), append(append([]string{}, test.arguments...), "--output", "json"), root)
			observed := fixture.application.Run(context.Background(), observationArgs(test.arguments...), root)
			if native.ExitCode() != 0 || observed.ExitCode() != 0 || len(observed.Stderr()) != 0 {
				t.Fatalf("native %d, observed %d %s %q", native.ExitCode(), observed.ExitCode(), observed.Stdout(), observed.Stderr())
			}
			id, _ := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-" + test.schema + ".v1.schema.json")
			if err := validator.Validate(context.Background(), id, bytes.TrimSuffix(observed.Stdout(), []byte("\n"))); err != nil {
				t.Fatalf("document is not %s: %v", test.schema, err)
			}
			document := requireObservationParity(t, native.Stdout(), observed.Stdout(), test.declared)
			data := document["data"].(map[string]any)
			if document["schema"] != "mulgae."+test.schema+"/v1" || document["tool_version"] != "(devel)" {
				t.Fatalf("header = %v %v", document["schema"], document["tool_version"])
			}
			if test.declared != nil && (data["run_ref"] != "aq:mulgae:run:"+testRunID || !reflect.DeepEqual(data["context_refs"], []any{})) {
				t.Fatalf("declared members = %v %v", data["run_ref"], data["context_refs"])
			}
			source := document["source"].(map[string]any)
			switch test.revision {
			case "receipt":
				if source["revision"] != data["publication_receipt"] {
					t.Fatalf("revision %v, receipt %v", source["revision"], data["publication_receipt"])
				}
			case "":
			default:
				if source["revision"] != test.revision {
					t.Fatalf("revision = %v, pinned %s", source["revision"], test.revision)
				}
			}
			if _, present := source["sequence"]; present {
				t.Fatalf("terminal document has a sequence: %v", source)
			}
			page, paged := document["page"].(map[string]any)
			if paged != test.page || paged && page["next_cursor"] != nil {
				t.Fatalf("page = %v", document["page"])
			}
		})
	}
}

// TestObservationComputedRevisions restates each computed revision from its
// tag and selector object, and shows that the inputs exclude context refs,
// revision and the page cursor but include every other member.
func TestObservationComputedRevisions(t *testing.T) {
	revision := func(t *testing.T, variant byteIdenticalReadVariant, arguments ...string) (string, map[string]any) {
		t.Helper()
		fixture := byteIdenticalReadApplication(t, variant, nil)
		result := fixture.application.Run(context.Background(), observationArgs(arguments...), byteIdenticalTempRoot(t))
		document := decodeObservationJSON(t, result.Stdout())
		return document["source"].(map[string]any)["revision"].(string), document["data"].(map[string]any)
	}
	restate := func(t *testing.T, tag string, selectors any, data map[string]any) string {
		t.Helper()
		input := map[string]any{}
		for name, value := range data {
			if name != "context_refs" && name != "revision" {
				input[name] = value
			}
		}
		if _, ok := input["next_cursor"]; ok {
			input["next_cursor"] = nil
		}
		digest, err := query.ObservationRevision(tag, selectors, input)
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	status, statusData := revision(t, byteIdenticalDiagnostic, "status", "--run", testRunID)
	if want := restate(t, "mulgae.run-status/v1", map[string]any{"run": testRunID}, statusData); status != want {
		t.Fatalf("status revision %s, restated %s", status, want)
	}
	inspect, inspectData := revision(t, byteIdenticalDiagnostic, "inspect", "--run", testRunID)
	inspectSelectors := map[string]any{"run": testRunID, "severity": "low", "limit": 100, "cursor": nil, "requirements_limit": 0, "requirements_cursor": nil}
	if want := restate(t, "mulgae.review-inspection/v1", inspectSelectors, inspectData); inspect != want || inspect != pinnedInspectDiagnosticRevision {
		t.Fatalf("inspect revision %s, restated %s", inspect, want)
	}
	if inspect == status {
		t.Fatal("status-shaped inspect and status share a revision")
	}
	selected, _ := revision(t, byteIdenticalDiagnostic, "inspect", "--run", testRunID, "--severity", "high", "--limit", "5")
	if selected == inspect {
		t.Fatal("inspect selectors do not change the revision")
	}
	context_, contextData := revision(t, byteIdenticalPublished, "context")
	if want := restate(t, "mulgae.project-context/v1", map[string]any{}, contextData); context_ != want {
		t.Fatalf("context revision %s, restated %s", context_, want)
	}

	base := map[string]json.RawMessage{
		"runs": json.RawMessage(`[{"run_id":"a"},{"run_id":"b"}]`), "omitted_count": json.RawMessage(`0`),
		"next_cursor": json.RawMessage(`null`), "context_refs": json.RawMessage(`[]`), "revision": json.RawMessage(`"sha256:00"`),
	}
	digest := func(change func(map[string]json.RawMessage)) string {
		data := map[string]json.RawMessage{}
		for name, value := range base {
			data[name] = value
		}
		if change != nil {
			change(data)
		}
		value, err := computedObservationRevision("mulgae.run-status/v1", map[string]any{"run": testRunID}, data)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	reference := digest(nil)
	for name, change := range map[string]func(map[string]json.RawMessage){
		"context refs": func(data map[string]json.RawMessage) { data["context_refs"] = json.RawMessage(`["aq:gul:task:t1"]`) },
		"revision":     func(data map[string]json.RawMessage) { data["revision"] = json.RawMessage(`"sha256:11"`) },
		"cursor":       func(data map[string]json.RawMessage) { data["next_cursor"] = json.RawMessage(`"eyJ2IjoxfQ.00"`) },
	} {
		if digest(change) != reference {
			t.Fatalf("%s changed the revision", name)
		}
	}
	for name, change := range map[string]func(map[string]json.RawMessage){
		"non-leading row": func(data map[string]json.RawMessage) {
			data["runs"] = json.RawMessage(`[{"run_id":"a"},{"run_id":"c"}]`)
		},
		"omitted alone": func(data map[string]json.RawMessage) { data["omitted_count"] = json.RawMessage(`1`) },
		"empty page":    func(data map[string]json.RawMessage) { data["runs"] = json.RawMessage(`[]`) },
	} {
		if digest(change) == reference {
			t.Fatalf("%s left the revision unchanged", name)
		}
	}
}

// TestObservationSequence covers source.sequence: data.last_seq of a
// diagnostic status whose run is not terminal, including 0 for a queued run.
func TestObservationSequence(t *testing.T) {
	_, validator := mustSharedFoundationAssets(t)
	for _, test := range []struct {
		state    domain.RunState
		sequence uint64
		present  bool
	}{
		{domain.RunRunning, 0, true},
		{domain.RunRunning, 7, true},
		{domain.RunPending, 3, true},
		{domain.RunFailed, 12, false},
	} {
		for _, command := range []string{"status", "inspect"} {
			fixture := byteIdenticalReadApplication(t, byteIdenticalDiagnostic, nil)
			fixture.diagnostics.status = observationDiagnosticStatus(t, test.state, test.sequence)
			result := fixture.application.Run(context.Background(), observationArgs(command, "--run", testRunID), byteIdenticalTempRoot(t))
			document := decodeObservationJSON(t, result.Stdout())
			if result.ExitCode() != 0 {
				t.Fatalf("%s %s = %d %s", command, test.state, result.ExitCode(), result.Stdout())
			}
			source := document["source"].(map[string]any)
			sequence, present := source["sequence"]
			if present != test.present || present && sequence != json.Number(fmt.Sprint(test.sequence)) {
				t.Fatalf("%s %s source = %v", command, test.state, source)
			}
			schema := map[string]string{"status": "run-status", "inspect": "review-inspection"}[command]
			id, _ := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-" + schema + ".v1.schema.json")
			raw := bytes.TrimSuffix(result.Stdout(), []byte("\n"))
			if err := validator.Validate(context.Background(), id, raw); err != nil {
				t.Fatalf("%s %s: %v", command, test.state, err)
			}
			// The schema requires sequence exactly where the projection emits it.
			flipped := bytes.Replace(raw, []byte(`"source":{"revision":`), []byte(`"source":{"sequence":1,"revision":`), 1)
			if present {
				flipped = bytes.Replace(raw, []byte(fmt.Sprintf(`,"sequence":%d}`, test.sequence)), []byte(`}`), 1)
			}
			if bytes.Equal(flipped, raw) || validator.Validate(context.Background(), id, flipped) == nil {
				t.Fatalf("%s %s: the schema accepts a flipped sequence", command, test.state)
			}
		}
	}
}

func observationDiagnosticStatus(t *testing.T, state domain.RunState, sequence uint64) ports.RuntimeDiagnosticRunStatus {
	t.Helper()
	sessionID, _ := domain.ParseSessionID(g006SessionID)
	runID, _ := domain.ParseRunID(testRunID)
	now := time.Date(2026, time.July, 23, 6, 0, 0, 0, time.UTC)
	input := ports.RuntimeDiagnosticRunStatusInput{
		SessionID: sessionID, RunID: runID, State: state, StartedAt: now, UpdatedAt: now.Add(time.Second),
		SelectedRoles: []domain.Role{domain.RoleTesting}, RolePathTotal: 1, LastSequence: sequence,
	}
	if state != domain.RunRunning && state != domain.RunPending {
		input.CompletedAt, input.HasCompletedAt, input.RolePathFailed = now.Add(time.Second), true, 1
		input.TerminalCause, input.DiagnosticSummary, input.HasDiagnosticSummary = domain.DiagnosticCauseProviderSpawnFailed, mustRuntimeDiagnosticSummary(t), true
	}
	status, err := ports.NewRuntimeDiagnosticRunStatus(input)
	if err != nil {
		t.Fatal(err)
	}
	return status
}

// observationTypedFailure builds a query-style typed failure.
func observationTypedFailure(t *testing.T, class domain.FailureClass, reason string, cause error) error {
	t.Helper()
	failure, err := domain.NewFailure("query", class, reason, cause)
	if err != nil {
		t.Fatal(err)
	}
	return failure
}

// TestObservationFailureReachability drives every table row through the
// application's production failure path, with faults injected only at the
// query and observer boundary, and proves that observation and native agree
// on code and exit. Recorded exclusions are the classes and codes no read
// path returns; they fall back to internal_failure and trip the hook.
func TestObservationFailureReachability(t *testing.T) {
	reached := map[string]bool{}
	run := func(t *testing.T, fixture byteIdenticalReadFixture, ctx context.Context, arguments []string) (Result, Result) {
		t.Helper()
		root := byteIdenticalTempRoot(t)
		native := fixture.application.Run(ctx, append(append([]string{}, arguments...), "--output", "json"), root)
		observed := fixture.application.Run(ctx, observationArgs(arguments...), root)
		return native, observed
	}
	nativeCode := func(t *testing.T, native Result) string {
		t.Helper()
		var envelope struct {
			Reasons []struct{ Code string } `json:"reasons"`
		}
		if err := json.Unmarshal(native.Stdout(), &envelope); err != nil || len(envelope.Reasons) == 0 {
			t.Fatalf("native = %d %s", native.ExitCode(), native.Stdout())
		}
		return envelope.Reasons[0].Code
	}
	for _, test := range []struct {
		name      string
		variant   byteIdenticalReadVariant
		inject    error
		arguments []string
		code      string
	}{
		{"receipt mismatch", byteIdenticalPublished, query.ErrPublicationReceiptMismatch, []string{"findings", "--run", testRunID, "--severity", "low"}, "publication_receipt_mismatch"},
		{"digest mismatch", byteIdenticalPublished, query.ErrContentDigestMismatch, []string{"inspect", "--run", testRunID}, "content_digest_mismatch"},
		{"continuation", byteIdenticalPublished, query.ErrReadContinuationIncomplete, []string{"inspect", "--run", testRunID}, "read_continuation_incomplete"},
		{"cursor mismatch", byteIdenticalPublished, query.ErrCursorMismatch, []string{"findings", "--run", testRunID, "--severity", "low"}, "cursor_mismatch"},
		{"cursor invalid", byteIdenticalPublished, query.ErrCursorInvalid, []string{"inspect", "--run", testRunID}, "cursor_invalid"},
		{"requirement absent", byteIdenticalPublished, observationTypedFailure(t, domain.FailureConfiguration, "requirement is not part of the publication", nil), []string{"status", "--run", testRunID}, "configuration_rejected"},
		{"run not found", byteIdenticalPublished, ports.ErrPublicationRunNotFound, []string{"findings", "--run", testRunID, "--severity", "low"}, "artifact_unavailable"},
		{"artifact", byteIdenticalPublished, observationTypedFailure(t, domain.FailureArtifact, "committed review is unavailable", nil), []string{"status", "--run", testRunID}, "artifact_unavailable"},
		{"replay wrapped as recovery wraps it", byteIdenticalPublished, observationTypedFailure(t, domain.FailureArtifact, "failed run recovery is unavailable", query.ErrSourceReplayUnavailable), []string{"status", "--run", testRunID}, "artifact_unavailable"},
		{"retired", byteIdenticalPublished, observationTypedFailure(t, domain.FailureArtifact, query.RetiredProviderArtifactReason, nil), []string{"inspect", "--run", testRunID}, "retired_provider_artifact"},
		{"unsafe source", byteIdenticalPublished, ports.NewLiveSourceError(ports.LiveSourceUnsafe, nil), []string{"status", "--run", testRunID}, "unsafe_source"},
		{"store secret", byteIdenticalPublished, observationTypedFailure(t, domain.FailureSecurityPolicy, "artifact contains a secret", nil), []string{"read-report", "--run", testRunID, "--role", "logic"}, "security_rejected"},
		{"cancelled leaf", byteIdenticalPublished, context.Canceled, []string{"status", "--run", testRunID}, "request_cancelled"},
		{"internal", byteIdenticalPublished, observationTypedFailure(t, domain.FailureInternal, "query invariant failed", nil), []string{"status", "--run", testRunID}, "internal_failure"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fallbacks := withObservationHook(t)
			fixture := byteIdenticalReadApplication(t, test.variant, func(dependencies *Dependencies) {
				dependencies.PublicationQueries = observationFailingQueries{byteIdenticalQueries: dependencies.PublicationQueries.(byteIdenticalQueries), err: test.inject}
			})
			native, observed := run(t, fixture, context.Background(), test.arguments)
			if code := nativeCode(t, native); code != test.code || native.ExitCode() != observed.ExitCode() {
				t.Fatalf("native %s/%d, observed %d", code, native.ExitCode(), observed.ExitCode())
			}
			requireObservationError(t, observed, test.code, testRunID)
			if !bytes.Equal(native.Stderr(), observed.Stderr()) || len(*fallbacks) != 0 {
				t.Fatalf("stderr %q vs %q, fallbacks %v", native.Stderr(), observed.Stderr(), *fallbacks)
			}
			reached[test.code] = true
		})
	}
	t.Run("parse and binding", func(t *testing.T) {
		fixture := byteIdenticalReadApplication(t, byteIdenticalPublished, nil)
		_, observed := run(t, fixture, context.Background(), []string{"inspect", "--run", testRunID, "--expected-project-binding", "sha256:" + strings.Repeat("f", 64)})
		requireObservationError(t, observed, "project_binding_mismatch")
		reached["project_binding_mismatch"] = true
		_, observed = run(t, fixture, context.Background(), []string{"status", "--run"})
		requireObservationError(t, observed, "invalid_command_usage")
		reached["invalid_command_usage"] = true
		unbound := byteIdenticalReadApplication(t, byteIdenticalUnbound, nil)
		native, observed := run(t, unbound, context.Background(), []string{"context"})
		if nativeCode(t, native) != "security_rejected" {
			t.Fatal("unbound context is not security_rejected")
		}
		requireObservationError(t, observed, "security_rejected")
		reached["security_rejected"] = true
	})
	t.Run("runs", func(t *testing.T) {
		fixture := runsFixture(t)
		root := testAnchoredRoot(t)
		materializeRunsCase(t, root, "ordinary-v2")
		requireObservationError(t, fixture.application.Run(context.Background(), observationArgs("runs", "list", "--cursor", "e30"), root), "cursor_invalid", "e30")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		requireObservationError(t, fixture.application.Run(ctx, observationArgs("runs", "list"), root), "request_cancelled")
	})
	t.Run("recorded exclusions", func(t *testing.T) {
		for _, excluded := range []struct {
			name   string
			inject error
			native string
		}{
			// The bare configuration form of source_replay_unavailable: no read
			// path returns it, so it projects to the pinned fallback.
			{"bare replay", query.ErrSourceReplayUnavailable, "source_replay_unavailable"},
			{"provider class", observationTypedFailure(t, domain.FailureProviderUnavailable, "x", nil), "provider_unavailable"},
			{"timeout class", observationTypedFailure(t, domain.FailureTimeout, "x", nil), "execution_timeout"},
		} {
			fallbacks := withObservationHook(t)
			fixture := byteIdenticalReadApplication(t, byteIdenticalPublished, func(dependencies *Dependencies) {
				dependencies.PublicationQueries = observationFailingQueries{byteIdenticalQueries: dependencies.PublicationQueries.(byteIdenticalQueries), err: excluded.inject}
			})
			native, observed := run(t, fixture, context.Background(), []string{"status", "--run", testRunID})
			if nativeCode(t, native) != excluded.native {
				t.Fatalf("%s native = %s", excluded.name, native.Stdout())
			}
			requireObservationError(t, observed, observationInternalFailureCode)
			if len(*fallbacks) != 1 {
				t.Fatalf("%s fallbacks = %v", excluded.name, *fallbacks)
			}
		}
		// context cannot reach an artifact code; an injected one is the pinned
		// fallback.
		fallbacks := withObservationHook(t)
		root := byteIdenticalTempRoot(t)
		fixture := byteIdenticalReadApplication(t, byteIdenticalPublished, nil)
		failure := observationTypedFailure(t, domain.FailureArtifact, "x", nil)
		invocation, err := Parse([]string{"context", "--output", "aquarium-json"}, root, foundationRequestID)
		if err != nil || !invocation.Observation() {
			t.Fatalf("parse = %v", err)
		}
		result := fixture.application.renderFailure(context.Background(), invocation, execution{failure: executionFailureFor(app.CommandContext, failure, domain.FailureArtifact)})
		requireObservationError(t, fixture.application.observe(context.Background(), result), observationInternalFailureCode)
		if len(*fallbacks) != 1 {
			t.Fatalf("context fallbacks = %v", *fallbacks)
		}
	})
	reached["cursor_invalid"], reached["request_cancelled"] = true, true
	for _, row := range observationErrors {
		if !reached[row.Code] {
			t.Errorf("row %s is not reached", row.Code)
		}
	}
}

// observationFailingQueries fails every publication read with err.
type observationFailingQueries struct {
	byteIdenticalQueries
	err error
}

func (queries observationFailingQueries) ReadRunStatus(context.Context, ports.PublicationRun) (RunStatusView, error) {
	return RunStatusView{}, queries.err
}

func (queries observationFailingQueries) Inspect(context.Context, ports.PublicationRun, domain.ProjectBinding, query.InspectionRequest) (query.Inspection, error) {
	return query.Inspection{}, queries.err
}

func (queries observationFailingQueries) ReadReport(context.Context, ports.PublicationRun, domain.ProjectBinding, string, query.ContentContinuation) (query.ContentChunk, error) {
	return query.ContentChunk{}, queries.err
}

// observationCancellingQueries cancels the incoming context during the read
// and then returns its configured outcome.
type observationCancellingQueries struct {
	byteIdenticalQueries
	cancel context.CancelFunc
	err    error
}

func (queries observationCancellingQueries) ReadRunStatus(ctx context.Context, run ports.PublicationRun) (RunStatusView, error) {
	status, err := queries.byteIdenticalQueries.ReadRunStatus(ctx, run)
	queries.cancel()
	if queries.err != nil {
		return RunStatusView{}, queries.err
	}
	return status, err
}

// observationValidator injects validation failures. With signal set, it
// fails once the incoming request context is cancelled, as a validator would
// whose error drops the cancellation cause; the renderer itself validates on
// a context that is never cancelled.
type observationValidator struct {
	delegate         cli.SchemaValidator
	signal           context.Context
	failObservations bool
	failNative       bool
}

func (validator observationValidator) Validate(ctx context.Context, id ports.AssetID, raw []byte) error {
	if validator.signal != nil && validator.signal.Err() != nil {
		return errors.New("schema validation failed")
	}
	if native := strings.Contains(id.String(), "command-result"); validator.failObservations && !native || validator.failNative && native {
		return errors.New("schema validation failed")
	}
	return validator.delegate.Validate(context.WithoutCancel(ctx), id, raw)
}

// TestObservationSignalConversion covers the signal rule: a signal seen on the
// incoming context makes any outcome request_cancelled in observation mode,
// while native classification is unchanged. An internal deadline with a live
// incoming context keeps its native code.
func TestObservationSignalConversion(t *testing.T) {
	for _, test := range []struct {
		name            string
		err             error
		failOnCancelled bool
		nativeExit      app.ExitCode
	}{
		{"artifact-classed lock failure", errors.New("store lock wait ended"), false, app.ExitCodeArtifact},
		{"validator fails on the cancelled context", nil, true, app.ExitCodeInternal},
		{"successful read", nil, false, app.ExitCodeSuccess},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, mode := range []string{"json", "aquarium-json"} {
				ctx, cancel := context.WithCancel(context.Background())
				fixture := byteIdenticalReadApplication(t, byteIdenticalPublished, func(dependencies *Dependencies) {
					dependencies.PublicationQueries = observationCancellingQueries{byteIdenticalQueries: dependencies.PublicationQueries.(byteIdenticalQueries), cancel: cancel, err: test.err}
					validator := observationValidator{delegate: dependencies.JSONSchemaValidator}
					if test.failOnCancelled {
						validator.signal = ctx
					}
					dependencies.JSONSchemaValidator = validator
				})
				result := fixture.application.Run(ctx, []string{"status", "--run", testRunID, "--output", mode}, byteIdenticalTempRoot(t))
				cancel()
				if mode == "json" {
					if result.ExitCode() != test.nativeExit {
						t.Fatalf("native = %d %s", result.ExitCode(), result.Stdout())
					}
					continue
				}
				requireObservationError(t, result, observationCancelledCode)
			}
		})
	}
	t.Run("internal deadline", func(t *testing.T) {
		deadline := observationTypedFailure(t, domain.FailureInternal, "internal wait expired", context.DeadlineExceeded)
		fixture := byteIdenticalReadApplication(t, byteIdenticalPublished, func(dependencies *Dependencies) {
			dependencies.PublicationQueries = observationFailingQueries{byteIdenticalQueries: dependencies.PublicationQueries.(byteIdenticalQueries), err: deadline}
		})
		root := byteIdenticalTempRoot(t)
		native := fixture.application.Run(context.Background(), []string{"status", "--run", testRunID, "--output", "json"}, root)
		observed := fixture.application.Run(context.Background(), observationArgs("status", "--run", testRunID), root)
		if native.ExitCode() != app.ExitCodeInternal || !bytes.Contains(native.Stdout(), []byte(`"internal_failure"`)) {
			t.Fatalf("native = %d %s", native.ExitCode(), native.Stdout())
		}
		requireObservationError(t, observed, observationInternalFailureCode)
	})
}

// TestObservationConversionBranches covers the conversion outcomes without a
// native failure code: a projection the schema rejects, a native render
// failure, an application without a renderer, and a nil context.
func TestObservationConversionBranches(t *testing.T) {
	t.Run("observation document rejected", func(t *testing.T) {
		fixture := byteIdenticalReadApplication(t, byteIdenticalPublished, func(dependencies *Dependencies) {
			dependencies.JSONSchemaValidator = observationValidator{delegate: dependencies.JSONSchemaValidator, failObservations: true}
		})
		root := byteIdenticalTempRoot(t)
		if native := fixture.application.Run(context.Background(), []string{"context", "--output", "json"}, root); native.ExitCode() != 0 {
			t.Fatalf("native = %d", native.ExitCode())
		}
		requireObservationError(t, fixture.application.Run(context.Background(), observationArgs("context"), root), observationInternalFailureCode)
	})
	t.Run("native render failure", func(t *testing.T) {
		fixture := byteIdenticalReadApplication(t, byteIdenticalPublished, func(dependencies *Dependencies) {
			dependencies.JSONSchemaValidator = observationValidator{delegate: dependencies.JSONSchemaValidator, failNative: true}
		})
		root := byteIdenticalTempRoot(t)
		native := fixture.application.Run(context.Background(), []string{"context", "--output", "json"}, root)
		if native.ExitCode() != app.ExitCodeInternal || len(native.Stdout()) != 0 {
			t.Fatalf("native = %d %q %q", native.ExitCode(), native.Stdout(), native.Stderr())
		}
		observed := fixture.application.Run(context.Background(), observationArgs("context"), root)
		requireObservationError(t, observed, observationInternalFailureCode)
		if !bytes.Equal(observed.Stderr(), native.Stderr()) {
			t.Fatalf("stderr %q, native %q", observed.Stderr(), native.Stderr())
		}
	})
	t.Run("application unavailable", func(t *testing.T) {
		var application *Application
		result := application.Run(context.Background(), observationArgs("status", "--run", testRunID), testProjectRoot)
		requireObservationError(t, result, observationInternalFailureCode)
		if !strings.HasPrefix(string(result.Stderr()), "mulgae: application is unavailable\n") {
			t.Fatalf("stderr = %q", result.Stderr())
		}
	})
	t.Run("nil context", func(t *testing.T) {
		fixture := byteIdenticalReadApplication(t, byteIdenticalPublished, nil)
		root := byteIdenticalTempRoot(t)
		//nolint:staticcheck // A nil context is the documented in-process path.
		native := fixture.application.Run(nil, []string{"status", "--run", testRunID, "--output", "json"}, root)
		//nolint:staticcheck // A nil context is the documented in-process path.
		observed := fixture.application.Run(nil, observationArgs("status", "--run", testRunID), root)
		var envelope struct {
			Reasons []struct{ Code string } `json:"reasons"`
		}
		if err := json.Unmarshal(native.Stdout(), &envelope); err != nil || len(envelope.Reasons) == 0 {
			t.Fatalf("native = %d %s", native.ExitCode(), native.Stdout())
		}
		requireObservationError(t, observed, envelope.Reasons[0].Code)
	})
	t.Run("findings without receipt", func(t *testing.T) {
		fixture := byteIdenticalReadApplication(t, byteIdenticalPublished, nil)
		outcome := &observationOutcome{invocation: Invocation{command: app.CommandFindings}, success: true}
		envelope := []byte(`{"exit":{"code":0},"reasons":[],"result":{"kind":"findings_listed","publication_receipt":"","next_cursor":""}}`)
		if _, err := fixture.application.observationSuccess(context.Background(), outcome, envelope); err == nil {
			t.Fatal("a findings success without a receipt projected")
		}
	})
}

// TestObservationStatusBinding covers the status revision forms: a stable
// binding selects the observed receipt, an unstable one selects the recorded
// receipt of a live composite or the computed revision otherwise, and native
// status never observes the binding.
func TestObservationStatusBinding(t *testing.T) {
	observed, recorded := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	for _, test := range []struct {
		name     string
		flip     bool
		recorded string
		want     string
	}{
		{"stable binding", false, "", observed},
		{"stable binding, live composite", false, recorded, observed},
		{"changed binding", true, "", ""},
		{"changed binding, live composite", true, recorded, recorded},
	} {
		t.Run(test.name, func(t *testing.T) {
			bound := &observationBoundQueries{observed: observed, recorded: test.recorded}
			observer := &observationFlippingObserver{observation: byteIdenticalObservation(t), flip: test.flip}
			fixture := byteIdenticalReadApplication(t, byteIdenticalPublished, func(dependencies *Dependencies) {
				bound.byteIdenticalQueries = dependencies.PublicationQueries.(byteIdenticalQueries)
				dependencies.PublicationQueries = bound
				contexts, err := query.NewProjectContextService(observer)
				if err != nil {
					t.Fatal(err)
				}
				dependencies.ProjectContexts = contexts
			})
			root := byteIdenticalTempRoot(t)
			result := fixture.application.Run(context.Background(), observationArgs("status", "--run", testRunID), root)
			document := decodeObservationJSON(t, result.Stdout())
			revision := document["source"].(map[string]any)["revision"]
			want := any(test.want)
			if test.want == "" {
				want = "sha256:9b80cabfc66e40edb9d7bf9e225192d6272107a04934a9c28c596270f7002f1d"
			}
			if result.ExitCode() != 0 || revision != want || bound.calls != 1 || bound.binding == nil {
				t.Fatalf("revision = %v (want %v), calls %d", revision, want, bound.calls)
			}
			if observer.opens != 1 || observer.reads != 2 {
				t.Fatalf("observation status opened %d leases and read %d observations", observer.opens, observer.reads)
			}
			// Native status binds nothing and never makes the bound call.
			native := fixture.application.Run(context.Background(), []string{"status", "--run", testRunID, "--output", "json"}, root)
			if native.ExitCode() != 0 || bound.calls != 1 || observer.opens != 1 || bytes.Contains(native.Stdout(), []byte(observed)) {
				t.Fatalf("native status observed the binding: calls %d, opens %d", bound.calls, observer.opens)
			}
		})
	}
	t.Run("binding unavailable", func(t *testing.T) {
		bound := &observationBoundQueries{observed: observed}
		fixture := byteIdenticalReadApplication(t, byteIdenticalUnbound, func(dependencies *Dependencies) {
			bound.byteIdenticalQueries = dependencies.PublicationQueries.(byteIdenticalQueries)
			dependencies.PublicationQueries = bound
		})
		result := fixture.application.Run(context.Background(), observationArgs("status", "--run", testRunID), byteIdenticalTempRoot(t))
		document := decodeObservationJSON(t, result.Stdout())
		if result.ExitCode() != 0 || bound.binding != nil || document["source"].(map[string]any)["revision"] == observed {
			t.Fatalf("unbound status = %d %s", result.ExitCode(), result.Stdout())
		}
	})
}

// observationBoundQueries serves the bound status read with fixed receipts.
type observationBoundQueries struct {
	byteIdenticalQueries
	observed, recorded string
	calls              int
	binding            *domain.ProjectBinding
}

func (queries *observationBoundQueries) ReadRunStatusBound(ctx context.Context, run ports.PublicationRun, binding *domain.ProjectBinding) (RunStatusView, error) {
	queries.calls++
	queries.binding = binding
	status, err := queries.ReadRunStatus(ctx, run)
	if binding != nil {
		status.PublicationReceipt = queries.observed
	}
	status.RecordedPublicationReceipt = queries.recorded
	return status, err
}

// observationFlippingObserver counts binding observations; with flip, every
// read of the lease observes a new root identity, so the binding changes
// between the two reads around a status read.
type observationFlippingObserver struct {
	observation ports.ProjectBindingObservation
	flip        bool
	opens       int
	reads       int
}

func (observer *observationFlippingObserver) ObserveProjectBinding(context.Context, ports.AnchoredRoot) (ports.ProjectBindingLease, error) {
	observer.opens++
	return observationFlippingLease{observer}, nil
}

type observationFlippingLease struct{ observer *observationFlippingObserver }

func (lease observationFlippingLease) Observation() ports.ProjectBindingObservation {
	lease.observer.reads++
	observation := lease.observer.observation
	if lease.observer.flip {
		observation.RootIdentity.Inode += uint64(lease.observer.reads)
	}
	return observation
}
func (observationFlippingLease) Revalidate(ctx context.Context) error { return ctx.Err() }
func (observationFlippingLease) Close() error                         { return nil }
