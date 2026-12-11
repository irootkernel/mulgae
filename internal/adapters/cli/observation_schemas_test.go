package cli

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/ports"
)

// observationResults maps each observation read schema to the v27 result
// definition it copies.
var observationResults = map[string]string{
	"runs-list": "runs", "run-status": "status", "review-inspection": "inspect", "review-findings": "findings",
	"finding-content": "read-finding", "report-content": "read-report", "project-context": "context",
}

// observationAnchorMembers are the run-ref, parent and target-anchor members
// status and inspect declare, copied from the v27 runs row.
var observationAnchorMembers = []string{"run_ref", "parent_run_id", "parent_run_ref", "scope", "base_oid", "head_oid", "head_state"}

func observationSchemaJSON(t *testing.T, stem string) map[string]any {
	t.Helper()
	id, err := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-" + stem + ".schema.json")
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := builtin.NewCatalog().Read(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	return schema
}

func jsonValue(t *testing.T, raw string) any {
	t.Helper()
	var value any
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func objectAt(t *testing.T, value any, path ...any) map[string]any {
	t.Helper()
	for _, step := range path {
		switch key := step.(type) {
		case string:
			value = value.(map[string]any)[key]
		case int:
			value = value.([]any)[key]
		}
	}
	object, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("no object at %v", path)
	}
	return object
}

// undeclare removes declared members from a copied object definition.
func undeclare(t *testing.T, node map[string]any, names ...string) {
	t.Helper()
	properties := node["properties"].(map[string]any)
	required := node["required"].([]any)
	for _, name := range names {
		if _, ok := properties[name]; !ok {
			t.Fatalf("declared member %s is absent", name)
		}
		delete(properties, name)
		index := slices.Index(required, any(name))
		if index < 0 {
			t.Fatalf("declared member %s is not required", name)
		}
		required = slices.Delete(required, index, index+1)
	}
	node["required"] = required
}

const observationCursorJSON = `{"oneOf":[{"type":"string","minLength":1,"maxLength":4096},{"type":"null"}]}`
const observationContextRefsJSON = `{"type":"array","maxItems":16,"uniqueItems":true,"items":{"type":"string","maxLength":256,"pattern":"^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$"}}`
const observationWorkspaceRuleJSON = `{"if":{"properties":{"scope":{"const":"workspace"}}},"then":{"properties":{"base_oid":{"type":"null"},"head_oid":{"type":"null"}}}}`

// TestObservationSchemasDriftFromV27 requires each observation schema, minus
// its declared members and declared tightenings, to equal its v27 source: the
// copied result definition and every copied $defs entry.
func TestObservationSchemasDriftFromV27(t *testing.T) {
	v27 := observationSchemaJSON(t, "command-result.v27")
	v27Defs := v27["$defs"].(map[string]any)
	v27Results := v27Defs["results"].(map[string]any)
	cursor := jsonValue(t, observationCursorJSON)
	owned := map[string]bool{"results": true, "tool_version": true, "revision": true, "source": true, "page": true, "context_refs": true, "reasons": true, "observation": true, "observation_row": true, "observation_anchors": true}
	for stem, name := range observationResults {
		t.Run(stem, func(t *testing.T) {
			schema := observationSchemaJSON(t, stem+".v1")
			defs := schema["$defs"].(map[string]any)
			results := defs["results"].(map[string]any)
			if len(results) != 1 || results[name] == nil {
				t.Fatalf("results = %v", results)
			}
			data := schema["properties"].(map[string]any)["data"]
			if want := jsonValue(t, `{"allOf":[{"$ref":"#/$defs/results/`+name+`"},{"$ref":"#/$defs/observation"}]}`); !reflect.DeepEqual(data, want) {
				t.Fatalf("data = %v", data)
			}
			if !reflect.DeepEqual(defs["reasons"], v27["properties"].(map[string]any)["reasons"]) {
				t.Fatal("reasons differ from v27 reasons")
			}
			result := objectAt(t, results, name)
			anchored := append([]string{"reasons"}, append(append([]string{}, observationAnchorMembers...), "context_refs")...)
			restoreCursor := func(node map[string]any, v27Node map[string]any) {
				properties := node["properties"].(map[string]any)
				if !reflect.DeepEqual(properties["next_cursor"], cursor) {
					t.Fatalf("next_cursor = %v", properties["next_cursor"])
				}
				properties["next_cursor"] = v27Node["properties"].(map[string]any)["next_cursor"]
			}
			declaredAnchors := func(node map[string]any) {
				properties := node["properties"].(map[string]any)
				row := v27Defs["runs_row"].(map[string]any)["properties"].(map[string]any)
				for _, member := range observationAnchorMembers {
					if !reflect.DeepEqual(properties[member], row[member]) {
						t.Fatalf("%s differs from the v27 runs row", member)
					}
				}
				if !reflect.DeepEqual(properties["context_refs"], jsonValue(t, `{"$ref":"#/$defs/context_refs"}`)) {
					t.Fatal("context_refs is not the shared definition")
				}
			}
			switch name {
			case "runs":
				undeclare(t, result, "reasons")
				row := defs["runs_row"].(map[string]any)
				if !reflect.DeepEqual(row["properties"].(map[string]any)["context_refs"], jsonValue(t, `{"$ref":"#/$defs/context_refs"}`)) {
					t.Fatal("runs row context_refs is not the shared definition")
				}
				undeclare(t, row, "context_refs")
				if !reflect.DeepEqual(defs["observation_row"], jsonValue(t, observationWorkspaceRuleJSON)) {
					t.Fatalf("runs row tightening = %v", defs["observation_row"])
				}
			case "status":
				declaredAnchors(result)
				undeclare(t, result, anchored...)
			case "inspect":
				for _, branch := range []int{0, 2} {
					node := objectAt(t, result, "oneOf", branch)
					declaredAnchors(node)
					undeclare(t, node, anchored...)
				}
				restoreCursor(objectAt(t, result, "oneOf", 0), objectAt(t, v27Results, "inspect", "oneOf", 0))
			case "findings":
				node := objectAt(t, result, "oneOf", 1)
				undeclare(t, node, "reasons")
				restoreCursor(node, objectAt(t, v27Results, "findings", "oneOf", 1))
			case "read-finding", "read-report":
				undeclare(t, objectAt(t, result, "oneOf", 0), "reasons")
			case "context":
				undeclare(t, result, "reasons")
			}
			if !reflect.DeepEqual(result, v27Results[name]) {
				t.Fatalf("result %s differs from v27 beyond its declared members", name)
			}
			if name == "status" || name == "inspect" {
				rules := v27Defs["runs_row"].(map[string]any)["allOf"].([]any)[1:]
				want := map[string]any{"allOf": append(append([]any{}, rules...), jsonValue(t, observationWorkspaceRuleJSON))}
				if !reflect.DeepEqual(defs["observation_anchors"], want) {
					t.Fatal("declared anchor rules differ from the v27 runs row rules plus the workspace rule")
				}
			}
			if defs["context_refs"] != nil && !reflect.DeepEqual(defs["context_refs"], jsonValue(t, observationContextRefsJSON)) {
				t.Fatalf("context_refs = %v", defs["context_refs"])
			}
			for def, value := range defs {
				if owned[def] {
					continue
				}
				if def == "runs_row" {
					value = defs["runs_row"]
				}
				if !reflect.DeepEqual(value, v27Defs[def]) {
					t.Fatalf("$defs/%s differs from v27", def)
				}
			}
		})
	}
}

// observationClasses is the test-owned transcription of the per-read remote
// allowlist in docs/specs/security.md. Every member path of each observation
// schema is allowed, allowed as escaped untrusted text, or excluded; a path
// under an excluded path is excluded with it.
type observationClasses struct {
	allowed, escaped, excluded []string
}

func prefixed(prefix string, names ...string) []string {
	paths := make([]string, 0, len(names))
	for _, name := range names {
		paths = append(paths, prefix+name)
	}
	return paths
}

func observationAllowlist() map[string]observationClasses {
	reasons := prefixed("data.reasons[].", "code", "category", "retryable")
	reasonsExcluded := prefixed("data.reasons[].", "message", "artifact_uri")
	receipt := []string{"schema_version", "session_id", "run_id", "review_id", "run_type", "epoch", "project_binding", "capture_availability", "capture_identity", "target_sha256", "source_identity_sha256", "manifest_sha256", "final_sha256", "support_sha256", "lineage_sha256"}
	capabilities := []string{"capture_identity", "composite_evidence", "execution_guard", "finding_details", "finding_pages", "indexed_evidence", "inspection", "live_source", "project_binding", "report_content", "requirements_assessment", "selective_recovery", "source_evidence"}
	recovery := prefixed("data.failed_run_recovery.", "available", "source_kind", "run_id", "manifest_sha256", "unavailable_reason", "accepted_roles", "retry_attempts[].role", "retry_attempts[].attempt_id")
	status := append(prefixed("data.", "kind", "session_id", "run_id", "run_state", "publication_status", "publication_authority", "diagnostic_only", "recovery_action", "coverage_status", "content_verdict", "ci_decision", "selected_roles", "role_path_total", "role_path_completed", "role_path_failed", "last_seq", "dropped_events", "started_at", "updated_at", "completed_at", "terminal_cause", "terminal_phase"), recovery...)
	status = append(status, prefixed("data.diagnostic_summary.", "invariant_id", "component", "phase", "protocol_terminal", "provider_instance", "attempt_id", "invocation_id", "provider_session_fingerprint", "provider_turn_fingerprint")...)
	status = append(status, prefixed("data.composite_attempts[].", "role", "session_id", "run_id", "review_id", "attempt_id", "publication_receipt", "source_identity_sha256", "reused", "availability")...)
	statusExcluded := prefixed("data.", "final_artifact_uri", "role_report_uris")
	epic := prefixed("data.", "run_ref", "parent_run_id", "parent_run_ref", "scope", "base_oid", "head_oid", "head_state", "context_refs")
	inspection := append(prefixed("data.", "kind", "session_id", "run_id", "review_id", "run_type", "run_state", "publication_state", "publication_authority", "recovery_action", "diagnostic_only", "coverage_status", "content_verdict", "ci_decision", "structured_extraction_status", "capture_availability", "capture_identity", "target_sha256", "source_identity_sha256", "publication_receipt", "minimum_severity", "finding_count", "returned_count", "next_cursor"), recovery...)
	inspection = append(inspection, prefixed("data.receipt.", receipt...)...)
	inspection = append(inspection, prefixed("data.capabilities.", capabilities...)...)
	inspection = append(inspection, prefixed("data.findings[].", "id", "fingerprint", "role", "provider", "severity", "confidence", "lifecycle", "evidence[].index", "evidence[].availability")...)
	inspection = append(inspection, prefixed("data.role_reports[].", "role", "sha256", "byte_length")...)
	inspection = append(inspection, prefixed("data.requirements.", "schema_version", "availability", "input_sha256", "selected_count", "evaluated_count", "next_cursor")...)
	inspection = append(inspection, prefixed("data.requirements.receipt.", receipt...)...)
	inspection = append(inspection, prefixed("data.requirements.items[].", "owner_role", "origin", "verdict", "reason", "content_sha256", "content_byte_length")...)
	inspectionEscaped := []string{"data.findings[].title", "data.requirements.items[].requirement_id"}
	inspectionExcluded := append(prefixed("data.", "review_artifact_uri", "role_reports[].uri", "findings[].detail_uri", "findings[].evidence[].uri", "findings[].evidence_resource_uri", "requirement_content_uris", "requirements.items[].content_path"), reasonsExcluded...)
	envelope := []string{"schema", "tool_version", "source.revision"}
	join := func(groups ...[]string) []string {
		var paths []string
		for _, group := range groups {
			for _, path := range group {
				if !slices.Contains(paths, path) {
					paths = append(paths, path)
				}
			}
		}
		return paths
	}
	row := prefixed("data.runs[].", "run_id", "session_id", "run_ref", "kind", "diagnostic_only", "run_state", "publication_status", "coverage_status", "content_verdict", "ci_decision", "run_type", "selected_roles", "role_path_total", "role_path_completed", "role_path_failed", "last_seq", "started_at", "updated_at", "completed_at", "scope", "base_oid", "head_oid", "head_state", "parent_run_id", "parent_run_ref", "context_refs")
	return map[string]observationClasses{
		"runs-list":  {allowed: join(envelope, []string{"page.next_cursor"}, prefixed("data.", "project_ref", "project_binding", "omitted_count", "revision", "next_cursor"), row, reasons), excluded: reasonsExcluded},
		"run-status": {allowed: join(envelope, []string{"source.sequence"}, status, epic, reasons), excluded: join(statusExcluded, reasonsExcluded)},
		"review-inspection": {
			allowed:  join(envelope, []string{"source.sequence", "page.next_cursor"}, status, inspection, epic, reasons),
			escaped:  inspectionEscaped,
			excluded: join(statusExcluded, inspectionExcluded),
		},
		"review-findings": {allowed: join(envelope, []string{"page.next_cursor"}, inspection, reasons), escaped: inspectionEscaped, excluded: inspectionExcluded},
		"project-context": {allowed: join(envelope, []string{"data.project_binding"}, prefixed("data.capabilities.", capabilities...), reasons), excluded: reasonsExcluded},
		// remote: false documents have no allowlist: every path is excluded.
		"finding-content": {excluded: []string{"schema", "tool_version", "source", "data"}},
		"report-content":  {excluded: []string{"schema", "tool_version", "source", "data"}},
		"error":           {allowed: []string{"schema", "tool_version", "error.code", "error.retryable"}},
	}
}

// schemaMemberPaths walks properties, composition, conditionals, items and
// local references. It returns each member path with whether it has walked
// members of its own, and the object paths a primary declaration leaves open.
func schemaMemberPaths(t *testing.T, schema map[string]any) (map[string]bool, []string) {
	t.Helper()
	paths := map[string]bool{}
	var open []string
	seen := map[string]bool{}
	var visit func(node any, path string, conditional bool)
	visit = func(node any, path string, conditional bool) {
		object, ok := node.(map[string]any)
		if !ok {
			return
		}
		if ref, ok := object["$ref"].(string); ok {
			if !strings.HasPrefix(ref, "#/$defs/") || seen[ref+"|"+path] {
				if !strings.HasPrefix(ref, "#/") {
					t.Fatalf("non-local reference %s", ref)
				}
				return
			}
			seen[ref+"|"+path] = true
			target := any(schema)
			for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
				target = target.(map[string]any)[part]
			}
			visit(target, path, conditional)
		}
		types := object["type"]
		isObject := types == "object"
		if list, ok := types.([]any); ok {
			isObject = slices.Contains(list, any("object"))
		}
		if isObject && !conditional {
			_, patterned := object["patternProperties"]
			switch additional := object["additionalProperties"].(type) {
			case bool:
				if additional || patterned {
					open = append(open, path)
				}
			case map[string]any:
				paths[path] = true
			default:
				open = append(open, path)
			}
		}
		properties, _ := object["properties"].(map[string]any)
		for name, child := range properties {
			childPath := name
			if path != "" {
				childPath = path + "." + name
			}
			if _, ok := paths[childPath]; !ok {
				paths[childPath] = false
			}
			if path != "" {
				paths[path] = true
				// An array's members make the array a container.
				paths[strings.TrimSuffix(path, "[]")] = true
			}
			visit(child, childPath, conditional)
		}
		for _, key := range []string{"oneOf", "anyOf", "allOf"} {
			branches, _ := object[key].([]any)
			for _, branch := range branches {
				visit(branch, path, conditional)
			}
		}
		for _, key := range []string{"if", "then", "else"} {
			if branch, ok := object[key]; ok {
				visit(branch, path, true)
			}
		}
		if items, ok := object["items"]; ok {
			visit(items, path+"[]", conditional)
		}
	}
	visit(schema, "", false)
	return paths, open
}

// TestObservationRemoteAllowlist classifies every member path of each
// observation and error schema against the allowlist transcription. It fails
// on an unclassified path, on a classified path the schema lacks, and on an
// open object.
func TestObservationRemoteAllowlist(t *testing.T) {
	for stem, classes := range observationAllowlist() {
		t.Run(stem, func(t *testing.T) {
			paths, open := schemaMemberPaths(t, observationSchemaJSON(t, stem+".v1"))
			if len(open) != 0 {
				t.Fatalf("open objects: %v", open)
			}
			classified := map[string]string{}
			for class, list := range map[string][]string{"allowed": classes.allowed, "escaped": classes.escaped, "excluded": classes.excluded} {
				for _, path := range list {
					if previous, ok := classified[path]; ok {
						t.Fatalf("%s is both %s and %s", path, previous, class)
					}
					if _, ok := paths[path]; !ok {
						t.Fatalf("classified %s path %s is not in the schema", class, path)
					}
					classified[path] = class
				}
			}
			var unclassified []string
			for path, container := range paths {
				if _, ok := classified[path]; ok {
					continue
				}
				excluded := false
				for _, prefix := range classes.excluded {
					if strings.HasPrefix(path, prefix+".") || strings.HasPrefix(path, prefix+"[]") {
						excluded = true
					}
				}
				// A container is classified by its members.
				if !excluded && !container {
					unclassified = append(unclassified, path)
				}
			}
			sort.Strings(unclassified)
			if len(unclassified) != 0 {
				t.Fatalf("unclassified paths: %v", unclassified)
			}
		})
	}
}

// TestObservationSchemaSemantics accepts each example and rejects the
// documents the observation contract excludes.
func TestObservationSchemaSemantics(t *testing.T) {
	validator, err := jsonschema.New(context.Background(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	example := func(t *testing.T, stem string) map[string]any {
		t.Helper()
		id, err := ports.ParseAssetID("example:" + stem + ".v1.valid.json")
		if err != nil {
			t.Fatal(err)
		}
		_, raw, err := builtin.NewCatalog().Read(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		var document map[string]any
		if err := json.Unmarshal(raw, &document); err != nil {
			t.Fatal(err)
		}
		return document
	}
	check := func(t *testing.T, index int, stem string, document map[string]any, valid bool) {
		t.Helper()
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-" + stem + ".v1.schema.json")
		if err := validator.Validate(context.Background(), id, raw); (err == nil) != valid {
			t.Fatalf("case %d %s valid=%t: %v\n%s", index, stem, valid, err, raw)
		}
	}
	data := func(document map[string]any) map[string]any { return document["data"].(map[string]any) }
	for index, test := range []struct {
		stem   string
		mutate func(map[string]any)
		valid  bool
	}{
		{"runs-list", func(map[string]any) {}, true},
		{"run-status", func(map[string]any) {}, true},
		{"review-inspection", func(map[string]any) {}, true},
		{"review-findings", func(map[string]any) {}, true},
		{"finding-content", func(map[string]any) {}, true},
		{"report-content", func(map[string]any) {}, true},
		{"project-context", func(map[string]any) {}, true},
		{"run-status", func(d map[string]any) {
			data(d)["context_refs"] = []any{"aq:gul:task:t-1", "aq:aquarium:session:s_1"}
		}, true},
		// Failure kinds are error documents, never success documents.
		{"run-status", func(d map[string]any) { data(d)["kind"] = "status_failed" }, false},
		{"review-inspection", func(d map[string]any) { data(d)["kind"] = "verified_read_failed" }, false},
		{"review-findings", func(d map[string]any) { data(d)["kind"] = "findings_failed" }, false},
		{"finding-content", func(d map[string]any) { data(d)["kind"] = "verified_read_failed" }, false},
		// Envelope members of the native result never appear.
		{"run-status", func(d map[string]any) { d["schema_version"] = "mulgae-command-result.v27" }, false},
		{"run-status", func(d map[string]any) { data(d)["schema_version"] = "mulgae-command-result.v27" }, false},
		{"run-status", func(d map[string]any) { d["extra"] = true }, false},
		{"run-status", func(d map[string]any) { d["source"].(map[string]any)["extra"] = true }, false},
		{"run-status", func(d map[string]any) { d["tool_version"] = "" }, false},
		{"run-status", func(d map[string]any) { d["source"].(map[string]any)["revision"] = "sha256:00" }, false},
		{"run-status", func(d map[string]any) { delete(data(d), "reasons") }, false},
		// Workspace targets carry no OIDs.
		{"run-status", func(d map[string]any) {
			data(d)["scope"], data(d)["head_state"], data(d)["base_oid"], data(d)["head_oid"] = "workspace", "not_applicable", nil, "1111111111111111111111111111111111111111"
		}, false},
		{"runs-list", func(d map[string]any) {
			row := data(d)["runs"].([]any)[2].(map[string]any)
			row["base_oid"] = "1111111111111111111111111111111111111111"
		}, false},
		// A cursor that ends paging is null, never "".
		{"review-inspection", func(d map[string]any) { data(d)["next_cursor"] = "" }, false},
		{"review-inspection", func(d map[string]any) { d["page"].(map[string]any)["next_cursor"] = "" }, false},
		{"review-findings", func(d map[string]any) { data(d)["next_cursor"] = "" }, false},
		{"runs-list", func(d map[string]any) { d["page"].(map[string]any)["extra"] = 1 }, false},
		{"runs-list", func(d map[string]any) { data(d)["runs"] = nil }, false},
		{"runs-list", func(d map[string]any) { data(d)["revision"] = nil }, false},
		{"project-context", func(d map[string]any) { data(d)["project_binding"] = nil }, false},
		// Context refs: count, uniqueness, grammar and length.
		{"run-status", func(d map[string]any) {
			refs := []any{}
			for index := range 17 {
				refs = append(refs, "aq:gul:task:t-"+strings.Repeat("a", index+1))
			}
			data(d)["context_refs"] = refs
		}, false},
		{"run-status", func(d map[string]any) { data(d)["context_refs"] = []any{"aq:gul:task:t-1", "aq:gul:task:t-1"} }, false},
		{"run-status", func(d map[string]any) { data(d)["context_refs"] = []any{"AQ:gul:task:t-1"} }, false},
		{"run-status", func(d map[string]any) { data(d)["context_refs"] = []any{"aq:gul:task:" + strings.Repeat("a", 187)} }, true},
		{"run-status", func(d map[string]any) { data(d)["context_refs"] = []any{"aq:gul:task:" + strings.Repeat("a", 188)} }, false},
		{"runs-list", func(d map[string]any) {
			data(d)["runs"].([]any)[0].(map[string]any)["context_refs"] = []any{"aq:gul:task:/private"}
		}, false},
		// read-finding and read-report have no kind.
		{"report-content", func(d map[string]any) { data(d)["kind"] = "content_read" }, false},
	} {
		document := example(t, test.stem)
		test.mutate(document)
		check(t, index, test.stem, document, test.valid)
	}
}
