//go:build darwin && arm64

package cockpit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
)

func withAmbient(environment []string, value string) []string {
	return append(slices.Clone(environment), "AQUARIUM_CONTEXT="+value)
}

type contextRefsHarness struct {
	binaryfixture.RunsFixture
	project   string
	providers string
	env       []string
	log       string
	outputs   [][]byte
}

// newContextRefsHarness uses the shared binary and one committed project with a
// fake ZCode whose observations record whether AQUARIUM_CONTEXT reached it.
func newContextRefsHarness(t *testing.T) *contextRefsHarness {
	t.Helper()
	source := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	harness := &contextRefsHarness{RunsFixture: binaryfixture.RunsFixture{T: t, Source: source, Binary: binary, Native: binaryfixture.IntegrationNativeHome(t, binary)}}
	harness.project = filepath.Join(binaryfixture.CanonicalTestTempDir(t), "project")
	binaryfixture.InitializeReviewGitRepository(t, harness.project)
	binaryfixture.CommitReviewTarget(t, harness.project)
	harness.providers = binaryfixture.CanonicalTestTempDir(t)
	var bundle string
	harness.env, bundle, harness.log = harness.provider("success")
	binaryfixture.InitializeOfflineProvidersForRoles(t, binary, harness.project, harness.env, "zcode", "logic,security", bundle)
	return harness
}

func (harness *contextRefsHarness) provider(mode string) ([]string, string, string) {
	t := harness.T
	t.Helper()
	bundle, node, launcher := binaryfixture.FakeZCodeAppPaths(harness.providers)
	log := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "provider.jsonl")
	binaryfixture.BuildFakeZCodeWithReport(t, harness.Source, node, launcher, log, mode, "", binaryfixture.ContextRefsReport)
	return binaryfixture.IsolatedMulgaeEnvWith(t, harness.Native, harness.providers), bundle, log
}

func (harness *contextRefsHarness) run(directory string, environment []string, arguments ...string) binaryfixture.BinaryResult {
	harness.T.Helper()
	result := binaryfixture.RunMulgaeBinaryWithEnv(harness.T, harness.Binary, directory, environment, arguments...)
	harness.outputs = append(harness.outputs, result.Stdout, result.Stderr)
	return result
}

// read runs one read with only PATH set from a foreign directory.
func (harness *contextRefsHarness) read(environment []string, arguments ...string) binaryfixture.BinaryResult {
	harness.T.Helper()
	return harness.run(binaryfixture.CanonicalTestTempDir(harness.T), environment, append(arguments, "--project-root", harness.project)...)
}

func (harness *contextRefsHarness) observation(arguments ...string) map[string]any {
	t := harness.T
	t.Helper()
	// aquarium-json is a declared home of refs, so it stays out of the scan.
	result := binaryfixture.RunMulgaeBinaryWithEnv(t, harness.Binary, binaryfixture.CanonicalTestTempDir(t), binaryfixture.RunsPathOnly, append(arguments, "--output", "aquarium-json", "--project-root", harness.project)...)
	var document struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(result.Stdout, &document); err != nil || result.ExitCode != 0 {
		t.Fatalf("%v: exit %d %s %s", arguments, result.ExitCode, result.Stdout, result.Stderr)
	}
	return document.Data
}

func (harness *contextRefsHarness) recorded(run string) []string {
	harness.T.Helper()
	refs := []string{}
	for _, value := range harness.observation("status", "--run", run)["context_refs"].([]any) {
		refs = append(refs, value.(string))
	}
	return refs
}

func (harness *contextRefsHarness) nativeResult(result binaryfixture.BinaryResult) map[string]any {
	harness.T.Helper()
	var envelope struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(result.Stdout, &envelope); err != nil {
		harness.T.Fatalf("decode %s: %v", result.Stdout, err)
	}
	return envelope.Result
}

// assertNoProviderSawAmbient checks every fake ZCode observation so far.
func (harness *contextRefsHarness) assertNoProviderSawAmbient() {
	t := harness.T
	t.Helper()
	observations := binaryfixture.ReadFakeZCodeObservations(t, harness.log)
	if len(observations) == 0 {
		t.Fatal("the fake provider recorded no observation")
	}
	for _, observed := range observations {
		if observed.AquariumContextPresent {
			t.Fatal("a provider process received AQUARIUM_CONTEXT")
		}
	}
}

// TestIntegrationContextRefsBinary is X-1 through X-7 through the built
// binary, with fake ZCode and Haepari isolated by the shared fixtures.
func TestIntegrationContextRefsBinary(t *testing.T) {
	t.Parallel()
	harness := newContextRefsHarness(t)
	project, env := harness.project, harness.env
	review := []string{"review", "--head", "--roles", "logic", "--output", "json"}
	artifacts := filepath.Join(project, ".mulgae")

	// X-1: CLI review vectors.
	baseline := harness.run(project, env, review...)
	if baseline.ExitCode != 0 || len(baseline.Stderr) != 0 {
		t.Fatalf("baseline review: exit %d stderr %s", baseline.ExitCode, baseline.Stderr)
	}
	baselineRun := harness.nativeResult(baseline)["run_id"].(string)
	padded := func(value string, size int) string {
		return value[:len(value)-1] + strings.Repeat(" ", size-len(value)) + "}"
	}
	line := func(class, dropped string) string {
		return "mulgae: warning: AQUARIUM_CONTEXT " + class + "; dropped " + dropped + "\n"
	}
	seventeen := binaryfixture.ContextRefsSequence("a13", 17)
	ambient17 := make([]any, len(seventeen))
	for index, value := range seventeen {
		ambient17[index] = value
	}
	e1 := binaryfixture.ContextRefsSequence("e1", 14)
	runs := map[string]string{}
	for _, vector := range []struct {
		name, ambient, line string
		explicit, want      []string
	}{
		{"E1", "", "", e1, e1},
		{"A1", padded(binaryfixture.AmbientDocument([]any{"aq:" + binaryfixture.ContextRefsSentinel + ":a1:1"}), 4096), "", nil, []string{"aq:" + binaryfixture.ContextRefsSentinel + ":a1:1"}},
		{"A2", padded(binaryfixture.AmbientDocument([]any{"aq:" + binaryfixture.ContextRefsSentinel + ":a2:1"}), 4097), line("too_large", "all"), nil, []string{}},
		{"A5", `{"v":1,"refs":["aq:` + binaryfixture.ContextRefsSentinel + `:a5:1"]`, line("invalid_json", "all"), nil, []string{}},
		{"A10", binaryfixture.AmbientDocument([]any{1, true, nil, "aq:" + binaryfixture.ContextRefsSentinel + ":a10:1"}), line("entries_dropped", "3"), nil, []string{"aq:" + binaryfixture.ContextRefsSentinel + ":a10:1"}},
		{"A13", binaryfixture.AmbientDocument(ambient17), line("entries_dropped", "1"), nil, seventeen[:16]},
		{"A14", binaryfixture.AmbientDocument([]any{"aq:" + binaryfixture.ContextRefsSentinel + ":a14:1", "aq:" + binaryfixture.ContextRefsSentinel + ":a14:2", "aq:" + binaryfixture.ContextRefsSentinel + ":a14:3"}), line("entries_dropped", "1"),
			e1, append(slices.Clone(e1), "aq:"+binaryfixture.ContextRefsSentinel+":a14:1", "aq:"+binaryfixture.ContextRefsSentinel+":a14:2")},
	} {
		environment := env
		if vector.ambient != "" {
			environment = withAmbient(env, vector.ambient)
		}
		result := harness.run(project, environment, append(slices.Clone(review), binaryfixture.ContextRefsFlags(vector.explicit)...)...)
		if result.ExitCode != 0 || binaryfixture.MaskContextRefsOutput(result.Stdout) != binaryfixture.MaskContextRefsOutput(baseline.Stdout) || string(result.Stderr) != vector.line {
			t.Fatalf("X-1 %s: exit %d stdout %s stderr %q", vector.name, result.ExitCode, result.Stdout, result.Stderr)
		}
		runs[vector.name] = harness.nativeResult(result)["run_id"].(string)
		if got := harness.recorded(runs[vector.name]); !slices.Equal(got, vector.want) {
			t.Fatalf("X-1 %s recorded %d refs, want %d", vector.name, len(got), len(vector.want))
		}
	}
	if got := harness.recorded(baselineRun); len(got) != 0 {
		t.Fatalf("the baseline recorded refs")
	}
	before := binaryfixture.RunsTree(t, artifacts)
	for name, arguments := range map[string][]string{
		"E2":           binaryfixture.ContextRefsFlags(binaryfixture.ContextRefsSequence("e2", 15)),
		"E2 duplicate": append(binaryfixture.ContextRefsFlags(binaryfixture.ContextRefsSequence("e2", 13)), "--context-ref", "aq:"+binaryfixture.ContextRefsSentinel+":e2:01", "--context-ref", "aq:"+binaryfixture.ContextRefsSentinel+":e2:01"),
		"E3":           {"--context-ref", "aq:" + binaryfixture.ContextRefsSentinel + ":E3:1"},
		"E3 K1":        {"--context-ref", "aq:" + binaryfixture.ContextRefsSentinel + ":token:1"},
	} {
		result := harness.run(project, env, append(slices.Clone(review), arguments...)...)
		if result.ExitCode != 2 || len(result.Stdout) != 0 || !strings.HasPrefix(string(result.Stderr), "mulgae: invalid context ref at position ") {
			t.Fatalf("X-1 %s: exit %d stdout %s stderr %q", name, result.ExitCode, result.Stdout, result.Stderr)
		}
	}
	if after := binaryfixture.RunsTree(t, artifacts); !reflect.DeepEqual(before, after) {
		t.Fatal("X-1 a rejected review changed .mulgae")
	}
	harness.assertNoProviderSawAmbient()

	// X-2: reads from a foreign directory with only PATH set.
	e1Run := runs["E1"]
	for _, arguments := range [][]string{{"status", "--run", e1Run}, {"inspect", "--run", e1Run}} {
		data := harness.observation(arguments...)
		if fmt.Sprint(data["context_refs"]) != fmt.Sprint(e1) {
			t.Fatalf("X-2 %v aquarium-json refs = %v", arguments, data["context_refs"])
		}
	}
	listed := harness.observation("runs", "list", "--context-ref", e1[4])
	matched := map[string]string{}
	for _, row := range listed["runs"].([]any) {
		matched[row.(map[string]any)["run_id"].(string)] = fmt.Sprint(row.(map[string]any)["context_refs"])
	}
	if len(matched) != 2 || matched[e1Run] != fmt.Sprint(e1) || matched[runs["A14"]] == "" {
		t.Fatalf("X-2 runs list --context-ref rows = %v", matched)
	}
	finding := ""
	if findings, ok := harness.nativeResult(harness.read(binaryfixture.RunsPathOnly, "findings", "--run", e1Run, "--severity", "low", "--output", "json"))["findings"].([]any); ok && len(findings) > 0 {
		finding, _ = findings[0].(map[string]any)["id"].(string)
	}
	if finding == "" {
		t.Fatal("X-2 the reviewed run has no finding to read")
	}
	reads := explicitRootReadArguments(e1Run, finding, "json")
	reads = append(reads, []string{"runs", "list", "--output", "json"})
	// Read invariance: each read runs with AQUARIUM_CONTEXT unset,
	// valid and malformed. The comparison uses native --output json and
	// masks the per-invocation members (request_id and completed_at); the
	// export comparison keeps only its invariant members (exit, stderr and
	// the masked result without its export ID, created_at, destination and
	// the digests that depend on them).
	for _, arguments := range reads {
		var want binaryfixture.BinaryResult
		for index, value := range []string{"", binaryfixture.AmbientDocument([]any{"aq:" + binaryfixture.ContextRefsSentinel + ":read:1"}), `{"v":1,`} {
			environment := binaryfixture.RunsPathOnly
			if value != "" {
				environment = withAmbient(binaryfixture.RunsPathOnly, value)
			}
			inRoot := harness.run(project, environment, arguments...)
			got := harness.read(environment, arguments...)
			explicitRootSameResult(t, fmt.Sprintf("X-2 %v in-root", arguments), inRoot, got)
			if bytes.Contains(got.Stderr, []byte("AQUARIUM_CONTEXT")) {
				t.Fatalf("X-2 %v wrote an ambient line", arguments)
			}
			if index == 0 {
				want = got
				continue
			}
			explicitRootSameResult(t, fmt.Sprintf("X-2 %v ambient %d", arguments, index), want, got)
		}
	}
	var exportWant string
	for index, value := range []string{"", binaryfixture.AmbientDocument([]any{"aq:" + binaryfixture.ContextRefsSentinel + ":read:1"}), `{"v":1,`} {
		environment := binaryfixture.RunsPathOnly
		if value != "" {
			environment = withAmbient(binaryfixture.RunsPathOnly, value)
		}
		result := harness.run(project, environment, "export", "--run", e1Run, "--output-path", fmt.Sprintf("x2-%d.zip", index), "--output", "json")
		if result.ExitCode != 0 || len(result.Stderr) != 0 {
			t.Fatalf("X-2 export %d: exit %d stderr %s", index, result.ExitCode, result.Stderr)
		}
		masked := binaryfixture.MaskContextRefsOutput(bytes.ReplaceAll(result.Stdout, []byte(fmt.Sprintf("x2-%d.", index)), []byte("<destination>.")))
		if index == 0 {
			exportWant = masked
		} else if masked != exportWant {
			t.Fatalf("X-2 export differs with AQUARIUM_CONTEXT:\n%s\n%s", masked, exportWant)
		}
	}
	for _, format := range []string{"json", "human"} {
		result := harness.read(binaryfixture.RunsPathOnly, "runs", "list", "--output", format, "--context-ref", "aq:"+binaryfixture.ContextRefsSentinel+":token:1")
		if result.ExitCode != 2 || len(result.Stdout) != 0 {
			t.Fatalf("X-2 redaction-altered filter %s: exit %d stdout %s", format, result.ExitCode, result.Stdout)
		}
	}
	rejected := binaryfixture.RunMulgaeBinaryWithEnv(t, harness.Binary, binaryfixture.CanonicalTestTempDir(t), binaryfixture.RunsPathOnly, "runs", "list", "--output", "aquarium-json", "--context-ref", "aq:"+binaryfixture.ContextRefsSentinel+":token:1", "--project-root", project)
	binaryfixture.ScanSentinels(t, "X-2 rejected filter", rejected.Stdout, rejected.Stderr)
	var refusal struct {
		Schema string `json:"schema"`
		Error  struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rejected.Stdout, &refusal); err != nil || rejected.ExitCode != 2 || refusal.Schema != "mulgae.error/v1" || refusal.Error.Code != "invalid_command_usage" {
		t.Fatalf("X-2 aquarium-json redaction-altered filter: exit %d %s", rejected.ExitCode, rejected.Stdout)
	}

	// X-3: the MCP server ignores AQUARIUM_CONTEXT and records only explicit
	// context_refs; no provider sees the variable.
	mcpResults := map[bool][]string{}
	var explicitMCPRun string
	for _, withVariable := range []bool{false, true} {
		environment := env
		if withVariable {
			environment = withAmbient(env, binaryfixture.AmbientDocument([]any{"aq:" + binaryfixture.ContextRefsSentinel + ":mcp-ambient:1"}))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		t.Cleanup(cancel)
		client := binaryfixture.StartCoordinationMCP(t, ctx, harness.Binary, project, environment)
		input := map[string]any{"target": map[string]any{"kind": "head"}, "roles": []string{"logic"}}
		for _, tool := range []string{"run_review", "preflight_review", "start_review"} {
			result, err := client.Tool(tool, input)
			if err != nil || result["outcome"] != "success" {
				t.Fatalf("X-3 %s variable=%t: %v %v", tool, withVariable, result, err)
			}
			raw, _ := json.Marshal(result)
			harness.outputs = append(harness.outputs, raw)
			mcpResults[withVariable] = append(mcpResults[withVariable], binaryfixture.MaskContextRefsOutput(raw))
			if tool == "start_review" {
				invocation := result["data"].(map[string]any)["invocation_id"]
				if _, err := client.Tool("await_review", map[string]any{"invocation_id": invocation}); err != nil {
					t.Fatal(err)
				}
			}
		}
		if withVariable {
			input["context_refs"] = []string{"aq:" + binaryfixture.ContextRefsSentinel + ":mcp:1"}
			result, err := client.Tool("run_review", input)
			if err != nil || result["outcome"] != "success" {
				t.Fatalf("X-3 run_review with context_refs: %v %v", result, err)
			}
			explicitMCPRun = result["data"].(map[string]any)["run_id"].(string)
		}
	}
	for index := range mcpResults[false] {
		if mcpResults[false][index] != mcpResults[true][index] {
			t.Fatalf("X-3 result %d differs with AQUARIUM_CONTEXT:\n%s\n%s", index, mcpResults[false][index], mcpResults[true][index])
		}
	}
	if got := harness.recorded(explicitMCPRun); !slices.Equal(got, []string{"aq:" + binaryfixture.ContextRefsSentinel + ":mcp:1"}) {
		t.Fatalf("X-3 MCP recorded %d refs", len(got))
	}
	harness.assertNoProviderSawAmbient()

	// X-4: the populated filter through the binary.
	for ref, want := range map[string][]string{
		e1[0]: {runs["E1"], runs["A14"]}, e1[13]: {runs["E1"], runs["A14"]},
		"aq:" + binaryfixture.ContextRefsSentinel + ":a14:2": {runs["A14"]}, "aq:" + binaryfixture.ContextRefsSentinel + ":none:1": nil,
	} {
		rows := harness.observation("runs", "list", "--context-ref", ref)["runs"].([]any)
		got := []string{}
		for _, row := range rows {
			got = append(got, row.(map[string]any)["run_id"].(string))
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, append([]string{}, want...)) {
			t.Fatalf("X-4 filter matched %v, want %v", got, want)
		}
	}

	// X-6: a resume records its own refs and keeps the parent outside them.
	partial, bundle, _ := harness.provider("resume-mixed-parent")
	_ = bundle
	parentEnv := withAmbient(partial, binaryfixture.AmbientDocument([]any{"aq:" + binaryfixture.ContextRefsSentinel + ":parent:1"}))
	parent := harness.Review(project, parentEnv, 4, "review", "--head", "--roles", "logic,security")
	fixed, _, _ := harness.provider("success")
	// Sixteen refs (14 explicit and 2 ambient) plus the parent, which stays
	// outside them.
	explicitResume := binaryfixture.ContextRefsSequence("resume", 14)
	resumeRefs := append(slices.Clone(explicitResume), "aq:"+binaryfixture.ContextRefsSentinel+":resume-ambient:1", "aq:"+binaryfixture.ContextRefsSentinel+":resume-ambient:2")
	resumeEnv := withAmbient(fixed, binaryfixture.AmbientDocument([]any{resumeRefs[14], resumeRefs[15]}))
	child := harness.Review(project, resumeEnv, 0, append([]string{"review", "--resume-run", parent}, binaryfixture.ContextRefsFlags(explicitResume)...)...)
	status := harness.observation("status", "--run", child)
	if fmt.Sprint(status["context_refs"]) != fmt.Sprint(resumeRefs) || status["parent_run_id"] != parent {
		t.Fatalf("X-6 status refs %v parent %v", status["context_refs"], status["parent_run_id"])
	}
	// The run's v5 status records the same admission as its composite v4.
	statuses, _ := filepath.Glob(filepath.Join(artifacts, "diagnostics", "*", child, "status.json"))
	if len(statuses) != 1 {
		t.Fatalf("X-6 runtime status files = %v", statuses)
	}
	var runtimeStatus struct {
		SchemaVersion string   `json:"schema_version"`
		ContextRefs   []string `json:"context_refs"`
		ParentRunID   string   `json:"parent_run_id"`
	}
	if raw, err := os.ReadFile(statuses[0]); err != nil || json.Unmarshal(raw, &runtimeStatus) != nil ||
		runtimeStatus.SchemaVersion != "mulgae-runtime-run-status.v5" || !slices.Equal(runtimeStatus.ContextRefs, resumeRefs) || runtimeStatus.ParentRunID != parent {
		t.Fatalf("X-6 runtime status = %+v (%v)", runtimeStatus, err)
	}
	row := harness.observation("runs", "list", "--context-ref", resumeRefs[1])["runs"].([]any)
	if len(row) != 1 || row[0].(map[string]any)["run_id"] != child || row[0].(map[string]any)["parent_run_id"] != parent {
		t.Fatalf("X-6 row = %v", row)
	}
	childExport := filepath.Join(project, "x6.zip")
	if result := harness.run(project, binaryfixture.RunsPathOnly, "export", "--run", child, "--output-path", "x6.zip", "--output", "json"); result.ExitCode != 0 {
		t.Fatalf("X-6 export: %s", result.Stderr)
	}
	childReceipt, _ := harness.nativeResult(harness.read(binaryfixture.RunsPathOnly, "inspect", "--run", child, "--output", "json"))["publication_receipt"].(string)
	members := binaryfixture.ExportMembers(t, childExport)
	for name, member := range members {
		for _, forbidden := range []string{"context_refs", "parent_run_ref", "parent_run_id", "aq:mulgae:run:" + parent, binaryfixture.ContextRefsSentinel} {
			if bytes.Contains(member, []byte(forbidden)) {
				t.Fatalf("X-6 export member %s holds %q", name, forbidden)
			}
		}
	}
	// Single-run provenance: each exported origin equals the committed
	// composite's live_composition origin for that finding, on every member
	// including finding_id, with a null receipt replaced by the composite's
	// own receipt (read through inspect).
	var exported []struct {
		ID     string         `json:"id"`
		Origin map[string]any `json:"origin"`
	}
	if err := json.Unmarshal(members["findings.json"], &exported); err != nil || len(exported) == 0 {
		t.Fatalf("X-6 export findings: %v (%d)", err, len(exported))
	}
	supports, _ := filepath.Glob(filepath.Join(artifacts, "*", child, "support", "selective-recovery.json"))
	if len(supports) != 1 {
		t.Fatalf("X-6 committed composite support = %v", supports)
	}
	raw, err := os.ReadFile(supports[0])
	if err != nil {
		t.Fatal(err)
	}
	var composite struct {
		LiveComposition struct {
			Origins []struct {
				SessionID          string  `json:"session_id"`
				RunID              string  `json:"run_id"`
				ReviewID           string  `json:"review_id"`
				SourceSHA256       string  `json:"source_identity_sha256"`
				PublicationReceipt *string `json:"publication_receipt"`
				FindingBindings    []struct {
					FindingID       string `json:"finding_id"`
					OriginFindingID string `json:"origin_finding_id"`
				} `json:"finding_bindings"`
			} `json:"origins"`
		} `json:"live_composition"`
	}
	if err := json.Unmarshal(raw, &composite); err != nil || len(composite.LiveComposition.Origins) == 0 || childReceipt == "" {
		t.Fatalf("X-6 composite origins: %v receipt %q", err, childReceipt)
	}
	byFinding := map[string]map[string]any{}
	for _, origin := range composite.LiveComposition.Origins {
		receipt := childReceipt
		if origin.PublicationReceipt != nil {
			receipt = *origin.PublicationReceipt
		}
		for _, binding := range origin.FindingBindings {
			byFinding[binding.FindingID] = map[string]any{
				"session_id": origin.SessionID, "run_id": origin.RunID, "review_id": origin.ReviewID, "finding_id": binding.OriginFindingID,
				"source_identity_sha256": origin.SourceSHA256, "publication_receipt": receipt,
			}
		}
	}
	parentOrigins, childOrigins := 0, 0
	for _, item := range exported {
		stored, present := byFinding[item.ID]
		if !present || item.Origin == nil {
			t.Fatalf("X-6 finding %s has no stored origin", item.ID)
		}
		for member, want := range stored {
			if fmt.Sprint(item.Origin[member]) != fmt.Sprint(want) {
				t.Fatalf("X-6 finding %s origin %s = %v, want %v", item.ID, member, item.Origin[member], want)
			}
		}
		if item.Origin["run_id"] == parent {
			parentOrigins++
		} else if item.Origin["run_id"] == child {
			childOrigins++
		}
	}
	if parentOrigins == 0 || childOrigins == 0 {
		t.Fatalf("X-6 export origins: %d from the parent, %d from the resume", parentOrigins, childOrigins)
	}

	// X-5: native JSON and stderr over X-1 to X-4, and the X-1 and X-6
	// exports.
	binaryfixture.ScanSentinels(t, "X-1..X-4", harness.outputs...)
	for _, path := range []string{filepath.Join(project, "x2-0.zip"), childExport} {
		for name, member := range binaryfixture.ExportMembers(t, path) {
			binaryfixture.ScanSentinels(t, "export "+name, member)
		}
	}
	harness.outputs = nil
	// X-5b and X-5c: human and native reads of the X-1 and X-6 runs.
	for _, run := range []string{e1Run, child} {
		findings := harness.nativeResult(harness.read(binaryfixture.RunsPathOnly, "findings", "--run", run, "--severity", "low", "--output", "json"))["findings"].([]any)
		first := findings[0].(map[string]any)["id"].(string)
		for _, format := range []string{"json", "human"} {
			for _, arguments := range append(explicitRootReadArguments(run, first, format), []string{"runs", "list", "--output", format}) {
				if result := harness.read(binaryfixture.RunsPathOnly, arguments...); result.ExitCode != 0 {
					t.Fatalf("X-5 %v: exit %d %s", arguments, result.ExitCode, result.Stderr)
				}
			}
		}
		if result := harness.run(project, binaryfixture.RunsPathOnly, "export", "--run", run, "--output-path", "x5-"+run+".zip"); result.ExitCode != 0 {
			t.Fatalf("X-5b export %s: %s", run, result.Stderr)
		}
	}
	human := harness.run(project, env, append([]string{"review", "--head", "--roles", "logic", "--output", "human"}, binaryfixture.ContextRefsFlags(e1[:2])...)...)
	if human.ExitCode != 0 {
		t.Fatalf("X-5b human review: exit %d %s", human.ExitCode, human.Stderr)
	}
	// Cleanup planning reads every v7, composite v4 and v5-status record.
	for _, format := range []string{"json", "human"} {
		if result := harness.run(project, binaryfixture.RunsPathOnly, "clean", "--all", "--dry-run", "--output", format); result.ExitCode != 0 {
			t.Fatalf("clean --dry-run %s: exit %d %s %s", format, result.ExitCode, result.Stdout, result.Stderr)
		}
	}
	binaryfixture.ScanSentinels(t, "X-5b/X-5c", harness.outputs...)

	// X-7: refs persist only in the declared homes: run manifests v7 and
	// composite v4, and runtime run status v5.
	err = filepath.WalkDir(artifacts, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		data, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(data, []byte(binaryfixture.ContextRefsSentinel)) {
			return err
		}
		var document struct {
			SchemaVersion string `json:"schema_version"`
		}
		_ = json.Unmarshal(data, &document)
		switch {
		case entry.Name() == "manifest.json" && (document.SchemaVersion == "mulgae-run-manifest.v7" || document.SchemaVersion == "mulgae-composite-run-manifest.v4"):
		case entry.Name() == "status.json" && document.SchemaVersion == "mulgae-runtime-run-status.v5":
		default:
			t.Errorf("X-7 a context ref persisted in %s (%s)", strings.TrimPrefix(path, artifacts), document.SchemaVersion)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"x2-0.zip", "x6.zip"} {
		if _, err := os.Stat(filepath.Join(project, path)); err != nil {
			t.Fatal(err)
		}
	}
}

// TestIntegrationContextRefsResumeComposite resumes a partial parent with
// its own explicit refs. The committed composite records the resume's refs,
// never the parent's, and keeps the parent outside them.
func TestIntegrationContextRefsResumeComposite(t *testing.T) {
	t.Parallel()
	source := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	fixture := binaryfixture.RunsFixture{T: t, Source: source, Binary: binary, Native: binaryfixture.IntegrationNativeHome(t, binary)}
	project := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "project")
	binaryfixture.InitializeReviewGitRepository(t, project)
	binaryfixture.CommitReviewTarget(t, project)
	providers := binaryfixture.CanonicalTestTempDir(t)
	partial, bundle := fixture.Provider(providers, "resume-mixed-parent", "")
	binaryfixture.InitializeOfflineProvidersForRoles(t, binary, project, partial, "zcode", "logic,security", bundle)
	// The parent records an ambient ref, so a resume that copied refs from
	// its parent would show it.
	ambient := append(slices.Clone(partial), `AQUARIUM_CONTEXT={"v":1,"refs":["aq:test:parent:1"]}`)
	parent := fixture.Review(project, ambient, 4, "review", "--head", "--roles", "logic,security")
	fixed, _ := fixture.Provider(providers, "success", "")
	refs := []any{"aq:test:resume:1", "aq:test:resume:2"}
	child := fixture.Review(project, fixed, 0, "review", "--resume-run", parent, "--context-ref", "aq:test:resume:1", "--context-ref", "aq:test:resume:2")
	result := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, binaryfixture.CanonicalTestTempDir(t), binaryfixture.RunsPathOnly, "status", "--run", child, "--output", "aquarium-json", "--project-root", project)
	var document struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(result.Stdout, &document); err != nil || result.ExitCode != 0 {
		t.Fatalf("status %s: exit %d %s %s", child, result.ExitCode, result.Stdout, result.Stderr)
	}
	if !reflect.DeepEqual(document.Data["context_refs"], refs) || document.Data["parent_run_id"] != parent {
		t.Fatalf("resume composite refs %v, parent %v", document.Data["context_refs"], document.Data["parent_run_id"])
	}
}
