//go:build darwin && arm64

package composition

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/strictjson"
	"github.com/irootkernel/mulgae/internal/testsupport/historical"
)

type observationRead struct {
	exit           int
	stdout, stderr []byte
	document       map[string]any
}

func decodeStrictJSON(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil || decoder.More() {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return value
}

// observationPair runs one read in native JSON and observation mode from a
// directory outside the project and checks that the two agree: a success is
// the native result plus reasons plus the declared members, and a failure
// carries the native code and exit.
func observationPair(t *testing.T, validator *jsonschema.Validator, neutral, root string, arguments ...string) (observationRead, observationRead) {
	t.Helper()
	seams := sharedTestSeams(t, neutral)
	run := func(format string) observationRead {
		var stdout, stderr bytes.Buffer
		exit := runWithSeams(append(append([]string{"mulgae"}, arguments...), "--project-root", root, "--output", format), strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "test"}, seams)
		read := observationRead{exit: exit, stdout: stdout.Bytes(), stderr: stderr.Bytes()}
		if stdout.Len() != 0 {
			read.document = decodeStrictJSON(t, stdout.Bytes())
		}
		return read
	}
	native, observed := run("json"), run("aquarium-json")
	if native.exit != observed.exit || !bytes.Equal(native.stderr, observed.stderr) {
		t.Fatalf("%q: native %d %q, observed %d %s %q", arguments, native.exit, native.stderr, observed.exit, observed.stdout, observed.stderr)
	}
	if observed.exit != 0 {
		reasons, _ := native.document["reasons"].([]any)
		code := reasons[0].(map[string]any)["code"]
		want := map[string]any{"schema": "mulgae.error/v1", "tool_version": "test", "error": map[string]any{"code": code, "retryable": code == "request_cancelled"}}
		if !reflect.DeepEqual(observed.document, want) {
			t.Fatalf("%q: error document %s, native code %v", arguments, observed.stdout, code)
		}
		return native, observed
	}
	schema := strings.TrimSuffix(strings.TrimPrefix(observed.document["schema"].(string), "mulgae."), "/v1")
	id, err := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-" + schema + ".v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := validator.Validate(context.Background(), id, bytes.TrimSuffix(observed.stdout, []byte("\n"))); err != nil {
		t.Fatalf("%q: %s is invalid: %v", arguments, schema, err)
	}
	// A fresh decode, so stripping leaves the returned document intact.
	data := decodeStrictJSON(t, observed.stdout)["data"].(map[string]any)
	if !reflect.DeepEqual(data["reasons"], native.document["reasons"]) {
		t.Fatalf("%q: reasons differ", arguments)
	}
	result := native.document["result"].(map[string]any)
	if cursor, ok := result["next_cursor"]; ok && cursor == "" {
		result["next_cursor"] = nil
	}
	stripped := map[string]any{}
	for name, value := range data {
		if name == "reasons" || slices.Contains(observationDeclared, name) && arguments[0] != "runs" {
			continue
		}
		stripped[name] = value
	}
	if arguments[0] == "runs" {
		for _, row := range stripped["runs"].([]any) {
			delete(row.(map[string]any), "context_refs")
		}
	}
	if !reflect.DeepEqual(stripped, result) {
		t.Fatalf("%q: data differs from the native result\n data %v\nnative %v", arguments, stripped, result)
	}
	return native, observed
}

var observationDeclared = []string{"run_ref", "parent_run_id", "parent_run_ref", "scope", "base_oid", "head_oid", "head_state", "context_refs"}

func observationCorpusRoot(t *testing.T, git bool, ids ...string) (string, []historical.Case) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if git {
		command := exec.Command("git", "init", "-q", root)
		command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + root}
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git init: %v %s", err, output)
		}
	}
	corpus, err := historical.Load()
	if err != nil {
		t.Fatal(err)
	}
	artifacts := filepath.Join(root, ".mulgae")
	if err := os.Mkdir(artifacts, 0o700); err != nil {
		t.Fatal(err)
	}
	var cases []historical.Case
	for _, id := range ids {
		for _, c := range corpus.Cases {
			if c.ID == id {
				if err := c.Materialize(artifacts); err != nil {
					t.Fatal(err)
				}
				cases = append(cases, c)
			}
		}
	}
	if len(cases) != len(ids) {
		t.Fatalf("corpus cases %v are incomplete", ids)
	}
	return root, cases
}

// TestIntegrationObservationCorpus reads committed, recovery-sourced,
// composite, retired, tampered and diagnostic-only runs through the real CLI
// graph in both modes. It also checks the declared members against the runs
// listing row and the status revision against the inspect receipt.
func TestIntegrationObservationCorpus(t *testing.T) {
	t.Parallel()
	_, validator := mustSharedCompositionTestAssets(t)
	neutral := canonicalTestTempDir(t)
	const diagnosticSession, diagnosticRun = "s_019f5a10-0000-7000-8000-0000000000d1", "r_019f5a10-0000-7000-8000-0000000000d2"
	for _, git := range []bool{true, false} {
		name := map[bool]string{true: "git root", false: "plain root"}[git]
		ids := []string{"ordinary-v2", "ordinary-v1-nonminified", "composite-copied-v2", "recovery-child-v2", "failed-recovery", "retired-kimi", "v1-tampered"}
		if !git {
			ids = ids[:1]
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, id := range ids {
				t.Run(id, func(t *testing.T) {
					t.Parallel()
					root, cases := observationCorpusRoot(t, git, id)
					runID := cases[0].RunID
					_, runs := observationPair(t, validator, neutral, root, "runs", "list", "--limit", "100")
					var row map[string]any
					if runs.exit == 0 {
						for _, candidate := range runs.document["data"].(map[string]any)["runs"].([]any) {
							if candidate.(map[string]any)["run_id"] == runID {
								row = candidate.(map[string]any)
							}
						}
					}
					_, status := observationPair(t, validator, neutral, root, "status", "--run", runID)
					_, inspect := observationPair(t, validator, neutral, root, "inspect", "--run", runID)
					observationPair(t, validator, neutral, root, "findings", "--run", runID, "--severity", "low")
					observationPair(t, validator, neutral, root, "context")
					for _, read := range []observationRead{status, inspect} {
						if read.exit != 0 || row == nil {
							continue
						}
						data := read.document["data"].(map[string]any)
						for _, member := range observationDeclared {
							if !reflect.DeepEqual(data[member], row[member]) {
								t.Fatalf("%s: %s = %v, runs row %v", read.document["schema"], member, data[member], row[member])
							}
						}
					}
					// A committed run's status revision is the receipt inspect
					// reports for the same binding; any other run's is computed.
					if status.exit == 0 && inspect.exit == 0 && git {
						receipt := inspect.document["data"].(map[string]any)["publication_receipt"]
						committed := status.document["data"].(map[string]any)["publication_status"] == "committed"
						if revision := status.document["source"].(map[string]any)["revision"]; committed != (revision == receipt) || committed && receipt == "" {
							t.Fatalf("status revision %v, inspect receipt %v, committed %t", revision, receipt, committed)
						}
					}
					// Without a Git binding, a committed status still reads with
					// its computed revision, where inspect needs the binding.
					if !git && (status.exit != 0 || status.document["data"].(map[string]any)["publication_status"] != "committed" || inspect.exit != 8) {
						t.Fatalf("plain-root status = %d %s, inspect exit %d", status.exit, status.stdout, inspect.exit)
					}
				})
			}
			t.Run("diagnostic only", func(t *testing.T) {
				t.Parallel()
				root, _ := observationCorpusRoot(t, git)
				plantDiagnosticRun(t, filepath.Join(root, ".mulgae"), diagnosticSession, diagnosticRun)
				_, status := observationPair(t, validator, neutral, root, "status", "--run", diagnosticRun)
				_, inspect := observationPair(t, validator, neutral, root, "inspect", "--run", diagnosticRun)
				observationPair(t, validator, neutral, root, "runs", "list")
				reads := []observationRead{status}
				if git {
					reads = append(reads, inspect)
				} else if inspect.exit != 8 {
					t.Fatalf("plain-root inspect = %d %s", inspect.exit, inspect.stdout)
				}
				for _, read := range reads {
					if read.exit != 0 {
						t.Fatalf("diagnostic read = %d %s", read.exit, read.stdout)
					}
					data := read.document["data"].(map[string]any)
					source := read.document["source"].(map[string]any)
					if data["kind"] != "diagnostic_status_read" || source["sequence"] != data["last_seq"] {
						t.Fatalf("diagnostic %v = %s", read.document["schema"], read.stdout)
					}
				}
				if git && status.document["source"].(map[string]any)["revision"] == inspect.document["source"].(map[string]any)["revision"] {
					t.Fatal("status and status-shaped inspect share a revision")
				}
			})
		})
	}
}

var gulCursorToken = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:+-]*$`)

// requireGulCursor applies the cursor predicate Gul's consumer enforces: a
// bounded token of the safe alphabet, split as <base64url>.<hex>, whose
// payload is strict JSON with no absolute path and no ref.
func requireGulCursor(t *testing.T, cursor string) {
	t.Helper()
	if cursor == "" || len(cursor) > 4096 || !gulCursorToken.MatchString(cursor) {
		t.Fatalf("cursor %q fails the token rule", cursor)
	}
	payload, digest, ok := strings.Cut(cursor, ".")
	if _, err := hex.DecodeString(digest); !ok || err != nil || digest == "" {
		t.Fatalf("cursor %q has no hex digest", cursor)
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		t.Fatalf("cursor %q payload: %v", cursor, err)
	}
	var object map[string]any
	if err := strictjson.DecodeObject(raw, &object); err != nil {
		t.Fatalf("cursor %q payload is not strict JSON: %v", cursor, err)
	}
	var strings_ func(any)
	strings_ = func(value any) {
		switch typed := value.(type) {
		case string:
			if strings.HasPrefix(typed, "/") || strings.Contains(typed, "aq:") {
				t.Fatalf("cursor %q payload holds %q", cursor, typed)
			}
		case map[string]any:
			for _, child := range typed {
				strings_(child)
			}
		case []any:
			for _, child := range typed {
				strings_(child)
			}
		}
	}
	strings_(object)
}

// TestIntegrationObservationCursors pages runs list one row at a time: every
// emitted cursor satisfies Gul's predicate, page and data carry the same
// value, and the last page's cursor is null, as it is for a one-page inspect.
func TestIntegrationObservationCursors(t *testing.T) {
	t.Parallel()
	_, validator := mustSharedCompositionTestAssets(t)
	neutral := canonicalTestTempDir(t)
	var root string
	page := func(arguments ...string) (any, map[string]any) {
		t.Helper()
		_, read := observationPair(t, validator, neutral, root, arguments...)
		if read.exit != 0 {
			t.Fatalf("%q = %d %s", arguments, read.exit, read.stdout)
		}
		data := read.document["data"].(map[string]any)
		cursor := read.document["page"].(map[string]any)["next_cursor"]
		if cursor != data["next_cursor"] {
			t.Fatalf("%q: page cursor %v, data cursor %v", arguments, cursor, data["next_cursor"])
		}
		if requirements, ok := data["requirements"].(map[string]any); ok && requirements["next_cursor"] != nil {
			requireGulCursor(t, requirements["next_cursor"].(string))
		}
		return cursor, data
	}
	walk := func(base ...string) int {
		t.Helper()
		pages := 1
		cursor, _ := page(base...)
		for cursor != nil {
			requireGulCursor(t, cursor.(string))
			if pages++; pages > 20 {
				t.Fatalf("%q does not end", base)
			}
			cursor, _ = page(append(append([]string{}, base...), "--cursor", cursor.(string))...)
		}
		return pages
	}
	// A composite store holds the composite and its source runs.
	root, _ = observationCorpusRoot(t, true, "composite-copied-v2")
	if pages := walk("runs", "list", "--limit", "1"); pages < 2 {
		t.Fatalf("runs list took %d pages", pages)
	}
	// No corpus publication holds two findings; the query package pages
	// real finding cursors through the same predicate.
	root, _ = observationCorpusRoot(t, true, "ordinary-v2")
	if cursor, _ := page("inspect", "--run", "r_019f596a-cfe4-7c9c-b82e-7149158243ba"); cursor != nil {
		t.Fatalf("single-page inspect cursor = %v", cursor)
	}
}
