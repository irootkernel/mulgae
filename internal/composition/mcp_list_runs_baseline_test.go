//go:build darwin && arm64

package composition

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	runtimeadapter "github.com/irootkernel/mulgae/internal/adapters/runtime"
	"github.com/irootkernel/mulgae/internal/app/query"
	appreport "github.com/irootkernel/mulgae/internal/app/report"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/app/runstatus"
	mcpentry "github.com/irootkernel/mulgae/internal/entrypoint/mcp"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/historical"
)

// This file is the MCP list_runs baseline (EPIC-021 TASK-112). TASK-112 adds
// the CLI runs list and must leave MCP list_runs unchanged. The test runs the
// production MCP backend over fixed trees. It must compile and pass against
// production code at 44bf54a, so it uses no API added by EPIC-021 after that
// commit. Committed goldens change only by copying a capture made at 44bf54a.

const mcpListRunsBaselineGroup = "mcp-list-runs-baseline"

type mcpListRunsGoldens struct {
	capture string
	seen    map[string]bool
}

func newMCPListRunsGoldens(t *testing.T) *mcpListRunsGoldens {
	t.Helper()
	capture := os.Getenv(byteIdenticalCaptureEnv)
	if capture != "" && (!filepath.IsAbs(capture) || filepath.Clean(capture) != capture) {
		t.Fatalf("%s must be an absolute clean path", byteIdenticalCaptureEnv)
	}
	return &mcpListRunsGoldens{capture: capture, seen: map[string]bool{}}
}

func (goldens *mcpListRunsGoldens) check(t *testing.T, name string, got []byte) {
	t.Helper()
	if goldens.seen[name] {
		t.Fatalf("golden %s checked twice", name)
	}
	goldens.seen[name] = true
	if goldens.capture != "" {
		directory := filepath.Join(goldens.capture, mcpListRunsBaselineGroup)
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, name), got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(filepath.Join("testdata", mcpListRunsBaselineGroup, name))
	if err != nil {
		t.Fatalf("golden %s: %v", name, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("golden %s differs\n got: %q\nwant: %q", name, got, want)
	}
}

// complete fails when the committed directory holds a file no case checked.
func (goldens *mcpListRunsGoldens) complete(t *testing.T) {
	t.Helper()
	if goldens.capture != "" {
		return
	}
	entries, err := os.ReadDir(filepath.Join("testdata", mcpListRunsBaselineGroup))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !goldens.seen[entry.Name()] {
			t.Errorf("golden directory %s holds unchecked file %s", mcpListRunsBaselineGroup, entry.Name())
		}
	}
}

func TestMCPListRunsBaseline(t *testing.T) {
	corpus, err := historical.Load()
	if err != nil {
		t.Fatal(err)
	}
	_, validator := mustSharedCompositionTestAssets(t)
	goldens := newMCPListRunsGoldens(t)
	cases := map[string]historical.Case{}
	for _, c := range corpus.Cases {
		cases[c.ID] = c
		t.Run("case/"+c.ID, func(t *testing.T) {
			backend, _ := mcpListRunsBaselineBackend(t, validator, func(artifacts string) {
				if err := c.Materialize(artifacts); err != nil {
					t.Fatal(err)
				}
			})
			goldens.check(t, "case-"+c.ID+".json", mcpListRunsPage(t, backend, 20, ""))
		})
	}
	composite, ok := cases["composite-legacy-v1"]
	if !ok {
		t.Fatal("historical case composite-legacy-v1 is missing")
	}
	t.Run("paging", func(t *testing.T) {
		backend, _ := mcpListRunsBaselineBackend(t, validator, func(artifacts string) {
			if err := composite.Materialize(artifacts); err != nil {
				t.Fatal(err)
			}
		})
		cursor := ""
		for page := 1; page <= 4; page++ {
			got := mcpListRunsPage(t, backend, 1, cursor)
			goldens.check(t, "paging-limit1-page"+string(rune('0'+page))+".json", got)
			var decoded struct {
				NextCursor *string `json:"next_cursor"`
			}
			if err := json.Unmarshal(got, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.NextCursor == nil {
				return
			}
			cursor = *decoded.NextCursor
		}
		t.Fatal("paging did not end within four pages")
	})
	t.Run("initialized-project", func(t *testing.T) {
		backend, _ := mcpListRunsBaselineBackend(t, validator, func(artifacts string) {
			if err := composite.Materialize(artifacts); err != nil {
				t.Fatal(err)
			}
			for name, body := range map[string]string{"config.yaml": "schema_version: 1\n", "local.yaml": "schema_version: 1\n"} {
				if err := os.WriteFile(filepath.Join(artifacts, name), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for _, directory := range []string{"exports", "diagnostics", "s_not-a-session", filepath.Join("s_019f596a-cf80-7c67-b265-f37053d51ccf", "r_not-a-run")} {
				if err := os.MkdirAll(filepath.Join(artifacts, directory), 0o700); err != nil {
					t.Fatal(err)
				}
			}
		})
		goldens.check(t, "initialized-project.json", mcpListRunsPage(t, backend, 20, ""))
	})
	t.Run("manifestless-run", func(t *testing.T) {
		backend, _ := mcpListRunsBaselineBackend(t, validator, func(artifacts string) {
			session, run := "s_019f6000-0000-7000-8000-000000000001", "r_019f6000-0000-7000-8000-000000000002"
			runDirectory := filepath.Join(artifacts, session, run)
			diagnosticDirectory := filepath.Join(artifacts, "diagnostics", session, run)
			for _, directory := range []string{runDirectory, diagnosticDirectory} {
				if err := os.MkdirAll(directory, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(runDirectory, "candidate.json"), []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(diagnosticDirectory, "status.json"), []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		})
		goldens.check(t, "manifestless-run.json", mcpListRunsPage(t, backend, 20, ""))
	})
	t.Run("missing-artifact-root", func(t *testing.T) {
		backend, _ := mcpListRunsBaselineBackend(t, validator, nil)
		goldens.check(t, "missing-artifact-root.json", mcpListRunsPage(t, backend, 20, ""))
	})
	goldens.complete(t)
}

// mcpListRunsBaselineBackend builds the production MCP backend over a new
// project root. populate fills .mulgae; nil leaves the artifact root absent.
func mcpListRunsBaselineBackend(t *testing.T, validator *jsonschema.Validator, populate func(artifacts string)) (*mcpBackend, string) {
	t.Helper()
	projectPath := canonicalTestTempDir(t)
	artifacts := filepath.Join(projectPath, ".mulgae")
	if populate != nil {
		if err := os.Mkdir(artifacts, 0o700); err != nil {
			t.Fatal(err)
		}
		populate(artifacts)
	}
	store, err := filesystem.NewPublicationStore(validator, runtimeadapter.SystemClock{}, runtimeadapter.NewUUIDv7Generator(), filesystem.NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	service, err := query.NewService(store, validator, ports.PublicationStructuredMemberMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	reports, err := appreport.NewService(service)
	if err != nil {
		t.Fatal(err)
	}
	projectRoot := mustMCPRoot(t, projectPath)
	artifactRoot := mustMCPRoot(t, artifacts)
	backend, err := newMCPBoundTestBackend(projectRoot, artifactRoot, reviewrun.NewUnavailableRunService(nil),
		runstatus.NewPublicationQueryService(service), filesystem.NewDiagnosticStatusReader(),
		appreport.NewPublicationReportService(reports), filesystem.NewRunSelector(artifactRoot))
	if err != nil {
		t.Fatal(err)
	}
	return backend, artifacts
}

func mcpListRunsPage(t *testing.T, backend *mcpBackend, limit int, cursor string) []byte {
	t.Helper()
	listed, err := backend.ListRuns(context.Background(), mcpentry.ListRunsInput{Limit: limit, Cursor: cursor})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(listed)
	if err != nil {
		t.Fatal(err)
	}
	return append(encoded, '\n')
}
