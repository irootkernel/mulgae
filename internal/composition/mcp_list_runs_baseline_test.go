package composition

import (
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
	"github.com/irootkernel/mulgae/internal/testsupport/livefixture"
)

type mcpListRunsDecoded struct {
	Runs         []map[string]any `json:"runs"`
	OmittedCount int              `json:"omitted_count"`
	NextCursor   *string          `json:"next_cursor"`
}

func decodeMCPListRuns(t *testing.T, raw []byte) mcpListRunsDecoded {
	t.Helper()
	var out mcpListRunsDecoded
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode list_runs: %v\n%s", err, raw)
	}
	return out
}

func TestMCPListRunsLiveAndEdgeCases(t *testing.T) {
	_, validator := mustSharedCompositionTestAssets(t)

	t.Run("committed-and-paging", func(t *testing.T) {
		var r1, r2 livefixture.RunInfo
		backend, _ := mcpListRunsBaselineBackend(t, validator, func(artifacts string) {
			r1 = livefixture.MustMaterializeOrdinary(t, artifacts, livefixture.WithEpoch(1))
			r2 = livefixture.MustMaterializeOrdinary(
				t,
				artifacts,
				livefixture.WithIDs("s_019f596a-cf80-7c67-b265-f37053d51cd0", "r_019f596a-cfe4-7c9c-b82e-7149158243bb", "019f596a-d174-7321-b920-c2d312c82cc3"),
				livefixture.WithEpoch(2),
			)
		})
		all := decodeMCPListRuns(t, mcpListRunsPage(t, backend, 20, ""))
		if len(all.Runs) != 2 || all.OmittedCount != 1 || all.NextCursor != nil {
			t.Fatalf("list_runs all = %+v (want %s and %s)", all, r1.RunID, r2.RunID)
		}

		p1 := decodeMCPListRuns(t, mcpListRunsPage(t, backend, 1, ""))
		if len(p1.Runs) != 1 || p1.OmittedCount != 1 || p1.NextCursor == nil {
			t.Fatalf("page 1 = %+v", p1)
		}
		p2 := decodeMCPListRuns(t, mcpListRunsPage(t, backend, 1, *p1.NextCursor))
		if len(p2.Runs) != 1 || p2.OmittedCount != 1 || p2.NextCursor != nil {
			t.Fatalf("page 2 = %+v", p2)
		}
	})

	t.Run("initialized-project", func(t *testing.T) {
		backend, _ := mcpListRunsBaselineBackend(t, validator, func(artifacts string) {
			livefixture.MustMaterializeOrdinary(t, artifacts)
			for name, body := range map[string]string{"config.yaml": "schema_version: 5\n", "local.yaml": "schema_version: 5\n"} {
				if err := os.WriteFile(filepath.Join(artifacts, name), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for _, directory := range []string{"exports", "diagnostics", "s_not-a-session", filepath.Join(livefixture.DefaultSessionID, "r_not-a-run")} {
				if err := os.MkdirAll(filepath.Join(artifacts, directory), 0o700); err != nil {
					t.Fatal(err)
				}
			}
		})
		got := decodeMCPListRuns(t, mcpListRunsPage(t, backend, 20, ""))
		if len(got.Runs) != 1 || got.OmittedCount != 6 {
			t.Fatalf("initialized-project = %+v", got)
		}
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
		got := decodeMCPListRuns(t, mcpListRunsPage(t, backend, 20, ""))
		if len(got.Runs) != 0 || got.OmittedCount != 1 {
			t.Fatalf("manifestless-run = %+v", got)
		}
	})

	t.Run("missing-artifact-root", func(t *testing.T) {
		backend, _ := mcpListRunsBaselineBackend(t, validator, nil)
		got := decodeMCPListRuns(t, mcpListRunsPage(t, backend, 20, ""))
		if len(got.Runs) != 0 || got.OmittedCount != 0 || got.NextCursor != nil {
			t.Fatalf("missing-artifact-root = %+v", got)
		}
	})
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
