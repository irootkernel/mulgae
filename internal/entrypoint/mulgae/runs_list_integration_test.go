//go:build darwin && arm64

package mulgae

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/runstatus"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/historical"
)

// runsStatusFixture wires the real status and listing graphs for one root, as
// composition does.
func runsStatusFixture(t *testing.T, root string) foundationFixture {
	t.Helper()
	fixture := runsFixture(t)
	store, err := filesystem.NewPublicationStore(fixture.validator, historicalClock{now: time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC)}, historicalIDs{}, filesystem.NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	queries, err := query.NewService(store, fixture.validator, ports.PublicationStructuredMemberMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	artifactRoot, err := ports.NewAnchoredRoot(root + "/.mulgae")
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := NewG008RequestResolver(artifactRoot, queries, filesystem.NewRunSelector(artifactRoot))
	if err != nil {
		t.Fatal(err)
	}
	fixture.application.requestResolver = resolver
	fixture.application.publicationQueries = runstatus.NewPublicationQueryService(queries)
	fixture.application.diagnosticQueries = filesystem.NewDiagnosticStatusReader()
	return fixture
}

func runsTreeSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	snapshot := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		value := info.Mode().String() + " " + info.ModTime().UTC().Format(time.RFC3339Nano)
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(raw)
			value += " " + hex.EncodeToString(sum[:])
		}
		snapshot[path] = value
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

type runsPage struct {
	rows    map[string]map[string]any
	order   []string
	omitted int
}

func listAllRuns(t *testing.T, fixture foundationFixture, root string) runsPage {
	t.Helper()
	result, envelope := runRunsJSON(t, fixture, context.Background(), root, "--limit", "100")
	if result.ExitCode() != 0 || envelope.Result.NextCursor != nil {
		t.Fatalf("runs list = %d %s %s", result.ExitCode(), result.Stdout(), result.Stderr())
	}
	page := runsPage{rows: map[string]map[string]any{}, omitted: *envelope.Result.OmittedCount}
	for _, raw := range envelope.Result.Runs {
		var row map[string]any
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		id := row["run_id"].(string)
		page.rows[id] = row
		page.order = append(page.order, id)
	}
	return page
}

// statusRead runs status --run and returns its exit and result object.
func statusRead(t *testing.T, fixture foundationFixture, root, runID string) (int, map[string]any) {
	t.Helper()
	result := fixture.application.Run(context.Background(), []string{"status", "--run", runID, "--output", "json"}, root)
	var envelope struct {
		Result  map[string]any `json:"result"`
		Reasons []struct {
			Code string `json:"code"`
		} `json:"reasons"`
	}
	if err := json.Unmarshal(result.Stdout(), &envelope); err != nil {
		t.Fatalf("status %s: %v %s %s", runID, err, result.Stdout(), result.Stderr())
	}
	return int(result.ExitCode()), envelope.Result
}

// treeRunIDs lists every run_id named under any session directory of the
// publication namespace.
func treeRunIDs(t *testing.T, artifacts string) []string {
	t.Helper()
	seen := map[string]bool{}
	sessions, err := os.ReadDir(artifacts)
	if err != nil {
		t.Fatal(err)
	}
	for _, session := range sessions {
		if !strings.HasPrefix(session.Name(), "s_") || !session.IsDir() {
			continue
		}
		runs, err := os.ReadDir(filepath.Join(artifacts, session.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, run := range runs {
			if _, err := domain.ParseRunID(run.Name()); err == nil {
				seen[run.Name()] = true
			}
		}
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func TestIntegrationRunsListHistoricalCorpus(t *testing.T) {
	corpus, err := historical.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range corpus.Cases {
		t.Run(c.ID, func(t *testing.T) {
			root := testAnchoredRoot(t)
			materializeRunsCase(t, root, c.ID)
			fixture := runsStatusFixture(t, root)
			artifacts := filepath.Join(root, ".mulgae")
			before := runsTreeSnapshot(t, artifacts)
			page := listAllRuns(t, fixture, root)
			if after := runsTreeSnapshot(t, artifacts); !reflect.DeepEqual(before, after) {
				t.Fatal("runs list changed the artifact tree")
			}
			counted := 0
			for _, id := range treeRunIDs(t, artifacts) {
				exit, status := statusRead(t, fixture, root, id)
				row, listed := page.rows[id]
				if (exit == 0) != listed {
					t.Fatalf("run %s: status exit %d, listed %t", id, exit, listed)
				}
				if !listed {
					counted++
					continue
				}
				if row["kind"] != status["kind"] || row["publication_status"] != status["publication_status"] {
					t.Fatalf("run %s: row %v/%v, status %v/%v", id, row["kind"], row["publication_status"], status["kind"], status["publication_status"])
				}
				if row["publication_status"] == "committed" && (row["head_state"] != "unknown" || row["scope"] != nil || row["parent_run_id"] != nil) {
					t.Fatalf("historical committed run %s carries anchors: %v", id, row)
				}
			}
			if page.omitted != counted {
				t.Fatalf("omitted_count = %d, want the %d runs status cannot read", page.omitted, counted)
			}
			if c.ID == "retired-kimi" || c.ID == "composite-mixed-v1" {
				if _, listed := page.rows[c.RunID]; listed {
					t.Fatalf("retired run %s is a row", c.RunID)
				}
				result := fixture.application.Run(context.Background(), []string{"status", "--run", c.RunID, "--output", "json"}, root)
				if !strings.Contains(string(result.Stdout()), query.RetiredProviderArtifactReason) {
					t.Fatalf("retired run status = %s", result.Stdout())
				}
			}
		})
	}
}

// TestIntegrationRunsListPublicationStates reads each publication state the
// frozen corpus holds through the real adapters. Staged, installed and live
// composite trees are covered by the filesystem view tests and the binary e2e.
func TestIntegrationRunsListPublicationStates(t *testing.T) {
	for _, test := range []struct {
		id, publication, runType string
		counted                  bool
	}{
		{id: "ordinary-v2", publication: "committed", runType: "review"},
		{id: "followup-still_open", publication: "committed", runType: "followup"},
		{id: "rerun-exact", publication: "committed", runType: "rerun"},
		{id: "failed-recovery", publication: "not_published"},
		{id: "composite-legacy-v1", publication: "committed", runType: "composite"},
		{id: "retired-kimi", counted: true},
		{id: "composite-mixed-v1", counted: true},
		{id: "child-wrong-lineage", counted: true},
		{id: "composite-tampered-copy", counted: true},
	} {
		t.Run(test.id, func(t *testing.T) {
			root := testAnchoredRoot(t)
			c := materializeRunsCase(t, root, test.id)
			fixture := runsStatusFixture(t, root)
			page := listAllRuns(t, fixture, root)
			row, listed := page.rows[c.RunID]
			if test.counted {
				if listed || page.omitted == 0 {
					t.Fatalf("run %s: listed %t, omitted %d", c.RunID, listed, page.omitted)
				}
				return
			}
			if !listed || row["publication_status"] != test.publication || row["kind"] != "status_read" || row["diagnostic_only"] != false {
				t.Fatalf("run %s row = %v", c.RunID, row)
			}
			if test.runType != "" && row["run_type"] != test.runType {
				t.Fatalf("run %s run_type = %v, want %s", c.RunID, row["run_type"], test.runType)
			}
			if test.publication == "not_published" && (row["coverage_status"] != nil || row["content_verdict"] != nil || row["ci_decision"] != nil) {
				t.Fatalf("unpublished run %s carries axes: %v", c.RunID, row)
			}
		})
	}
}

func openListingDiagnosticRun(t *testing.T, artifacts string, session, run string, started time.Time) ports.RuntimeDiagnosticSink {
	t.Helper()
	root, err := ports.NewAnchoredRoot(artifacts)
	if err != nil {
		t.Fatal(err)
	}
	sessionID, _ := domain.ParseSessionID(session)
	runID, _ := domain.ParseRunID(run)
	request, err := ports.NewRuntimeDiagnosticOpenRequest(root, sessionID, runID, started)
	if err != nil {
		t.Fatal(err)
	}
	factory, err := filesystem.NewDiagnosticStoreFactory(filesystem.NewSecureWriter(), historicalClock{now: started})
	if err != nil {
		t.Fatal(err)
	}
	sink, err := factory.Open(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	return sink
}

func TestIntegrationRunsListMatchesStatus(t *testing.T) {
	root := testAnchoredRoot(t)
	c := materializeRunsCase(t, root, "ordinary-v2")
	artifacts := filepath.Join(root, ".mulgae")
	const (
		diagnosticSession = "s_019f5a10-0000-7000-8000-000000000001"
		runningRun        = "r_019f5a10-0000-7000-8000-000000000002"
		failedRun         = "r_019f5a10-0000-7000-8000-000000000003"
	)
	started := time.Date(2026, 10, 24, 1, 0, 0, 0, time.UTC)
	openListingDiagnosticRun(t, artifacts, diagnosticSession, runningRun, started)
	failed := openListingDiagnosticRun(t, artifacts, diagnosticSession, failedRun, started)
	sessionID, _ := domain.ParseSessionID(diagnosticSession)
	failedID, _ := domain.ParseRunID(failedRun)
	terminal, err := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{
		SessionID: sessionID, RunID: failedID, State: domain.RunFailed, StartedAt: started, UpdatedAt: started.Add(time.Second),
		CompletedAt: started.Add(time.Second), HasCompletedAt: true, SelectedRoles: []domain.Role{domain.RoleLogic},
		RolePathTotal: 1, RolePathFailed: 1, TerminalCause: domain.DiagnosticCauseProviderSpawnFailed,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := failed.ReplaceRunStatus(context.Background(), terminal); err != nil {
		t.Fatal(err)
	}
	fixture := runsStatusFixture(t, root)
	page := listAllRuns(t, fixture, root)
	if len(page.rows) != 3 || page.omitted != 0 {
		t.Fatalf("page = %v omitted %d", page.order, page.omitted)
	}
	for _, id := range page.order {
		exit, status := statusRead(t, fixture, root, id)
		if exit != 0 {
			t.Fatalf("status %s exit %d", id, exit)
		}
		row := page.rows[id]
		members := []string{"kind", "run_state", "publication_status", "coverage_status", "content_verdict", "ci_decision"}
		if row["diagnostic_only"] == true {
			members = []string{"kind", "run_state", "selected_roles", "role_path_total", "role_path_completed", "role_path_failed", "last_seq", "started_at", "updated_at", "completed_at"}
		}
		if _, emitted := status["selected_roles"]; emitted && row["diagnostic_only"] != true {
			members = append(members, "selected_roles")
		}
		for _, member := range members {
			if !reflect.DeepEqual(row[member], status[member]) {
				t.Fatalf("run %s member %s: row %v, status %v", id, member, row[member], status[member])
			}
		}
	}

	runDirectory := filepath.Join(artifacts, c.SessionID, c.RunID)
	other := filepath.Join(artifacts, "s_019f5a10-0000-7000-8000-0000000000aa", c.RunID)
	t.Run("manifestless second session", func(t *testing.T) {
		if err := os.MkdirAll(other, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(other, "candidate.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		exit, status := statusRead(t, fixture, root, c.RunID)
		page := listAllRuns(t, fixture, root)
		row, listed := page.rows[c.RunID]
		if exit != 0 || !listed || row["session_id"] != c.SessionID || row["publication_status"] != status["publication_status"] || page.omitted != 0 {
			t.Fatalf("manifestless S2: status %d, row %v, omitted %d", exit, row, page.omitted)
		}
	})
	t.Run("second session presence error", func(t *testing.T) {
		if err := os.WriteFile(filepath.Join(other, "manifest.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		exit, _ := statusRead(t, fixture, root, c.RunID)
		page := listAllRuns(t, fixture, root)
		if _, listed := page.rows[c.RunID]; exit == 0 || listed || page.omitted != 1 {
			t.Fatalf("S2 presence error: status %d, listed %t, omitted %d", exit, listed, page.omitted)
		}
		if _, err := os.Stat(runDirectory); err != nil {
			t.Fatal(err)
		}
	})
}
