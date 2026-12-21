//go:build darwin && arm64

package composition

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	runtimeadapter "github.com/irootkernel/mulgae/internal/adapters/runtime"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/runstatus"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/historical"
)

type runsCLIPage struct {
	exit    int
	stdout  []byte
	runs    []json.RawMessage
	omitted int
	cursor  *string
}

// runsCLI runs the real CLI graph from workingDir without mutating process cwd.
func runsCLI(t *testing.T, workingDir string, arguments ...string) (int, []byte, []byte) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	exit := runWithSeams(append([]string{"mulgae"}, arguments...), strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "test"}, sharedTestSeams(t, workingDir))
	return exit, stdout.Bytes(), stderr.Bytes()
}

func runsCLIList(t *testing.T, workingDir string, arguments ...string) runsCLIPage {
	t.Helper()
	exit, stdout, stderr := runsCLI(t, workingDir, append([]string{"runs", "list", "--output", "json"}, arguments...)...)
	var envelope struct {
		Result struct {
			Runs         []json.RawMessage `json:"runs"`
			OmittedCount *int              `json:"omitted_count"`
			NextCursor   *string           `json:"next_cursor"`
		} `json:"result"`
	}
	if err := json.Unmarshal(stdout, &envelope); err != nil {
		t.Fatalf("runs list: %v %s %s", err, stdout, stderr)
	}
	page := runsCLIPage{exit: exit, stdout: stdout, runs: envelope.Result.Runs, cursor: envelope.Result.NextCursor}
	if envelope.Result.OmittedCount != nil {
		page.omitted = *envelope.Result.OmittedCount
	}
	return page
}

func (page runsCLIPage) rowIDs(t *testing.T) []string {
	t.Helper()
	ids := []string{}
	for _, raw := range page.runs {
		var row struct {
			RunID string `json:"run_id"`
		}
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, row.RunID)
	}
	return ids
}

func runsCaseRoot(t *testing.T, id string) (string, historical.Case) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	corpus, err := historical.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range corpus.Cases {
		if c.ID == id {
			artifacts := filepath.Join(root, ".mulgae")
			if err := os.Mkdir(artifacts, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := c.Materialize(artifacts); err != nil {
				t.Fatal(err)
			}
			return root, c
		}
	}
	t.Fatalf("historical case %q is absent", id)
	return "", historical.Case{}
}

func TestIntegrationRunsListWiring(t *testing.T) {
	t.Parallel()
	empty, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	page := runsCLIList(t, empty)
	if page.exit != 0 || len(page.runs) != 0 || page.runs == nil || page.omitted != 0 || page.cursor != nil {
		t.Fatalf("empty root = %d %s", page.exit, page.stdout)
	}
	if _, err := os.Lstat(filepath.Join(empty, ".mulgae")); !os.IsNotExist(err) {
		t.Fatalf("runs list created .mulgae: %v", err)
	}
	if exit, stdout, stderr := runsCLI(t, empty, "runs", "list"); exit != 0 || string(stdout) != "project: unknown\nomitted: 0\n" || len(stderr) != 0 {
		t.Fatalf("human = %d %q %q", exit, stdout, stderr)
	}

	root, c := runsCaseRoot(t, "ordinary-v2")
	inRoot := runsCLIList(t, root)
	if inRoot.exit != 0 || !reflect.DeepEqual(inRoot.rowIDs(t), []string{c.RunID}) {
		t.Fatalf("ordinary-v2 = %d %s", inRoot.exit, inRoot.stdout)
	}
	explicit := runsCLIList(t, empty, "--project-root", root)
	var inResult, explicitResult struct {
		Result json.RawMessage `json:"result"`
	}
	if json.Unmarshal(inRoot.stdout, &inResult) != nil || json.Unmarshal(explicit.stdout, &explicitResult) != nil || !bytes.Equal(inResult.Result, explicitResult.Result) {
		t.Fatalf("explicit root result differs\n in: %s\nout: %s", inRoot.stdout, explicit.stdout)
	}
	if exit, _, stderr := runsCLI(t, empty, "runs", "list", "--project-root", root+"/."); exit != 2 || string(stderr) != "mulgae: invalid command usage\nhint: run mulgae help workflows\n" {
		t.Fatalf("non-canonical root = %d %q", exit, stderr)
	}
}

// failingResolveReader is the rev 3 control: every lineage-source resolution
// fails, as a store-wide resolution does while a session is unlistable. Each
// hold still resolves its own group's run, the first resolution it serves.
type failingResolveReader struct {
	reader ports.ReadOnlyPublicationReader
}

type failingResolveView struct {
	ports.PublicationRunView
	own *domain.RunID
}

func (view failingResolveView) ResolveRun(ctx context.Context, request ports.ResolvePublicationRunRequest) (ports.PublicationRun, error) {
	if *view.own == (domain.RunID{}) {
		*view.own = request.RunID()
	}
	if request.RunID() != *view.own {
		return ports.PublicationRun{}, fmt.Errorf("control: %w", ports.ErrPublicationRunNotFound)
	}
	return view.PublicationRunView.ResolveRun(ctx, request)
}

func (reader failingResolveReader) WithRunView(ctx context.Context, root ports.AnchoredRoot, enumeration ports.RunEnumeration, read func(ports.PublicationRunView) error) error {
	return reader.reader.WithRunView(ctx, root, enumeration, func(view ports.PublicationRunView) error {
		return read(failingResolveView{PublicationRunView: view, own: new(domain.RunID)})
	})
}

func controlRunsPage(t *testing.T, root string) runstatus.ListPage {
	t.Helper()
	ctx := context.Background()
	_, validator := mustSharedCompositionTestAssets(t)
	store, err := filesystem.NewPublicationStore(validator, runtimeadapter.SystemClock{}, runtimeadapter.NewUUIDv7Generator(), filesystem.NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	queries, err := query.NewService(store, validator, ports.PublicationStructuredMemberMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	contexts, err := query.NewProjectContextService(gittarget.ProjectBindingObserver{})
	if err != nil {
		t.Fatal(err)
	}
	lister, err := runstatus.NewLister(contexts, filesystem.NewRunListing(), failingResolveReader{store}, runstatus.NewPublicationListingQueries(queries), filesystem.NewDiagnosticStatusReader())
	if err != nil {
		t.Fatal(err)
	}
	projectRoot, _ := ports.NewAnchoredRoot(root)
	artifactRoot, _ := ports.NewAnchoredRoot(root + "/.mulgae")
	page, err := lister.List(ctx, runstatus.ListRequest{ProjectRoot: projectRoot, ArtifactRoot: artifactRoot, Limit: runstatus.MaxListLimit})
	if err != nil {
		t.Fatal(err)
	}
	return page
}

func plantUnlistableSession(t *testing.T, artifacts, form string) func() {
	t.Helper()
	path := filepath.Join(artifacts, "s_019f5a10-0000-7000-8000-0000000000f3")
	switch form {
	case "group-writable":
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o770); err != nil {
			t.Fatal(err)
		}
	case "regular-file":
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	case "symlink":
		if err := os.Symlink(artifacts, path); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown form %s", form)
	}
	return func() {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
}

func tamperRunsMember(t *testing.T, path string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("\n"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func plantDiagnosticRun(t *testing.T, artifacts, session, run string) {
	t.Helper()
	root, err := ports.NewAnchoredRoot(artifacts)
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := domain.ParseSessionID(session)
	if err != nil {
		t.Fatal(err)
	}
	runID, err := domain.ParseRunID(run)
	if err != nil {
		t.Fatal(err)
	}
	request, err := ports.NewRuntimeDiagnosticOpenRequest(root, sessionID, runID, time.Date(2026, 10, 24, 1, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	factory, err := filesystem.NewDiagnosticStoreFactory(filesystem.NewSecureWriter(), runtimeadapter.SystemClock{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := factory.Open(context.Background(), request); err != nil {
		t.Fatal(err)
	}
}

// TestIntegrationRunsListUnlistableSessionKeepsLineageChecks proves that an
// unlistable session never disables a lineage check, and that the view gets
// the full enumeration of every listable session whatever the cursor and
// limit (RV1-R3-F1, D-CO-17, D-CO-18).
func TestIntegrationRunsListUnlistableSessionKeepsLineageChecks(t *testing.T) {
	t.Parallel()
	for _, vector := range []struct {
		id, source, member string
		// between sorts between the child and its lineage source.
		between string
		// directRead marks the vector whose child reads every member of its
		// source without resolving it: the recovery read verifies the source
		// recovery files in place, so no member is found only by resolution.
		directRead bool
	}{
		{id: "rerun-exact", source: "r_019f596a-cfe4-7c9c-b82e-7149158243ba", member: "review_019f596a-d174-7321-b920-c2d312c82cc2.json", between: "r_019f596a-cfe4-7c9c-b82e-7149158243b5"},
		{id: "composite-legacy-v1", source: "r_019f596a-cfe4-7c9c-b82e-7149158243ba", member: "review_019f596a-d174-7321-b920-c2d312c82cc2.json", between: "r_0a000000-0000-7000-8000-000000000001"},
		{id: "recovery-child-v2", source: "r_019f5a09-5eec-7001-8001-000000000002", member: "recovery/blobs/sha256-6b64cc8a8914907dd671d761bc97f469ab9f1cfb06e667b70d093407920147aa", between: "r_019f5a00-0000-7000-8000-000000000001"},
		{id: "failed-recovery-exact-child", source: "r_019f5a09-5eec-7001-8001-000000000002", member: "recovery/blobs/sha256-6b64cc8a8914907dd671d761bc97f469ab9f1cfb06e667b70d093407920147aa", between: "r_019f5a00-0000-7000-8000-000000000001", directRead: true},
	} {
		t.Run(vector.id, func(t *testing.T) {
			t.Parallel()
			root, c := runsCaseRoot(t, vector.id)
			artifacts := filepath.Join(root, ".mulgae")
			sourcePath := filepath.Join(artifacts, c.SessionID, vector.source, vector.member)
			baseline := runsCLIList(t, root, "--limit", "100")
			if baseline.exit != 0 || !containsRunID(baseline.rowIDs(t), c.RunID) {
				t.Fatalf("baseline = %d %s", baseline.exit, baseline.stdout)
			}
			for _, form := range []string{"group-writable", "regular-file", "symlink"} {
				t.Run("untampered/"+form, func(t *testing.T) {
					remove := plantUnlistableSession(t, artifacts, form)
					defer remove()
					page := runsCLIList(t, root, "--limit", "100")
					if page.exit != 0 || !reflect.DeepEqual(page.runs, baseline.runs) || page.omitted != baseline.omitted+1 {
						t.Fatalf("with S3 = %d omitted %d (baseline %d)\n%s", page.exit, page.omitted, baseline.omitted, page.stdout)
					}
				})
			}

			if !containsRunID(rowIDsOf(controlRunsPage(t, root)), c.RunID) {
				t.Fatal("the control lists no untampered child")
			}
			tamperRunsMember(t, sourcePath)
			t.Run("tampered precondition", func(t *testing.T) {
				if exit, stdout, _ := runsCLI(t, root, "status", "--run", c.RunID, "--output", "json"); exit != 7 {
					t.Fatalf("status --run child = %d %s", exit, stdout)
				}
				page := runsCLIList(t, root, "--limit", "100")
				if page.exit != 0 || containsRunID(page.rowIDs(t), c.RunID) {
					t.Fatalf("tampered child is a row: %s", page.stdout)
				}
				listed := containsRunID(rowIDsOf(controlRunsPage(t, root)), c.RunID)
				if !vector.directRead && !listed {
					t.Fatal("the tamper is found without resolving the source; pick a member only resolution reads")
				}
				if vector.directRead && listed {
					t.Fatal("the child no longer reads its source in place; pick a member only resolution reads")
				}
			})
			for _, form := range []string{"group-writable", "regular-file", "symlink"} {
				t.Run("tampered/"+form, func(t *testing.T) {
					remove := plantUnlistableSession(t, artifacts, form)
					defer remove()
					page := runsCLIList(t, root, "--limit", "100")
					if page.exit != 0 || containsRunID(page.rowIDs(t), c.RunID) {
						t.Fatalf("tampered child is a row with S3: %s", page.stdout)
					}
				})
			}

			// EE P4-O1: a diagnostic row sorts between the child and its
			// source, so --limit 1 puts them on different pages.
			t.Run("cross-page lineage", func(t *testing.T) {
				plantDiagnosticRun(t, artifacts, "s_019f5a10-0000-7000-8000-0000000000d1", vector.between)
				remove := plantUnlistableSession(t, artifacts, "group-writable")
				defer remove()
				cursor, pages, seen := []string{}, 0, []string{}
				for {
					page := runsCLIList(t, root, append([]string{"--limit", "1"}, cursor...)...)
					if page.exit != 0 {
						t.Fatalf("page %d = %d %s", pages, page.exit, page.stdout)
					}
					ids := page.rowIDs(t)
					if pages == 0 && (len(ids) != 1 || ids[0] != vector.between) {
						t.Fatalf("page 1 rows = %v, want the diagnostic row between child and source", ids)
					}
					seen = append(seen, ids...)
					pages++
					if page.cursor == nil {
						break
					}
					cursor = []string{"--cursor", *page.cursor}
				}
				if pages < 2 || containsRunID(seen, c.RunID) {
					t.Fatalf("pages %d, rows %v: the child must be counted on a later page than its source", pages, seen)
				}
			})
		})
	}
}

func rowIDsOf(page runstatus.ListPage) []string {
	ids := []string{}
	for _, row := range page.Runs {
		ids = append(ids, row.RunID)
	}
	return ids
}

func containsRunID(ids []string, id string) bool {
	for _, candidate := range ids {
		if candidate == id {
			return true
		}
	}
	return false
}
