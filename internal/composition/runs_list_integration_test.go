//go:build darwin && arm64

package composition

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	runtimeadapter "github.com/irootkernel/mulgae/internal/adapters/runtime"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/livefixture"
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

func runsLiveRoot(t *testing.T) (string, livefixture.RunInfo) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	artifacts := filepath.Join(root, ".mulgae")
	if err := os.Mkdir(artifacts, 0o700); err != nil {
		t.Fatal(err)
	}
	info := livefixture.MustMaterializeOrdinary(t, artifacts)
	return root, info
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

	root, c := runsLiveRoot(t)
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

func plantUnlistableSession(t *testing.T, artifacts, form string) func() {
	t.Helper()
	const session, inside = "s_019f5a10-0000-7000-8000-0000000000aa", "r_019f5a10-0000-7000-8000-0000000000bb"
	s3 := filepath.Join(artifacts, session)
	switch form {
	case "group-writable":
		if err := os.MkdirAll(filepath.Join(s3, inside), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(s3, 0o770); err != nil {
			t.Fatal(err)
		}
	case "regular-file":
		if err := os.WriteFile(s3, []byte("file"), 0o600); err != nil {
			t.Fatal(err)
		}
	case "symlink":
		target := filepath.Join(t.TempDir(), inside)
		if err := os.MkdirAll(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Dir(target), s3); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown unlistable form %q", form)
	}
	return func() {
		_ = os.Chmod(s3, 0o700)
		if err := os.RemoveAll(s3); err != nil {
			t.Fatal(err)
		}
	}
}

func tamperRunsMember(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, ' ')
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func plantDiagnosticRun(t *testing.T, artifacts, session, run string) {
	t.Helper()
	root, err := ports.NewAnchoredRoot(artifacts)
	if err != nil {
		t.Fatal(err)
	}
	sessionID, _ := domain.ParseSessionID(session)
	runID, _ := domain.ParseRunID(run)
	started := time.Date(2026, 10, 24, 1, 0, 0, 0, time.UTC)
	request, err := ports.NewRuntimeDiagnosticOpenRequest(root, sessionID, runID, started)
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

func TestIntegrationRunsListUnlistableSessionOmission(t *testing.T) {
	t.Parallel()
	root, c := runsLiveRoot(t)
	artifacts := filepath.Join(root, ".mulgae")
	baseline := runsCLIList(t, root, "--limit", "100")
	if baseline.exit != 0 || !containsRunID(baseline.rowIDs(t), c.RunID) {
		t.Fatalf("baseline = %d %s", baseline.exit, baseline.stdout)
	}
	for _, form := range []string{"group-writable", "regular-file", "symlink"} {
		t.Run(form, func(t *testing.T) {
			remove := plantUnlistableSession(t, artifacts, form)
			defer remove()
			page := runsCLIList(t, root, "--limit", "100")
			if page.exit != 0 || !reflect.DeepEqual(page.runs, baseline.runs) || page.omitted != baseline.omitted+1 {
				t.Fatalf("with S3 = %d omitted %d (baseline %d)\n%s", page.exit, page.omitted, baseline.omitted, page.stdout)
			}
		})
	}
}

func containsRunID(ids []string, id string) bool {
	for _, candidate := range ids {
		if candidate == id {
			return true
		}
	}
	return false
}
