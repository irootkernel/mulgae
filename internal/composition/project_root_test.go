//go:build darwin && arm64

package composition

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/testsupport/historical"
)

const projectRootUsageStderr = "mulgae: invalid command usage\nhint: run mulgae help workflows\n"

// explicitRootMask hides only the per-invocation request identity and
// completion time; neither is computed from the project root.
var explicitRootMask = regexp.MustCompile(`"(request_id|completed_at)":"[^"]*"`)

func TestRunReadsAdmitOnlyCanonicalExplicitRoot(t *testing.T) {
	t.Parallel()
	neutral := canonicalTestTempDir(t)
	parent := canonicalTestTempDir(t)
	root := filepath.Join(parent, "ProjectRoot")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("/usr/bin/git", "-C", root, "init", "--quiet").CombinedOutput(); err != nil {
		t.Fatalf("git init: %s %v", output, err)
	}
	seams := sharedTestSeams(t, neutral)
	run := func(arguments ...string) (int, []byte, []byte) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		exit := runWithSeams(append([]string{"mulgae"}, arguments...), strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "test"}, seams)
		return exit, stdout.Bytes(), stderr.Bytes()
	}

	exit, stdout, stderr := run("context", "--project-root", root, "--output", "json")
	if exit != 0 || len(stderr) != 0 || !bytes.Contains(stdout, []byte(`"project_binding":"sha256:`)) {
		t.Fatalf("canonical root: exit %d stdout %q stderr %q", exit, stdout, stderr)
	}
	if bytes.Contains(stdout, []byte(parent)) {
		t.Fatalf("context echoes the root: %s", stdout)
	}

	symlink := filepath.Join(parent, "link")
	if err := os.Symlink(root, symlink); err != nil {
		t.Fatal(err)
	}
	linkedParent := filepath.Join(canonicalTestTempDir(t), "parent")
	if err := os.Symlink(parent, linkedParent); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "file.txt")
	if err := os.WriteFile(file, []byte("file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rejected := []string{symlink, filepath.Join(linkedParent, "ProjectRoot"), root + "-missing", file}
	if alias := strings.TrimPrefix(root, "/private"); alias != root {
		if resolved, err := filepath.EvalSymlinks(alias); err == nil && resolved == root {
			rejected = append(rejected, alias)
		}
	}
	cases := [][]string{{"status", "--run", "r_019f596a-cf80-7c67-b265-f37053d51ccf", "--project-root", symlink, "--output", "json"}}
	for _, candidate := range rejected {
		cases = append(cases, []string{"context", "--output", "json", "--project-root", candidate})
	}
	for _, arguments := range cases {
		exit, stdout, stderr := run(arguments...)
		if exit != 2 || len(stdout) != 0 || string(stderr) != projectRootUsageStderr {
			t.Fatalf("%v: exit %d stdout %q stderr %q", arguments, exit, stdout, stderr)
		}
	}

	// mulgae mcp keeps canonicalizing an alias spelling.
	exit, stdout, stderr = run("mcp", "--project-root", symlink)
	if exit != 0 || len(stdout) != 0 || len(stderr) != 0 {
		t.Fatalf("MCP alias root: exit %d stdout %q stderr %q", exit, stdout, stderr)
	}
}

type explicitRootCLIResult struct {
	exitCode int
	stdout   []byte
	stderr   []byte
}

func explicitRootReadArguments(run, finding, format string) [][]string {
	return [][]string{
		{"status", "--run", run, "--output", format},
		{"inspect", "--run", run, "--output", format},
		{"findings", "--run", run, "--severity", "low", "--output", format},
		{"read-finding", "--run", run, "--finding", finding, "--output", format},
		{"read-report", "--run", run, "--role", "logic", "--output", format},
		{"context", "--output", format},
	}
}

func explicitRootSameResult(t *testing.T, label string, want, got explicitRootCLIResult) {
	t.Helper()
	if got.exitCode != want.exitCode || !bytes.Equal(got.stderr, want.stderr) ||
		!bytes.Equal(explicitRootMask.ReplaceAll(got.stdout, []byte(`"$1":""`)), explicitRootMask.ReplaceAll(want.stdout, []byte(`"$1":""`))) {
		t.Fatalf("%s differs:\n got exit %d stdout %s stderr %q\nwant exit %d stdout %s stderr %q",
			label, got.exitCode, got.stdout, got.stderr, want.exitCode, want.stdout, want.stderr)
	}
}

type explicitRootDirEntry struct {
	isDir  bool
	mode   os.FileMode
	size   int64
	modNS  int64
	sha256 string
}

func snapshotDirFiles(t *testing.T, root string) map[string]explicitRootDirEntry {
	t.Helper()
	files := map[string]explicitRootDirEntry{}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		record := explicitRootDirEntry{
			isDir: info.IsDir(),
			mode:  info.Mode(),
			size:  info.Size(),
			modNS: info.ModTime().UnixNano(),
		}
		if !info.IsDir() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			record.sha256 = hex.EncodeToString(sum[:])
		}
		files[filepath.ToSlash(rel)] = record
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func materializeExplicitRootCorpusRun(t *testing.T, root string) string {
	t.Helper()
	corpus, err := historical.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range corpus.Cases {
		if c.ID != "ordinary-v2" {
			continue
		}
		artifacts := filepath.Join(root, ".mulgae")
		if err := os.MkdirAll(artifacts, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := c.Materialize(artifacts); err != nil {
			t.Fatal(err)
		}
		lockDir := filepath.Join(artifacts, "store", "locks")
		if err := os.MkdirAll(lockDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(lockDir, "store.lock"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return c.RunID
	}
	t.Fatal("historical case ordinary-v2 is absent")
	return ""
}

// TestIntegrationExplicitProjectRootCLIAndMCP verifies E1-E10 through the real
// in-process composition CLI and stdio MCP wiring: reading several projects
// from foreign working directories with only PATH set, never leaking roots,
// never mutating .mulgae, and keeping MCP alias canonicalization intact.
func TestIntegrationExplicitProjectRootCLIAndMCP(t *testing.T) {
	t.Parallel()
	parent := canonicalTestTempDir(t)
	projectA := filepath.Join(parent, "ProjectRoot")
	if err := os.Mkdir(projectA, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projectA, "roadmap.md"), []byte("# Roadmap\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("/usr/bin/git", "-C", projectA, "init", "--quiet").CombinedOutput(); err != nil {
		t.Fatalf("git init projectA: %s %v", output, err)
	}
	runID := materializeExplicitRootCorpusRun(t, projectA)
	before := snapshotDirFiles(t, filepath.Join(projectA, ".mulgae"))

	projectB := canonicalTestTempDir(t)
	if output, err := exec.Command("/usr/bin/git", "-C", projectB, "init", "--quiet").CombinedOutput(); err != nil {
		t.Fatalf("git init projectB: %s %v", output, err)
	}
	if err := os.MkdirAll(filepath.Join(projectB, ".mulgae"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projectB, ".mulgae", "config.yaml"), []byte(compositionProjectConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projectB, ".mulgae", "local.yaml"), []byte(compositionLocalConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	projectC := canonicalTestTempDir(t)
	if output, err := exec.Command("/usr/bin/git", "-C", projectC, "init", "--quiet").CombinedOutput(); err != nil {
		t.Fatalf("git init projectC: %s %v", output, err)
	}
	projectD := canonicalTestTempDir(t)
	if err := os.WriteFile(filepath.Join(projectD, "review.go"), []byte("package review\n\nconst state = \"after\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	neutral := canonicalTestTempDir(t)
	isolatedHome := canonicalTestTempDir(t)
	isolatedTmp := canonicalTestTempDir(t)
	envFull := envLookupMap(map[string]string{
		"PATH":   "/usr/bin:/bin",
		"HOME":   isolatedHome,
		"TMPDIR": isolatedTmp,
		"USER":   "mulgae-test",
	})
	envPath := envLookupMap(map[string]string{"PATH": "/usr/bin:/bin"})
	baseSeams := sharedTestSeams(t, neutral)

	var outputs [][]byte
	run := func(directory string, lookupEnv func(string) (string, bool), arguments ...string) explicitRootCLIResult {
		t.Helper()
		seams := baseSeams
		seams.workingDir = directory
		seams.lookupEnv = lookupEnv
		var stdout, stderr bytes.Buffer
		exit := runWithSeams(append([]string{"mulgae"}, arguments...), strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "test"}, seams)
		result := explicitRootCLIResult{exitCode: exit, stdout: stdout.Bytes(), stderr: stderr.Bytes()}
		outputs = append(outputs, result.stdout, result.stderr)
		return result
	}
	flagged := func(arguments []string, root string) []string {
		return append(append([]string{}, arguments...), "--project-root", root)
	}

	inspected := run(projectA, envFull, "inspect", "--run", runID, "--output", "json")
	var inspectEnvelope struct {
		Result struct {
			Findings []struct {
				ID string `json:"id"`
			} `json:"findings"`
		} `json:"result"`
	}
	if err := json.Unmarshal(inspected.stdout, &inspectEnvelope); err != nil || inspected.exitCode != 0 || len(inspectEnvelope.Result.Findings) == 0 {
		t.Fatalf("inspect A: exit %d stdout %s stderr %s (%v)", inspected.exitCode, inspected.stdout, inspected.stderr, err)
	}
	findingID := inspectEnvelope.Result.Findings[0].ID

	// E1: the root's own run from a neutral cwd with only PATH set matches the
	// full-environment baseline run inside projectA.
	baseline := map[string]explicitRootCLIResult{}
	for _, format := range []string{"json", "human"} {
		for _, arguments := range explicitRootReadArguments(runID, findingID, format) {
			want := run(projectA, envFull, arguments...)
			if want.exitCode != 0 {
				t.Fatalf("E1 baseline %v: exit %d stdout %s stderr %s", arguments, want.exitCode, want.stdout, want.stderr)
			}
			baseline[strings.Join(arguments, " ")] = want
			explicitRootSameResult(t, fmt.Sprintf("E1 %v", arguments), want, run(neutral, envPath, flagged(arguments, projectA)...))
		}
	}

	// E2: another project's cwd does not leak into the result.
	for _, arguments := range explicitRootReadArguments(runID, findingID, "json") {
		explicitRootSameResult(t, fmt.Sprintf("E2 %v", arguments), baseline[strings.Join(arguments, " ")], run(projectB, envPath, flagged(arguments, projectA)...))
	}

	// E3: a case-mismatched spelling is admitted only when it names the same
	// directory on a case-insensitive volume.
	caseAlias := filepath.Join(parent, "projectroot")
	aliasInfo, aliasErr := os.Stat(caseAlias)
	rootInfo, err := os.Stat(projectA)
	if err != nil {
		t.Fatal(err)
	}
	caseInsensitive := aliasErr == nil && os.SameFile(aliasInfo, rootInfo)
	for _, arguments := range explicitRootReadArguments(runID, findingID, "json") {
		got := run(neutral, envPath, flagged(arguments, caseAlias)...)
		if caseInsensitive {
			explicitRootSameResult(t, fmt.Sprintf("E3 %v", arguments), baseline[strings.Join(arguments, " ")], got)
		} else if got.exitCode != 2 || len(got.stdout) != 0 || string(got.stderr) != projectRootUsageStderr {
			t.Fatalf("E3 %v: exit %d stdout %s stderr %q", arguments, got.exitCode, got.stdout, got.stderr)
		}
	}

	// E4 and E5 (missing run): a root without .mulgae and a non-Git root.
	missingRun := "r_019f596a-cf80-7c67-b265-f37053d51ccf"
	compareRoot := func(label, root, format string, wantExits map[string]int, readRun string) {
		t.Helper()
		for _, arguments := range explicitRootReadArguments(readRun, findingID, format) {
			want := run(root, envFull, arguments...)
			if exit, ok := wantExits[arguments[0]]; ok && want.exitCode != exit {
				t.Fatalf("%s %v: exit %d, want %d: stdout %s stderr %s", label, arguments, want.exitCode, exit, want.stdout, want.stderr)
			}
			explicitRootSameResult(t, fmt.Sprintf("%s %v", label, arguments), want, run(neutral, envPath, flagged(arguments, root)...))
		}
	}
	missingExits := map[string]int{"context": 0, "status": 7, "inspect": 7, "findings": 7, "read-finding": 7, "read-report": 7}
	compareRoot("E4", projectC, "json", missingExits, missingRun)
	compareRoot("E4", projectC, "human", map[string]int{"context": 0}, missingRun)
	nonGitExits := map[string]int{"context": 8, "status": 7, "inspect": 8, "findings": 8, "read-finding": 8, "read-report": 8}
	compareRoot("E5 missing", projectD, "json", nonGitExits, missingRun)

	// E5 (published run): a non-Git published run read from the neutral cwd.
	nonGitRunID := materializeExplicitRootCorpusRun(t, projectD)
	publishedExits := map[string]int{"context": 8, "status": 0, "inspect": 8, "findings": 8, "read-finding": 8, "read-report": 8}
	compareRoot("E5 published", projectD, "json", publishedExits, nonGitRunID)
	compareRoot("E5 published", projectD, "human", publishedExits, nonGitRunID)

	// E6: A's run is foreign to initialized project B whatever the cwd.
	for _, arguments := range explicitRootReadArguments(runID, findingID, "json")[:5] {
		want := run(projectB, envFull, arguments...)
		if want.exitCode != 7 {
			t.Fatalf("E6 %v: exit %d stdout %s", arguments, want.exitCode, want.stdout)
		}
		explicitRootSameResult(t, fmt.Sprintf("E6 neutral %v", arguments), want, run(neutral, envPath, flagged(arguments, projectB)...))
		explicitRootSameResult(t, fmt.Sprintf("E6 cwd A %v", arguments), want, run(projectA, envPath, flagged(arguments, projectB)...))
	}

	// E7: every rejected spelling is a usage failure before any request.
	symlink := filepath.Join(canonicalTestTempDir(t), "link")
	if err := os.Symlink(projectA, symlink); err != nil {
		t.Fatal(err)
	}
	linkedParent := filepath.Join(canonicalTestTempDir(t), "parent")
	if err := os.Symlink(parent, linkedParent); err != nil {
		t.Fatal(err)
	}
	systemAlias := filepath.Join(linkedParent, "ProjectRoot")
	if trimmed := strings.TrimPrefix(projectA, "/private"); trimmed != projectA {
		if resolved, err := filepath.EvalSymlinks(trimmed); err == nil && resolved == projectA {
			systemAlias = trimmed
		}
	}
	rejectedUsage := func(label, directory string, arguments ...string) {
		t.Helper()
		got := run(directory, envPath, arguments...)
		if got.exitCode != 2 || len(got.stdout) != 0 || string(got.stderr) != projectRootUsageStderr {
			t.Fatalf("E7 %s %v: exit %d stdout %s stderr %q", label, arguments, got.exitCode, got.stdout, got.stderr)
		}
	}
	for _, arguments := range explicitRootReadArguments(runID, findingID, "json") {
		rejectedUsage("system alias", neutral, flagged(arguments, systemAlias)...)
	}
	for _, arguments := range [][]string{
		{"status", "--run", runID, "--output", "json"},
		{"context", "--output", "json"},
	} {
		rejectedUsage("relative", parent, flagged(arguments, "ProjectRoot")...)
		for _, candidate := range []string{
			projectA + "/",
			parent + "/./ProjectRoot",
			parent + "/x/../ProjectRoot",
			symlink,
			filepath.Join(linkedParent, "ProjectRoot"),
			projectA + "-missing",
			filepath.Join(projectA, "roadmap.md"),
		} {
			rejectedUsage(candidate, neutral, flagged(arguments, candidate)...)
		}
		rejectedUsage("duplicate", neutral, flagged(flagged(arguments, projectA), projectA)...)
		rejectedUsage("missing value", neutral, append(append([]string{}, arguments...), "--project-root")...)
	}

	// E10: version needs no root and no environment beyond PATH.
	explicitRootSameResult(t, "E10 version", run(projectA, envFull, "version", "--json"), run(neutral, envPath, "version", "--json"))

	// E9: mulgae mcp keeps canonicalizing an alias spelling.
	var cliContext struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(baseline["context --output json"].stdout, &cliContext); err != nil {
		t.Fatal(err)
	}
	mcpSeams := baseSeams
	mcpSeams.workingDir = neutral
	mcpSeams.lookupEnv = envPath
	mcpResp := seamMCPCall(t, mcpSeams, []string{"--project-root", symlink}, "tools/call", map[string]any{"name": "get_context", "arguments": map[string]any{}})
	structured := mcpResp["result"].(map[string]any)["structuredContent"].(map[string]any)
	if structured["outcome"] != "success" || !reflect.DeepEqual(structured["data"], cliContext.Result) {
		t.Fatalf("E9 MCP alias context differs: %#v / %#v", structured, cliContext.Result)
	}
	relative := run(neutral, envPath, "mcp", "--project-root", "relative")
	if relative.exitCode != 2 || len(relative.stdout) != 0 || string(relative.stderr) != "mulgae: usage: mulgae mcp [--project-root ABSOLUTE_PATH]\n" {
		t.Fatalf("E9 relative MCP root: exit %d stdout %s stderr %q", relative.exitCode, relative.stdout, relative.stderr)
	}

	// E8: no read names a root, alias, or cwd, and no read wrote to A.
	forbidden := []string{parent, projectB, projectC, projectD, neutral, symlink, linkedParent, systemAlias, caseAlias, filepath.Dir(symlink), filepath.Dir(linkedParent)}
	for _, output := range outputs {
		for _, path := range forbidden {
			if bytes.Contains(output, []byte(path)) {
				t.Fatalf("E8 output names %q: %s", path, output)
			}
		}
	}
	if after := snapshotDirFiles(t, filepath.Join(projectA, ".mulgae")); !reflect.DeepEqual(before, after) {
		t.Fatalf("E8 reads changed A/.mulgae:\nbefore=%v\nafter=%v", before, after)
	}
}
