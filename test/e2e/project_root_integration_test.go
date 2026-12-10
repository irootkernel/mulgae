//go:build darwin && arm64

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

const explicitRootUsageStderr = "mulgae: invalid command usage\nhint: run mulgae help workflows\n"

// explicitRootMask hides only the per-invocation request identity and
// completion time; neither is computed from the project root.
var explicitRootMask = regexp.MustCompile(`"(request_id|completed_at)":"[^"]*"`)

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

func explicitRootSameResult(t *testing.T, label string, want, got binaryResult) {
	t.Helper()
	if got.exitCode != want.exitCode || !bytes.Equal(got.stderr, want.stderr) ||
		!bytes.Equal(explicitRootMask.ReplaceAll(got.stdout, []byte(`"$1":""`)), explicitRootMask.ReplaceAll(want.stdout, []byte(`"$1":""`))) {
		t.Fatalf("%s differs:\n got exit %d stdout %s stderr %q\nwant exit %d stdout %s stderr %q",
			label, got.exitCode, got.stdout, got.stderr, want.exitCode, want.stdout, want.stderr)
	}
}

// One binary reads several projects from foreign working directories with only
// PATH set, and an explicit root never changes or names the result.
func TestIntegrationIsolatedReleaseFixtureExplicitProjectRoot(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	parent := canonicalTestTempDir(t)
	projectA := filepath.Join(parent, "ProjectRoot")
	if err := os.Mkdir(projectA, 0o700); err != nil {
		t.Fatal(err)
	}
	initializeReviewGitRepository(t, projectA)
	providers := canonicalTestTempDir(t)
	logPath := filepath.Join(canonicalTestTempDir(t), "provider.jsonl")
	bundle, node, launcher := fakeZCodeAppPaths(providers)
	buildFakeZCodeWithReport(t, source, node, launcher, logPath, "success", "", liveEvidenceReport())
	environment := isolatedMulgaeEnvWith(t, integrationNativeHome(t, binary), providers)
	initializeOfflineProvidersForRoles(t, binary, projectA, environment, "zcode", "logic,maintainability", bundle)
	reviewed := runMulgaeBinaryWithEnv(t, binary, projectA, environment, "review", "--workspace", "--roles", "logic,maintainability", "--output", "json")
	var review commandEnvelope
	if err := json.Unmarshal(reviewed.stdout, &review); err != nil || reviewed.exitCode != 0 || review.Result.RunID == nil {
		t.Fatalf("review A: exit %d stdout %s stderr %s (%v)", reviewed.exitCode, reviewed.stdout, reviewed.stderr, err)
	}
	runID := *review.Result.RunID
	before := contextFixtureFiles(t, filepath.Join(projectA, ".mulgae"))

	projectB := canonicalTestTempDir(t)
	initializeReviewGitRepository(t, projectB)
	initializeOfflineProvidersForRoles(t, binary, projectB, environment, "zcode", "logic", bundle)
	projectC := canonicalTestTempDir(t)
	initializeReviewGitRepository(t, projectC)
	projectD := canonicalTestTempDir(t)
	mustWriteTestFile(t, filepath.Join(projectD, "review.go"), []byte("package review\n\nconst state = \"after\"\n"))
	neutral := canonicalTestTempDir(t)
	envPath := []string{"PATH=/usr/bin:/bin"}

	var outputs [][]byte
	run := func(directory string, env []string, arguments ...string) binaryResult {
		t.Helper()
		result := runMulgaeBinaryWithEnv(t, binary, directory, env, arguments...)
		outputs = append(outputs, result.stdout, result.stderr)
		return result
	}
	flagged := func(arguments []string, root string) []string {
		return append(append([]string{}, arguments...), "--project-root", root)
	}

	inspected := run(projectA, environment, "inspect", "--run", runID, "--output", "json")
	data, err := decodeVerifiedConsumerEnvelope(inspected.stdout, "cli", "inspect", false)
	if err != nil {
		t.Fatal(err)
	}
	inspection, err := decodeVerifiedConsumerResult(data)
	if err != nil || len(inspection.Findings) == 0 {
		t.Fatalf("inspect A: %s (%v)", inspected.stdout, err)
	}
	findingID := inspection.Findings[0].ID

	// E1: the root's own run from a neutral cwd with only PATH set.
	baseline := map[string]binaryResult{}
	for _, format := range []string{"json", "human"} {
		for _, arguments := range explicitRootReadArguments(runID, findingID, format) {
			want := run(projectA, environment, arguments...)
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
	t.Logf("E3 case-insensitive volume: %t", caseInsensitive)
	for _, arguments := range explicitRootReadArguments(runID, findingID, "json") {
		got := run(neutral, envPath, flagged(arguments, caseAlias)...)
		if caseInsensitive {
			explicitRootSameResult(t, fmt.Sprintf("E3 %v", arguments), baseline[strings.Join(arguments, " ")], got)
		} else if got.exitCode != 2 || len(got.stdout) != 0 || string(got.stderr) != explicitRootUsageStderr {
			t.Fatalf("E3 %v: exit %d stdout %s stderr %q", arguments, got.exitCode, got.stdout, got.stderr)
		}
	}

	// E4 and E5 (missing run): a root without .mulgae and a non-Git root.
	missingRun := "r_019f596a-cf80-7c67-b265-f37053d51ccf"
	compareRoot := func(label, root, format string, wantExits map[string]int, readRun string) {
		t.Helper()
		for _, arguments := range explicitRootReadArguments(readRun, findingID, format) {
			want := run(root, environment, arguments...)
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

	// E5 (published run): a non-Git workspace run read from the neutral cwd.
	initializeOfflineProvidersForRoles(t, binary, projectD, environment, "zcode", "logic", bundle)
	published := runMulgaeBinaryWithEnv(t, binary, projectD, environment, "review", "--workspace", "--output", "json")
	var nonGit commandEnvelope
	if err := json.Unmarshal(published.stdout, &nonGit); err != nil || published.exitCode != 0 || nonGit.Result.RunID == nil {
		t.Fatalf("review D: exit %d stdout %s stderr %s (%v)", published.exitCode, published.stdout, published.stderr, err)
	}
	publishedExits := map[string]int{"context": 8, "status": 0, "inspect": 8, "findings": 8, "read-finding": 8, "read-report": 8}
	compareRoot("E5 published", projectD, "json", publishedExits, *nonGit.Result.RunID)
	compareRoot("E5 published", projectD, "human", publishedExits, *nonGit.Result.RunID)

	// E6: A's run is foreign to B whatever the cwd.
	for _, arguments := range explicitRootReadArguments(runID, findingID, "json")[:5] {
		want := run(projectB, environment, arguments...)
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
	t.Logf("E7 system alias uses the /private prefix: %t", systemAlias != filepath.Join(linkedParent, "ProjectRoot"))
	rejectedUsage := func(label, directory string, arguments ...string) {
		t.Helper()
		got := run(directory, envPath, arguments...)
		if got.exitCode != 2 || len(got.stdout) != 0 || string(got.stderr) != explicitRootUsageStderr {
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
	explicitRootSameResult(t, "E10 version", run(projectA, environment, "version", "--json"), run(neutral, envPath, "version", "--json"))

	// E9: mulgae mcp keeps canonicalizing an alias spelling.
	var cliContext struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(baseline["context --output json"].stdout, &cliContext); err != nil {
		t.Fatal(err)
	}
	if data := explicitRootMCPContext(t, binary, neutral, environment, symlink); !reflect.DeepEqual(data, cliContext.Result) {
		t.Fatalf("E9 MCP alias context differs: %#v / %#v", data, cliContext.Result)
	}
	relative := run(neutral, environment, "mcp", "--project-root", "relative")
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
	if after := contextFixtureFiles(t, filepath.Join(projectA, ".mulgae")); !reflect.DeepEqual(before, after) {
		t.Fatal("E8 reads changed A/.mulgae")
	}
}

// explicitRootMCPContext returns get_context data from an attached server
// started from directory with --project-root root.
func explicitRootMCPContext(t *testing.T, binary, directory string, environment []string, root string) any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	server := exec.CommandContext(ctx, binary, "mcp", "--project-root", root)
	server.Dir, server.Env = directory, environment
	stdin, err := server.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := server.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	server.Stderr = &stderr
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(stdout)
	call := func(id int, method string, params any) map[string]any {
		t.Helper()
		request, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
		if _, err := fmt.Fprintln(stdin, string(request)); err != nil {
			t.Fatal(err)
		}
		line, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("MCP response: %v: %s", err, stderr.String())
		}
		var response map[string]any
		if err := json.Unmarshal(line, &response); err != nil || response["error"] != nil {
			t.Fatalf("MCP error: %s (%v)", line, err)
		}
		return response["result"].(map[string]any)
	}
	call(1, "initialize", map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "explicit-root-fixture", "version": "1"}})
	if _, err := fmt.Fprintln(stdin, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); err != nil {
		t.Fatal(err)
	}
	structured := call(2, "tools/call", map[string]any{"name": "get_context", "arguments": map[string]any{}})["structuredContent"].(map[string]any)
	_ = stdin.Close()
	if err := server.Wait(); err != nil {
		t.Fatalf("MCP server: %v: %s", err, stderr.String())
	}
	if structured["outcome"] != "success" {
		t.Fatalf("MCP get_context: %#v", structured)
	}
	return structured["data"]
}
