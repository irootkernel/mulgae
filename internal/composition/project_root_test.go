//go:build darwin && arm64

package composition

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const projectRootUsageStderr = "mulgae: invalid command usage\nhint: run mulgae help workflows\n"

func TestRunReadsAdmitOnlyCanonicalExplicitRoot(t *testing.T) {
	t.Chdir(canonicalTestTempDir(t))
	parent := canonicalTestTempDir(t)
	root := filepath.Join(parent, "ProjectRoot")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("/usr/bin/git", "-C", root, "init", "--quiet").CombinedOutput(); err != nil {
		t.Fatalf("git init: %s %v", output, err)
	}
	run := func(arguments ...string) (int, []byte, []byte) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		exit := Run(append([]string{"mulgae"}, arguments...), strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "test"})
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
	// Each run starts the whole process graph, so only the symlink case also
	// covers a run read; the binary e2e covers every read.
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
