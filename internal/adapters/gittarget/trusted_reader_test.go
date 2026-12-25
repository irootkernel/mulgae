//go:build darwin && arm64

package gittarget

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/ports"
)

type scriptedResponse struct {
	args      []string
	canonical bool
	stdout    []byte
	stderr    []byte
	err       error
}

type scriptedRunner struct {
	responses      []scriptedResponse
	commands       []Command
	rejectedRefUse []string
	next           int
}

func (runner *scriptedRunner) Run(_ context.Context, command Command) (Result, error) {
	runner.commands = append(runner.commands, command.Clone())
	if runner.next >= len(runner.responses) {
		return Result{}, fmt.Errorf("unexpected Git command: %v", command.Argv())
	}
	if runner.next >= 2 {
		for _, reference := range runner.rejectedRefUse {
			for _, arg := range command.Args {
				if strings.Contains(arg, reference) {
					return Result{}, fmt.Errorf("mutable reference reused after resolution: %q", reference)
				}
			}
		}
	}
	response := runner.responses[runner.next]
	runner.next++
	if response.canonical {
		if !matchesCanonicalCommand(command, response.args) {
			return Result{}, fmt.Errorf("canonical Git argv = %v, want suffix %v", command.Args, response.args)
		}
	} else if !reflect.DeepEqual(command.Args, response.args) {
		return Result{}, fmt.Errorf("Git argv = %v, want %v", command.Args, response.args)
	}
	return Result{Stdout: response.stdout, Stderr: response.stderr}, response.err
}

func TestTrustedReadUsesImmutableTreeBlobAndCopiesBytes(t *testing.T) {
	root := scriptedGitRoot(t)
	commitText := strings.Repeat("d", 40)
	blobText := strings.Repeat("e", 40)
	contents := []byte("provider: kimi\n")
	runner := &scriptedRunner{responses: []scriptedResponse{
		{canonical: true, args: []string{"rev-parse", "--verify", "--end-of-options", "trusted-base^{commit}"}, stdout: []byte(commitText + "\n")},
		{canonical: true, args: trustedReadTreeArgs(commitText, "config/project.yaml"), stdout: treeEntry("100644", "blob", blobText, "config/project.yaml")},
		{canonical: true, args: []string{"cat-file", "blob", blobText}, stdout: contents},
	}}
	adapter, err := New(runner)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := adapter.ResolveCommit(context.Background(), root, "trusted-base")
	if err != nil {
		t.Fatal(err)
	}
	file, err := ports.NewSafeRelativePath("config/project.yaml")
	if err != nil {
		t.Fatal(err)
	}
	read, err := adapter.ReadFileAtCommit(context.Background(), root, commit, file)
	if err != nil {
		t.Fatal(err)
	}
	if !matchesCanonicalCommand(runner.commands[1], trustedReadTreeArgs(commitText, file.String())) {
		t.Fatalf("trusted tree argv = %v, want canonical ls-tree command", runner.commands[1].Argv())
	}
	if !matchesCanonicalCommand(runner.commands[2], []string{"cat-file", "blob", blobText}) {
		t.Fatalf("trusted read argv = %v, want canonical cat-file command", runner.commands[2].Argv())
	}
	read[0] = 'X'
	if contents[0] != 'p' {
		t.Fatal("ReadFileAtCommit returned aliased runner bytes")
	}
}

func TestTrustedReadExactOIDIgnoresReferenceMetadata(t *testing.T) {
	root := t.TempDir()
	gitDir := filepath.Join(root, ".git")
	if err := os.MkdirAll(filepath.Join(gitDir, "objects"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"HEAD", "refs", "logs", "ORIG_HEAD", "FETCH_HEAD"} {
		if err := os.Symlink("missing", filepath.Join(gitDir, name)); err != nil {
			t.Fatal(err)
		}
	}

	commitText := strings.Repeat("e", 40)
	blobText := strings.Repeat("f", 40)
	commit, err := ports.ParseGitObjectID(commitText)
	if err != nil {
		t.Fatal(err)
	}
	file, err := ports.NewSafeRelativePath("config/project.yaml")
	if err != nil {
		t.Fatal(err)
	}
	runner := &scriptedRunner{responses: []scriptedResponse{
		{canonical: true, args: trustedReadTreeArgs(commitText, file.String()), stdout: treeEntry("100644", "blob", blobText, file.String())},
		{canonical: true, args: []string{"cat-file", "blob", blobText}, stdout: []byte("provider: kimi\n")},
	}}
	adapter, err := New(runner)
	if err != nil {
		t.Fatal(err)
	}

	contents, err := adapter.ReadFileAtCommit(context.Background(), mustAnchoredRoot(t, root), commit, file)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "provider: kimi\n" {
		t.Fatalf("trusted file contents = %q", contents)
	}
	if runner.next != 2 || len(runner.commands) != 2 {
		t.Fatalf("exact OID read executed %d commands, want two", len(runner.commands))
	}
}

func TestTrustedReadTreeMembershipFailuresAreFailClosed(t *testing.T) {
	root := scriptedGitRoot(t)
	commitText := strings.Repeat("a", 40)
	blobText := strings.Repeat("b", 40)
	commit, err := ports.ParseGitObjectID(commitText)
	if err != nil {
		t.Fatal(err)
	}
	file, err := ports.NewSafeRelativePath(".mulgae.yaml")
	if err != nil {
		t.Fatal(err)
	}
	runnerFailure := errors.New("runner failure")

	for _, test := range []struct {
		name           string
		response       scriptedResponse
		wantNotExist   bool
		wantUnderlying error
	}{
		{name: "absent", response: scriptedResponse{canonical: true, args: trustedReadTreeArgs(commitText, file.String())}, wantNotExist: true},
		{name: "wrong type", response: scriptedResponse{canonical: true, args: trustedReadTreeArgs(commitText, file.String()), stdout: treeEntry("120000", "blob", blobText, file.String())}},
		{name: "malformed", response: scriptedResponse{canonical: true, args: trustedReadTreeArgs(commitText, file.String()), stdout: []byte("100644 blob " + blobText + "\t" + file.String())}},
		{name: "duplicate", response: scriptedResponse{canonical: true, args: trustedReadTreeArgs(commitText, file.String()), stdout: append(treeEntry("100644", "blob", blobText, file.String()), treeEntry("100644", "blob", blobText, file.String())...)}},
		{name: "runner failure", response: scriptedResponse{canonical: true, args: trustedReadTreeArgs(commitText, file.String()), err: &CommandError{cause: runnerFailure}}, wantUnderlying: runnerFailure},
	} {
		t.Run(test.name, func(t *testing.T) {
			runner := &scriptedRunner{responses: []scriptedResponse{test.response}}
			adapter, err := New(runner)
			if err != nil {
				t.Fatal(err)
			}

			_, err = adapter.ReadFileAtCommit(context.Background(), root, commit, file)
			if err == nil {
				t.Fatal("ReadFileAtCommit succeeded")
			}
			if errors.Is(err, fs.ErrNotExist) != test.wantNotExist {
				t.Fatalf("errors.Is(err, fs.ErrNotExist) = %v, want %v (%v)", errors.Is(err, fs.ErrNotExist), test.wantNotExist, err)
			}
			if test.wantUnderlying != nil && !errors.Is(err, test.wantUnderlying) {
				t.Fatalf("runner failure = %v, want %v", err, test.wantUnderlying)
			}
			if len(runner.commands) != 1 {
				t.Fatalf("executed %d commands, want only tree membership check", len(runner.commands))
			}
		})
	}
}

func trustedReadTreeArgs(commit, file string) []string {
	return []string{"ls-tree", "-z", "--full-tree", commit, "--", ":(literal)" + file}
}

func treeEntry(mode, objectType, objectID, file string) []byte {
	return []byte(fmt.Sprintf("%s %s %s\t%s\x00", mode, objectType, objectID, file))
}

func TestDeterministicEnvironmentDisablesReplacementAndLazyFetch(t *testing.T) {
	environment := make(map[string]bool)
	for _, entry := range DeterministicEnvironment() {
		environment[entry] = true
	}
	for _, required := range []string{
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_ATTR_NOSYSTEM=1",
		"PATH=/usr/bin:/bin",
	} {
		if !environment[required] {
			t.Fatalf("deterministic Git environment omitted %q", required)
		}
	}
}
func TestExecRunnerCapsFailClosed(t *testing.T) {
	root := t.TempDir()
	ctx := context.Background()

	commandRunner := NewExecRunner()
	commandRunner.MaxCommandBytes = 4
	result, err := commandRunner.Run(ctx, Command{Dir: root, Args: []string{"--version"}})
	var commandLimit *CommandLimitError
	if !errors.As(err, &commandLimit) {
		t.Fatalf("command cap error = %v, want CommandLimitError", err)
	}
	if len(result.Stdout) != 0 || len(result.Stderr) != 0 {
		t.Fatal("command cap returned command output")
	}

	stdoutRunner := NewExecRunner()
	stdoutRunner.MaxStdoutBytes = 1
	result, err = stdoutRunner.Run(ctx, Command{Dir: root, Args: []string{"--version"}})
	assertOutputLimit(t, err, "stdout")
	if len(result.Stdout) != 0 || len(result.Stderr) != 0 {
		t.Fatal("stdout cap returned partial output")
	}

	stderrRunner := NewExecRunner()
	stderrRunner.MaxStderrBytes = 1
	result, err = stderrRunner.Run(ctx, Command{Dir: root, Args: []string{"rev-parse", "--verify", "missing^{commit}"}})
	assertOutputLimit(t, err, "stderr")
	if len(result.Stdout) != 0 || len(result.Stderr) != 0 {
		t.Fatal("stderr cap returned partial output")
	}
}

func TestExecRunnerReadsSourceSizedStdoutPastControlLimit(t *testing.T) {
	root := t.TempDir()
	runGit(t, root, "init", "--quiet")
	payload := bytes.Repeat([]byte("source-bytes\n"), defaultMaxStdoutBytes/len("source-bytes\n")+2)
	path := filepath.Join(root, "large-source.txt")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	oid := strings.TrimSpace(string(runGit(t, root, "hash-object", "-w", path)))
	command := Command{Dir: root, Args: []string{"cat-file", "blob", oid}}
	if _, err := NewExecRunner().Run(context.Background(), command); err == nil {
		t.Fatal("control stdout unexpectedly ignored the fixed limit")
	} else {
		assertOutputLimit(t, err, "stdout")
	}
	result, err := NewExecRunner().Run(context.Background(), command.withSourceSizedStdout())
	if err != nil || !bytes.Equal(result.Stdout, payload) {
		t.Fatalf("source-sized stdout = %d bytes, err %v", len(result.Stdout), err)
	}
}

func matchesCanonicalCommand(command Command, suffix []string) bool {
	prefix := []string{
		"--no-replace-objects",
		"-c", "core.attributesFile=/dev/null",
		"-c", "core.quotePath=true",
		"-c", "color.ui=false",
		"-c", "pager.diff=false",
	}
	if len(command.Args) != len(prefix)+len(suffix)+1 || !strings.HasPrefix(command.Args[0], "--git-dir=") {
		return false
	}
	gitDir := strings.TrimPrefix(command.Args[0], "--git-dir=")
	if gitDir == "" || !filepath.IsAbs(gitDir) || filepath.Clean(gitDir) != gitDir || command.Dir != gitDir {
		return false
	}
	return reflect.DeepEqual(command.Args[1:len(prefix)+1], prefix) && reflect.DeepEqual(command.Args[len(prefix)+1:], suffix)
}

func scriptedGitRoot(t *testing.T) ports.AnchoredRoot {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git", "objects"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(root, ".git", "HEAD"), []byte("ref: refs/heads/main\n"))
	writeTestFile(t, filepath.Join(root, ".git", "config"), []byte("[core]\nrepositoryformatversion = 0\n"))
	return mustAnchoredRoot(t, root)
}

func assertOutputLimit(t *testing.T, err error, stream string) {
	t.Helper()
	var limit *OutputLimitError
	if !errors.As(err, &limit) {
		t.Fatalf("output cap error = %v, want OutputLimitError", err)
	}
	if limit.Stream != stream {
		t.Fatalf("output cap stream = %q, want %q", limit.Stream, stream)
	}
}

func mustAnchoredRoot(t *testing.T, value string) ports.AnchoredRoot {
	t.Helper()
	root, err := ports.NewAnchoredRoot(value)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func runGit(t *testing.T, directory string, args ...string) []byte {
	t.Helper()
	command := exec.CommandContext(context.Background(), gitExecutable, args...)
	command.Dir = directory
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, output)
	}
	return output
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
