//go:build darwin && arm64

package gittarget

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
	"golang.org/x/text/unicode/norm"
)

func openTestLiveSource(t *testing.T, root string, scope domain.LiveSourceScope, value string) ports.LiveSourceReader {
	t.Helper()
	adapter, err := NewLiveSourceAdapter(NewExecRunner(), nil)
	if err != nil {
		t.Fatal(err)
	}
	selector, err := ports.NewLiveSourceSelector(scope, value)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := adapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, root), selector)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Error(err)
		}
	})
	return reader
}

func readTestLiveSource(t *testing.T, reader ports.LiveSourceReader, side domain.LiveSourceSide, path, expected string) {
	t.Helper()
	safe, err := ports.NewSafeRelativePath(path)
	if err != nil {
		t.Fatal(err)
	}
	file, err := reader.Read(context.Background(), side, safe)
	if err != nil || string(file.Bytes()) != expected {
		t.Fatalf("read %s %s: bytes=%q error=%v", side, path, file.Bytes(), err)
	}
}

func assertLiveError(t *testing.T, err error, code ports.LiveSourceErrorCode) {
	t.Helper()
	var typed *ports.LiveSourceError
	if !errors.As(err, &typed) || typed.Code() != code {
		t.Fatalf("source error = %v, want %s", err, code)
	}
	if err.Error() != "live source: "+string(code) {
		t.Fatal("source error exposed information beyond its typed code")
	}
}

func TestIntegrationLiveSourceExecutionBinding(t *testing.T) {
	for _, git := range []bool{false, true} {
		t.Run(fmt.Sprint(git), func(t *testing.T) {
			root := t.TempDir()
			if git {
				root = reviewCaptureRepository(t)
			}
			reader := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")
			binding, err := reader.RevalidateExecution(context.Background())
			if err != nil || binding.Root != reader.Root() || binding.RootIdentity.Inode == 0 || binding.GitDirectory.Valid() != git {
				t.Fatalf("original execution binding: %+v, %v", binding, err)
			}
			writeReviewFile(t, filepath.Join(root, "live-change.txt"), "live content")
			after, err := reader.RevalidateExecution(context.Background())
			if err != nil || after != binding {
				t.Fatal("live content change incorrectly became a snapshot binding")
			}
			if err := os.Rename(root, root+"-old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(root, 0700); err != nil {
				t.Fatal(err)
			}
			_, err = reader.RevalidateExecution(context.Background())
			assertLiveError(t, err, ports.LiveSourceUnsafe)
		})
	}
}

func TestIntegrationLiveSourceStageUsesIndexForCandidatesAndSupport(t *testing.T) {
	root := reviewCaptureRepository(t)
	writeReviewFile(t, filepath.Join(root, "support.txt"), "committed support\n")
	writeReviewFile(t, filepath.Join(root, "[literal].txt"), "literal support\n")
	reviewGit(t, root, "add", "support.txt", "[literal].txt")
	reviewGit(t, root, "commit", "-m", "support")
	writeReviewFile(t, filepath.Join(root, "tracked.txt"), "staged\n")
	reviewGit(t, root, "add", "tracked.txt")
	writeReviewFile(t, filepath.Join(root, "tracked.txt"), "unstaged candidate\n")
	writeReviewFile(t, filepath.Join(root, "support.txt"), "unstaged support\n")
	before := liveTreeState(t, root)
	reader := openTestLiveSource(t, root, domain.LiveSourceStage, "")
	readTestLiveSource(t, reader, domain.LiveSourceIndex, "tracked.txt", "staged\n")
	readTestLiveSource(t, reader, domain.LiveSourceIndex, "support.txt", "committed support\n")
	readTestLiveSource(t, reader, domain.LiveSourceIndex, "[literal].txt", "literal support\n")
	readTestLiveSource(t, reader, domain.LiveSourceBefore, "[literal].txt", "literal support\n")
	readTestLiveSource(t, reader, domain.LiveSourceBefore, "tracked.txt", "second\n")
	changes := reader.Target().Changes()
	if len(changes) != 1 || changes[0].Kind != "modified" || changes[0].After.String() != "tracked.txt" {
		t.Fatalf("index candidates = %+v", changes)
	}
	if !reflect.DeepEqual(before, liveTreeState(t, root)) {
		t.Fatal("source reading mutated the original repository")
	}
	// Index support remains live, without an immutable-index claim.
	reviewGit(t, root, "add", "support.txt")
	readTestLiveSource(t, reader, domain.LiveSourceIndex, "support.txt", "unstaged support\n")
}

func TestIntegrationLiveSourceStageRetainsBinaryIndexEvidence(t *testing.T) {
	root := reviewCaptureRepository(t)
	png := []byte("\x89PNG\r\n\x1a\n\x00\xff")
	if err := os.WriteFile(filepath.Join(root, "stage.png"), png, 0o600); err != nil {
		t.Fatal(err)
	}
	reviewGit(t, root, "add", "stage.png")
	writeReviewFile(t, filepath.Join(root, "stage.png"), "unstaged invalid PNG")
	reader := openTestLiveSource(t, root, domain.LiveSourceStage, "")
	path, _ := ports.NewSafeRelativePath("stage.png")
	file, err := reader.Read(context.Background(), domain.LiveSourceIndex, path)
	if err != nil || file.MediaType() != "image/png" || file.IsText() || !bytes.Equal(file.Bytes(), png) {
		t.Fatalf("index raster was decoded or replaced by worktree bytes: %v", err)
	}
}

func TestIntegrationLiveSourceWorkspaceSelectionAndLiveBytes(t *testing.T) {
	root := reviewCaptureRepository(t)
	writeReviewFile(t, filepath.Join(root, ".gitignore"), "tracked.txt\nignored.txt\n")
	writeReviewFile(t, filepath.Join(root, ".mulgaeignore"), "untracked.txt\n")
	writeReviewFile(t, filepath.Join(root, "ignored.txt"), "ignored\n")
	writeReviewFile(t, filepath.Join(root, "untracked.txt"), "included\n")
	for _, name := range []string{".mulgae", ".codex", ".grok", ".zcode"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
		writeReviewFile(t, filepath.Join(root, name, "private.txt"), "private\n")
	}
	reader := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")
	readTestLiveSource(t, reader, domain.LiveSourceWorktree, "ignored.txt", "ignored\n")
	paths, err := reader.List(context.Background(), domain.LiveSourceWorktree)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, path := range paths {
		names = append(names, path.String())
	}
	if !reflect.DeepEqual(names, []string{".gitignore", ".mulgaeignore", "tracked.txt", "untracked.txt"}) {
		t.Fatalf("workspace candidates = %v", names)
	}
	writeReviewFile(t, filepath.Join(root, "tracked.txt"), "live\n")
	readTestLiveSource(t, reader, domain.LiveSourceWorktree, "tracked.txt", "live\n")
	if err := os.Remove(filepath.Join(root, "untracked.txt")); err != nil {
		t.Fatal(err)
	}
	path, _ := ports.NewSafeRelativePath("untracked.txt")
	_, err = reader.Read(context.Background(), domain.LiveSourceWorktree, path)
	assertLiveError(t, err, ports.LiveSourceUnavailable)
	if err := os.Remove(filepath.Join(root, "tracked.txt")); err != nil {
		t.Fatal(err)
	}
	remaining, err := reader.List(context.Background(), domain.LiveSourceWorktree)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range remaining {
		if path.String() == "tracked.txt" {
			t.Fatal("deleted tracked file remained a workspace candidate")
		}
	}
	stage := openTestLiveSource(t, root, domain.LiveSourceStage, "")
	if !stage.Target().NoChange() {
		t.Fatal("workspace deletion became an index candidate")
	}
	readTestLiveSource(t, stage, domain.LiveSourceIndex, "tracked.txt", "second\n")
}

func TestIntegrationLiveSourceCommittedTargetsResolveOnceAndKeepRenameDeletion(t *testing.T) {
	root := reviewCaptureRepository(t)
	base := reviewGitOutput(t, root, "rev-parse", "HEAD")
	reviewGit(t, root, "mv", "tracked.txt", "renamed.txt")
	writeReviewFile(t, filepath.Join(root, "deleted.txt"), "delete later\n")
	reviewGit(t, root, "add", ".")
	reviewGit(t, root, "commit", "-m", "rename")
	readers := []ports.LiveSourceReader{
		openTestLiveSource(t, root, domain.LiveSourceHead, ""),
		openTestLiveSource(t, root, domain.LiveSourceCommit, "HEAD"),
		openTestLiveSource(t, root, domain.LiveSourceDiff, base+"..HEAD"),
	}
	for _, reader := range readers[1:] {
		found := false
		for _, change := range reader.Target().Changes() {
			found = found || change.Kind == "renamed" && change.Before.String() == "tracked.txt" && change.After.String() == "renamed.txt"
		}
		if !found {
			t.Fatal("rename lost its source or destination")
		}
		readTestLiveSource(t, reader, domain.LiveSourceBefore, "tracked.txt", "second\n")
	}
	reviewGit(t, root, "rm", "deleted.txt")
	writeReviewFile(t, filepath.Join(root, "renamed.txt"), "new HEAD\n")
	reviewGit(t, root, "commit", "-am", "delete and change")
	for _, reader := range readers {
		readTestLiveSource(t, reader, domain.LiveSourceAfter, "renamed.txt", "second\n")
	}
	deleted := openTestLiveSource(t, root, domain.LiveSourceCommit, "HEAD")
	readTestLiveSource(t, deleted, domain.LiveSourceBefore, "deleted.txt", "delete later\n")
	path, _ := ports.NewSafeRelativePath("deleted.txt")
	_, err := deleted.Read(context.Background(), domain.LiveSourceAfter, path)
	assertLiveError(t, err, ports.LiveSourceUnavailable)
}

func TestIntegrationLiveSourceRootUnbornAndNoChange(t *testing.T) {
	root := t.TempDir()
	reviewGit(t, root, "init")
	reviewGit(t, root, "config", "user.name", "Test")
	reviewGit(t, root, "config", "user.email", "test@example.invalid")
	writeReviewFile(t, filepath.Join(root, "root.txt"), "root\n")
	reviewGit(t, root, "add", "root.txt")
	stage := openTestLiveSource(t, root, domain.LiveSourceStage, "")
	if !stage.Target().EmptyBase() || stage.Target().NoChange() {
		t.Fatal("unborn stage lost the empty-tree transition")
	}
	readTestLiveSource(t, stage, domain.LiveSourceIndex, "root.txt", "root\n")
	reviewGit(t, root, "commit", "-m", "root")
	commit := openTestLiveSource(t, root, domain.LiveSourceCommit, "HEAD")
	if !commit.Target().EmptyBase() || len(commit.Target().Changes()) != 1 {
		t.Fatal("root commit was not compared against the empty tree")
	}
	for _, selector := range []struct {
		scope domain.LiveSourceScope
		value string
	}{
		{domain.LiveSourceStage, ""}, {domain.LiveSourceDiff, "HEAD..HEAD"}, {domain.LiveSourceDiff, "HEAD...HEAD"},
	} {
		if !openTestLiveSource(t, root, selector.scope, selector.value).Target().NoChange() {
			t.Fatalf("nonempty identical transition: %+v", selector)
		}
	}
	if openTestLiveSource(t, root, domain.LiveSourceHead, "").Target().NoChange() {
		t.Fatal("whole-tree HEAD was treated as an empty diff")
	}
	writeReviewFile(t, filepath.Join(root, "root.txt"), "unstaged only\n")
	if !openTestLiveSource(t, root, domain.LiveSourceStage, "").Target().NoChange() {
		t.Fatal("unstaged-only edits became index candidates")
	}
}

func TestIntegrationLiveSourceRenamePolicy(t *testing.T) {
	root := reviewCaptureRepository(t)
	for i := 0; i < 3; i++ {
		common := strings.Repeat(fmt.Sprintf("common source file %d\n", i), 30)
		writeReviewFile(t, filepath.Join(root, fmt.Sprintf("old-%d.txt", i)), common+"old ending\n")
	}
	reviewGit(t, root, "add", "--all")
	reviewGit(t, root, "commit", "-m", "rename base")
	reviewGit(t, root, "config", "diff.renameLimit", "1")
	reviewGit(t, root, "config", "diff.renames", "copies")
	for i := 0; i < 3; i++ {
		if err := os.Remove(filepath.Join(root, fmt.Sprintf("old-%d.txt", i))); err != nil {
			t.Fatal(err)
		}
		common := strings.Repeat(fmt.Sprintf("common source file %d\n", i), 30)
		writeReviewFile(t, filepath.Join(root, fmt.Sprintf("new-%d.txt", i)), common+"new ending\n")
	}
	reviewGit(t, root, "add", "--all")
	assertRenames := func(reader ports.LiveSourceReader) {
		t.Helper()
		changes := reader.Target().Changes()
		if len(changes) != 3 {
			t.Fatalf("repository policy changed rename pairing: %+v", changes)
		}
		for _, change := range changes {
			if change.Kind != "renamed" {
				t.Fatalf("edited move lost its rename pair: %+v", change)
			}
		}
	}
	assertRenames(openTestLiveSource(t, root, domain.LiveSourceStage, ""))
	reviewGit(t, root, "commit", "-m", "edited moves")
	assertRenames(openTestLiveSource(t, root, domain.LiveSourceCommit, "HEAD"))
	assertRenames(openTestLiveSource(t, root, domain.LiveSourceDiff, "HEAD~1..HEAD"))
}

func TestIntegrationLiveSourceMergeAndTripleDotSemantics(t *testing.T) {
	root := reviewCaptureRepository(t)
	common := reviewGitOutput(t, root, "rev-parse", "HEAD")
	reviewGit(t, root, "checkout", "-b", "topic")
	writeReviewFile(t, filepath.Join(root, "topic.txt"), "topic\n")
	reviewGit(t, root, "add", "topic.txt")
	reviewGit(t, root, "commit", "-m", "topic")
	topic := reviewGitOutput(t, root, "rev-parse", "HEAD")
	reviewGit(t, root, "checkout", "-b", "other", common)
	writeReviewFile(t, filepath.Join(root, "other.txt"), "other\n")
	reviewGit(t, root, "add", "other.txt")
	reviewGit(t, root, "commit", "-m", "other")
	firstParent := reviewGitOutput(t, root, "rev-parse", "HEAD")
	triple := openTestLiveSource(t, root, domain.LiveSourceDiff, "other...topic")
	if triple.Target().Base().String() != common || triple.Target().Head().String() != topic || len(triple.Target().Changes()) != 1 {
		t.Fatal("triple-dot did not use merge-base-to-right")
	}
	double := openTestLiveSource(t, root, domain.LiveSourceDiff, "other..topic")
	if double.Target().Base().String() != firstParent || double.Target().Head().String() != topic {
		t.Fatal("double-dot replaced its left operand with merge-base")
	}
	changes := double.Target().Changes()
	if len(changes) != 2 || changes[0].Kind != "deleted" || changes[0].Before.String() != "other.txt" || changes[1].Kind != "added" || changes[1].After.String() != "topic.txt" {
		t.Fatalf("divergent double-dot changes = %+v", changes)
	}
	reviewGit(t, root, "merge", "--no-ff", "topic", "-m", "merge")
	merge := openTestLiveSource(t, root, domain.LiveSourceCommit, "HEAD")
	if merge.Target().Base().String() != firstParent || len(merge.Target().Changes()) != 1 || merge.Target().Changes()[0].After.String() != "topic.txt" {
		t.Fatal("merge commit did not use its first parent")
	}
}

func TestIntegrationLiveSourceLinkedWorktreeAndDistinctEqualRoots(t *testing.T) {
	root := reviewCaptureRepository(t)
	linked := filepath.Join(t.TempDir(), "linked")
	reviewGit(t, root, "worktree", "add", "-b", "linked", linked)
	reader := openTestLiveSource(t, linked, domain.LiveSourceStage, "")
	readTestLiveSource(t, reader, domain.LiveSourceIndex, "tracked.txt", "second\n")
	root2 := reviewCaptureRepository(t)
	first := openTestLiveSource(t, root, domain.LiveSourceHead, "")
	second := openTestLiveSource(t, root2, domain.LiveSourceHead, "")
	if first.Root() == second.Root() {
		t.Fatal("equal-content roots collapsed into one project")
	}
}

func TestIntegrationLiveSourceNonGitWorkspaceAndImages(t *testing.T) {
	root := t.TempDir()
	writeReviewFile(t, filepath.Join(root, ".gitignore"), "ignored.txt\n")
	writeReviewFile(t, filepath.Join(root, "ignored.txt"), "ignore\n")
	images := map[string][]byte{
		"image.png":  []byte("\x89PNG\r\n\x1a\n\x00\xff"),
		"image.jpg":  {0xff, 0xd8, 0xff, 0x00},
		"image.webp": []byte("RIFF0000WEBP\x00\xff"),
		"other.bin":  {0, 0xff, 0x01},
	}
	for path, data := range images {
		if err := os.WriteFile(filepath.Join(root, path), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reader := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")
	for path, data := range images {
		safe, _ := ports.NewSafeRelativePath(path)
		file, err := reader.Read(context.Background(), domain.LiveSourceWorktree, safe)
		if err != nil || file.IsText() || !bytes.Equal(file.Bytes(), data) {
			t.Fatalf("binary %s: %v", path, err)
		}
	}
	writeReviewFile(t, filepath.Join(root, "image.png"), "invalid PNG")
	path, _ := ports.NewSafeRelativePath("image.png")
	_, err := reader.Read(context.Background(), domain.LiveSourceWorktree, path)
	assertLiveError(t, err, ports.LiveSourceUnsupported)
	empty := openTestLiveSource(t, t.TempDir(), domain.LiveSourceWorkspace, "")
	if !empty.Target().NoChange() {
		t.Fatal("empty workspace was not provider-free")
	}
}

type liveCommandRecorder struct{ commands []Command }

func (runner *liveCommandRecorder) Run(ctx context.Context, command Command) (Result, error) {
	runner.commands = append(runner.commands, command.Clone())
	return NewExecRunner().Run(ctx, command)
}

func TestIntegrationLiveSourceDisablesExecutableGitPolicies(t *testing.T) {
	root := reviewCaptureRepository(t)
	marker := filepath.Join(root, "executed.txt")
	hook := filepath.Join(root, "hostile.sh")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\nprintf called > '"+marker+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	reviewGit(t, root, "config", "core.fsmonitor", hook)
	reviewGit(t, root, "config", "diff.external", hook)
	reviewGit(t, root, "config", "diff.hostile.textconv", hook)
	reviewGit(t, root, "config", "color.ui", "always")
	writeReviewFile(t, filepath.Join(root, ".gitattributes"), "*.txt diff=hostile\n")
	t.Setenv("GIT_EXTERNAL_DIFF", hook)
	t.Setenv("GIT_EXEC_PATH", root)
	runner := &liveCommandRecorder{}
	adapter, _ := NewLiveSourceAdapter(runner, nil)
	selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceDiff, "HEAD~1..HEAD")
	reader, err := adapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, root), selector)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	readTestLiveSource(t, reader, domain.LiveSourceAfter, "tracked.txt", "second\n")
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("source inspection executed a project-selected command")
	}
	for _, command := range runner.commands {
		if command.Argv()[0] != "/usr/bin/git" || command.Dir != reader.Root().String() ||
			!strings.Contains(strings.Join(command.Args, "\x00"), "--git-dir="+filepath.Join(reader.Root().String(), ".git")) {
			t.Fatalf("command used a copied or project-selected Git source: %v", command.Argv())
		}
		for _, arg := range command.Args {
			if arg == "write-tree" || arg == "checkout" || arg == "archive" || arg == "worktree" {
				t.Fatalf("source reader invoked a mutating/materializing operation: %v", command.Args)
			}
		}
	}
}

func TestIntegrationLiveSourceExecutionRejectsUnsafeGitConfig(t *testing.T) {
	for _, key := range []string{
		"diff.external", "diff.hostile.textconv", "diff.hostile.command",
		"alias.inspect", "filter.hostile.process", "credential.helper",
		"core.pager", "pager.show", "core.sshCommand", "remote.origin.vcs",
		"include.path", "includeIf.gitdir:/never/.path", "unknown.setting",
	} {
		t.Run(key, func(t *testing.T) {
			root := reviewCaptureRepository(t)
			marker := filepath.Join(root, "executed.txt")
			hook := filepath.Join(root, "hostile.sh")
			if err := os.WriteFile(hook, []byte("#!/bin/sh\nprintf called > '"+marker+"'\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			reader := openTestLiveSource(t, root, domain.LiveSourceHead, "")
			if _, err := reader.RevalidateExecution(context.Background()); err != nil {
				t.Fatal(err)
			}
			value := hook
			if key == "include.path" {
				value = "/not-admitted"
			}
			reviewGit(t, root, "config", key, value)
			_, err := reader.RevalidateExecution(context.Background())
			assertLiveError(t, err, ports.LiveSourceUnsafe)
			readTestLiveSource(t, reader, domain.LiveSourceAfter, "tracked.txt", "second\n")
			if _, err := os.Lstat(marker); !os.IsNotExist(err) {
				t.Fatal("configuration admission executed a project-selected command")
			}
		})
	}
	t.Run("worktree-config", func(t *testing.T) {
		root := reviewCaptureRepository(t)
		reader := openTestLiveSource(t, root, domain.LiveSourceStage, "")
		reviewGit(t, root, "config", "extensions.worktreeConfig", "true")
		reviewGit(t, root, "config", "--worktree", "diff.hostile.textconv", "/not-admitted")
		_, err := reader.RevalidateExecution(context.Background())
		assertLiveError(t, err, ports.LiveSourceUnsafe)
	})
	t.Run("safe-data", func(t *testing.T) {
		root := reviewCaptureRepository(t)
		for key, value := range map[string]string{
			"remote.origin.url":   "https://example.invalid/source.git",
			"remote.origin.fetch": "+refs/heads/*:refs/remotes/origin/*",
			"branch.main.remote":  "origin", "branch.main.merge": "refs/heads/main",
			"core.hooksPath": "/not-used", "core.fsmonitor": "/not-used",
		} {
			reviewGit(t, root, "config", key, value)
		}
		reader := openTestLiveSource(t, root, domain.LiveSourceHead, "")
		if _, err := reader.RevalidateExecution(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestIntegrationLiveSourceRejectsRootAndConfigReplacement(t *testing.T) {
	t.Run("support-symlink", func(t *testing.T) {
		root := t.TempDir()
		writeReviewFile(t, filepath.Join(root, ".gitignore"), "ignored.txt\n")
		reader := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")
		if err := os.Symlink(".gitignore", filepath.Join(root, "ignored.txt")); err != nil {
			t.Fatal(err)
		}
		path, _ := ports.NewSafeRelativePath("ignored.txt")
		_, err := reader.Read(context.Background(), domain.LiveSourceWorktree, path)
		assertLiveError(t, err, ports.LiveSourceUnsafe)
	})
	t.Run("root", func(t *testing.T) {
		root := reviewCaptureRepository(t)
		reader := openTestLiveSource(t, root, domain.LiveSourceHead, "")
		if err := os.Rename(root, root+"-moved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		path, _ := ports.NewSafeRelativePath("tracked.txt")
		_, err := reader.Read(context.Background(), domain.LiveSourceAfter, path)
		assertLiveError(t, err, ports.LiveSourceUnsafe)
	})
	t.Run("config", func(t *testing.T) {
		root := reviewCaptureRepository(t)
		reader := openTestLiveSource(t, root, domain.LiveSourceHead, "")
		config := filepath.Join(root, ".git", "config")
		if err := os.Rename(config, config+".original"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("config.original", config); err != nil {
			t.Fatal(err)
		}
		path, _ := ports.NewSafeRelativePath("tracked.txt")
		_, err := reader.Read(context.Background(), domain.LiveSourceAfter, path)
		assertLiveError(t, err, ports.LiveSourceUnsafe)
	})
}

func TestLiveSourceObjectInventoryRejectsUnsafePathsAndModes(t *testing.T) {
	oid := strings.Repeat("a", 40)
	for _, test := range []struct {
		name  string
		data  string
		index bool
		code  ports.LiveSourceErrorCode
	}{
		{"symlink", "120000 blob " + oid + "\tlink\x00", false, ports.LiveSourceUnsafe},
		{"conflict", "100644 " + oid + " 1\tfile.txt\x00", true, ports.LiveSourceConflict},
		{"traversal", "100644 blob " + oid + "\t../outside\x00", false, ports.LiveSourceUnsafe},
		{"case-collision", "100644 blob " + oid + "\tFILE\x00100644 blob " + oid + "\tfile\x00", false, ports.LiveSourceUnsafe},
		{"unicode-alias", "100644 blob " + oid + "\te\u0301.txt\x00", false, ports.LiveSourceUnsafe},
		{"truncated", "100644 blob " + oid + "\tfile", false, ports.LiveSourceInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := liveObjectEntries([]byte(test.data), test.index, liveExcluded)
			assertLiveError(t, err, test.code)
		})
	}
}

func TestIntegrationLiveSourceMissingObjectsAndUnboundedContent(t *testing.T) {
	root := reviewCaptureRepository(t)
	payload := bytes.Repeat([]byte("complete source line\n"), defaultMaxStdoutBytes/20+2)
	if err := os.WriteFile(filepath.Join(root, "large.txt"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	reviewGit(t, root, "add", "large.txt")
	reviewGit(t, root, "commit", "-m", "large source")
	reader := openTestLiveSource(t, root, domain.LiveSourceHead, "")
	path, _ := ports.NewSafeRelativePath("large.txt")
	file, err := reader.Read(context.Background(), domain.LiveSourceAfter, path)
	if err != nil || len(file.Bytes()) <= defaultMaxStdoutBytes || !bytes.Equal(file.Bytes(), payload) {
		t.Fatalf("source body was bounded or incomplete: %v", err)
	}
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, "large.txt"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	live := openTestLiveSource(t, workspace, domain.LiveSourceWorkspace, "")
	file, err = live.Read(context.Background(), domain.LiveSourceWorktree, path)
	if err != nil || !bytes.Equal(file.Bytes(), payload) {
		t.Fatalf("worktree source body was bounded or incomplete: %v", err)
	}
	blob := reviewGitOutput(t, root, "rev-parse", "HEAD:tracked.txt")
	if err := os.Remove(filepath.Join(root, ".git", "objects", blob[:2], blob[2:])); err != nil {
		t.Fatal(err)
	}
	path, _ = ports.NewSafeRelativePath("tracked.txt")
	_, err = reader.Read(context.Background(), domain.LiveSourceAfter, path)
	assertLiveError(t, err, ports.LiveSourceUnavailable)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = reader.List(ctx, domain.LiveSourceAfter)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("lost cancellation: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = reader.List(context.Background(), domain.LiveSourceAfter)
	assertLiveError(t, err, ports.LiveSourceUnavailable)
}

func TestIntegrationLiveSourceInventoriesPreserveSourceSizePolicy(t *testing.T) {
	root := reviewCaptureRepository(t)
	name := strings.Repeat("long", 50) + ".txt"
	writeReviewFile(t, filepath.Join(root, name), "source\n")
	reviewGit(t, root, "add", name)
	runner := NewExecRunner()
	runner.MaxStdoutBytes = 64 // Commit IDs fit; source path records do not.
	adapter, err := NewLiveSourceAdapter(runner, nil)
	if err != nil {
		t.Fatal(err)
	}
	selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceStage, "")
	reader, err := adapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, root), selector)
	if err != nil {
		t.Fatalf("control-stream cap limited the source inventory: %v", err)
	}
	defer reader.Close()
	readTestLiveSource(t, reader, domain.LiveSourceIndex, name, "source\n")
	workspace := t.TempDir()
	for i := 0; i < 273; i++ {
		writeReviewFile(t, filepath.Join(workspace, fmt.Sprintf("file-%03d.txt", i)), "source\n")
	}
	files := openTestLiveSource(t, workspace, domain.LiveSourceWorkspace, "")
	if len(files.Target().Changes()) != 273 {
		t.Fatal("directory enumeration discarded a later batch")
	}
}

func TestIntegrationLiveSourceExcludesConfiguredCredentialRoots(t *testing.T) {
	for _, names := range [][2]string{{"named-profile", "NAMED-PROFILE"}, {"cafe\u0301-profile", "café-profile"}} {
		t.Run(names[0], func(t *testing.T) {
			root := reviewCaptureRepository(t)
			home := filepath.Join(root, names[0])
			if err := os.Mkdir(home, 0o700); err != nil {
				t.Fatal(err)
			}
			writeReviewFile(t, filepath.Join(home, "auth.json"), "private fixture\n")
			reviewGit(t, root, "config", "core.precomposeUnicode", "true")
			reviewGit(t, root, "add", names[0]+"/auth.json")
			reviewGit(t, root, "commit", "-m", "profile fixture")
			// A Git path can spell the same configured home differently on macOS.
			indexed := norm.NFC.String(names[0])
			if names[1] != indexed {
				object := reviewGitOutput(t, root, "rev-parse", "HEAD:"+indexed+"/auth.json")
				reviewGit(t, root, "update-index", "--force-remove", indexed+"/auth.json")
				reviewGit(t, root, "update-index", "--add", "--cacheinfo", "100644,"+object+","+names[1]+"/auth.json")
				reviewGit(t, root, "commit", "-m", "profile path alias")
			}
			originalInfo, err := os.Stat(home)
			if err != nil {
				t.Fatal(err)
			}
			aliasInfo, err := os.Stat(filepath.Join(root, names[1]))
			if err != nil || !os.SameFile(originalInfo, aliasInfo) {
				t.Fatalf("profile spellings are not filesystem aliases: %v", err)
			}
			canonicalHome, err := filepath.EvalSymlinks(home)
			if err != nil {
				t.Fatal(err)
			}
			protected, err := ports.NewAnchoredRoot(canonicalHome)
			if err != nil {
				t.Fatal(err)
			}
			aliasHome := filepath.Join(t.TempDir(), "profile-link")
			if err := os.Symlink(protected.String(), aliasHome); err != nil {
				t.Fatal(err)
			}
			protected, err = ports.NewAnchoredRoot(aliasHome)
			if err != nil {
				t.Fatal(err)
			}
			adapter, err := NewLiveSourceAdapter(NewExecRunner(), []ports.AnchoredRoot{protected})
			if err != nil {
				t.Fatal(err)
			}
			for _, test := range []struct {
				scope domain.LiveSourceScope
				value string
				side  domain.LiveSourceSide
			}{
				{domain.LiveSourceWorkspace, "", domain.LiveSourceWorktree},
				{domain.LiveSourceStage, "", domain.LiveSourceIndex},
				{domain.LiveSourceHead, "", domain.LiveSourceAfter},
				{domain.LiveSourceCommit, "HEAD", domain.LiveSourceAfter},
				{domain.LiveSourceDiff, "HEAD~1..HEAD", domain.LiveSourceAfter},
			} {
				selector, _ := ports.NewLiveSourceSelector(test.scope, test.value)
				reader, err := adapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, root), selector)
				if err != nil {
					t.Fatal(err)
				}
				paths, err := reader.List(context.Background(), test.side)
				if err != nil {
					t.Fatal(err)
				}
				for _, path := range paths {
					if strings.HasPrefix(norm.NFC.String(strings.ToLower(path.String())), norm.NFC.String(strings.ToLower(names[0]))+"/") {
						t.Fatalf("credential root entered %s source inventory", test.scope)
					}
				}
				if test.scope == domain.LiveSourceCommit || test.scope == domain.LiveSourceDiff {
					if !reader.Target().NoChange() {
						t.Fatal("credential-only transition acquired review candidates")
					}
				}
				path, _ := ports.NewSafeRelativePath(names[0] + "/auth.json")
				_, err = reader.Read(context.Background(), test.side, path)
				assertLiveError(t, err, ports.LiveSourceUnsafe)
				alias, _ := ports.NewSafeRelativePath(names[1] + "/auth.json")
				_, err = reader.Read(context.Background(), test.side, alias)
				assertLiveError(t, err, ports.LiveSourceUnsafe)
				if err := reader.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestIntegrationLiveSourceRejectsProtectedGitDirectory(t *testing.T) {
	protected := reviewCaptureRepository(t)
	writeReviewFile(t, filepath.Join(protected, "tracked.txt"), "private Git fixture\n")
	reviewGit(t, protected, "add", "tracked.txt")
	reviewGit(t, protected, "commit", "-m", "private fixture")
	canonical, err := filepath.EvalSymlinks(protected)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"source", "git", "common"} {
		t.Run(kind, func(t *testing.T) {
			root := protected
			if kind != "source" {
				// Keep the external Git anchors under one test-owned parent.
				// Pointer traversal verifies that parent on every read.
				root = filepath.Join(filepath.Dir(protected), kind+"-worktree")
				if err := os.Mkdir(root, 0700); err != nil {
					t.Fatal(err)
				}
				gitDir := filepath.Join(canonical, ".git")
				if kind == "common" {
					admin := filepath.Join(filepath.Dir(protected), "common-admin")
					if err := os.Mkdir(admin, 0700); err != nil {
						t.Fatal(err)
					}
					gitDir, err = filepath.EvalSymlinks(admin)
					if err != nil {
						t.Fatal(err)
					}
					writeReviewFile(t, filepath.Join(admin, "commondir"), filepath.Join(canonical, ".git")+"\n")
					writeReviewFile(t, filepath.Join(admin, "HEAD"), reviewGitOutput(t, protected, "rev-parse", "HEAD")+"\n")
				}
				writeReviewFile(t, filepath.Join(root, ".git"), "gitdir: "+gitDir+"\n")
			}
			// Verify the fixture is usable before applying its protected-root policy.
			baseline := openTestLiveSource(t, root, domain.LiveSourceHead, "")
			readTestLiveSource(t, baseline, domain.LiveSourceAfter, "tracked.txt", "private Git fixture\n")
			adapter, err := NewLiveSourceAdapter(NewExecRunner(), []ports.AnchoredRoot{mustAnchoredRoot(t, protected)})
			if err != nil {
				t.Fatal(err)
			}
			selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceHead, "")
			reader, err := adapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, root), selector)
			if err == nil {
				defer reader.Close()
				t.Fatal("protected source binding was admitted")
			}
			assertLiveError(t, err, ports.LiveSourceUnsafe)
		})
	}
}

func TestIntegrationLiveSourceRejectsAlternateObjectStores(t *testing.T) {
	t.Run("after-admission", func(t *testing.T) {
		root := reviewCaptureRepository(t)
		linked := filepath.Join(t.TempDir(), "linked")
		reviewGit(t, root, "worktree", "add", "-b", "alternate-linked", linked)
		reader := openTestLiveSource(t, linked, domain.LiveSourceHead, "")
		readTestLiveSource(t, reader, domain.LiveSourceAfter, "tracked.txt", "second\n")
		writeReviewFile(t, filepath.Join(root, ".git", "objects", "info", "alternates"), "")
		path, _ := ports.NewSafeRelativePath("tracked.txt")
		_, err := reader.Read(context.Background(), domain.LiveSourceAfter, path)
		assertLiveError(t, err, ports.LiveSourceUnsafe)
		_, err = reader.List(context.Background(), domain.LiveSourceAfter)
		assertLiveError(t, err, ports.LiveSourceUnsafe)
	})
	protected := reviewCaptureRepository(t)
	writeReviewFile(t, filepath.Join(protected, "private.txt"), "alternate private fixture\n")
	reviewGit(t, protected, "add", "private.txt")
	reviewGit(t, protected, "commit", "-m", "private alternate")
	oid := reviewGitOutput(t, protected, "rev-parse", "HEAD:private.txt")
	canonical, err := filepath.EvalSymlinks(protected)
	if err != nil {
		t.Fatal(err)
	}
	root := reviewCaptureRepository(t)
	writeReviewFile(t, filepath.Join(root, ".git", "objects", "info", "alternates"), filepath.Join(canonical, ".git", "objects")+"\n")
	reviewGit(t, root, "update-index", "--add", "--cacheinfo", "100644,"+oid+",external.txt")
	if got := reviewGitOutput(t, root, "cat-file", "blob", oid); got != "alternate private fixture" {
		t.Fatalf("alternate fixture unavailable: %q", got)
	}
	adapter, err := NewLiveSourceAdapter(NewExecRunner(), []ports.AnchoredRoot{mustAnchoredRoot(t, protected)})
	if err != nil {
		t.Fatal(err)
	}
	selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceStage, "")
	reader, err := adapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, root), selector)
	if err == nil {
		defer reader.Close()
		path, _ := ports.NewSafeRelativePath("external.txt")
		file, readErr := reader.Read(context.Background(), domain.LiveSourceIndex, path)
		if readErr == nil && string(file.Bytes()) == "alternate private fixture\n" {
			t.Fatal("protected alternate object was admitted")
		}
		t.Fatalf("alternate source was admitted: %v", readErr)
	}
	assertLiveError(t, err, ports.LiveSourceUnsafe)
}

func TestIntegrationLiveSourceRejectsGitDirectoryReplacement(t *testing.T) {
	root := reviewCaptureRepository(t)
	reader := openTestLiveSource(t, root, domain.LiveSourceHead, "")
	gitDir := filepath.Join(root, ".git")
	if err := os.Rename(gitDir, gitDir+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(gitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := reader.List(context.Background(), domain.LiveSourceAfter)
	assertLiveError(t, err, ports.LiveSourceUnsafe)
	path, _ := ports.NewSafeRelativePath("tracked.txt")
	_, err = reader.Read(context.Background(), domain.LiveSourceAfter, path)
	assertLiveError(t, err, ports.LiveSourceUnsafe)
}

func TestIntegrationLiveSourceNonGitBoundaries(t *testing.T) {
	t.Run("unsafe-root", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Chmod(root, 0o770); err != nil {
			t.Fatal(err)
		}
		adapter, err := NewLiveSourceAdapter(NewExecRunner(), nil)
		if err != nil {
			t.Fatal(err)
		}
		selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
		reader, err := adapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, root), selector)
		if err == nil {
			defer reader.Close()
			t.Fatal("unsafe root was admitted")
		}
		assertLiveError(t, err, ports.LiveSourceUnsafe)
	})
	for _, test := range []struct {
		scope domain.LiveSourceScope
		value string
	}{
		{domain.LiveSourceStage, ""}, {domain.LiveSourceHead, ""},
		{domain.LiveSourceCommit, "HEAD"}, {domain.LiveSourceDiff, "HEAD~1..HEAD"},
	} {
		t.Run(string(test.scope), func(t *testing.T) {
			adapter, err := NewLiveSourceAdapter(NewExecRunner(), nil)
			if err != nil {
				t.Fatal(err)
			}
			selector, _ := ports.NewLiveSourceSelector(test.scope, test.value)
			_, err = adapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, t.TempDir()), selector)
			assertLiveError(t, err, ports.LiveSourceRevision)
		})
	}
	for _, kind := range []string{"symlink", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "selected")
			if kind == "symlink" {
				if err := os.Symlink("missing", path); err != nil {
					t.Fatal(err)
				}
			} else if err := unix.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
			adapter, err := NewLiveSourceAdapter(NewExecRunner(), nil)
			if err != nil {
				t.Fatal(err)
			}
			selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
			_, err = adapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, root), selector)
			assertLiveError(t, err, ports.LiveSourceUnsafe)
		})
	}
}

func TestIntegrationLiveSourceNonGitIgnoreAdmission(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "folder"), 0o700); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{
		".gitignore": "ignored.txt\n", ".mulgaeignore": "keep.txt\n",
		"keep.txt": "kept\n", "ignored.txt": "ignored\n",
		"folder/.gitignore": "*.tmp\n!keep.tmp\n", "folder/ignored.txt": "ignored\n",
		"folder/drop.tmp": "ignored\n", "folder/keep.tmp": "kept\n", "folder/plain.txt": "kept\n",
	} {
		writeReviewFile(t, filepath.Join(root, path), body)
	}
	reader := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")
	paths, err := reader.List(context.Background(), domain.LiveSourceWorktree)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, path := range paths {
		names = append(names, path.String())
	}
	expected := []string{".gitignore", ".mulgaeignore", "folder/.gitignore", "folder/keep.tmp", "folder/plain.txt", "keep.txt"}
	if !reflect.DeepEqual(names, expected) {
		t.Fatalf("non-Git ignore selection: %v", names)
	}
	readTestLiveSource(t, reader, domain.LiveSourceWorktree, "ignored.txt", "ignored\n")
	for _, test := range []struct {
		name, content string
		code          ports.LiveSourceErrorCode
	}{
		{"oversized", strings.Repeat("a", (256<<10)+1), ports.LiveSourceUnsafe},
		{"invalid-utf8", "\xff", ports.LiveSourceUnsafe},
		{"nul", "\x00", ports.LiveSourceUnsafe},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReviewFile(t, filepath.Join(root, ".gitignore"), test.content)
			adapter, _ := NewLiveSourceAdapter(NewExecRunner(), nil)
			selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
			_, err := adapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, root), selector)
			assertLiveError(t, err, test.code)
		})
	}
}

func TestIntegrationLiveSourceSkipsNestedRepositoriesAndGitlinks(t *testing.T) {
	root := reviewCaptureRepository(t)
	nested := filepath.Join(root, "nested")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	reviewGit(t, nested, "init")
	reviewGit(t, nested, "config", "user.name", "Test")
	reviewGit(t, nested, "config", "user.email", "test@example.invalid")
	writeReviewFile(t, filepath.Join(nested, "source.txt"), "nested\n")
	reviewGit(t, nested, "add", "source.txt")
	reviewGit(t, nested, "commit", "-m", "nested fixture")
	workspace := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")
	for _, change := range workspace.Target().Changes() {
		if strings.HasPrefix(change.After.String(), "nested/") {
			t.Fatal("nested repository became a workspace candidate")
		}
	}
	object := reviewGitOutput(t, root, "rev-parse", "HEAD")
	reviewGit(t, root, "update-index", "--add", "--cacheinfo", "160000,"+object+",vendor/lib")
	stage := openTestLiveSource(t, root, domain.LiveSourceStage, "")
	if !stage.Target().NoChange() {
		t.Fatal("gitlink-only transition acquired file candidates")
	}
	path, _ := ports.NewSafeRelativePath("vendor/lib")
	_, err := stage.Read(context.Background(), domain.LiveSourceIndex, path)
	assertLiveError(t, err, ports.LiveSourceUnavailable)
	reviewGit(t, root, "commit", "-m", "gitlink fixture")
	head := openTestLiveSource(t, root, domain.LiveSourceHead, "")
	for _, change := range head.Target().Changes() {
		if change.After == path {
			t.Fatal("gitlink became a committed file candidate")
		}
	}
}

func TestIntegrationLiveSourceRenameAcrossProtectedBoundary(t *testing.T) {
	for _, into := range []bool{true, false} {
		root := reviewCaptureRepository(t)
		home := filepath.Join(root, "named-profile")
		if err := os.Mkdir(home, 0o700); err != nil {
			t.Fatal(err)
		}
		from, to, kind := "tracked.txt", "named-profile/source.txt", "deleted"
		if !into {
			from, to, kind = "named-profile/source.txt", "public.txt", "added"
			writeReviewFile(t, filepath.Join(root, from), "fixture\n")
			reviewGit(t, root, "add", from)
			reviewGit(t, root, "commit", "-m", "protected rename base")
		}
		reviewGit(t, root, "mv", "--", from, to)
		canonical, err := filepath.EvalSymlinks(home)
		if err != nil {
			t.Fatal(err)
		}
		protected, _ := ports.NewAnchoredRoot(canonical)
		adapter, err := NewLiveSourceAdapter(NewExecRunner(), []ports.AnchoredRoot{protected})
		if err != nil {
			t.Fatal(err)
		}
		selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceStage, "")
		reader, err := adapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, root), selector)
		if err != nil {
			t.Fatal(err)
		}
		changes := reader.Target().Changes()
		if len(changes) != 1 || changes[0].Kind != kind ||
			into && (changes[0].Before.String() != from || changes[0].After.Valid()) ||
			!into && (changes[0].After.String() != to || changes[0].Before.Valid()) {
			t.Fatalf("protected rename endpoint escaped: %+v", changes)
		}
		if err := reader.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIntegrationLiveSourceSideAvailability(t *testing.T) {
	root := reviewCaptureRepository(t)
	writeReviewFile(t, filepath.Join(root, "tracked.txt"), "changed\n")
	reviewGit(t, root, "add", "tracked.txt")
	reviewGit(t, root, "commit", "-m", "second commit")
	path, _ := ports.NewSafeRelativePath("tracked.txt")
	for _, test := range []struct {
		scope domain.LiveSourceScope
		value string
		sides []domain.LiveSourceSide
	}{
		{domain.LiveSourceWorkspace, "", []domain.LiveSourceSide{domain.LiveSourceWorktree}},
		{domain.LiveSourceStage, "", []domain.LiveSourceSide{domain.LiveSourceBefore, domain.LiveSourceIndex}},
		{domain.LiveSourceHead, "", []domain.LiveSourceSide{domain.LiveSourceAfter}},
		{domain.LiveSourceCommit, "HEAD", []domain.LiveSourceSide{domain.LiveSourceBefore, domain.LiveSourceAfter}},
		{domain.LiveSourceDiff, "HEAD~1..HEAD", []domain.LiveSourceSide{domain.LiveSourceBefore, domain.LiveSourceAfter}},
	} {
		reader := openTestLiveSource(t, root, test.scope, test.value)
		for _, side := range []domain.LiveSourceSide{domain.LiveSourceWorktree, domain.LiveSourceIndex, domain.LiveSourceBefore, domain.LiveSourceAfter, "unknown"} {
			available := false
			for _, allowed := range test.sides {
				available = available || side == allowed
			}
			_, listErr := reader.List(context.Background(), side)
			_, readErr := reader.Read(context.Background(), side, path)
			if available {
				if listErr != nil || readErr != nil {
					t.Fatalf("available %s/%s: %v; %v", test.scope, side, listErr, readErr)
				}
			} else {
				assertLiveError(t, listErr, ports.LiveSourceInvalid)
				assertLiveError(t, readErr, ports.LiveSourceInvalid)
			}
		}
	}
}

func TestIntegrationLiveSourceConcurrentReadsAndClose(t *testing.T) {
	t.Run("racing", func(t *testing.T) {
		root := canonicalTestRoot(t, reviewCaptureRepository(t))
		reader := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")
		path, _ := ports.NewSafeRelativePath("tracked.txt")
		start := make(chan struct{})
		ready := make(chan struct{}, 8)
		var group sync.WaitGroup
		for i := 0; i < 8; i++ {
			group.Add(1)
			go func() {
				defer group.Done()
				<-start
				_, err := reader.Read(context.Background(), domain.LiveSourceWorktree, path)
				if err != nil {
					assertLiveError(t, err, ports.LiveSourceUnavailable)
				}
				ready <- struct{}{}
				if err := reader.AdmitPath(context.Background(), domain.LiveSourceWorktree, path); err != nil {
					assertLiveError(t, err, ports.LiveSourceUnavailable)
				}
				_, err = reader.List(context.Background(), domain.LiveSourceWorktree)
				if err != nil {
					assertLiveError(t, err, ports.LiveSourceUnavailable)
				}
			}()
		}
		close(start)
		<-ready
		if err := reader.Close(); err != nil {
			t.Fatal(err)
		}
		group.Wait()
	})
	t.Run("round-then-close", func(t *testing.T) {
		root := canonicalTestRoot(t, reviewCaptureRepository(t))
		reader := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")
		path, _ := ports.NewSafeRelativePath("tracked.txt")
		if err := reader.AdmitPath(context.Background(), domain.LiveSourceWorktree, path); err != nil {
			t.Fatal(err)
		}
		file, err := reader.Read(context.Background(), domain.LiveSourceWorktree, path)
		if err != nil || string(file.Bytes()) != "second\n" {
			t.Fatalf("synchronized read round = %q %v", file.Bytes(), err)
		}
		if _, err := reader.List(context.Background(), domain.LiveSourceWorktree); err != nil {
			t.Fatal(err)
		}
		if err := reader.Close(); err != nil {
			t.Fatal(err)
		}
		_, err = reader.Read(context.Background(), domain.LiveSourceWorktree, path)
		assertLiveError(t, err, ports.LiveSourceUnavailable)
		err = reader.AdmitPath(context.Background(), domain.LiveSourceWorktree, path)
		assertLiveError(t, err, ports.LiveSourceUnavailable)
		if _, err = reader.List(context.Background(), domain.LiveSourceWorktree); err == nil {
			t.Fatal("closed reader kept admitting workspace paths")
		}
	})
}

func TestIntegrationLiveSourceRejectsUnsafeAndUnavailableSources(t *testing.T) {
	for _, test := range []struct {
		name    string
		prepare func(*testing.T, string)
		scope   domain.LiveSourceScope
		value   string
		code    ports.LiveSourceErrorCode
	}{
		{"broken-head", func(t *testing.T, root string) {
			ref := reviewGitOutput(t, root, "symbolic-ref", "HEAD")
			writeReviewFile(t, filepath.Join(root, ".git", filepath.FromSlash(ref)), strings.Repeat("f", 40)+"\n")
		}, domain.LiveSourceStage, "", ports.LiveSourceRevision},
		{"missing-revision", func(*testing.T, string) {}, domain.LiveSourceCommit, "missing", ports.LiveSourceRevision},
		{"selected-symlink", func(t *testing.T, root string) {
			if err := os.Symlink("tracked.txt", filepath.Join(root, "link")); err != nil {
				t.Fatal(err)
			}
		}, domain.LiveSourceWorkspace, "", ports.LiveSourceUnsafe},
		{"selected-fifo", func(t *testing.T, root string) {
			if err := os.Remove(filepath.Join(root, "tracked.txt")); err != nil {
				t.Fatal(err)
			}
			if err := unix.Mkfifo(filepath.Join(root, "tracked.txt"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, domain.LiveSourceWorkspace, "", ports.LiveSourceUnsafe},
		{"conflict", func(t *testing.T, root string) {
			reviewGit(t, root, "checkout", "-b", "conflict")
			writeReviewFile(t, filepath.Join(root, "tracked.txt"), "conflict\n")
			reviewGit(t, root, "commit", "-am", "conflict")
			reviewGit(t, root, "checkout", "-b", "other", "HEAD~1")
			writeReviewFile(t, filepath.Join(root, "tracked.txt"), "other\n")
			reviewGit(t, root, "commit", "-am", "other")
			// A nonzero merge result creates the genuine unmerged index fixture.
			_, _ = (NewExecRunner()).Run(context.Background(), Command{Dir: root, Args: []string{"merge", "conflict"}})
		}, domain.LiveSourceStage, "", ports.LiveSourceConflict},
		{"unrelated-triple-dot", func(t *testing.T, root string) {
			reviewGit(t, root, "branch", "original")
			reviewGit(t, root, "checkout", "--orphan", "unrelated")
			reviewGit(t, root, "commit", "-m", "unrelated root")
		}, domain.LiveSourceDiff, "original...unrelated", ports.LiveSourceNoMergeBase},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := reviewCaptureRepository(t)
			test.prepare(t, root)
			selector, err := ports.NewLiveSourceSelector(test.scope, test.value)
			if err != nil {
				t.Fatal(err)
			}
			adapter, _ := NewLiveSourceAdapter(NewExecRunner(), nil)
			reader, err := adapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, root), selector)
			if reader != nil {
				_ = reader.Close()
			}
			assertLiveError(t, err, test.code)
		})
	}
}

func liveTreeState(t *testing.T, root string) map[string]string {
	t.Helper()
	state := make(map[string]string)
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		identity := fmt.Sprintf("%s", info.Mode())
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			identity += fmt.Sprintf(":%x", sha256.Sum256(data))
		}
		state[relative] = identity
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return state
}

func TestIntegrationLiveSourceNonGitIgnoreMatchesGit(t *testing.T) {
	for _, test := range []struct {
		name  string
		rules string
		files map[string]string
	}{
		{"empty-patterns", "!\n/\n!/\n! \n/ \n", map[string]string{"kept.txt": "", "nested/kept.txt": ""}},
		{"classes", "*.[oa]\nfile[0-9].txt\n[!x]note.txt\n", map[string]string{"main.o": "", "main.a": "", "main.c": "", "file2.txt": "", "filex.txt": "", "ynote.txt": "", "xnote.txt": ""}},
		{"escapes", "\\!important.txt\n\\#notes.txt\nliteral\\*star.txt\n한국.txt\n", map[string]string{"!important.txt": "", "#notes.txt": "", "literal*star.txt": "", "literalXstar.txt": "", "한국.txt": "", "kept.txt": ""}},
		{"escaped-separator", "vendor\\/local\n", map[string]string{"vendor/local/drop.txt": "", "vendor/other/keep.txt": "", "nested/vendor/local/keep.txt": ""}},
		{"escaped-directory-separator", "vendor\\/local/\n", map[string]string{"vendor/local/drop.txt": "", "vendor/other/keep.txt": "", "nested/vendor/local/keep.txt": ""}},
		{"escaped-glob-separator", "vendor\\/**\n", map[string]string{"vendor/local/drop.txt": "", "vendor/other/drop.txt": "", "nested/vendor/local/keep.txt": ""}},
		{"trailing-escaped-separator", "cache\\/\n", map[string]string{"cache/keep.txt": "", "nested/cache/keep.txt": "", "kept.txt": ""}},
		{"byte-wildcard", "?.txt\n", map[string]string{"a.txt": "", "é.txt": "", "한국.txt": ""}},
		{"newline-wildcard", "*.tmp\n?.txt\n", map[string]string{"drop\n.tmp": "", "\n.txt": "", "kept.txt": ""}},
		{"trailing-spaces", "drop.txt   \n", map[string]string{"drop.txt": "", "keep.txt": ""}},
		{"directory-only", "cache/\n", map[string]string{"cache": "", "nested/cache/drop.txt": "", "nested/keep.txt": ""}},
		{"excluded-parent", "build/\n!build/keep.txt\n", map[string]string{"build/keep.txt": "", "build/.gitignore": "!keep.txt\n", "keep.txt": ""}},
		{"recursive", "**/generated.txt\nsrc/**/skip.txt\n", map[string]string{"generated.txt": "", "nested/generated.txt": "", "src/skip.txt": "", "src/deep/skip.txt": "", "src/keep.txt": ""}},
		{"nested-negation", "*.tmp\n", map[string]string{"drop.tmp": "", "nested/drop.tmp": "", "nested/keep.tmp": "", "nested/.gitignore": "!keep.tmp\n"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			gitRoot, root := t.TempDir(), t.TempDir()
			reviewGit(t, gitRoot, "init")
			files := make(map[string]string, len(test.files)+1)
			files[".gitignore"] = test.rules
			for name, body := range test.files {
				files[name] = body
			}
			for _, fixture := range []string{gitRoot, root} {
				for name, body := range files {
					path := filepath.Join(fixture, name)
					if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
						t.Fatal(err)
					}
					writeReviewFile(t, path, body)
				}
			}
			command := exec.Command("/usr/bin/git", "-c", "core.excludesFile=/dev/null", "ls-files", "--others", "--exclude-standard", "-z")
			command.Dir = gitRoot
			output, err := command.Output()
			if err != nil {
				t.Fatal(err)
			}
			want := strings.Split(strings.TrimSuffix(string(output), "\x00"), "\x00")
			reader := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")
			paths, err := reader.List(context.Background(), domain.LiveSourceWorktree)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, path := range paths {
				got = append(got, path.String())
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("non-Git candidates = %q; Git candidates = %q", got, want)
			}
		})
	}
}

func TestWorkspaceIgnoreEscapedSeparatorsMatchGit(t *testing.T) {
	for count := 0; count <= 5; count++ {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			root := t.TempDir()
			reviewGit(t, root, "init")
			pattern := "vendor" + strings.Repeat(`\`, count) + "/local"
			path := "vendor" + strings.Repeat(`\`, count/2) + "/local"
			writeReviewFile(t, filepath.Join(root, ".gitignore"), pattern+"\n")
			command := exec.Command("/usr/bin/git", "-c", "core.excludesFile=/dev/null", "check-ignore", "--no-index", "--stdin", "-z")
			command.Dir, command.Stdin = root, strings.NewReader(path+"\x00")
			output, err := command.Output()
			if err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 1 {
					t.Fatal(err)
				}
			}
			rules, err := compileWorkspaceIgnore([]byte(pattern+"\n"), "")
			if err != nil {
				t.Fatal(err)
			}
			if got, want := workspaceIgnored(path, false, rules), len(output) != 0; got != want {
				t.Fatalf("pattern %q, path %q: ignored=%t; Git ignored=%t", pattern, path, got, want)
			}
		})
	}
}

// canonicalTestRoot resolves a task-owned temporary root; the default macOS
// TMPDIR crosses /var.
func canonicalTestRoot(t *testing.T, root string) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

// Unresolvable non-branch HEAD spellings must keep the typed revision
// rejection; resolvable detached and tag-backed HEADs stay admitted. The
// locality attester covers the same spellings on its own side
// (locality_darwin_test.go).
func TestIntegrationLiveSourceNonBranchHead(t *testing.T) {
	t.Run("missing-tag-head", func(t *testing.T) {
		root := canonicalTestRoot(t, reviewCaptureRepository(t))
		writeReviewFile(t, filepath.Join(root, ".git", "HEAD"), "ref: refs/tags/missing\n")
		adapter, _ := NewLiveSourceAdapter(NewExecRunner(), nil)
		selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceStage, "")
		reader, err := adapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, root), selector)
		if reader != nil {
			_ = reader.Close()
		}
		assertLiveError(t, err, ports.LiveSourceRevision)
	})
	t.Run("malformed-head", func(t *testing.T) {
		root := canonicalTestRoot(t, reviewCaptureRepository(t))
		writeReviewFile(t, filepath.Join(root, ".git", "HEAD"), "not-a-valid-head\n")
		adapter, _ := NewLiveSourceAdapter(NewExecRunner(), nil)
		selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceStage, "")
		reader, err := adapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, root), selector)
		if reader != nil {
			_ = reader.Close()
		}
		// Index inventory admission runs before revision resolution and
		// rejects the malformed repository first.
		assertLiveError(t, err, ports.LiveSourceUnavailable)
	})
	t.Run("detached-head-admits", func(t *testing.T) {
		root := canonicalTestRoot(t, reviewCaptureRepository(t))
		reviewGit(t, root, "checkout", "--quiet", "--detach")
		reader := openTestLiveSource(t, root, domain.LiveSourceStage, "")
		defer reader.Close()
		readTestLiveSource(t, reader, domain.LiveSourceIndex, "tracked.txt", "second\n")
	})
	t.Run("tag-head-admits", func(t *testing.T) {
		root := canonicalTestRoot(t, reviewCaptureRepository(t))
		reviewGit(t, root, "tag", "v1")
		writeReviewFile(t, filepath.Join(root, ".git", "HEAD"), "ref: refs/tags/v1\n")
		reader := openTestLiveSource(t, root, domain.LiveSourceStage, "")
		defer reader.Close()
		readTestLiveSource(t, reader, domain.LiveSourceIndex, "tracked.txt", "second\n")
	})
}

func TestIntegrationLiveSourceEmptyHeadSelector(t *testing.T) {
	root := canonicalTestRoot(t, t.TempDir())
	reviewGit(t, root, "init")
	adapter, _ := NewLiveSourceAdapter(NewExecRunner(), nil)
	selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceHead, "")
	reader, err := adapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, root), selector)
	if reader != nil {
		_ = reader.Close()
	}
	assertLiveError(t, err, ports.LiveSourceRevision)
}

func TestIntegrationLiveSourcePreAdmissionIgnoredSymlink(t *testing.T) {
	root := canonicalTestRoot(t, t.TempDir())
	writeReviewFile(t, filepath.Join(root, ".gitignore"), "skipped-link\n")
	writeReviewFile(t, filepath.Join(root, "anchor.txt"), "anchor\n")
	if err := os.Symlink("anchor.txt", filepath.Join(root, "skipped-link")); err != nil {
		t.Fatal(err)
	}
	reader := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")
	defer reader.Close()
	paths, err := reader.List(context.Background(), domain.LiveSourceWorktree)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(paths))
	for _, path := range paths {
		names = append(names, path.String())
	}
	if !reflect.DeepEqual(names, []string{".gitignore", "anchor.txt"}) {
		t.Fatalf("ignored symlink changed workspace selection: %v", names)
	}
	link, _ := ports.NewSafeRelativePath("skipped-link")
	_, err = reader.Read(context.Background(), domain.LiveSourceWorktree, link)
	assertLiveError(t, err, ports.LiveSourceUnsafe)
}

// The two descriptor-read predicates, observed on real stat pairs: the
// five-field stability predicate (device, inode, size, mtime, ctime) behind
// body reads, and the two-field namespace predicate (device, inode) behind
// path admission. Unchanged files stay stable, in-place modification breaks
// only stability, and namespace replacement breaks both.
func TestIntegrationLiveSourceReadStabilityGuards(t *testing.T) {
	root := canonicalTestRoot(t, t.TempDir())
	observed := func(name string) unix.Stat_t {
		file, err := os.Open(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		var stat unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
			t.Fatal(err)
		}
		return stat
	}
	path := filepath.Join(root, "stable.txt")
	writeReviewFile(t, path, "first\n")
	before := observed("stable.txt")
	if !sameStableFile(before, observed("stable.txt")) {
		t.Fatal("unchanged file was reported unstable")
	}
	writeReviewFile(t, path, "first\nsecond\n")
	if sameStableFile(before, observed("stable.txt")) {
		t.Fatal("in-place modification kept the stale stability verdict")
	}
	if !sameNamespaceFile(before, observed("stable.txt")) {
		t.Fatal("in-place modification changed namespace identity")
	}
	replacement := filepath.Join(root, "replacement.txt")
	writeReviewFile(t, replacement, "replacement\n")
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	if sameStableFile(before, observed("stable.txt")) {
		t.Fatal("namespace replacement kept the stale stability verdict")
	}
	if sameNamespaceFile(before, observed("stable.txt")) {
		t.Fatal("namespace replacement kept the stale namespace verdict")
	}
}

// Held-descriptor semantics for descriptor reads: unlink and rename-over
// keep the original bytes on the held descriptor while the reopened path
// names a different state, and in-place modification is visible through the
// held descriptor.
func TestIntegrationLiveSourceHeldDescriptorSemantics(t *testing.T) {
	root := canonicalTestRoot(t, t.TempDir())
	writeReviewFile(t, filepath.Join(root, ".gitignore"), "ignored.txt\n")
	reader, ok := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "").(*liveSourceReader)
	if !ok {
		t.Fatal("test live source is not the production reader")
	}
	defer reader.Close()
	held := func(fd int) string {
		file := os.NewFile(uintptr(fd), "held descriptor")
		defer file.Close()
		data, err := io.ReadAll(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	path, _ := ports.NewSafeRelativePath("held.txt")

	writeReviewFile(t, filepath.Join(root, "held.txt"), "original\n")
	fd, err := reader.openRegular(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "held.txt")); err != nil {
		t.Fatal(err)
	}
	if got := held(fd); got != "original\n" {
		t.Fatalf("held descriptor after unlink = %q", got)
	}

	writeReviewFile(t, filepath.Join(root, "held.txt"), "original\n")
	writeReviewFile(t, filepath.Join(root, "next.txt"), "replacement\n")
	fd, err = reader.openRegular(path)
	if err != nil {
		t.Fatal(err)
	}
	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "next.txt"), filepath.Join(root, "held.txt")); err != nil {
		t.Fatal(err)
	}
	if got := held(fd); got != "original\n" {
		t.Fatalf("held descriptor after rename-over = %q", got)
	}
	reopened, err := reader.openRegular(path)
	if err != nil {
		t.Fatal(err)
	}
	var after unix.Stat_t
	if err := unix.Fstat(reopened, &after); err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(reopened)
	if sameStableFile(before, after) {
		t.Fatal("namespace replacement was not detected against the held descriptor")
	}

	writeReviewFile(t, filepath.Join(root, "held.txt"), "mutated\n")
	fd, err = reader.openRegular(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Fstat(fd, &before); err != nil {
		t.Fatal(err)
	}
	writeReviewFile(t, filepath.Join(root, "held.txt"), "mutated\nlonger\n")
	var mutated unix.Stat_t
	if err := unix.Fstat(fd, &mutated); err != nil {
		t.Fatal(err)
	}
	if got := held(fd); got != "mutated\nlonger\n" {
		t.Fatalf("held descriptor after in-place modification = %q", got)
	}
	if sameStableFile(before, mutated) {
		t.Fatal("in-place modification was not detected against the held descriptor")
	}
}

func liveSourceTypedCode(err error) (ports.LiveSourceErrorCode, bool) {
	var typed *ports.LiveSourceError
	if errors.As(err, &typed) {
		return typed.Code(), true
	}
	return "", false
}

// For static input states, path admission and evidence reads agree on every
// path-shaped typed outcome. The decided divergence is content validation: a
// raster-extension file with an invalid signature is admitted for a provider
// tool and still fails closed with unsupported_content at Read.
func TestIntegrationLiveSourceAdmitPathParity(t *testing.T) {
	root := canonicalTestRoot(t, reviewCaptureRepository(t))
	if err := os.Mkdir(filepath.Join(root, "realdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeReviewFile(t, filepath.Join(root, "realdir", "inner.txt"), "inner\n")
	writeReviewFile(t, filepath.Join(root, "mislabeled.png"), "not a raster signature\n")
	if err := os.Mkdir(filepath.Join(root, ".mulgae"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeReviewFile(t, filepath.Join(root, ".mulgae", "state.yaml"), "private\n")

	protected := canonicalTestRoot(t, reviewCaptureRepository(t))
	credential := filepath.Join(protected, "creds")
	if err := os.Mkdir(credential, 0o700); err != nil {
		t.Fatal(err)
	}
	writeReviewFile(t, filepath.Join(credential, "auth.json"), "private\n")
	protectedAdapter, err := NewLiveSourceAdapter(NewExecRunner(), []ports.AnchoredRoot{mustAnchoredRoot(t, credential)})
	if err != nil {
		t.Fatal(err)
	}

	workspace := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")
	defer workspace.Close()
	head := openTestLiveSource(t, root, domain.LiveSourceHead, "")
	defer head.Close()
	workspaceSelector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	protectedReader, err := protectedAdapter.OpenLiveSource(context.Background(), mustAnchoredRoot(t, protected), workspaceSelector)
	if err != nil {
		t.Fatal(err)
	}
	defer protectedReader.Close()

	// Unsafe shapes appear only after admission: workspace discovery rejects
	// unignored symlinks and special files before a reader exists.
	if err := os.Symlink("tracked.txt", filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("realdir", filepath.Join(root, "aliasdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "folder"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(root, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}

	empty := ports.LiveSourceErrorCode("")
	for _, test := range []struct {
		name      string
		reader    ports.LiveSourceReader
		side      domain.LiveSourceSide
		path      string
		wantAdmit ports.LiveSourceErrorCode
		wantRead  ports.LiveSourceErrorCode
	}{
		{name: "regular", reader: workspace, side: domain.LiveSourceWorktree, path: "tracked.txt"},
		{name: "symlink", reader: workspace, side: domain.LiveSourceWorktree, path: "linked", wantAdmit: ports.LiveSourceUnsafe, wantRead: ports.LiveSourceUnsafe},
		{name: "symlinked-component", reader: workspace, side: domain.LiveSourceWorktree, path: "aliasdir/inner.txt", wantAdmit: ports.LiveSourceUnsafe, wantRead: ports.LiveSourceUnsafe},
		{name: "directory", reader: workspace, side: domain.LiveSourceWorktree, path: "folder", wantAdmit: ports.LiveSourceUnsafe, wantRead: ports.LiveSourceUnsafe},
		{name: "fifo", reader: workspace, side: domain.LiveSourceWorktree, path: "pipe", wantAdmit: ports.LiveSourceUnsafe, wantRead: ports.LiveSourceUnsafe},
		{name: "absent", reader: workspace, side: domain.LiveSourceWorktree, path: "absent.txt", wantAdmit: ports.LiveSourceUnavailable, wantRead: ports.LiveSourceUnavailable},
		{name: "namespace", reader: workspace, side: domain.LiveSourceWorktree, path: ".mulgae/state.yaml", wantAdmit: ports.LiveSourceUnsafe, wantRead: ports.LiveSourceUnsafe},
		{name: "protected-root", reader: protectedReader, side: domain.LiveSourceWorktree, path: "creds/auth.json", wantAdmit: ports.LiveSourceUnsafe, wantRead: ports.LiveSourceUnsafe},
		{name: "mislabeled-raster-admitted", reader: workspace, side: domain.LiveSourceWorktree, path: "mislabeled.png", wantRead: ports.LiveSourceUnsupported},
		{name: "committed-member", reader: head, side: domain.LiveSourceAfter, path: "tracked.txt"},
		{name: "committed-nonmember", reader: head, side: domain.LiveSourceAfter, path: "absent.txt", wantAdmit: ports.LiveSourceUnavailable, wantRead: ports.LiveSourceUnavailable},
		{name: "worktree-side-non-workspace-scope", reader: head, side: domain.LiveSourceWorktree, path: "tracked.txt", wantAdmit: ports.LiveSourceInvalid, wantRead: ports.LiveSourceInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			path, pathErr := ports.NewSafeRelativePath(test.path)
			if pathErr != nil {
				t.Fatal(pathErr)
			}
			admitErr := test.reader.AdmitPath(context.Background(), test.side, path)
			if admitCode, _ := liveSourceTypedCode(admitErr); admitCode != test.wantAdmit {
				t.Fatalf("admission = %v, want %q", admitErr, test.wantAdmit)
			}
			if test.wantAdmit == empty && admitErr != nil {
				t.Fatalf("admission = %v, want success", admitErr)
			}
			_, readErr := test.reader.Read(context.Background(), test.side, path)
			if readCode, _ := liveSourceTypedCode(readErr); readCode != test.wantRead {
				t.Fatalf("read = %v, want %q", readErr, test.wantRead)
			}
			if test.wantRead == empty && readErr != nil {
				t.Fatalf("read = %v, want success", readErr)
			}
		})
	}
}

// Each admission call observes what is currently at the path; no cross-call
// identity or admitted boolean survives between calls.
func TestIntegrationLiveSourceAdmitPathObservesCurrentPath(t *testing.T) {
	root := canonicalTestRoot(t, t.TempDir())
	writeReviewFile(t, filepath.Join(root, ".gitignore"), "ignored.txt\n")
	writeReviewFile(t, filepath.Join(root, "anchor.txt"), "anchor\n")
	writeReviewFile(t, filepath.Join(root, "target.txt"), "first\n")
	if err := os.Mkdir(filepath.Join(root, "realdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeReviewFile(t, filepath.Join(root, "realdir", "inner.txt"), "inner\n")
	reader := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")
	defer reader.Close()
	admit := func(name string) error {
		path, err := ports.NewSafeRelativePath(name)
		if err != nil {
			t.Fatal(err)
		}
		return reader.AdmitPath(context.Background(), domain.LiveSourceWorktree, path)
	}
	target := filepath.Join(root, "target.txt")

	if err := admit("target.txt"); err != nil {
		t.Fatal(err)
	}
	writeReviewFile(t, filepath.Join(root, "replacement.txt"), "second\n")
	if err := os.Rename(filepath.Join(root, "replacement.txt"), target); err != nil {
		t.Fatal(err)
	}
	if err := admit("target.txt"); err != nil {
		t.Fatalf("regular replacement was rejected: %v", err)
	}

	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("anchor.txt", target); err != nil {
		t.Fatal(err)
	}
	assertLiveError(t, admit("target.txt"), ports.LiveSourceUnsafe)

	if err := os.Mkdir(filepath.Join(root, "component"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeReviewFile(t, filepath.Join(root, "component", "inner.txt"), "inner\n")
	if err := admit("component/inner.txt"); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "component")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("realdir", filepath.Join(root, "component")); err != nil {
		t.Fatal(err)
	}
	assertLiveError(t, admit("component/inner.txt"), ports.LiveSourceUnsafe)

	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	assertLiveError(t, admit("target.txt"), ports.LiveSourceUnavailable)
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	assertLiveError(t, admit("target.txt"), ports.LiveSourceUnsafe)
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(target, 0o600); err != nil {
		t.Fatal(err)
	}
	assertLiveError(t, admit("target.txt"), ports.LiveSourceUnsafe)

	// The same path admitted just before the swap is rejected afterwards
	// through the root identity revalidation, mirroring the Read-path
	// replacement rejection.
	if err := admit("anchor.txt"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(root, root+"-replaced"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	assertLiveError(t, admit("anchor.txt"), ports.LiveSourceUnsafe)
}

func TestIntegrationLiveSourceCitationFaultVsAdmittedDrift(t *testing.T) {
	t.Run("workspace scope separates un-admitted citation faults from admitted drift and TOCTOU", func(t *testing.T) {
		root := reviewCaptureRepository(t)
		writeReviewFile(t, filepath.Join(root, ".gitignore"), "ignored.txt\nignored_toctou.txt\nignored_toctou_del.txt\n")
		writeReviewFile(t, filepath.Join(root, "ignored.txt"), "ignored support\n")
		writeReviewFile(t, filepath.Join(root, "ignored_toctou.txt"), "ignored toctou\n")
		writeReviewFile(t, filepath.Join(root, "ignored_toctou_del.txt"), "ignored del\n")
		writeReviewFile(t, filepath.Join(root, "admitted_del.txt"), "admitted delete\n")
		writeReviewFile(t, filepath.Join(root, "admitted_sym.txt"), "admitted symlink\n")
		writeReviewFile(t, filepath.Join(root, "admitted_dir.txt"), "admitted dir\n")
		writeReviewFile(t, filepath.Join(root, "admitted_fifo.txt"), "admitted fifo\n")
		if err := os.Mkdir(filepath.Join(root, "folder"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("tracked.txt", filepath.Join(root, "unadmitted_sym")); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mkfifo(filepath.Join(root, "unadmitted_fifo"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(root, ".mulgae"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeReviewFile(t, filepath.Join(root, ".mulgae", "config.yaml"), "version: 5\n")

		// Open reader AFTER creating admitted files, BEFORE mutating them.
		// Note: ignored_sym / folder / fifo are not regular admitted files;
		// admitted_*.txt ARE in reader.admittedWorkspace.
		// Remove unadmitted_sym/unadmitted_fifo before opening so OpenLiveSource
		// does not fail on untracked non-regular files in workspace discovery.
		if err := os.Remove(filepath.Join(root, "unadmitted_sym")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(root, "unadmitted_fifo")); err != nil {
			t.Fatal(err)
		}
		reader := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")
		// Now create un-admitted non-regular files post-admission (ignored/unadmitted paths).
		if err := os.Symlink("tracked.txt", filepath.Join(root, "unadmitted_sym")); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mkfifo(filepath.Join(root, "unadmitted_fifo"), 0o600); err != nil {
			t.Fatal(err)
		}

		// Readable non-excluded ignored regular support file still succeeds.
		readTestLiveSource(t, reader, domain.LiveSourceWorktree, "ignored.txt", "ignored support\n")

		// Un-admitted citation faults:
		for _, tc := range []struct {
			name string
			path string
			code ports.LiveSourceErrorCode
		}{
			{"missing", "does_not_exist.go", ports.LiveSourceUnavailable},
			{"symlink", "unadmitted_sym", ports.LiveSourceUnsafe},
			{"enotdir", "tracked.txt/sub", ports.LiveSourceUnsafe},
			{"directory", "folder", ports.LiveSourceUnsafe},
			{"fifo", "unadmitted_fifo", ports.LiveSourceUnsafe},
			{"excluded-mulgae", ".mulgae/config.yaml", ports.LiveSourceUnsafe},
			{"excluded-git", ".git/HEAD", ports.LiveSourceUnsafe},
		} {
			p, err := ports.NewSafeRelativePath(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			_, readErr := reader.Read(context.Background(), domain.LiveSourceWorktree, p)
			assertLiveError(t, readErr, tc.code)
			if !ports.IsLiveSourceCitationError(readErr) {
				t.Fatalf("workspace un-admitted %s: want citation fault, got unmarked %v", tc.name, readErr)
			}
			// AdmitPath must NEVER mark errors as citation faults.
			admitErr := reader.AdmitPath(context.Background(), domain.LiveSourceWorktree, p)
			assertLiveError(t, admitErr, tc.code)
			if ports.IsLiveSourceCitationError(admitErr) {
				t.Fatalf("AdmitPath %s unexpectedly marked citation fault", tc.name)
			}
		}
		// Invalid path directly to Read -> citation fault.
		_, invalidReadErr := reader.Read(context.Background(), domain.LiveSourceWorktree, ports.SafeRelativePath{})
		assertLiveError(t, invalidReadErr, ports.LiveSourceUnsafe)
		if !ports.IsLiveSourceCitationError(invalidReadErr) {
			t.Fatalf("invalid path Read: want citation fault, got %v", invalidReadErr)
		}

		// Admitted-path drift must stay UNMARKED fail-closed:
		if err := os.Remove(filepath.Join(root, "admitted_del.txt")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(root, "admitted_sym.txt")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("tracked.txt", filepath.Join(root, "admitted_sym.txt")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(root, "admitted_dir.txt")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(root, "admitted_dir.txt"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(root, "admitted_fifo.txt")); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mkfifo(filepath.Join(root, "admitted_fifo.txt"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name string
			path string
			code ports.LiveSourceErrorCode
		}{
			{"admitted-deleted", "admitted_del.txt", ports.LiveSourceUnavailable},
			{"admitted-symlink", "admitted_sym.txt", ports.LiveSourceUnsafe},
			{"admitted-directory", "admitted_dir.txt", ports.LiveSourceUnsafe},
			{"admitted-fifo", "admitted_fifo.txt", ports.LiveSourceUnsafe},
		} {
			p, _ := ports.NewSafeRelativePath(tc.path)
			_, readErr := reader.Read(context.Background(), domain.LiveSourceWorktree, p)
			assertLiveError(t, readErr, tc.code)
			if ports.IsLiveSourceCitationError(readErr) {
				t.Fatalf("workspace %s drift was wrongly downgraded to citation fault", tc.name)
			}
		}

		// Mid-read TOCTOU reopen failure on an UN-ADMITTED ignored regular file
		// must remain UNMARKED fail-closed (never tagged as initialOpenError).
		concrete := reader.(*liveSourceReader)
		pToctouSym, _ := ports.NewSafeRelativePath("ignored_toctou.txt")
		concrete.beforeReadReopen = func() {
			_ = os.Remove(filepath.Join(root, "ignored_toctou.txt"))
			_ = os.Symlink("tracked.txt", filepath.Join(root, "ignored_toctou.txt"))
		}
		_, toctouSymErr := reader.Read(context.Background(), domain.LiveSourceWorktree, pToctouSym)
		concrete.beforeReadReopen = nil
		assertLiveError(t, toctouSymErr, ports.LiveSourceUnsafe)
		if ports.IsLiveSourceCitationError(toctouSymErr) {
			t.Fatalf("mid-read TOCTOU symlink swap on ignored file was wrongly marked as citation fault")
		}

		pToctouDel, _ := ports.NewSafeRelativePath("ignored_toctou_del.txt")
		concrete.beforeReadReopen = func() {
			_ = os.Remove(filepath.Join(root, "ignored_toctou_del.txt"))
		}
		_, toctouDelErr := reader.Read(context.Background(), domain.LiveSourceWorktree, pToctouDel)
		concrete.beforeReadReopen = nil
		assertLiveError(t, toctouDelErr, ports.LiveSourceUnavailable)
		if ports.IsLiveSourceCitationError(toctouDelErr) {
			t.Fatalf("mid-read TOCTOU deletion on ignored file was wrongly marked as citation fault")
		}

		// Cancelled ctx, nil ctx, and closed reader must fail closed BEFORE
		// excluded/invalid path checks (never marked as citation faults).
		excludedPath, _ := ports.NewSafeRelativePath(".mulgae/config.yaml")
		cancelledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := reader.Read(cancelledCtx, domain.LiveSourceWorktree, excludedPath); !errors.Is(err, context.Canceled) || ports.IsLiveSourceCitationError(err) {
			t.Fatalf("cancelled ctx with excluded path = %v, want unmarked context.Canceled", err)
		}
		if _, err := reader.Read(nil, domain.LiveSourceWorktree, excludedPath); err == nil || ports.IsLiveSourceCitationError(err) {
			t.Fatalf("nil ctx with excluded path = %v, want unmarked error", err)
		}
		if err := reader.Close(); err != nil {
			t.Fatal(err)
		}
		_, closedErr := reader.Read(context.Background(), domain.LiveSourceWorktree, excludedPath)
		assertLiveError(t, closedErr, ports.LiveSourceUnavailable)
		if ports.IsLiveSourceCitationError(closedErr) {
			t.Fatalf("closed reader with excluded path was wrongly marked as citation fault")
		}
	})

	t.Run("git scopes separate absent citations from admitted index drift and cat-file or revalidate failures", func(t *testing.T) {
		root := reviewCaptureRepository(t)
		writeReviewFile(t, filepath.Join(root, "staged_file.txt"), "staged\n")
		reviewGit(t, root, "add", "staged_file.txt")
		stage := openTestLiveSource(t, root, domain.LiveSourceStage, "")

		// Un-admitted path absent on index or before -> citation fault.
		missingPath, _ := ports.NewSafeRelativePath("never_existed.go")
		for _, side := range []domain.LiveSourceSide{domain.LiveSourceIndex, domain.LiveSourceBefore} {
			_, err := stage.Read(context.Background(), side, missingPath)
			assertLiveError(t, err, ports.LiveSourceUnavailable)
			if !ports.IsLiveSourceCitationError(err) {
				t.Fatalf("stage %s absent path: want citation fault, got unmarked %v", side, err)
			}
			admitErr := stage.AdmitPath(context.Background(), side, missingPath)
			assertLiveError(t, admitErr, ports.LiveSourceUnavailable)
			if ports.IsLiveSourceCitationError(admitErr) {
				t.Fatalf("stage AdmitPath %s unexpectedly marked citation fault", side)
			}
		}
		// Excluded path on stage -> citation fault.
		gitPath, _ := ports.NewSafeRelativePath(".git/config")
		_, exclErr := stage.Read(context.Background(), domain.LiveSourceIndex, gitPath)
		assertLiveError(t, exclErr, ports.LiveSourceUnsafe)
		if !ports.IsLiveSourceCitationError(exclErr) {
			t.Fatalf("stage excluded path: want citation fault, got unmarked %v", exclErr)
		}

		// Admitted index path removed after admission -> unmarked fail-closed drift!
		reviewGit(t, root, "rm", "--cached", "staged_file.txt")
		stagedPath, _ := ports.NewSafeRelativePath("staged_file.txt")
		_, driftErr := stage.Read(context.Background(), domain.LiveSourceIndex, stagedPath)
		assertLiveError(t, driftErr, ports.LiveSourceUnavailable)
		if ports.IsLiveSourceCitationError(driftErr) {
			t.Fatalf("admitted index path removal was wrongly marked as citation fault")
		}

		// cat-file failure (removed blob object) -> unmarked fail-closed!
		trackedPath, _ := ports.NewSafeRelativePath("tracked.txt")
		blobOID := reviewGitOutput(t, root, "rev-parse", "HEAD:tracked.txt")
		objPath := filepath.Join(root, ".git", "objects", blobOID[:2], blobOID[2:])
		if err := os.Chmod(objPath, 0o600); err == nil {
			if err := os.Remove(objPath); err != nil {
				t.Fatal(err)
			}
			_, catErr := stage.Read(context.Background(), domain.LiveSourceBefore, trackedPath)
			assertLiveError(t, catErr, ports.LiveSourceUnavailable)
			if ports.IsLiveSourceCitationError(catErr) {
				t.Fatalf("cat-file failure was wrongly marked as citation fault")
			}
		}

		// Root replacement (revalidate failure) -> unmarked fail-closed!
		if err := os.Rename(root, root+"-moved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		_, revalErr := stage.Read(context.Background(), domain.LiveSourceIndex, trackedPath)
		assertLiveError(t, revalErr, ports.LiveSourceUnsafe)
		if ports.IsLiveSourceCitationError(revalErr) {
			t.Fatalf("root revalidation failure was wrongly marked as citation fault")
		}
	})

	t.Run("workspace case-variant tampered file and tampered admitted ancestor dirs fail closed while preserving bounded citations", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "src"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "pkg"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "intact"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "gone"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeReviewFile(t, filepath.Join(root, "tracked.txt"), "regular\n")
		writeReviewFile(t, filepath.Join(root, "src", "auth.go"), "package src\n")
		writeReviewFile(t, filepath.Join(root, "pkg", "a.go"), "package pkg\n")
		writeReviewFile(t, filepath.Join(root, "intact", "ok.go"), "package intact\n")
		writeReviewFile(t, filepath.Join(root, "gone", "f.go"), "package gone\n")

		reader := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")

		// Bounded citations that MUST remain citation faults:
		// 1. Intact admitted directory cited directly (errLiveDirectory) -> citation fault.
		intactDir, _ := ports.NewSafeRelativePath("intact")
		_, dirCiteErr := reader.Read(context.Background(), domain.LiveSourceWorktree, intactDir)
		assertLiveError(t, dirCiteErr, ports.LiveSourceUnsafe)
		if !ports.IsLiveSourceCitationError(dirCiteErr) {
			t.Fatalf("intact dir citation should be bounded citation fault, got unmarked %v", dirCiteErr)
		}
		// 2. Non-existent file typo inside intact admitted directory (ENOENT) -> citation fault.
		typoInIntact, _ := ports.NewSafeRelativePath("intact/typo.go")
		_, typoErr := reader.Read(context.Background(), domain.LiveSourceWorktree, typoInIntact)
		assertLiveError(t, typoErr, ports.LiveSourceUnavailable)
		if !ports.IsLiveSourceCitationError(typoErr) {
			t.Fatalf("typo inside intact dir should be bounded citation fault, got unmarked %v", typoErr)
		}
		// 3. ENOTDIR through an admitted regular FILE (tracked.txt/sub) -> citation fault.
		subUnderFile, _ := ports.NewSafeRelativePath("tracked.txt/sub")
		_, fileSubErr := reader.Read(context.Background(), domain.LiveSourceWorktree, subUnderFile)
		assertLiveError(t, fileSubErr, ports.LiveSourceUnsafe)
		if !ports.IsLiveSourceCitationError(fileSubErr) {
			t.Fatalf("ENOTDIR on admitted file tracked.txt/sub should be bounded citation fault, got unmarked %v", fileSubErr)
		}

		// Tamper admitted file src/auth.go with a symlink; case-variant src/Auth.go
		// on case-insensitive APFS MUST fail closed (unmarked LiveSourceUnsafe).
		if err := os.Remove(filepath.Join(root, "src", "auth.go")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, "tracked.txt"), filepath.Join(root, "src", "auth.go")); err != nil {
			t.Fatal(err)
		}
		// Check whether the host temp filesystem resolves src/Auth.go to the symlink (APFS default).
		caseVariant, _ := ports.NewSafeRelativePath("src/Auth.go")
		_, caseErr := reader.Read(context.Background(), domain.LiveSourceWorktree, caseVariant)
		if errors.Is(caseErr, unix.ELOOP) {
			assertLiveError(t, caseErr, ports.LiveSourceUnsafe)
			if ports.IsLiveSourceCitationError(caseErr) {
				t.Fatalf("case-variant tampered admitted file src/Auth.go downgraded to citation fault")
			}
		}

		// Replace admitted ancestor directory pkg with a symlink -> citing pkg/other.go
		// MUST fail closed (unmarked LiveSourceUnsafe).
		if err := os.RemoveAll(filepath.Join(root, "pkg")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, "intact"), filepath.Join(root, "pkg")); err != nil {
			t.Fatal(err)
		}
		pkgOther, _ := ports.NewSafeRelativePath("pkg/other.go")
		_, symDirErr := reader.Read(context.Background(), domain.LiveSourceWorktree, pkgOther)
		assertLiveError(t, symDirErr, ports.LiveSourceUnsafe)
		if ports.IsLiveSourceCitationError(symDirErr) {
			t.Fatalf("symlink-replaced admitted ancestor dir pkg/other.go downgraded to citation fault")
		}
		pkgDirect, _ := ports.NewSafeRelativePath("pkg")
		_, symDirLeafErr := reader.Read(context.Background(), domain.LiveSourceWorktree, pkgDirect)
		assertLiveError(t, symDirLeafErr, ports.LiveSourceUnsafe)
		if ports.IsLiveSourceCitationError(symDirLeafErr) {
			t.Fatalf("symlink-replaced admitted dir leaf pkg downgraded to citation fault")
		}

		// Replace pkg with a regular file (ENOTDIR on admitted ancestor dir) -> unmarked LiveSourceUnsafe.
		// Direct Read("pkg") and case-alias Read("PKG") MUST also fail closed instead of returning tampered regular bytes (O2-3).
		if err := os.Remove(filepath.Join(root, "pkg")); err != nil {
			t.Fatal(err)
		}
		writeReviewFile(t, filepath.Join(root, "pkg"), "not a directory\n")
		_, fileDirErr := reader.Read(context.Background(), domain.LiveSourceWorktree, pkgOther)
		assertLiveError(t, fileDirErr, ports.LiveSourceUnsafe)
		if ports.IsLiveSourceCitationError(fileDirErr) {
			t.Fatalf("regular-file-replaced admitted ancestor dir pkg/other.go downgraded to citation fault")
		}
		_, directRegErr := reader.Read(context.Background(), domain.LiveSourceWorktree, pkgDirect)
		assertLiveError(t, directRegErr, ports.LiveSourceUnsafe)
		if ports.IsLiveSourceCitationError(directRegErr) {
			t.Fatalf("direct Read of regular-file-replaced admitted dir pkg downgraded or succeeded: %v", directRegErr)
		}
		pkgUpper, _ := ports.NewSafeRelativePath("PKG")
		_, upperRegErr := reader.Read(context.Background(), domain.LiveSourceWorktree, pkgUpper)
		if upperRegErr == nil {
			t.Fatal("direct Read of case-alias PKG returned tampered regular-file bytes")
		}
		if ports.IsLiveSourceCitationError(upperRegErr) {
			t.Fatalf("direct Read of case-alias PKG downgraded to citation fault: %v", upperRegErr)
		}

		// Delete admitted ancestor directory gone -> citing gone/other.go MUST fail closed (unmarked).
		if err := os.RemoveAll(filepath.Join(root, "gone")); err != nil {
			t.Fatal(err)
		}
		goneOther, _ := ports.NewSafeRelativePath("gone/other.go")
		_, delDirErr := reader.Read(context.Background(), domain.LiveSourceWorktree, goneOther)
		assertLiveError(t, delDirErr, ports.LiveSourceUnavailable)
		if ports.IsLiveSourceCitationError(delDirErr) {
			t.Fatalf("deleted admitted ancestor dir gone/other.go downgraded to citation fault")
		}
	})

	t.Run("O2-5 admitted file ancestor tamper, deleted case-alias, and Unicode NFD/NFC alias tamper fail closed", func(t *testing.T) {
		root := t.TempDir()
		writeReviewFile(t, filepath.Join(root, "tracked.txt"), "intact\n")
		writeReviewFile(t, filepath.Join(root, "symfile.go"), "package sym\n")
		writeReviewFile(t, filepath.Join(root, "delfile.go"), "package del\n")
		nfcName := "caf\u00e9.go"
		nfdName := "cafe\u0301.go"
		writeReviewFile(t, filepath.Join(root, nfcName), "package cafe\n")

		reader := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")

		// Intact admitted regular file cited as ancestor prefix (tracked.txt/sub -> ENOTDIR) stays bounded citation fault.
		intactSub, _ := ports.NewSafeRelativePath("tracked.txt/sub")
		_, intactSubErr := reader.Read(context.Background(), domain.LiveSourceWorktree, intactSub)
		assertLiveError(t, intactSubErr, ports.LiveSourceUnsafe)
		if !ports.IsLiveSourceCitationError(intactSubErr) {
			t.Fatalf("intact tracked.txt/sub should stay bounded citation fault, got unmarked %v", intactSubErr)
		}

		// Replace admitted regular file symfile.go with a symlink -> symfile.go/sub (and SYMFILE.GO/sub) MUST fail closed.
		if err := os.Remove(filepath.Join(root, "symfile.go")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, "tracked.txt"), filepath.Join(root, "symfile.go")); err != nil {
			t.Fatal(err)
		}
		for _, candidate := range []string{"symfile.go/sub", "SYMFILE.GO/sub"} {
			symSub, _ := ports.NewSafeRelativePath(candidate)
			_, symSubErr := reader.Read(context.Background(), domain.LiveSourceWorktree, symSub)
			assertLiveError(t, symSubErr, ports.LiveSourceUnsafe)
			if ports.IsLiveSourceCitationError(symSubErr) {
				t.Fatalf("symlink-replaced admitted file ancestor %q downgraded to citation fault", candidate)
			}
		}

		// Delete admitted regular file delfile.go -> delfile.go/sub, DELFILE.GO/sub, and leaf DELFILE.GO MUST fail closed.
		if err := os.Remove(filepath.Join(root, "delfile.go")); err != nil {
			t.Fatal(err)
		}
		for _, candidate := range []string{"delfile.go/sub", "DELFILE.GO/sub", "DELFILE.GO"} {
			p, _ := ports.NewSafeRelativePath(candidate)
			_, delErr := reader.Read(context.Background(), domain.LiveSourceWorktree, p)
			assertLiveError(t, delErr, ports.LiveSourceUnavailable)
			if ports.IsLiveSourceCitationError(delErr) {
				t.Fatalf("deleted admitted file citation %q downgraded to citation fault", candidate)
			}
		}

		// Replace Unicode admitted file with a symlink -> NFD alias MUST fail closed.
		if err := os.Remove(filepath.Join(root, nfcName)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, "tracked.txt"), filepath.Join(root, nfcName)); err != nil {
			t.Fatal(err)
		}
		nfdPath, _ := ports.NewSafeRelativePath(nfdName)
		_, nfdErr := reader.Read(context.Background(), domain.LiveSourceWorktree, nfdPath)
		assertLiveError(t, nfdErr, ports.LiveSourceUnsafe)
		if ports.IsLiveSourceCitationError(nfdErr) {
			t.Fatalf("Unicode NFD alias of tampered admitted file downgraded to citation fault")
		}
	})

	t.Run("O3-2/O3-3 admitted file replaced by directory and root replacement with excluded path fail closed", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "pkg"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeReviewFile(t, filepath.Join(root, "pkg", "a.go"), "package pkg\n")
		writeReviewFile(t, filepath.Join(root, "tracked.txt"), "intact\n")
		writeReviewFile(t, filepath.Join(root, "dir_victim.txt"), "original regular file\n")

		reader := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "")

		// Intact pkg/missing.go, PKG/missing.go (wrong-case lookup on intact dir), and tracked.txt/sub stay bounded citation faults.
		for _, tc := range []struct {
			path string
			code ports.LiveSourceErrorCode
		}{
			{"pkg/missing.go", ports.LiveSourceUnavailable},
			{"PKG/missing.go", ports.LiveSourceUnavailable},
			{"tracked.txt/sub", ports.LiveSourceUnsafe},
		} {
			p, _ := ports.NewSafeRelativePath(tc.path)
			_, err := reader.Read(context.Background(), domain.LiveSourceWorktree, p)
			assertLiveError(t, err, tc.code)
			if !ports.IsLiveSourceCitationError(err) {
				t.Fatalf("intact bounded citation %q unexpectedly failed closed: %v", tc.path, err)
			}
		}

		// Replace admitted regular file dir_victim.txt with a directory containing sub and link ->
		// ALL descendant lookups (existing regular, case alias, missing, symlink, nested missing dir) MUST fail closed with unmarked LiveSourceUnsafe (O3-2).
		if err := os.Remove(filepath.Join(root, "dir_victim.txt")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "dir_victim.txt"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeReviewFile(t, filepath.Join(root, "dir_victim.txt", "sub"), "tampered bytes\n")
		if err := os.Symlink(filepath.Join(root, "tracked.txt"), filepath.Join(root, "dir_victim.txt", "link")); err != nil {
			t.Fatal(err)
		}
		for _, candidate := range []string{
			"dir_victim.txt/sub",
			"DIR_VICTIM.TXT/sub",
			"dir_victim.txt/missing",
			"dir_victim.txt/link",
			"dir_victim.txt/missingdir/x",
		} {
			p, _ := ports.NewSafeRelativePath(candidate)
			_, err := reader.Read(context.Background(), domain.LiveSourceWorktree, p)
			assertLiveError(t, err, ports.LiveSourceUnsafe)
			if ports.IsLiveSourceCitationError(err) {
				t.Fatalf("directory-replaced admitted file citation %q downgraded to citation fault", candidate)
			}
		}

		// O3-3: Replacing project root MUST fail closed with unmarked LiveSourceUnsafe even when citing an excluded path (.mulgae/config.yaml).
		if err := os.Rename(root, root+"-replaced"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		excludedPath, _ := ports.NewSafeRelativePath(".mulgae/config.yaml")
		_, revalExcludedErr := reader.Read(context.Background(), domain.LiveSourceWorktree, excludedPath)
		assertLiveError(t, revalExcludedErr, ports.LiveSourceUnsafe)
		if ports.IsLiveSourceCitationError(revalExcludedErr) {
			t.Fatalf("replaced project root with excluded path downgraded to citation fault")
		}
	})
}
