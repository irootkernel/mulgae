//go:build darwin && arm64

package gittarget

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type recoveryRecordingRunner struct {
	next         Runner
	commands     []Command
	beforeStatus func()
	statusResult *Result
}

func (runner *recoveryRecordingRunner) Run(ctx context.Context, command Command) (Result, error) {
	runner.commands = append(runner.commands, command.Clone())
	if command.noSubprocesses && runner.beforeStatus != nil {
		runner.beforeStatus()
	}
	if command.noSubprocesses && runner.statusResult != nil {
		return *runner.statusResult, nil
	}
	return runner.next.Run(ctx, command)
}

func TestIntegrationRecoveryWorkspaceObservation(t *testing.T) {
	t.Run("arbitrary filter introduced after allowlist", func(t *testing.T) {
		for _, kind := range []string{"clean", "process"} {
			t.Run(kind, func(t *testing.T) {
				root := reviewCaptureRepository(t)
				writeReviewFile(t, filepath.Join(root, ".gitattributes"), "tracked.txt filter=fixture\n")
				reviewGit(t, root, "add", ".gitattributes")
				reviewGit(t, root, "commit", "-m", "attribute fixture")
				tracked := filepath.Join(root, "tracked.txt")
				writeReviewFile(t, tracked, "change\n") // Same size as the indexed "second\n".
				changedAt := time.Now().Add(5 * time.Second)
				if err := os.Chtimes(tracked, changedAt, changedAt); err != nil {
					t.Fatal(err)
				}
				sentinel := filepath.Join(t.TempDir(), "filter-was-called")
				runner := &recoveryRecordingRunner{next: NewExecRunner()}
				runner.beforeStatus = func() {
					reviewGit(t, root, "config", "filter.fixture."+kind, "/usr/bin/touch "+sentinel)
				}
				adapter, _ := NewLiveSourceAdapter(runner, nil)
				selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
				source, err := adapter.OpenLiveSource(t.Context(), mustAnchoredRoot(t, root), selector)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = source.Close() })
				if _, err := source.(ports.RecoverySourceReader).ObserveRecoverySource(t.Context()); err == nil {
					t.Fatal("config replacement was accepted")
				}
				if _, err := os.Lstat(sentinel); !os.IsNotExist(err) {
					t.Fatalf("Git executed the injected filter: %v", err)
				}
				if kind == "clean" {
					reviewGit(t, root, "status", "--porcelain")
					if _, err := os.Stat(sentinel); err != nil {
						t.Fatalf("unconfined control did not invoke the clean filter: %v", err)
					}
				}
				firstStatus := slices.IndexFunc(runner.commands, func(command Command) bool { return command.noSubprocesses })
				firstProof := slices.IndexFunc(runner.commands, func(command Command) bool { return len(command.Args) > 1 && command.Args[0] == "config" })
				if firstProof < 0 || firstStatus <= firstProof {
					t.Fatal("status preceded configuration admission")
				}
			})
		}
	})
	t.Run("workspace checks executable configuration before listing", func(t *testing.T) {
		root := reviewCaptureRepository(t)
		reviewGit(t, root, "config", "filter.unsafe.clean", "/usr/bin/false")
		runner := &recoveryRecordingRunner{next: NewExecRunner()}
		adapter, _ := NewLiveSourceAdapter(runner, nil)
		selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
		_, err := adapter.OpenLiveSource(t.Context(), mustAnchoredRoot(t, root), selector)
		assertLiveError(t, err, ports.LiveSourceUnsafe)
		if len(runner.commands) != 1 || runner.commands[0].Dir != "/" || runner.commands[0].Args[0] != "config" {
			t.Fatalf("repository Git ran before rejecting config: %#v", runner.commands)
		}
	})
	t.Run("status traversal warning with successful exit", func(t *testing.T) {
		root := reviewCaptureRepository(t)
		runner := &recoveryRecordingRunner{next: NewExecRunner()}
		adapter, _ := NewLiveSourceAdapter(runner, nil)
		selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
		source, err := adapter.OpenLiveSource(t.Context(), mustAnchoredRoot(t, root), selector)
		if err != nil {
			t.Fatal(err)
		}
		defer source.Close()
		runner.statusResult = &Result{Stderr: []byte("warning: could not open directory 'unreadable/': Permission denied\n")}
		_, err = source.(ports.RecoverySourceReader).ObserveRecoverySource(t.Context())
		assertLiveError(t, err, ports.LiveSourceUnavailable)
	})
	t.Run("parent swapped around the same file inode", func(t *testing.T) {
		root := reviewCaptureRepository(t)
		folder := filepath.Join(root, "folder")
		if err := os.Mkdir(folder, 0700); err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(folder, "file")
		writeReviewFile(t, name, "untracked")
		source := openTestLiveSource(t, root, domain.LiveSourceWorkspace, "").(*liveSourceReader)
		source.beforeReadReopen = func() {
			old := filepath.Join(root, "old-folder")
			if err := os.Rename(folder, old); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(folder, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(old, "file"), name); err != nil {
				t.Fatal(err)
			}
		}
		_, err := source.ObserveRecoverySource(t.Context())
		assertLiveError(t, err, ports.LiveSourceUnsafe)
	})
	root := reviewCaptureRepository(t)
	runner := &recoveryRecordingRunner{next: NewExecRunner()}
	adapter, err := NewLiveSourceAdapter(runner, nil)
	if err != nil {
		t.Fatal(err)
	}
	selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	source, err := adapter.OpenLiveSource(t.Context(), mustAnchoredRoot(t, root), selector)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	count := func(want uint64) {
		t.Helper()
		value, err := source.(ports.RecoverySourceReader).ObserveRecoverySource(t.Context())
		if err != nil || !value.Git() || value.WorkspaceCount() != want {
			t.Fatalf("workspace count = %d, want %d: %v", value.WorkspaceCount(), want, err)
		}
		command := runner.commands[len(runner.commands)-1]
		suffix := []string{"status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames", "--ignore-submodules=all", "--"}
		if !command.sourceSizedStdout || !command.noSubprocesses || !slices.Equal(command.Args[len(command.Args)-len(suffix):], suffix) {
			t.Fatalf("unexpected status limits or argv: %v", command.Args)
		}
	}
	count(0)
	for _, directory := range []string{".mulgae", ".codex", ".grok", ".zcode", "untracked"} {
		if err := os.Mkdir(filepath.Join(root, directory), 0700); err != nil {
			t.Fatal(err)
		}
		writeReviewFile(t, filepath.Join(root, directory, "a"), "fixture")
	}
	writeReviewFile(t, filepath.Join(root, "untracked/b"), "another")
	writeReviewFile(t, filepath.Join(root, "tracked.txt"), "staged\n")
	reviewGit(t, root, "add", "tracked.txt")
	index := filepath.Join(root, ".git", "index")
	before, err := os.ReadFile(index)
	if err != nil {
		t.Fatal(err)
	}
	beforeStat, err := os.Stat(index)
	if err != nil {
		t.Fatal(err)
	}
	count(2)
	writeReviewFile(t, filepath.Join(root, "untracked/a"), "different bytes")
	count(2)
	writeReviewFile(t, filepath.Join(root, "tracked.txt"), "worktree change\n")
	count(3)
	if err := os.Remove(filepath.Join(root, "tracked.txt")); err != nil {
		t.Fatal(err)
	}
	count(3)
	if err := os.Mkdir(filepath.Join(root, "tracked.txt"), 0700); err != nil {
		t.Fatal(err)
	}
	writeReviewFile(t, filepath.Join(root, "tracked.txt", "a"), "replacement")
	writeReviewFile(t, filepath.Join(root, "tracked.txt", "b"), "replacement")
	count(5)
	after, err := os.ReadFile(index)
	if err != nil {
		t.Fatal(err)
	}
	afterStat, err := os.Stat(index)
	if err != nil || !bytes.Equal(before, after) || !beforeStat.ModTime().Equal(afterStat.ModTime()) {
		t.Fatalf("status changed index: %v", err)
	}
	runner.beforeStatus = func() {
		if err := os.Rename(filepath.Join(root, "untracked"), filepath.Join(root, ".mulgae", "old")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, ".mulgae", "old"), filepath.Join(root, "untracked")); err != nil {
			t.Fatal(err)
		}
	}
	_, err = source.(ports.RecoverySourceReader).ObserveRecoverySource(t.Context())
	assertLiveError(t, err, ports.LiveSourceUnsafe)
}

func TestIntegrationRecoveryStageObservation(t *testing.T) {
	t.Run("index changes at same worktree count", func(t *testing.T) {
		root := reviewCaptureRepository(t)
		writeReviewFile(t, filepath.Join(root, "tracked.txt"), "one\n")
		reviewGit(t, root, "add", "tracked.txt")
		source := openTestLiveSource(t, root, domain.LiveSourceStage, "").(ports.RecoverySourceReader)
		first, err := source.ObserveRecoverySource(t.Context())
		if err != nil || !first.Head().Valid() || first.InventorySHA256() == "" {
			t.Fatalf("stage observation: %v", err)
		}
		writeReviewFile(t, filepath.Join(root, "tracked.txt"), "two\n")
		reviewGit(t, root, "add", "tracked.txt")
		if _, err := source.ObserveRecoverySource(t.Context()); err == nil {
			t.Fatal("stage drift accepted on the old lease")
		}
		after, err := openTestLiveSource(t, root, domain.LiveSourceStage, "").(ports.RecoverySourceReader).ObserveRecoverySource(t.Context())
		if err != nil || first.Head() != after.Head() || first.InventorySHA256() == after.InventorySHA256() {
			t.Fatalf("new inventory not distinguished: %v", err)
		}
	})
	t.Run("unborn and broken branch", func(t *testing.T) {
		root := t.TempDir()
		reviewGit(t, root, "init")
		unborn := openTestLiveSource(t, root, domain.LiveSourceStage, "").(ports.RecoverySourceReader)
		observation, err := unborn.ObserveRecoverySource(t.Context())
		if err != nil || !observation.EmptyBase() || observation.Head().Valid() {
			t.Fatalf("unborn HEAD: %v", err)
		}
		branch := reviewGitOutput(t, root, "symbolic-ref", "--no-recurse", "HEAD")
		branchPath := filepath.Join(root, ".git", branch)
		for _, value := range []string{"corrupt\n", strings.Repeat("a", 40) + "\n"} {
			if err := os.MkdirAll(filepath.Dir(branchPath), 0700); err != nil {
				t.Fatal(err)
			}
			writeReviewFile(t, branchPath, value)
			adapter, _ := NewLiveSourceAdapter(NewExecRunner(), nil)
			selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceStage, "")
			_, err := adapter.OpenLiveSource(t.Context(), mustAnchoredRoot(t, root), selector)
			assertLiveError(t, err, ports.LiveSourceRevision)
		}
	})
}

func TestIntegrationRecoveryResolvedObjects(t *testing.T) {
	t.Run("head after moving current HEAD", func(t *testing.T) {
		root := reviewCaptureRepository(t)
		source := openTestLiveSource(t, root, domain.LiveSourceHead, "").(ports.RecoverySourceReader)
		before, err := source.ObserveRecoverySource(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		reviewGit(t, root, "update-ref", "HEAD", "HEAD^")
		fixed, err := reopenTestRecovery(t, root, before)
		if err != nil {
			t.Fatal(err)
		}
		got, err := fixed.ObserveRecoverySource(t.Context())
		if err != nil || got != before || !reflect.DeepEqual(fixed.Target().Changes(), source.Target().Changes()) {
			t.Fatalf("moved HEAD altered recovered source: %v", err)
		}
	})
	t.Run("diverged two-dot and three-dot with moved refs", func(t *testing.T) {
		root := reviewCaptureRepository(t)
		base := reviewGitOutput(t, root, "rev-parse", "HEAD")
		for _, name := range []string{"left", "right"} {
			reviewGit(t, root, "checkout", "-b", name, base)
			writeReviewFile(t, filepath.Join(root, name+".txt"), name)
			reviewGit(t, root, "add", name+".txt")
			reviewGit(t, root, "commit", "-m", name)
		}
		left := reviewGitOutput(t, root, "rev-parse", "left")
		var observations []ports.RecoverySourceObservation
		var changes [][]ports.LiveSourceChange
		for _, selector := range []string{"left..right", "left...right"} {
			r := openTestLiveSource(t, root, domain.LiveSourceDiff, selector).(ports.RecoverySourceReader)
			obs, err := r.ObserveRecoverySource(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			observations, changes = append(observations, obs), append(changes, r.Target().Changes())
		}
		if observations[0].Base().String() != left || observations[1].Base().String() != base || observations[1].Left().String() != left ||
			len(changes[0]) != 2 || len(changes[1]) != 1 || changes[1][0].After.String() != "right.txt" {
			t.Fatalf("range operators resolved incorrectly: %#v", observations)
		}
		reviewGit(t, root, "update-ref", "refs/heads/left", base)
		reviewGit(t, root, "update-ref", "refs/heads/right", base)
		for i, expected := range observations {
			fixed, err := reopenTestRecovery(t, root, expected)
			if err != nil {
				t.Fatal(err)
			}
			got, err := fixed.ObserveRecoverySource(t.Context())
			if err != nil || got != expected || !reflect.DeepEqual(fixed.Target().Changes(), changes[i]) {
				t.Fatalf("recorded range %d was reopened using current refs: %v", i, err)
			}
		}
	})
	for _, object := range []struct{ name, revision string }{{"commit", "HEAD"}, {"tree", "HEAD^{tree}"}, {"blob", "HEAD:tracked.txt"}} {
		t.Run("missing "+object.name+" with valid current refs", func(t *testing.T) {
			root := reviewCaptureRepository(t)
			objectID := reviewGitOutput(t, root, "rev-parse", object.revision)
			original := openTestLiveSource(t, root, domain.LiveSourceHead, "").(ports.RecoverySourceReader)
			recorded, err := original.ObserveRecoverySource(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			reviewGit(t, root, "update-ref", "HEAD", "HEAD^")
			if err := os.Remove(filepath.Join(root, ".git", "objects", objectID[:2], objectID[2:])); err != nil {
				t.Fatal(err)
			}
			reviewGit(t, root, "cat-file", "-e", "HEAD^{tree}")
			reviewGit(t, root, "cat-file", "-e", "HEAD:tracked.txt")
			_, err = original.ObserveRecoverySource(t.Context())
			assertLiveError(t, err, ports.LiveSourceUnavailable)
			fixed, err := reopenTestRecovery(t, root, recorded)
			if err == nil {
				_, err = fixed.ObserveRecoverySource(t.Context())
			}
			var sourceErr *ports.LiveSourceError
			if !errors.As(err, &sourceErr) || sourceErr.Code() != ports.LiveSourceUnavailable && sourceErr.Code() != ports.LiveSourceRevision {
				t.Fatalf("missing recorded object fell back to HEAD: %v", err)
			}
		})
	}
	root := reviewCaptureRepository(t)
	head := reviewGitOutput(t, root, "rev-parse", "HEAD")
	parent := reviewGitOutput(t, root, "rev-parse", "HEAD^")
	adapter, err := NewLiveSourceAdapter(NewExecRunner(), nil)
	if err != nil {
		t.Fatal(err)
	}
	reopen := func(obs ports.RecoverySourceObservation) (ports.RecoverySourceReader, error) {
		t.Helper()
		project, err := adapter.OpenRecoveryProject(t.Context(), mustAnchoredRoot(t, root))
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { _ = project.Close() })
		return project.OpenRecoverySource(t.Context(), obs)
	}
	t.Run("raw first parent beyond shallow boundary", func(t *testing.T) {
		writeReviewFile(t, filepath.Join(root, ".git", "shallow"), head+"\n")
		source := openTestLiveSource(t, root, domain.LiveSourceCommit, "HEAD").(ports.RecoverySourceReader)
		obs, err := source.ObserveRecoverySource(t.Context())
		if err != nil || obs.Base().String() != parent || obs.EmptyBase() {
			t.Fatalf("shallow boundary changed parent: %v", err)
		}
		reviewGit(t, root, "update-ref", "HEAD", parent)
		fixed, err := reopen(obs)
		if err != nil || fixed.Target().Head().String() != head {
			t.Fatalf("recorded commit replaced by moved HEAD: %v", err)
		}
		actual, err := fixed.ObserveRecoverySource(t.Context())
		if err != nil || actual != obs {
			t.Fatalf("recorded commit observation changed: %v", err)
		}
		if err := os.Remove(filepath.Join(root, ".git", "shallow")); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("graft onto a true root", func(t *testing.T) {
		source := openTestLiveSource(t, root, domain.LiveSourceCommit, parent)
		want := source.Target().Changes()
		grafts := filepath.Join(root, ".git", "info", "grafts")
		writeReviewFile(t, grafts, parent+" "+head+"\n")
		grafted := openTestLiveSource(t, root, domain.LiveSourceCommit, parent).(ports.RecoverySourceReader)
		obs, err := grafted.ObserveRecoverySource(t.Context())
		if err != nil || !obs.EmptyBase() || !reflect.DeepEqual(grafted.Target().Changes(), want) {
			t.Fatalf("grafted root change list differs: %v", err)
		}
		resumed, err := reopen(obs)
		if err != nil || !reflect.DeepEqual(resumed.Target().Changes(), want) || len(want) != 1 || want[0].Kind != "added" {
			t.Fatalf("resumed grafted root change list differs: %v", err)
		}
	})
}

func reopenTestRecovery(t *testing.T, root string, observed ports.RecoverySourceObservation) (ports.RecoverySourceReader, error) {
	t.Helper()
	adapter, err := NewLiveSourceAdapter(NewExecRunner(), nil)
	if err != nil {
		t.Fatal(err)
	}
	project, err := adapter.OpenRecoveryProject(t.Context(), mustAnchoredRoot(t, root))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = project.Close() })
	return project.OpenRecoverySource(t.Context(), observed)
}
