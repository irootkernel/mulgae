//go:build darwin && arm64

package gittarget

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/irootkernel/mulgae/internal/ports"
)

func canonicalTestPath(t *testing.T, path string) string {
	t.Helper()
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}

func enclosingCommon(t *testing.T, root string) (string, bool, error) {
	t.Helper()
	anchor, err := ports.NewAnchoredRoot(canonicalTestPath(t, root))
	if err != nil {
		t.Fatal(err)
	}
	common, found, err := (ProjectBindingObserver{}).ObserveEnclosingCommonDirectory(context.Background(), anchor)
	return common.String(), found, err
}

func mkdirTest(t *testing.T, parts ...string) string {
	t.Helper()
	path := filepath.Join(parts...)
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestObserveEnclosingCommonDirectory(t *testing.T) {
	repo := canonicalTestPath(t, reviewCaptureRepository(t))
	repoCommon := bindingLease(t, repo).Observation().CommonDirectory.String()

	t.Run("nested root", func(t *testing.T) {
		common, found, err := enclosingCommon(t, mkdirTest(t, repo, "sub", "deeper"))
		if err != nil || !found || common != repoCommon {
			t.Fatalf("nested = %q %v %v, want %q", common, found, err, repoCommon)
		}
	})
	t.Run("nested root of a linked worktree", func(t *testing.T) {
		linked := filepath.Join(canonicalTestPath(t, t.TempDir()), "linked")
		reviewGit(t, repo, "worktree", "add", "--detach", linked)
		common, found, err := enclosingCommon(t, mkdirTest(t, linked, "sub"))
		if err != nil || !found || common != repoCommon {
			t.Fatalf("linked nested = %q %v %v, want %q", common, found, err, repoCommon)
		}
	})
	t.Run("submodule is its own project", func(t *testing.T) {
		upstream := canonicalTestPath(t, reviewCaptureRepository(t))
		reviewGit(t, repo, "-c", "protocol.file.allow=always", "submodule", "add", "--quiet", upstream, "module")
		moduleCommon := bindingLease(t, filepath.Join(repo, "module")).Observation().CommonDirectory.String()
		common, found, err := enclosingCommon(t, mkdirTest(t, repo, "module", "inner"))
		if err != nil || !found || common != moduleCommon || common == repoCommon {
			t.Fatalf("submodule nested = %q %v %v, want %q", common, found, err, moduleCommon)
		}
	})
	t.Run("outside any worktree", func(t *testing.T) {
		common, found, err := enclosingCommon(t, mkdirTest(t, t.TempDir(), "plain"))
		if err != nil || found {
			t.Fatalf("outside = %q %v %v", common, found, err)
		}
	})
	t.Run("inside the Git directory", func(t *testing.T) {
		common, found, err := enclosingCommon(t, filepath.Join(repo, ".git", "objects"))
		if err != nil || found {
			t.Fatalf("inside .git = %q %v %v", common, found, err)
		}
	})
	t.Run("unsafe enclosing repository is unknown", func(t *testing.T) {
		outer := canonicalTestPath(t, reviewCaptureRepository(t))
		gitDirectory := filepath.Join(outer, ".git")
		if err := os.Chmod(gitDirectory, 0o775); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(gitDirectory, 0o755) })
		common, found, err := enclosingCommon(t, mkdirTest(t, outer, "sub"))
		if err != nil || found {
			t.Fatalf("unsafe ancestor = %q %v %v", common, found, err)
		}
	})
	t.Run("symlinked enclosing Git entry is unknown", func(t *testing.T) {
		outer := canonicalTestPath(t, t.TempDir())
		if err := os.Symlink(filepath.Join(repo, ".git"), filepath.Join(outer, ".git")); err != nil {
			t.Fatal(err)
		}
		common, found, err := enclosingCommon(t, mkdirTest(t, outer, "sub"))
		if err != nil || found {
			t.Fatalf("symlinked .git = %q %v %v", common, found, err)
		}
	})
	t.Run("root with its own invalid Git entry fails", func(t *testing.T) {
		root := mkdirTest(t, repo, "broken")
		if err := os.WriteFile(filepath.Join(root, ".git"), []byte("gitdir: /nonexistent\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, found, err := enclosingCommon(t, root); err == nil || found {
			t.Fatalf("root with invalid .git = %v %v; want an error", found, err)
		}
	})
}
