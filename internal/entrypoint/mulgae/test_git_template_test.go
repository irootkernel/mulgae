package mulgae

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/irootkernel/mulgae/internal/ports"
)

func TestMain(m *testing.M) {
	code := m.Run()
	cleanupSharedTemplateGitRepos()
	os.Exit(code)
}

var (
	sharedCommittedGitTemplateOnce sync.Once
	sharedCommittedGitTemplateDir  string
	sharedCommittedGitTemplateErr  error

	sharedUnbornGitTemplateOnce sync.Once
	sharedUnbornGitTemplateDir  string
	sharedUnbornGitTemplateErr  error
)

// sharedCommittedGitTemplate initializes one package-lifetime baseline Git
// repository with an empty initial commit using context.Background() and no
// *testing.T capture (DF-029). TestMain removes the template root on exit.
func sharedCommittedGitTemplate() (string, error) {
	sharedCommittedGitTemplateOnce.Do(func() {
		dir, err := initBaselineTemplateGitRepo(true)
		if err != nil {
			sharedCommittedGitTemplateErr = err
			return
		}
		sharedCommittedGitTemplateDir = dir
	})
	return sharedCommittedGitTemplateDir, sharedCommittedGitTemplateErr
}

// sharedUnbornGitTemplate initializes one package-lifetime unborn baseline Git
// repository (`git init -q`) using context.Background() and no *testing.T
// capture (DF-029). TestMain removes the template root on exit.
func sharedUnbornGitTemplate() (string, error) {
	sharedUnbornGitTemplateOnce.Do(func() {
		dir, err := initBaselineTemplateGitRepo(false)
		if err != nil {
			sharedUnbornGitTemplateErr = err
			return
		}
		sharedUnbornGitTemplateDir = dir
	})
	return sharedUnbornGitTemplateDir, sharedUnbornGitTemplateErr
}

func initBaselineTemplateGitRepo(withInitialCommit bool) (string, error) {
	dir, err := os.MkdirTemp("", "mulgae-cli-git-template-*")
	if err != nil {
		return "", err
	}
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	canonical = filepath.Clean(canonical)
	initCmd := exec.CommandContext(context.Background(), "git", "init", "-q")
	initCmd.Dir = canonical
	if output, err := initCmd.CombinedOutput(); err != nil {
		_ = os.RemoveAll(canonical)
		return "", fmt.Errorf("git init template: %w: %s", err, output)
	}
	if withInitialCommit {
		commitCmd := exec.CommandContext(
			context.Background(),
			"git",
			"-c", "user.name=Mulgae Test",
			"-c", "user.email=mulgae@example.test",
			"-c", "commit.gpgsign=false",
			"commit", "--allow-empty", "-q", "-m", "initial",
		)
		commitCmd.Dir = canonical
		if output, err := commitCmd.CombinedOutput(); err != nil {
			_ = os.RemoveAll(canonical)
			return "", fmt.Errorf("git initial commit template: %w: %s", err, output)
		}
	}
	return canonical, nil
}

func cleanupSharedTemplateGitRepos() {
	if sharedCommittedGitTemplateDir != "" {
		_ = os.RemoveAll(sharedCommittedGitTemplateDir)
	}
	if sharedUnbornGitTemplateDir != "" {
		_ = os.RemoveAll(sharedUnbornGitTemplateDir)
	}
}

// cloneCommittedBaselineGitRepo copies the package-shared committed baseline
// Git template into a canonical EvalSymlinks(t.TempDir()) root and runs
// `git update-index -q --refresh` so cached index stat metadata matches the
// copied files. Tests asserting workspace/index byte or inode immutability,
// unborn checkout locality verification, internal/adapters/gittarget, and
// DF-011 descriptor-stability controls are excluded from template cloning.
func cloneCommittedBaselineGitRepo(t *testing.T) string {
	t.Helper()
	templateDir, err := sharedCommittedGitTemplate()
	if err != nil {
		t.Fatal(err)
	}
	return cloneTemplateGitRepo(t, templateDir)
}

// cloneUnbornBaselineGitRepo copies the package-shared unborn baseline Git
// template into a canonical EvalSymlinks(t.TempDir()) root and runs
// `git update-index -q --refresh`.
func cloneUnbornBaselineGitRepo(t *testing.T) string {
	t.Helper()
	templateDir, err := sharedUnbornGitTemplate()
	if err != nil {
		t.Fatal(err)
	}
	return cloneTemplateGitRepo(t, templateDir)
}

func cloneTemplateGitRepo(t *testing.T, templateDir string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root = filepath.Clean(root)
	if _, err := ports.NewAnchoredRoot(root); err != nil {
		t.Fatal(err)
	}
	if err := copyTemplateDirectoryTree(templateDir, root); err != nil {
		t.Fatalf("clone template git repo: %v", err)
	}
	refresh := exec.CommandContext(context.Background(), "git", "-C", root, "update-index", "-q", "--refresh")
	if output, err := refresh.CombinedOutput(); err != nil {
		t.Fatalf("refresh cloned git index: %v: %s", err, output)
	}
	return root
}

func copyTemplateDirectoryTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dst, rel)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		mode := info.Mode()
		switch {
		case mode.IsDir():
			return os.Mkdir(target, mode.Perm())
		case mode&os.ModeSymlink != 0:
			linkTarget, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(linkTarget, target)
		case mode.IsRegular():
			return copyTemplateRegularFile(path, target, mode.Perm())
		default:
			return fmt.Errorf("unsupported template entry mode %v at %s", mode, rel)
		}
	})
}

func copyTemplateRegularFile(src, dst string, perm fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func TestTemplateGitClonerRefreshesIndexAndIsolatesMutations(t *testing.T) {
	first := cloneCommittedBaselineGitRepo(t)
	if top := foundationGitOutput(t, first, "rev-parse", "--show-toplevel"); top != first {
		t.Fatalf("first toplevel = %q, want %q", top, first)
	}
	if err := os.WriteFile(filepath.Join(first, "mutated.txt"), []byte("only-in-first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runFoundationGit(t, first, "add", "mutated.txt")
	runFoundationGit(t, first, "-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "track file")

	// Prove cloneTemplateGitRepo refreshes copied index stat metadata on tracked
	// files using plumbing git diff-files --quiet (which does not self-refresh).
	refreshed := cloneTemplateGitRepo(t, first)
	if output, err := exec.CommandContext(context.Background(), "git", "-C", refreshed, "diff-files", "--quiet").CombinedOutput(); err != nil {
		t.Fatalf("cloned tracked-file repo had stale index stat after refresh: %v: %s", err, output)
	}

	second := cloneCommittedBaselineGitRepo(t)
	if top := foundationGitOutput(t, second, "rev-parse", "--show-toplevel"); top != second {
		t.Fatalf("second toplevel = %q, want %q", top, second)
	}
	if status := foundationGitOutput(t, second, "status", "--porcelain"); status != "" {
		t.Fatalf("second clone inherited dirty status: %q", status)
	}

	unborn := cloneUnbornBaselineGitRepo(t)
	if top := foundationGitOutput(t, unborn, "rev-parse", "--show-toplevel"); top != unborn {
		t.Fatalf("unborn toplevel = %q, want %q", top, unborn)
	}
}
