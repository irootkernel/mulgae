//go:build darwin && arm64

package filesystem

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

	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/builtin"
)

func TestMain(m *testing.M) {
	code := m.Run()
	cleanupSharedFilesystemTemplateGitRepos()
	os.Exit(code)
}

var (
	sharedFilesystemAssetsOnce sync.Once
	sharedFilesystemCatalog    *builtin.Catalog
	sharedFilesystemValidator  *jsonschema.Validator
	sharedFilesystemAssetsErr  error
)

// sharedFilesystemTestAssets returns one package-shared default embedded
// Catalog and catalog-verified JSON Schema Validator. It initializes using
// context.Background() without retaining any caller *testing.T (DF-029).
// Constructor, corrupted-catalog, and corrupted-schema negative tests must
// construct fresh instances instead of using this helper.
func sharedFilesystemTestAssets() (*builtin.Catalog, *jsonschema.Validator, error) {
	sharedFilesystemAssetsOnce.Do(func() {
		catalog := builtin.NewCatalog()
		validator, err := jsonschema.New(context.Background(), catalog)
		if err != nil {
			sharedFilesystemAssetsErr = err
			return
		}
		sharedFilesystemCatalog = catalog
		sharedFilesystemValidator = validator
	})
	return sharedFilesystemCatalog, sharedFilesystemValidator, sharedFilesystemAssetsErr
}

func mustSharedFilesystemTestAssets(t *testing.T) (*builtin.Catalog, *jsonschema.Validator) {
	t.Helper()
	catalog, validator, err := sharedFilesystemTestAssets()
	if err != nil {
		t.Fatal(err)
	}
	return catalog, validator
}

var (
	sharedFilesystemGitTemplateOnce sync.Once
	sharedFilesystemGitTemplateDir  string
	sharedFilesystemGitTemplateErr  error
)

// sharedFilesystemUnbornGitTemplate initializes one package-lifetime unborn
// Git baseline repository using context.Background() with no *testing.T
// capture (DF-029). The directory is removed by TestMain.
func sharedFilesystemUnbornGitTemplate() (string, error) {
	sharedFilesystemGitTemplateOnce.Do(func() {
		dir, err := os.MkdirTemp("", "mulgae-fs-git-template-*")
		if err != nil {
			sharedFilesystemGitTemplateErr = err
			return
		}
		canonical, err := filepath.EvalSymlinks(dir)
		if err != nil {
			_ = os.RemoveAll(dir)
			sharedFilesystemGitTemplateErr = err
			return
		}
		canonical = filepath.Clean(canonical)
		if err := os.Chmod(canonical, privateDirectoryMode); err != nil {
			_ = os.RemoveAll(canonical)
			sharedFilesystemGitTemplateErr = err
			return
		}
		command := exec.CommandContext(context.Background(), "git", "init", "-q", canonical)
		if output, err := command.CombinedOutput(); err != nil {
			_ = os.RemoveAll(canonical)
			sharedFilesystemGitTemplateErr = fmt.Errorf("initialize template git repo: %w (%s)", err, output)
			return
		}
		sharedFilesystemGitTemplateDir = canonical
	})
	return sharedFilesystemGitTemplateDir, sharedFilesystemGitTemplateErr
}

func cleanupSharedFilesystemTemplateGitRepos() {
	if sharedFilesystemGitTemplateDir != "" {
		_ = os.RemoveAll(sharedFilesystemGitTemplateDir)
	}
}

// cloneFilesystemUnbornGitRepo copies the package-shared unborn Git baseline
// template into a canonical mode-0700 EvalSymlinks(t.TempDir()) root and runs
// `git update-index -q --refresh` so cached index stat metadata matches the
// copied files. Tests asserting workspace/index byte or inode immutability,
// internal/adapters/gittarget, and DF-011 descriptor-stability controls are
// excluded from template cloning.
func cloneFilesystemUnbornGitRepo(t *testing.T) string {
	t.Helper()
	templateDir, err := sharedFilesystemUnbornGitTemplate()
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root = filepath.Clean(root)
	if err := os.Chmod(root, privateDirectoryMode); err != nil {
		t.Fatal(err)
	}
	if err := copyTemplateDirectoryTree(templateDir, root); err != nil {
		t.Fatalf("clone template git repository: %v", err)
	}
	refresh := exec.CommandContext(context.Background(), "git", "-C", root, "update-index", "-q", "--refresh")
	if output, err := refresh.CombinedOutput(); err != nil {
		t.Fatalf("refresh cloned git index: %v (%s)", err, output)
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
