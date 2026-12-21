//go:build darwin && arm64

package e2e

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

var (
	precompiledFixtureMu  sync.Mutex
	precompiledFixtureDir string

	fakeZCodeMasterOnce sync.Once
	fakeZCodeMasterPath string
	fakeZCodeMasterErr  error

	fakeHerdrMasterOnce sync.Once
	fakeHerdrMasterPath string
	fakeHerdrMasterErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	cleanupSuiteOwnedTempDirs()
	os.Exit(code)
}

func cleanupSuiteOwnedTempDirs() {
	precompiledFixtureMu.Lock()
	fixtureDir := precompiledFixtureDir
	precompiledFixtureDir = ""
	precompiledFixtureMu.Unlock()
	if fixtureDir != "" {
		_ = os.RemoveAll(fixtureDir)
	}
	if fallbackGoCacheDir != "" {
		_ = os.RemoveAll(fallbackGoCacheDir)
	}
}

func sharedPrecompiledFixtureDir() (string, error) {
	precompiledFixtureMu.Lock()
	defer precompiledFixtureMu.Unlock()
	if precompiledFixtureDir != "" {
		return precompiledFixtureDir, nil
	}
	dir, err := os.MkdirTemp("", "mulgae-e2e-fixtures-*")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	if resolved, evalErr := filepath.EvalSymlinks(dir); evalErr == nil {
		dir = resolved
	}
	precompiledFixtureDir = filepath.Clean(dir)
	return precompiledFixtureDir, nil
}

func ensureFakeZCodeMaster(root string) (string, error) {
	fakeZCodeMasterOnce.Do(func() {
		dir, err := sharedPrecompiledFixtureDir()
		if err != nil {
			fakeZCodeMasterErr = fmt.Errorf("create fake ZCode fixture dir: %w", err)
			return
		}
		target := filepath.Join(dir, "herdr-zcode")
		build := exec.Command("go", "build", "-o", target, "./test/e2e/testdata/zcode")
		build.Dir = root
		build.Env = goBuildEnv(os.Environ())
		if output, err := build.CombinedOutput(); err != nil {
			fakeZCodeMasterErr = fmt.Errorf("build fake ZCode master: %w\n%s", err, output)
			return
		}
		fakeZCodeMasterPath = target
	})
	return fakeZCodeMasterPath, fakeZCodeMasterErr
}

func ensureFakeHerdrCoreMaster(root string) (string, error) {
	fakeHerdrMasterOnce.Do(func() {
		dir, err := sharedPrecompiledFixtureDir()
		if err != nil {
			fakeHerdrMasterErr = fmt.Errorf("create fake herdr-core fixture dir: %w", err)
			return
		}
		target := filepath.Join(dir, "hc")
		build := exec.Command("go", "build", "-o", target, "./test/e2e/testdata/herdr")
		build.Dir = root
		build.Env = goBuildEnv(os.Environ())
		if output, err := build.CombinedOutput(); err != nil {
			fakeHerdrMasterErr = fmt.Errorf("build fake herdr-core master: %w\n%s", err, output)
			return
		}
		fakeHerdrMasterPath = target
	})
	return fakeHerdrMasterPath, fakeHerdrMasterErr
}

// copyExecutableFile installs a precompiled fixture binary at dst by copying
// (mode 0700, Nlink == 1) rather than hardlinking, because
// herdr.ResolveZCodePackage rejects st_nlink != 1.
func copyExecutableFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".fixture-bin-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o700); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}
