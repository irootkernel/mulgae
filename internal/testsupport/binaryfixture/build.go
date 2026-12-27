//go:build darwin && arm64

// Package binaryfixture provides shared black-box Mulgae binaries,
// precompiled fake provider masters, and subprocess/MCP test harnesses for
// offline integration and evidence suites.
package binaryfixture

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const (
	productName             = "mulgae"
	fakeGrokCredentialBytes = `{"api_key":"fixture-credential"}`
	fakeZCodeSettingBytes   = `{"providerFamilyDomain":"zai","providerFamilyConnectionSelections":{"zai":{"kind":"individual-coding-plan"}}}
`
)

var (
	sharedFixtureMu       sync.Mutex
	precompiledFixtureDir string
	sharedBinaryPath      string
	fakeZCodeMasterPath   string
	fakeHerdrMasterPath   string
	fakeGrokMasterPath    string
	seededExternalHomes   = map[string]bool{}

	fallbackGoCacheMu  sync.Mutex
	fallbackGoCacheDir string

	sharedBinaryBuildCount   atomic.Int64
	fakeGrokMasterBuildCount atomic.Int64
)

// SharedBinaryBuildCount returns the number of times SharedBinary compiled a
// package-shared Mulgae binary in this process.
func SharedBinaryBuildCount() int64 {
	return sharedBinaryBuildCount.Load()
}

// FakeGrokMasterBuildCount returns the number of times EnsureFakeGrokMaster
// compiled the fake Grok master binary in this process.
func FakeGrokMasterBuildCount() int64 {
	return fakeGrokMasterBuildCount.Load()
}

// CleanupSharedAssets removes package-lifetime shared fixture directories and
// any fallback GOCACHE created by this package. It is safe to call repeatedly
// and is intended for each consuming package's TestMain.
func CleanupSharedAssets() {
	sharedFixtureMu.Lock()
	fixtureDir := precompiledFixtureDir
	precompiledFixtureDir = ""
	sharedBinaryPath = ""
	fakeZCodeMasterPath = ""
	fakeHerdrMasterPath = ""
	fakeGrokMasterPath = ""
	clear(seededExternalHomes)
	sharedFixtureMu.Unlock()
	if fixtureDir != "" {
		_ = os.RemoveAll(fixtureDir)
	}

	fallbackGoCacheMu.Lock()
	cacheDir := fallbackGoCacheDir
	fallbackGoCacheDir = ""
	fallbackGoCacheMu.Unlock()
	if cacheDir != "" {
		_ = os.RemoveAll(cacheDir)
	}
}

func sharedPrecompiledFixtureDirLocked() (string, error) {
	if precompiledFixtureDir != "" {
		return precompiledFixtureDir, nil
	}
	dir, err := os.MkdirTemp("", "mulgae-binary-fixtures-*")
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

func sharedFallbackGoCache() string {
	fallbackGoCacheMu.Lock()
	defer fallbackGoCacheMu.Unlock()
	if fallbackGoCacheDir != "" {
		return fallbackGoCacheDir
	}
	dir, err := os.MkdirTemp("", "mulgae-fixture-gocache-*")
	if err == nil {
		if resolved, evalErr := filepath.EvalSymlinks(dir); evalErr == nil {
			dir = resolved
		}
		fallbackGoCacheDir = filepath.Clean(dir)
	}
	return fallbackGoCacheDir
}

// GoBuildEnv shares compilation artifacts in GOCACHE across test builds while
// preserving offline module settings (GOPROXY=off, GOSUMDB=off) and any
// caller-confined GOCACHE.
func GoBuildEnv(base []string) []string {
	env := make([]string, 0, len(base)+3)
	var goCache string
	hasGoCache := false
	hasHome := false
	for _, entry := range base {
		if value, ok := strings.CutPrefix(entry, "GOCACHE="); ok {
			hasGoCache = true
			goCache = strings.TrimSpace(value)
			continue
		}
		if value, ok := strings.CutPrefix(entry, "HOME="); ok && strings.TrimSpace(value) != "" {
			hasHome = true
		}
		if strings.HasPrefix(entry, "GOPROXY=") || strings.HasPrefix(entry, "GOSUMDB=") {
			continue
		}
		env = append(env, entry)
	}
	if hasGoCache && goCache != "" && goCache != "off" {
		env = append(env, "GOCACHE="+goCache)
	} else if hasGoCache || !hasHome {
		if fallback := sharedFallbackGoCache(); fallback != "" {
			env = append(env, "GOCACHE="+fallback)
		}
	}
	return append(env, "GOPROXY=off", "GOSUMDB=off")
}

func findRepositoryRoot() (string, error) {
	workingDirectory, err := os.Getwd()
	if err != nil {
		return "", err
	}
	dir := filepath.Clean(workingDirectory)
	for {
		if info, statErr := os.Stat(filepath.Join(dir, "go.mod")); statErr == nil && !info.IsDir() {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("locate repository root with go.mod from %q", workingDirectory)
		}
		dir = parent
	}
}

// RepositoryRoot walks upward from os.Getwd() until it finds go.mod so callers
// at any directory depth resolve the module root.
func RepositoryRoot(t testing.TB) string {
	t.Helper()
	root, err := findRepositoryRoot()
	if err != nil {
		t.Fatalf("%v", err)
	}
	return root
}

func seedNativeHomeCredentials(home string) error {
	v2 := filepath.Join(home, ".zcode", "v2")
	if err := os.MkdirAll(v2, 0o700); err != nil {
		return fmt.Errorf("create fake ZCode account state: %w", err)
	}
	if err := os.WriteFile(filepath.Join(v2, "setting.json"), []byte(fakeZCodeSettingBytes), 0o600); err != nil {
		return fmt.Errorf("write fake ZCode setting.json: %w", err)
	}
	credentials := map[string]string{
		"oauth:zai:user_info": `{"user_id":"fake-account"}`,
		"account-provider:coding-plan:account:zai-individual-coding-plan:account:fake-account:api-key": "fake-zcode-api-key",
	}
	encoded, err := json.Marshal(credentials)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(v2, "credentials.json"), encoded, 0o600); err != nil {
		return fmt.Errorf("write fake ZCode credentials.json: %w", err)
	}
	grokDir := filepath.Join(home, ".grok")
	if err := os.MkdirAll(grokDir, 0o700); err != nil {
		return fmt.Errorf("create fake Grok credential dir: %w", err)
	}
	if err := os.WriteFile(filepath.Join(grokDir, "auth.json"), []byte(fakeGrokCredentialBytes), 0o600); err != nil {
		return fmt.Errorf("write fake Grok auth.json: %w", err)
	}
	return nil
}

func resolveExternalBinary(binary string) (string, error) {
	info, err := os.Stat(binary)
	if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
		return "", fmt.Errorf("MULGAE_E2E_BINARY is not an executable file: %q: %v", binary, err)
	}
	nativeHome := binary + ".native-home"
	homeInfo, err := os.Stat(nativeHome)
	if err != nil || !homeInfo.IsDir() {
		return "", fmt.Errorf("MULGAE_E2E_BINARY companion native home is missing: %q", nativeHome)
	}
	key := filepath.Clean(nativeHome)
	if resolved, evalErr := filepath.EvalSymlinks(nativeHome); evalErr == nil {
		key = filepath.Clean(resolved)
	}
	sharedFixtureMu.Lock()
	defer sharedFixtureMu.Unlock()
	if !seededExternalHomes[key] {
		if err := seedNativeHomeCredentials(nativeHome); err != nil {
			return "", err
		}
		seededExternalHomes[key] = true
	}
	return binary, nil
}

func ensureSharedBinary() (string, error) {
	sharedFixtureMu.Lock()
	defer sharedFixtureMu.Unlock()
	if sharedBinaryPath != "" {
		return sharedBinaryPath, nil
	}
	root, err := findRepositoryRoot()
	if err != nil {
		return "", err
	}
	dir, err := sharedPrecompiledFixtureDirLocked()
	if err != nil {
		return "", fmt.Errorf("create shared binary fixture dir: %w", err)
	}
	binary := filepath.Join(dir, productName)
	nativeHome := binary + ".native-home"
	if err := os.MkdirAll(nativeHome, 0o700); err != nil {
		return "", fmt.Errorf("create shared native home: %w", err)
	}
	if err := seedNativeHomeCredentials(nativeHome); err != nil {
		return "", err
	}
	ldflags := "-X main.buildVersion=v1.4.2 -X main.buildRevision=0123456789abcdef0123456789abcdef01234567 -X github.com/irootkernel/mulgae/internal/adapters/environment.buildNativeHomeOverride=" + nativeHome
	sharedBinaryBuildCount.Add(1)
	build := exec.Command("go", "build", "-ldflags", ldflags, "-o", binary, ".")
	build.Dir = root
	build.Env = GoBuildEnv(os.Environ())
	if output, err := build.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build shared Mulgae binary: %w\n%s", err, output)
	}
	sharedBinaryPath = binary
	return sharedBinaryPath, nil
}

// SharedBinary returns a package-lifetime shared Mulgae binary with a
// once-seeded companion <binary>.native-home. When MULGAE_E2E_BINARY is set,
// it validates that executable and its pre-existing companion .native-home
// directory (failing closed if missing) and seeds dummy credentials at most
// once per package process.
func SharedBinary(t testing.TB) string {
	t.Helper()
	if binary := os.Getenv("MULGAE_E2E_BINARY"); binary != "" {
		resolved, err := resolveExternalBinary(binary)
		if err != nil {
			t.Fatalf("%v", err)
		}
		return resolved
	}
	binary, err := ensureSharedBinary()
	if err != nil {
		t.Fatalf("%v", err)
	}
	return binary
}

// BuildIsolatedBinary compiles a dedicated per-call Mulgae binary inside
// t.TempDir() with its own seeded <binary>.native-home directory while reusing
// the shared compiler cache from GoBuildEnv.
func BuildIsolatedBinary(t testing.TB) (binaryPath, nativeHome string) {
	t.Helper()
	root := RepositoryRoot(t)
	buildDirectory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	binaryPath = filepath.Join(buildDirectory, productName)
	nativeHome = binaryPath + ".native-home"
	if err := os.Mkdir(nativeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := seedNativeHomeCredentials(nativeHome); err != nil {
		t.Fatal(err)
	}
	ldflags := "-X main.buildVersion=v1.4.2 -X main.buildRevision=0123456789abcdef0123456789abcdef01234567 -X github.com/irootkernel/mulgae/internal/adapters/environment.buildNativeHomeOverride=" + nativeHome
	build := exec.Command("go", "build", "-ldflags", ldflags, "-o", binaryPath, ".")
	build.Dir = root
	build.Env = GoBuildEnv(os.Environ())
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build isolated Mulgae binary: %v\n%s", err, output)
	}
	return binaryPath, nativeHome
}

// IntegrationNativeHome performs a strictly read-only verification that
// <binary>.native-home and its seeded credential files exist.
func IntegrationNativeHome(t testing.TB, binary string) string {
	t.Helper()
	isolated := binary + ".native-home"
	info, err := os.Stat(isolated)
	if err != nil || !info.IsDir() {
		t.Fatalf("isolated native home unavailable beside E2E binary: %q", isolated)
	}
	for _, rel := range []string{
		filepath.Join(".zcode", "v2", "setting.json"),
		filepath.Join(".zcode", "v2", "credentials.json"),
		filepath.Join(".grok", "auth.json"),
	} {
		path := filepath.Join(isolated, rel)
		fileInfo, statErr := os.Stat(path)
		if statErr != nil || fileInfo.IsDir() {
			t.Fatalf("seeded credential file unavailable in native home: %q: %v", path, statErr)
		}
	}
	return isolated
}

func EnsureFakeZCodeMaster(root string) (string, error) {
	sharedFixtureMu.Lock()
	defer sharedFixtureMu.Unlock()
	if fakeZCodeMasterPath != "" {
		return fakeZCodeMasterPath, nil
	}
	dir, err := sharedPrecompiledFixtureDirLocked()
	if err != nil {
		return "", fmt.Errorf("create fake ZCode fixture dir: %w", err)
	}
	target := filepath.Join(dir, "herdr-zcode")
	build := exec.Command("go", "build", "-o", target, "./internal/testsupport/binaryfixture/testdata/zcode")
	build.Dir = root
	build.Env = GoBuildEnv(os.Environ())
	if output, err := build.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build fake ZCode master: %w\n%s", err, output)
	}
	fakeZCodeMasterPath = target
	return fakeZCodeMasterPath, nil
}

func EnsureFakeHerdrCoreMaster(root string) (string, error) {
	sharedFixtureMu.Lock()
	defer sharedFixtureMu.Unlock()
	if fakeHerdrMasterPath != "" {
		return fakeHerdrMasterPath, nil
	}
	dir, err := sharedPrecompiledFixtureDirLocked()
	if err != nil {
		return "", fmt.Errorf("create fake herdr-core fixture dir: %w", err)
	}
	target := filepath.Join(dir, "hc")
	build := exec.Command("go", "build", "-o", target, "./internal/testsupport/binaryfixture/testdata/herdr")
	build.Dir = root
	build.Env = GoBuildEnv(os.Environ())
	if output, err := build.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build fake herdr-core master: %w\n%s", err, output)
	}
	fakeHerdrMasterPath = target
	return fakeHerdrMasterPath, nil
}

func EnsureFakeGrokMaster(root string) (string, error) {
	sharedFixtureMu.Lock()
	defer sharedFixtureMu.Unlock()
	if fakeGrokMasterPath != "" {
		return fakeGrokMasterPath, nil
	}
	dir, err := sharedPrecompiledFixtureDirLocked()
	if err != nil {
		return "", fmt.Errorf("create fake Grok fixture dir: %w", err)
	}
	target := filepath.Join(dir, "grok")
	fakeGrokMasterBuildCount.Add(1)
	build := exec.Command("go", "build", "-o", target, "./internal/testsupport/binaryfixture/testdata/grok")
	build.Dir = root
	build.Env = GoBuildEnv(os.Environ())
	if output, err := build.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build fake Grok master: %w\n%s", err, output)
	}
	fakeGrokMasterPath = target
	return fakeGrokMasterPath, nil
}

// CopyExecutableFile installs a precompiled fixture binary at dst by copying
// (mode 0700, Nlink == 1) rather than hardlinking, because
// herdr.ResolveZCodePackage and live-root link checks reject st_nlink != 1.
func CopyExecutableFile(src, dst string) error {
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

// WriteFakeGrokFixtureConfig writes the mode-0600 sidecar configuration read by
// the fake Grok binary before falling back to compile-time defaults.
func WriteFakeGrokFixtureConfig(t testing.TB, executable, qualificationMode, reviewMode string) {
	t.Helper()
	WriteFakeGrokFixtureConfigWithUnpack(t, executable, qualificationMode, reviewMode, "")
}

// WriteFakeGrokFixtureConfigWithUnpack writes the mode-0600 sidecar
// configuration read by the fake Grok binary including an optional unpack_mode.
func WriteFakeGrokFixtureConfigWithUnpack(t testing.TB, executable, qualificationMode, reviewMode, unpackMode string) {
	t.Helper()
	payload, err := json.Marshal(struct {
		QualificationMode string `json:"qualification_mode"`
		ReviewMode        string `json:"review_mode"`
		UnpackMode        string `json:"unpack_mode,omitempty"`
	}{
		QualificationMode: qualificationMode,
		ReviewMode:        reviewMode,
		UnpackMode:        unpackMode,
	})
	if err != nil {
		t.Fatalf("marshal fake Grok fixture config: %v", err)
	}
	MustWriteTestFile(t, executable+".fixture.json", payload)
}

// InstallFakeGrokFixture installs a per-fixture Nlink == 1 copy of the shared
// fake Grok master at dst and writes its accompanying .fixture.json sidecar.
func InstallFakeGrokFixture(t testing.TB, source, dst, qualificationMode, reviewMode string) {
	t.Helper()
	master, err := EnsureFakeGrokMaster(source)
	if err != nil {
		t.Fatalf("build fake Grok master: %v", err)
	}
	if err := CopyExecutableFile(master, dst); err != nil {
		t.Fatalf("install fake Grok copy: %v", err)
	}
	WriteFakeGrokFixtureConfig(t, dst, qualificationMode, reviewMode)
}
