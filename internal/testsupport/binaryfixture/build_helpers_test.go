//go:build darwin && arm64

package binaryfixture

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/irootkernel/mulgae/internal/ports"
)

func TestMain(m *testing.M) {
	code := m.Run()
	CleanupSharedAssets()
	os.Exit(code)
}

func TestCurrentCommandResultContractAuthority(t *testing.T) {
	if _, err := ports.ParseAssetID(CurrentCommandResultContractURI(t)); err != nil {
		t.Fatalf("current command-result contract URI is invalid: %v", err)
	}
}

func TestBuildHelpersReuseCompilerCacheAndIsolateMutableOutputs(t *testing.T) {
	confinedCache := CanonicalTestTempDir(t)
	envFirst := GoBuildEnv([]string{
		"HOME=/tmp/home",
		"GOCACHE=" + confinedCache,
		"GOPROXY=https://proxy.golang.org",
		"GOSUMDB=sum.golang.org",
	})
	envSecond := GoBuildEnv([]string{
		"HOME=/tmp/home",
		"GOCACHE=" + confinedCache,
	})
	if got := EnvironmentValue(t, envFirst, "GOCACHE"); got != confinedCache {
		t.Fatalf("GoBuildEnv confined GOCACHE = %q, want %q", got, confinedCache)
	}
	if got := EnvironmentValue(t, envSecond, "GOCACHE"); got != confinedCache {
		t.Fatalf("GoBuildEnv repeated GOCACHE = %q, want %q", got, confinedCache)
	}
	if got := EnvironmentValue(t, envFirst, "GOPROXY"); got != "off" {
		t.Fatalf("GoBuildEnv GOPROXY = %q, want off", got)
	}
	if got := EnvironmentValue(t, envFirst, "GOSUMDB"); got != "off" {
		t.Fatalf("GoBuildEnv GOSUMDB = %q, want off", got)
	}
	fallbackOff := EnvironmentValue(t, GoBuildEnv([]string{"HOME=/tmp/home", "GOCACHE=off"}), "GOCACHE")
	fallbackEmpty := EnvironmentValue(t, GoBuildEnv([]string{"HOME=/tmp/home", "GOCACHE="}), "GOCACHE")
	if fallbackOff == "" || fallbackOff == "off" || fallbackOff != fallbackEmpty {
		t.Fatalf("GoBuildEnv fallback GOCACHE = %q / %q, want one shared directory", fallbackOff, fallbackEmpty)
	}

	root := RepositoryRoot(t)
	cacheDir := CanonicalTestTempDir(t)
	t.Setenv("GOCACHE", cacheDir)
	t.Setenv("MULGAE_E2E_BINARY", "")

	if initial := SnapshotTestTreeMaterial(t, cacheDir); len(initial) != 0 {
		t.Fatalf("controlled GOCACHE before first build = %d entries, want 0", len(initial))
	}

	var (
		binaryA, nativeHomeA, zcodeA string
		binaryB, nativeHomeB, zcodeB string
		cacheAfterFirst              map[string]string
		cacheAfterSecond             map[string]string
	)
	t.Run("independent fixture builds share cache and isolate outputs", func(t *testing.T) {
		binaryA, nativeHomeA = BuildIsolatedBinary(t)
		if got := IntegrationNativeHome(t, binaryA); got != nativeHomeA {
			t.Fatalf("IntegrationNativeHome = %q, want %q", got, nativeHomeA)
		}
		_, zcodeA, launcherA := FakeZCodeAppPaths(CanonicalTestTempDir(t))
		BuildFakeZCode(t, root, zcodeA, launcherA, filepath.Join(CanonicalTestTempDir(t), "zcode-a.jsonl"), "success")

		cacheAfterFirst = SnapshotTestTreeMaterial(t, cacheDir)
		if len(cacheAfterFirst) == 0 {
			t.Fatal("first fixture build did not populate controlled GOCACHE")
		}

		binaryB, nativeHomeB = BuildIsolatedBinary(t)
		if got := IntegrationNativeHome(t, binaryB); got != nativeHomeB {
			t.Fatalf("IntegrationNativeHome = %q, want %q", got, nativeHomeB)
		}
		_, zcodeB, launcherB := FakeZCodeAppPaths(CanonicalTestTempDir(t))
		BuildFakeZCode(t, root, zcodeB, launcherB, filepath.Join(CanonicalTestTempDir(t), "zcode-b.jsonl"), "success")

		cacheAfterSecond = SnapshotTestTreeMaterial(t, cacheDir)
		for path, digest := range cacheAfterFirst {
			if got, ok := cacheAfterSecond[path]; !ok || got != digest {
				t.Fatalf("second build did not preserve cached artifact %q: got=%q ok=%t want=%q", path, got, ok, digest)
			}
		}
		addedBySecond := len(cacheAfterSecond) - len(cacheAfterFirst)
		t.Logf("controlled GOCACHE entries: after_first=%d after_second=%d added_by_second=%d", len(cacheAfterFirst), len(cacheAfterSecond), addedBySecond)
		if addedBySecond >= len(cacheAfterFirst) {
			t.Fatalf("second build added %d cache entries vs %d initial entries; expected dependency cache reuse", addedBySecond, len(cacheAfterFirst))
		}

		if binaryA == binaryB || zcodeA == zcodeB || nativeHomeA == nativeHomeB {
			t.Fatalf("fixtures shared mutable output paths: binary=%q/%q zcode=%q/%q nativeHome=%q/%q", binaryA, binaryB, zcodeA, zcodeB, nativeHomeA, nativeHomeB)
		}
		for _, copied := range []string{zcodeA, zcodeB, launcherA, launcherB} {
			var stat unix.Stat_t
			if err := unix.Lstat(copied, &stat); err != nil {
				t.Fatalf("lstat copied fixture binary %q: %v", copied, err)
			}
			if stat.Nlink != 1 {
				t.Fatalf("copied fixture binary %q Nlink = %d, want 1", copied, stat.Nlink)
			}
		}

		credentialsBPath := filepath.Join(nativeHomeB, ".zcode", "v2", "credentials.json")
		beforeCredentialsB, err := os.ReadFile(credentialsBPath)
		if err != nil {
			t.Fatal(err)
		}
		MustWriteTestFile(t, filepath.Join(nativeHomeA, "mutable-sentinel.txt"), []byte("mutated-a"))
		MustWriteTestFile(t, filepath.Join(nativeHomeA, ".zcode", "v2", "credentials.json"), []byte(`{"mutated":true}`))

		if _, err := os.Stat(filepath.Join(nativeHomeB, "mutable-sentinel.txt")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("nativeHomeA mutation leaked into nativeHomeB: %v", err)
		}
		afterCredentialsB, err := os.ReadFile(credentialsBPath)
		if err != nil || !bytes.Equal(afterCredentialsB, beforeCredentialsB) {
			t.Fatalf("nativeHomeB credentials changed after mutating nativeHomeA: err=%v got=%q", err, afterCredentialsB)
		}
	})

	for _, ownedPath := range []string{binaryA, nativeHomeA, zcodeA, binaryB, nativeHomeB, zcodeB} {
		if _, err := os.Stat(ownedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("subtest cleanup left owned fixture path %q: %v", ownedPath, err)
		}
	}
	if afterSubtestCleanup := SnapshotTestTreeMaterial(t, cacheDir); !reflect.DeepEqual(afterSubtestCleanup, cacheAfterSecond) {
		t.Fatalf("subtest cleanup modified shared GOCACHE: got %d entries, want %d", len(afterSubtestCleanup), len(cacheAfterSecond))
	}

	var failedOutput, failedNativeHome string
	t.Run("failed build removes owned temp dir and preserves shared cache", func(t *testing.T) {
		buildDir := CanonicalTestTempDir(t)
		failedOutput = filepath.Join(buildDir, "broken-mulgae")
		failedNativeHome = failedOutput + ".native-home"
		if err := os.Mkdir(failedNativeHome, 0o700); err != nil {
			t.Fatal(err)
		}
		brokenSource := filepath.Join(CanonicalTestTempDir(t), "broken.go")
		MustWriteTestFile(t, brokenSource, []byte("package main\nfunc main() { undefinedSymbol() }\n"))

		build := exec.Command("go", "build", "-o", failedOutput, brokenSource)
		build.Dir = root
		build.Env = GoBuildEnv(os.Environ())
		if output, err := build.CombinedOutput(); err == nil {
			t.Fatalf("broken build unexpectedly succeeded:\n%s", output)
		}
		if _, err := os.Stat(failedOutput); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed build produced output binary %q: %v", failedOutput, err)
		}
	})

	for _, ownedPath := range []string{failedOutput, failedNativeHome} {
		if _, err := os.Stat(ownedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed-build subtest cleanup left owned path %q: %v", ownedPath, err)
		}
	}
	afterFailure := SnapshotTestTreeMaterial(t, cacheDir)
	for path, digest := range cacheAfterSecond {
		if got, ok := afterFailure[path]; !ok || got != digest {
			t.Fatalf("failed build or cleanup corrupted cached artifact %q: got=%q ok=%t want=%q", path, got, ok, digest)
		}
	}
}

func TestSharedBinaryReusesSingleBuild(t *testing.T) {
	t.Setenv("MULGAE_E2E_BINARY", "")
	before := SharedBinaryBuildCount()
	first := SharedBinary(t)
	second := SharedBinary(t)
	if first != second {
		t.Fatalf("SharedBinary returned different paths: %q vs %q", first, second)
	}
	if got := SharedBinaryBuildCount() - before; got != 1 {
		t.Fatalf("SharedBinary build delta = %d, want 1", got)
	}
	home := IntegrationNativeHome(t, first)
	if _, err := os.Stat(filepath.Join(home, ".mulgae", "home", "AGENTS.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("SharedBinary must not pre-seed AGENTS.md: %v", err)
	}
}

func TestResolveExternalBinaryFailsClosedWithoutNativeHome(t *testing.T) {
	dir := CanonicalTestTempDir(t)
	exe := filepath.Join(dir, "mulgae")
	MustWriteTestFile(t, exe, []byte("#!/bin/sh\nexit 0\n"))
	if err := os.Chmod(exe, 0o700); err != nil {
		t.Fatal(err)
	}
	nativeHome := exe + ".native-home"
	if _, err := resolveExternalBinary(exe); err == nil {
		t.Fatal("resolveExternalBinary succeeded without companion .native-home")
	}
	if _, err := os.Stat(nativeHome); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("resolveExternalBinary created missing .native-home: %v", err)
	}
	if err := os.Mkdir(nativeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := resolveExternalBinary(exe)
	if err != nil || got != exe {
		t.Fatalf("resolveExternalBinary with .native-home = %q, %v; want %q, nil", got, err, exe)
	}
	if gotHome := IntegrationNativeHome(t, exe); gotHome != nativeHome {
		t.Fatalf("IntegrationNativeHome = %q, want %q", gotHome, nativeHome)
	}
}

func TestFakeGrokMasterInstallAndFixtureConfigSwitchVersion(t *testing.T) {
	root := RepositoryRoot(t)
	before := FakeGrokMasterBuildCount()
	grokA := filepath.Join(CanonicalTestTempDir(t), "bin", "grok")
	grokB := filepath.Join(CanonicalTestTempDir(t), "bin", "grok")
	InstallFakeGrokFixture(t, root, grokA, "", "")
	InstallFakeGrokFixture(t, root, grokB, "version", "")
	if got := FakeGrokMasterBuildCount() - before; got != 1 {
		t.Fatalf("EnsureFakeGrokMaster build delta = %d, want 1", got)
	}
	for _, path := range []string{grokA, grokB} {
		var stat unix.Stat_t
		if err := unix.Lstat(path, &stat); err != nil {
			t.Fatalf("lstat %q: %v", path, err)
		}
		if stat.Nlink != 1 {
			t.Fatalf("fake Grok copy %q Nlink = %d, want 1", path, stat.Nlink)
		}
	}
	outA, err := exec.Command(grokA, "--version").Output()
	if err != nil || !strings.Contains(string(outA), "grok 2.0.25 (abcdef123456, public 1.0.116) [unified]") {
		t.Fatalf("grokA --version = %q (%v), want grok 2.0.25 unified banner", outA, err)
	}
	outB, err := exec.Command(grokB, "--version").Output()
	if err != nil || !strings.Contains(string(outB), "grok 1.0.116 (abcdef123456) [stable]") {
		t.Fatalf("grokB --version = %q (%v), want grok 1.0.116 below-minimum banner", outB, err)
	}
	WriteFakeGrokFixtureConfig(t, grokB, "", "")
	outUpdated, err := exec.Command(grokB, "--version").Output()
	if err != nil || !strings.Contains(string(outUpdated), "grok 2.0.25 (abcdef123456, public 1.0.116) [unified]") {
		t.Fatalf("updated grokB --version = %q (%v), want grok 2.0.25 unified banner", outUpdated, err)
	}

	rtDir := filepath.Join(CanonicalTestTempDir(t), "rt")
	if err := os.MkdirAll(rtDir, 0o700); err != nil {
		t.Fatal(err)
	}
	unpackCmd := exec.Command(grokA, "agent-host", "run", "--invalid-unpack-probe")
	unpackCmd.Env = append(os.Environ(), "GROK_AGENT_HOST_RUNTIME_DIR="+rtDir)
	_ = unpackCmd.Run()
	countRaw, err := os.ReadFile(filepath.Join(rtDir, ".unpack-count"))
	if err != nil || strings.TrimSpace(string(countRaw)) != "1" {
		t.Fatalf("unpack count = %q (%v), want 1", countRaw, err)
	}
	const wantHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	nodeInfo, err := os.Stat(filepath.Join(rtDir, wantHash, "node", "bin", "node"))
	if err != nil || nodeInfo.Mode()&0o111 == 0 {
		t.Fatalf("fake unpacked node binary missing or non-executable: %v (%v)", nodeInfo, err)
	}
}

func TestCleanupSharedAssetsRemovesAllocatedDir(t *testing.T) {
	sharedFixtureMu.Lock()
	dir, err := sharedPrecompiledFixtureDirLocked()
	sharedFixtureMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("allocated shared fixture dir missing before cleanup: %v", err)
	}
	CleanupSharedAssets()
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CleanupSharedAssets left shared fixture dir %q: %v", dir, err)
	}
	CleanupSharedAssets()
}
