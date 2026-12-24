//go:build darwin && arm64

package environment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/providercli"
	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

func TestObservePlatformUsesInjectedRuntimeValues(t *testing.T) {
	inspector := newInspector(inspectorDependencies{
		platform: func() (string, string) { return "darwin", "arm64" },
	})

	observation, err := inspector.ObservePlatform(context.Background())
	if err != nil {
		t.Fatalf("ObservePlatform() error = %v", err)
	}
	if observation.OperatingSystem() != "darwin" || observation.Architecture() != "arm64" {
		t.Fatalf("ObservePlatform() = %q/%q, want darwin/arm64", observation.OperatingSystem(), observation.Architecture())
	}
}

func TestObservationContextPreservesCancellationIdentity(t *testing.T) {
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := NewInspector().ObservePlatform(ctx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ObservePlatform() error = %v, want context.Canceled", err)
		}
	})
	t.Run("deadline exceeded", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()

		_, err := NewInspector().ObservePlatform(ctx)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("ObservePlatform() error = %v, want context.DeadlineExceeded", err)
		}
	})
}

func TestObserveExecutableReturnsAbsentWithoutPATHSubstitution(t *testing.T) {
	var lookups []string
	inspector := newInspector(inspectorDependencies{
		lookup: func(name string) (string, error) {
			lookups = append(lookups, name)
			return "", exec.ErrNotFound
		},
	})

	observation, err := inspector.ObserveExecutable(context.Background(), "zcode")
	if err != nil {
		t.Fatalf("ObserveExecutable() error = %v", err)
	}
	if observation.Found() {
		t.Fatal("ObserveExecutable() promoted an absent executable")
	}
	if observation.Name() != "zcode" || observation.ResolvedPath() != "" || observation.Version() != "" || observation.SHA256() != "" {
		t.Fatalf("absent observation = %#v, want no provenance for zcode", observation)
	}
	if len(lookups) != 1 || lookups[0] != "zcode" {
		t.Fatalf("lookup names = %q, want only zcode", lookups)
	}
}

func TestGenericVersionObserverRejectsZCodeLaunch(t *testing.T) {
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(directory, "herdr-zcode")
	marker := filepath.Join(directory, "unexpected-launch")
	contents := []byte("#!/bin/sh\n: > '" + marker + "'\nprintf '0.2.0\n'\n")
	writeExecutable(t, executable, contents)
	digest := testDigest(contents)
	_, err = NewProviderVersionObserver().ObserveProviderVersion(t.Context(), "zcode", []string{executable, "--version"},
		ports.ProviderVersionIdentity{ExecutableSHA256: digest, LauncherSHA256: digest})
	if err == nil {
		t.Fatal("generic version observer accepted ZCode")
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("generic observer launched ZCode")
	}
}

func TestSpawnVerifierRejectsZCodeCompanionExecutableDrift(t *testing.T) {
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(directory, "herdr-zcode")
	contents := []byte("#!/bin/sh\nexit 0\n")
	writeExecutable(t, executable, contents)
	definition := testZCodeSpawnDefinition(t, executable, contents)
	verifier := NewSpawnVerifier()
	if err := verifier.VerifyProviderSpawn(t.Context(), definition); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(executable, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyProviderSpawn(t.Context(), definition); !errors.Is(err, ports.ErrProviderSpawnEnvironmentDrift) {
		t.Fatalf("companion drift = %v", err)
	}
}

func testZCodeSpawnDefinition(t *testing.T, executable string, contents []byte) providercli.RuntimeDefinition {
	t.Helper()
	digest := testDigest(contents)
	companion := ports.ZCodeCompanionObservation{
		Executable: executable, ExecutableSHA256: digest, PackageSHA256: strings.Repeat("a", 64),
		Version: "0.2.0", AppVersion: "4.0.0", AppBundle: "/Applications/ZCode.app", MinimumAppVersion: "3.18.2",
	}
	runtime, err := (providercli.RuntimeBuilder{}).BuildProductionRuntime(ports.ProviderRuntimeSpec{
		Family: providercli.FamilyZcode, Instance: "zcode-logic", Executable: executable, ExecutableSHA256: digest, Launcher: executable, LauncherSHA256: digest,
		ZCodeCompanion: companion, ApplicationVersion: companion.AppVersion, ProfileID: "zcode-default", ProfileGeneration: "test-v1", RuntimeSafetyPolicyIdentity: "policy", Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return runtime.(providercli.RuntimeDefinition)
}

func testDigest(contents []byte) string {
	digest := sha256.Sum256(contents)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func TestDarwinExecutableDescriptorRejectsRenameAndSymlinkSwaps(t *testing.T) {
	for _, test := range []struct {
		name string
		swap func(t *testing.T, directory, target string)
	}{
		{
			name: "rename",
			swap: func(t *testing.T, directory, target string) {
				t.Helper()
				replacement := filepath.Join(directory, "replacement")
				writeExecutable(t, replacement, []byte("replacement"))
				if err := os.Rename(replacement, target); err != nil {
					t.Fatalf("Rename() error = %v", err)
				}
			},
		},
		{
			name: "symlink",
			swap: func(t *testing.T, directory, target string) {
				t.Helper()
				replacement := filepath.Join(directory, "replacement")
				writeExecutable(t, replacement, []byte("replacement"))
				original := filepath.Join(directory, "original")
				if err := os.Rename(target, original); err != nil {
					t.Fatalf("Rename() error = %v", err)
				}
				if err := os.Symlink(replacement, target); err != nil {
					t.Fatalf("Symlink() error = %v", err)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(directory, "provider")
			writeExecutable(t, target, []byte("original"))

			descriptor, err := openCanonicalExecutable(target)
			if err != nil {
				t.Fatalf("openCanonicalExecutable() error = %v", err)
			}
			defer descriptor.Close()
			snapshot, err := descriptor.Stat()
			if err != nil {
				t.Fatalf("descriptor.Stat() error = %v", err)
			}

			test.swap(t, directory, target)

			if _, err := descriptor.EffectiveExecutable(snapshot); err == nil {
				t.Fatal("EffectiveExecutable() accepted a swapped pathname")
			}
		})
	}
}

func TestReadableFileIdentityIsDistinctFromExecutableIdentity(t *testing.T) {
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	launcher := filepath.Join(directory, "fixture.txt")
	contents := []byte("fixture contents\n")
	if err := os.WriteFile(launcher, contents, 0o600); err != nil {
		t.Fatal(err)
	}

	observation, err := NewInspector().ObserveReadableFileIdentity(context.Background(), launcher)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(contents)
	wantHash := "sha256:" + hex.EncodeToString(sum[:])
	if !observation.Found() || observation.ResolvedPath() != launcher || observation.SHA256() != wantHash {
		t.Fatalf("readable observation=%#v", observation)
	}
	if _, err := NewInspector().ObserveExecutableIdentity(context.Background(), launcher); err == nil {
		t.Fatal("non-executable fixture accepted as executable")
	}
	if err := verifySpawnIdentity(context.Background(), launcher, wantHash); err == nil {
		t.Fatal("executable spawn verification accepted non-executable fixture")
	}
}

func TestExplicitExecutableIdentityObservesMissingLeaf(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	inspector := NewInspector()
	if observed, err := inspector.ObserveExecutableIdentity(t.Context(), filepath.Join(root, "absent")); err != nil || observed.Found() {
		t.Fatalf("missing leaf should be reported as absent: %#v / %v", observed, err)
	}
	if observed, err := inspector.ObserveExecutableIdentity(t.Context(), filepath.Join(root, "absent", "grok")); err == nil || observed.Found() {
		t.Fatalf("unverified parent should return an observation error: %#v / %v", observed, err)
	}
}

func TestIdentityObservationRejectsIntermediateSymlinkAsSecurityFailure(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	realContents := filepath.Join(root, "real-contents")
	if err := os.MkdirAll(filepath.Join(realContents, "MacOS"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(realContents, "Resources", "glm"), 0o700); err != nil {
		t.Fatal(err)
	}
	runtimeBin := filepath.Join(realContents, "MacOS", "ZCode")
	writeExecutable(t, runtimeBin, []byte("runtime"))
	providerConfig := filepath.Join(realContents, "Resources", "glm", "provider_config.json")
	if err := os.WriteFile(providerConfig, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(root, "ZCode.app")
	if err := os.Mkdir(bundle, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realContents, filepath.Join(bundle, "Contents")); err != nil {
		t.Fatal(err)
	}

	inspector := NewInspector()
	for name, observe := range map[string]func() error{
		"executable": func() error {
			_, err := inspector.ObserveExecutableIdentity(context.Background(), filepath.Join(bundle, "Contents", "MacOS", "ZCode"))
			return err
		},
		"readable file": func() error {
			_, err := inspector.ObserveReadableFileIdentity(context.Background(), filepath.Join(bundle, "Contents", "Resources", "glm", "provider_config.json"))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := observe()
			if kind, ok := ports.IdentityObservationFailure(err); !ok || kind != ports.IdentityObservationSecurity {
				t.Fatalf("intermediate symlink error = %v, kind = %q, classified = %t", err, kind, ok)
			}
		})
	}
}

func TestObservePermissionContracts(t *testing.T) {
	root := mustAnchoredRoot(t, "/approved")
	inspector := newInspector(inspectorDependencies{})
	if _, err := inspector.ObservePermission(context.Background(), root, ports.SafeRelativePath{}); err == nil {
		t.Fatal("ObservePermission() accepted an invalid relative path")
	}
	if _, err := ports.NewSafeRelativePath("../outside"); err == nil {
		t.Fatal("NewSafeRelativePath() accepted traversal")
	}

	rootPath := canonicalBootstrapTempDir(t)
	if err := os.Mkdir(filepath.Join(rootPath, "safe"), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(rootPath, "safe", "artifact.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	realRoot := mustAnchoredRoot(t, rootPath)
	realInspector := NewInspector()

	observation, err := realInspector.ObservePermission(context.Background(), realRoot, mustSafeRelativePath(t, "safe/artifact.json"))
	if err != nil {
		t.Fatalf("ObservePermission() error = %v", err)
	}
	if !observation.Readable() || !observation.Writable() || observation.Executable() {
		t.Fatalf("file access = (%t,%t,%t), want read/write only", observation.Readable(), observation.Writable(), observation.Executable())
	}
	directory, err := realInspector.ObservePermission(context.Background(), realRoot, mustSafeRelativePath(t, "safe"))
	if err != nil {
		t.Fatalf("ObservePermission() directory error = %v", err)
	}
	if !directory.Readable() || !directory.Writable() || !directory.Executable() {
		t.Fatalf("directory access = (%t,%t,%t), want read/write/execute", directory.Readable(), directory.Writable(), directory.Executable())
	}

	if err := os.Symlink(filepath.Join(rootPath, "safe"), filepath.Join(rootPath, "linked")); err != nil {
		t.Fatal(err)
	}
	if _, err := realInspector.ObservePermission(context.Background(), realRoot, mustSafeRelativePath(t, "linked/artifact.json")); err == nil {
		t.Fatal("ObservePermission() followed an intermediate symlink")
	}
	if err := os.Symlink(target, filepath.Join(rootPath, "safe", "linked.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := realInspector.ObservePermission(context.Background(), realRoot, mustSafeRelativePath(t, "safe/linked.json")); err == nil {
		t.Fatal("ObservePermission() followed a final symlink")
	}
}

func writeExecutable(t *testing.T, path string, contents []byte) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		t.Fatalf("OpenFile() error = %v", err)
	}
	if _, err := file.Write(contents); err != nil {
		_ = file.Close()
		t.Fatalf("Write() error = %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func injectedExecutableInspector(t *testing.T, descriptor executableDescriptor) *Inspector {
	t.Helper()
	return newInspector(inspectorDependencies{
		lookup:        func(string) (string, error) { return "/approved/provider", nil },
		evaluateLinks: func(path string) (string, error) { return path, nil },
		executable: func(path string) (executableDescriptor, error) {
			if path != "/approved/provider" {
				t.Fatalf("executable path = %q, want /approved/provider", path)
			}
			return descriptor, nil
		},
		version: func(context.Context, string) ([]byte, error) { return nil, nil },
	})
}

type testExecutableDescriptor struct {
	reader     io.Reader
	snapshots  []executableSnapshot
	statErr    error
	executable bool
	executeErr error
	reads      int
}

func (descriptor *testExecutableDescriptor) Read(buffer []byte) (int, error) {
	descriptor.reads++
	if descriptor.reader == nil {
		return 0, io.EOF
	}
	return descriptor.reader.Read(buffer)
}

func (descriptor *testExecutableDescriptor) Close() error { return nil }

func (descriptor *testExecutableDescriptor) Stat() (executableSnapshot, error) {
	if descriptor.statErr != nil {
		return executableSnapshot{}, descriptor.statErr
	}
	if len(descriptor.snapshots) == 0 {
		return executableSnapshot{}, errors.New("missing executable snapshot")
	}
	index := descriptor.reads
	if index >= len(descriptor.snapshots) {
		index = len(descriptor.snapshots) - 1
	}
	return descriptor.snapshots[index], nil
}

func (descriptor *testExecutableDescriptor) EffectiveExecutable(executableSnapshot) (bool, error) {
	return descriptor.executable, descriptor.executeErr
}

type readFunc func([]byte) (int, error)

func (read readFunc) Read(buffer []byte) (int, error) { return read(buffer) }

func regularSnapshot(size int64) executableSnapshot {
	return executableSnapshot{
		device: 1, inode: 2, mode: unix.S_IFREG | 0o700, size: size,
		mtimeSec: 1, mtimeNsec: 2, ctimeSec: 3, ctimeNsec: 4,
	}
}

func directorySnapshot() executableSnapshot {
	snapshot := regularSnapshot(0)
	snapshot.mode = unix.S_IFDIR | 0o700
	return snapshot
}

func mustAnchoredRoot(t *testing.T, value string) ports.AnchoredRoot {
	t.Helper()
	root, err := ports.NewAnchoredRoot(value)
	if err != nil {
		t.Fatalf("NewAnchoredRoot(%q) error = %v", value, err)
	}
	return root
}

func mustSafeRelativePath(t *testing.T, value string) ports.SafeRelativePath {
	t.Helper()
	path, err := ports.NewSafeRelativePath(value)
	if err != nil {
		t.Fatalf("NewSafeRelativePath(%q) error = %v", value, err)
	}
	return path
}

func canonicalBootstrapTempDir(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func TestBootstrapEnvironmentDefensiveValuesAndDeterministicDigest(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	home, xdg, temp, bin := filepath.Join(root, "home"), filepath.Join(root, "xdg"), filepath.Join(root, "tmp"), filepath.Join(root, "bin")
	for _, path := range []string{home, xdg, temp, bin} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	locales := map[string]string{"LANG": "C", "LC_TIME": "C"}
	first, err := NewBootstrapEnvironment(home, xdg, bin, temp, locales)
	if err != nil {
		t.Fatal(err)
	}
	locales["LANG"] = "mutated"
	got := first.Locales()
	got["LC_TIME"] = "mutated"
	second, err := NewBootstrapEnvironment(home, xdg, bin, temp, map[string]string{"LC_TIME": "C", "LANG": "C"})
	if err != nil {
		t.Fatal(err)
	}
	if first.Locales()["LANG"] != "C" || first.Locales()["LC_TIME"] != "C" {
		t.Fatal("bootstrap retained mutable locale input")
	}
	if first.Digest() != second.Digest() {
		t.Fatalf("digest = %q, want deterministic digest", first.Digest())
	}
	withEmpty, err := NewBootstrapEnvironment(home, xdg, ":"+bin, temp, first.Locales())
	if err != nil {
		t.Fatal(err)
	}
	if withEmpty.Path() != ":"+bin || withEmpty.Digest() == first.Digest() {
		t.Fatal("bootstrap metadata did not retain the raw PATH")
	}
}

func TestBootstrapEnvironmentRejectsUnsafePathEntries(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	for _, path := range []string{"home", "tmp", "bin"} {
		if err := os.Mkdir(filepath.Join(root, path), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	home, temp, bin := filepath.Join(root, "home"), filepath.Join(root, "tmp"), filepath.Join(root, "bin")
	project, err := ports.NewAnchoredRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "relative"} {
		if _, err := NewBootstrapEnvironment(home, "", path, temp, nil); err == nil {
			t.Fatalf("PATH %q accepted", path)
		}
	}
	for path, count := range map[string]int{bin + "::" + temp: 2, bin + ":" + bin: 1} {
		environment, err := NewBootstrapEnvironment(home, "", path, temp, nil)
		if err != nil || len(environment.pathEntries) != count {
			t.Fatalf("PATH %q did not admit %d directories: %v", path, count, err)
		}
	}
	if _, err := NewBootstrapEnvironment(home, "", bin, temp, nil, project); err == nil {
		t.Fatal("PATH entry below project root accepted")
	}
}

func TestFrozenInspectorUsesCapturedPathAndExplicitPathConcurrently(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	home, temp := filepath.Join(root, "home"), filepath.Join(root, "tmp")
	first, second := filepath.Join(root, "first"), filepath.Join(root, "second")
	for _, path := range []string{home, temp, first, second} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	command := filepath.Join(first, "provider")
	if err := os.WriteFile(command, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	environment, err := NewBootstrapEnvironment(home, "", first, temp, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", second)
	inspector := environment.Inspector()

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			observation, observeErr := inspector.ObserveExecutable(context.Background(), "provider")
			if observeErr != nil || !observation.Found() || observation.ResolvedPath() != command {
				t.Errorf("captured PATH observation = %#v, %v", observation, observeErr)
			}
			explicit, explicitErr := inspector.ObserveExecutable(context.Background(), command)
			if explicitErr != nil || !explicit.Found() || explicit.ResolvedPath() != command {
				t.Errorf("explicit path observation = %#v, %v", explicit, explicitErr)
			}
		}()
	}
	wg.Wait()

	absent, err := inspector.ObserveExecutable(context.Background(), "missing")
	if err != nil || absent.Found() {
		t.Fatalf("missing observation = %#v, %v", absent, err)
	}
	if _, err = inspector.ObserveExecutable(context.Background(), filepath.Join(root, "missing", "provider")); err == nil {
		t.Fatal("absolute executable with a missing parent was accepted as absent")
	}
	nonDirectory := filepath.Join(root, "bundle-file")
	if err := os.WriteFile(nonDirectory, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = inspector.ObserveExecutable(context.Background(), filepath.Join(nonDirectory, "Contents", "MacOS", "ZCode")); err == nil {
		t.Fatal("executable below a non-directory parent was accepted as absent")
	}
	readable, err := inspector.ObserveReadableFileIdentity(context.Background(), filepath.Join(nonDirectory, "provider_config.json"))
	if err != nil || readable.Found() {
		t.Fatalf("non-directory readable parent observation = %#v, %v", readable, err)
	}
}

func TestObserveNativeHomeIdentityCapturesAndRejectsSymlink(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	home := filepath.Join(root, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	inspector := NewInspector()
	before, err := inspector.ObserveNativeHomeIdentity(context.Background(), home)
	if err != nil || !before.Valid() || before.Path() != home || before.EffectiveUID() != uint32(os.Geteuid()) {
		t.Fatalf("native home identity = %#v, %v", before, err)
	}
	if err := os.Remove(home); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	after, err := inspector.ObserveNativeHomeIdentity(context.Background(), home)
	if err != nil || !after.Valid() || (before.Device() == after.Device() && before.Inode() == after.Inode()) {
		t.Fatalf("replacement identity = %#v, %v", after, err)
	}

	linkedHome := filepath.Join(root, "linked-home")
	if err := os.Symlink(home, linkedHome); err != nil {
		t.Fatal(err)
	}
	if _, err := inspector.ObserveNativeHomeIdentity(context.Background(), linkedHome); err == nil {
		t.Fatal("symlinked native home accepted")
	} else if kind, ok := ports.IdentityObservationFailure(err); !ok || kind != ports.IdentityObservationSecurity {
		t.Fatalf("native home error class = %q, %v", kind, err)
	}
}

func TestObserveExecutableVersionAndSafetyChecks(t *testing.T) {
	directory := canonicalBootstrapTempDir(t)
	target := filepath.Join(directory, "grok")
	contents := []byte("provider executable\n")
	writeExecutable(t, target, contents)
	link := filepath.Join(directory, "grok-link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	inspector := newInspector(inspectorDependencies{
		lookup: func(string) (string, error) { return link, nil },
		version: func(_ context.Context, path string) ([]byte, error) {
			if path != target {
				t.Fatalf("version path = %q, want %q", path, target)
			}
			return append(bytes.Repeat([]byte(" "), 16), []byte("grok 0.23.6\n")...), nil
		},
	})
	observation, err := inspector.ObserveExecutable(context.Background(), "grok")
	if err != nil || !observation.Found() || observation.ResolvedPath() != target || observation.Version() != "0.23.6" {
		t.Fatalf("observation = %#v, %v", observation, err)
	}

	for _, test := range []struct {
		name       string
		descriptor *testExecutableDescriptor
	}{
		{"directory", &testExecutableDescriptor{snapshots: []executableSnapshot{directorySnapshot()}}},
		{"not executable", &testExecutableDescriptor{snapshots: []executableSnapshot{regularSnapshot(0)}, executable: false}},
		{"oversized", &testExecutableDescriptor{snapshots: []executableSnapshot{regularSnapshot(maximumExecutableSize + 1)}, executable: true}},
		{"early eof", &testExecutableDescriptor{snapshots: []executableSnapshot{regularSnapshot(3)}, executable: true, reader: bytes.NewReader([]byte("ab"))}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := injectedExecutableInspector(t, test.descriptor).ObserveExecutable(context.Background(), "grok"); err == nil {
				t.Fatalf("ObserveExecutable() succeeded for %s", test.name)
			}
		})
	}

	ctx, cancel := context.WithCancel(context.Background())
	canceledDesc := &testExecutableDescriptor{
		snapshots: []executableSnapshot{regularSnapshot(3), regularSnapshot(3)}, executable: true,
		reader: readFunc(func(buffer []byte) (int, error) {
			cancel()
			copy(buffer, "abc")
			return 3, io.EOF
		}),
	}
	if _, err := injectedExecutableInspector(t, canceledDesc).ObserveExecutable(ctx, "grok"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ObserveExecutable() error = %v, want context.Canceled", err)
	}
}

func TestProviderVersionObserverClassifiesLocalVersionCommandOutcomes(t *testing.T) {
	tests := []struct {
		name    string
		script  string
		state   ports.ProviderVersionState
		version string
	}{
		{"supported", "#!/bin/sh\n[ \"$1\" = \"--version\" ] || exit 9\nprintf 'grok 1.1.4\\n'\n", ports.ProviderVersionObserved, "1.1.4"},
		{"grok stable channel banner", "#!/bin/sh\n[ \"$1\" = \"--version\" ] || exit 9\nprintf 'grok 1.0.89 (28be5bb1bf65) [stable]\\n'\n", ports.ProviderVersionObserved, "1.0.89"},
		{"grok unified public-version banner", "#!/bin/sh\n[ \"$1\" = \"--version\" ] || exit 9\nprintf 'grok 2.0.25 (d45bc0d81417, public 1.0.116) [unified]\\n'\n", ports.ProviderVersionObserved, "2.0.25"},
		{"malformed", "#!/bin/sh\nprintf 'grok unknown\\n'\n", ports.ProviderVersionMalformed, ""},
		{"execution failure", "#!/bin/sh\nexit 7\n", ports.ProviderVersionExecutionFailed, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := canonicalBootstrapTempDir(t)
			path := filepath.Join(directory, "grok")
			contents := []byte(test.script)
			writeExecutable(t, path, contents)
			observation, err := NewProviderVersionObserver().ObserveProviderVersion(context.Background(), "grok", []string{path, "--version"}, ports.ProviderVersionIdentity{ExecutableSHA256: testDigest(contents), LauncherSHA256: testDigest(contents)})
			if err != nil {
				t.Fatal(err)
			}
			if observation.State() != test.state || observation.Version() != test.version {
				t.Fatalf("observation = %q/%q, want %q/%q", observation.State(), observation.Version(), test.state, test.version)
			}
		})
	}
}

func TestProviderVersionObserverRejectsRetiredFamiliesAndIdentityMismatch(t *testing.T) {
	directory := canonicalBootstrapTempDir(t)
	for _, family := range []string{"agy", "codex"} {
		path := filepath.Join(directory, family)
		contents := []byte("#!/bin/sh\nprintf '1.4.2\\n'\n")
		writeExecutable(t, path, contents)
		if _, err := NewProviderVersionObserver().ObserveProviderVersion(context.Background(), family, []string{path, "--version"}, ports.ProviderVersionIdentity{ExecutableSHA256: testDigest(contents), LauncherSHA256: testDigest(contents)}); err == nil {
			t.Fatalf("ObserveProviderVersion(%q) succeeded for retired family", family)
		}
	}
	path := filepath.Join(directory, "grok")
	contents := []byte("#!/bin/sh\nprintf '1.1.4\\n'\n")
	writeExecutable(t, path, contents)
	observation, err := NewProviderVersionObserver().ObserveProviderVersion(context.Background(), "grok", []string{path, "--version"}, ports.ProviderVersionIdentity{ExecutableSHA256: "sha256:" + strings.Repeat("0", 64), LauncherSHA256: testDigest(contents)})
	if err != nil || observation.State() != ports.ProviderVersionUnsafeIdentity {
		t.Fatalf("observation = %v / %v, want unsafe_identity", observation, err)
	}
}

func TestStartupDiscoveryInspectorRejectsPathSymlinkIntoProject(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	projectDirectory := startupTestDir(t, root, "project")
	later := startupTestDir(t, root, "later")
	target := filepath.Join(projectDirectory, "grok")
	writeExecutable(t, target, []byte("project"))
	writeExecutable(t, filepath.Join(later, "grok"), []byte("later"))
	project, err := ports.NewAnchoredRoot(projectDirectory)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, target string
	}{
		{"into", target},
		{"through", projectDirectory + "/../later/grok"},
		{"dangling", filepath.Join(projectDirectory, "missing")},
	} {
		t.Run(test.name, func(t *testing.T) {
			pathDirectory := startupTestDir(t, root, test.name)
			startupTestLink(t, test.target, filepath.Join(pathDirectory, "grok"))
			for _, inspector := range startupTestInspectors(t, root, pathDirectory+":"+later, project) {
				got, err := inspector.ObserveExecutableIdentity(t.Context(), "grok")
				if got.Found() {
					t.Fatal("PATH lookup accepted a candidate after project traversal")
				}
				assertProtectedStartupError(t, err, root)
			}
		})
	}
}

func startupTestDir(t *testing.T, base, name string) string {
	t.Helper()
	path := filepath.Join(base, name)
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func startupTestLink(t *testing.T, target, path string) string {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	return path
}

func startupTestInspectors(t *testing.T, home, path string, roots ...ports.AnchoredRoot) []*FrozenInspector {
	t.Helper()
	bootstrap, err := NewBootstrapEnvironment(home, "", path, home, nil, roots...)
	if err != nil {
		t.Fatalf("bootstrap admission: %v", err)
	}
	startup := NewStartupDiscoveryInspector(path, roots...)
	if startup.environment.pathErr != nil {
		t.Fatalf("deferred admission: %v", startup.environment.pathErr)
	}
	return []*FrozenInspector{bootstrap.Inspector(), startup}
}

func TestStartupPathToleratesStaleAndUnnormalizedEntries(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	t.Chdir(root)
	bin := startupTestDir(t, root, "bin")
	otherBin := startupTestDir(t, root, "external/bin")
	child := startupTestDir(t, root, "external/child")
	relative := startupTestDir(t, root, "relative")
	writeExecutable(t, filepath.Join(bin, "provider"), []byte("lexical"))
	writeExecutable(t, filepath.Join(relative, "provider"), []byte("relative"))
	writeExecutable(t, filepath.Join(root, "provider"), []byte("current directory"))
	program := filepath.Join(otherBin, "provider")
	payload := []byte("physical")
	writeExecutable(t, program, payload)
	file := filepath.Join(root, "ordinary")
	writeExecutable(t, file, []byte("not a directory"))
	alias := startupTestLink(t, child, filepath.Join(root, "alias"))
	dangling := startupTestLink(t, "missing", filepath.Join(root, "dangling"))
	fileLink := startupTestLink(t, "ordinary/", filepath.Join(root, "file-link"))
	raw := strings.Join([]string{
		"", "relative", root + "/missing/../bin", file, file + "/../bin", dangling, fileLink,
		"", alias + "/..//bin/./", root + "//bin/", "",
	}, ":")
	for _, inspector := range startupTestInspectors(t, root, raw) {
		got, err := inspector.ObserveExecutableIdentity(t.Context(), "provider")
		if err != nil || !got.Found() || got.ResolvedPath() != program || got.SHA256() != testDigest(payload) {
			t.Errorf("startup lookup = %#v, %v", got, err)
		}
		if inspector.environment.Path() != raw {
			t.Fatal("startup PATH metadata changed")
		}
	}
}

func TestStartupPathPhysicalPrecedence(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	first := startupTestDir(t, root, "First")
	second := startupTestDir(t, root, "second")
	alias := startupTestLink(t, first, filepath.Join(root, "alias"))
	for _, directory := range []string{first, second} {
		writeExecutable(t, filepath.Join(directory, "provider"), []byte(directory))
	}
	orders := []struct {
		path string
		dirs []string
	}{
		{strings.Join([]string{alias, second, first, first}, ":"), []string{first, second}},
		{strings.Join([]string{second, alias, first, second}, ":"), []string{second, first}},
	}
	for _, order := range orders {
		for _, inspector := range startupTestInspectors(t, root, order.path) {
			entries := inspector.environment.pathEntries
			if len(entries) != len(order.dirs) {
				t.Fatalf("frozen entries = %v", entries)
			}
			for i, directory := range order.dirs {
				expected, err := canonicalDirectoryIdentity(directory)
				if err != nil || entries[i].path != directory || !entries[i].identity.sameFile(expected) {
					t.Fatalf("entry[%d] = %v, expected %q, %v", i, entries[i], directory, err)
				}
			}
			got, err := inspector.ObserveExecutableIdentity(t.Context(), "provider")
			if err != nil || got.ResolvedPath() != filepath.Join(order.dirs[0], "provider") ||
				got.SHA256() != testDigest([]byte(order.dirs[0])) {
				t.Fatalf("winner = %#v, %v", got, err)
			}
		}
	}
	t.Run("case alias preserves first-seen physical order", func(t *testing.T) {
		lower := filepath.Join(root, "first")
		physical, err := os.Stat(first)
		if err != nil {
			t.Fatal(err)
		}
		alternate, err := os.Stat(lower)
		if errors.Is(err, os.ErrNotExist) {
			t.Skip("filesystem is case-sensitive")
		}
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(physical, alternate) {
			t.Skip("alternate case does not identify the same directory")
		}
		for _, inspector := range startupTestInspectors(t, root, lower+":"+second+":"+first+":"+alias) {
			entries := inspector.environment.pathEntries
			if len(entries) != 2 || entries[0].path != first || entries[1].path != second {
				t.Fatalf("case alias changed physical order or was not deduplicated: %v", entries)
			}
		}
	})
}

func assertProtectedStartupError(t *testing.T, err error, private ...string) {
	t.Helper()
	kind, ok := ports.IdentityObservationFailure(err)
	if !ok || kind != ports.IdentityObservationSecurity {
		t.Fatalf("expected protected startup error, got %v", err)
	}
	message := err.Error()
	if len(message) > 160 {
		t.Fatalf("unbounded message: %q", message)
	}
	for _, fragment := range private {
		if strings.Contains(message, fragment) {
			t.Errorf("protected error exposed %q: %v", fragment, err)
		}
	}
}

func TestStartupPathRejectsProjectTraversalAndUnsafeTargets(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	project := startupTestDir(t, root, "Project")
	inside := startupTestDir(t, project, "bin")
	sibling := startupTestDir(t, root, "Project-backup")
	outside := startupTestDir(t, root, "outside")
	file := filepath.Join(project, "file")
	writeExecutable(t, file, []byte("regular"))
	anchored, err := ports.NewAnchoredRoot(project)
	if err != nil {
		t.Fatal(err)
	}
	startupTestInspectors(t, root, sibling, anchored)
	for _, entry := range []string{
		project, inside, project + "//bin/./", project + "/../outside",
		startupTestLink(t, project, filepath.Join(root, "project-alias")),
		startupTestLink(t, inside, filepath.Join(root, "bin-alias")),
		startupTestLink(t, project+"/../outside", filepath.Join(root, "transit")),
		startupTestLink(t, project+"/missing", filepath.Join(root, "dangling")),
		startupTestLink(t, file, filepath.Join(root, "project-file")),
	} {
		assertRejectedStartupAdmission(t, root, outside+":"+entry, anchored)
	}
	caseAlias := filepath.Join(root, "project")
	if stat, err := os.Stat(caseAlias); err == nil && stat.IsDir() {
		assertRejectedStartupAdmission(t, root, outside+":"+caseAlias, anchored)
	}

	good := startupTestDir(t, root, "good")
	start := good
	for i := 1; i <= maxStartupPathHops+1; i++ {
		start = startupTestLink(t, start, filepath.Join(root, fmt.Sprintf("hop-%d", i)))
		if i == maxStartupPathHops {
			startupTestInspectors(t, root, start)
		}
	}
	self := startupTestLink(t, "self", filepath.Join(root, "self"))
	cycle := startupTestLink(t, "cycle2", filepath.Join(root, "cycle1"))
	startupTestLink(t, "cycle1", filepath.Join(root, "cycle2"))
	fifo := filepath.Join(root, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	unsafeEntries := []string{start, self, cycle, fifo, root + "/" + strings.Repeat("x", 300)}
	t.Chdir(root)
	if fd, sockErr := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0); sockErr == nil {
		defer unix.Close(fd)
		if bindErr := unix.Bind(fd, &unix.SockaddrUnix{Name: "socket"}); bindErr == nil {
			unsafeEntries = append(unsafeEntries, filepath.Join(root, "socket"))
		}
	}
	for _, unsafe := range unsafeEntries {
		assertRejectedStartupAdmission(t, root, unsafe+":"+good)
	}
}

func assertRejectedStartupAdmission(t *testing.T, home, path string, roots ...ports.AnchoredRoot) {
	t.Helper()
	env, err := NewBootstrapEnvironment(home, "", path, home, nil, roots...)
	if env != nil {
		t.Fatal("bootstrap exposed partial admission")
	}
	assertProtectedStartupError(t, err, home, path, "permission denied", "too many levels", "lstat", "openat")
	inspector := NewStartupDiscoveryInspector(path, roots...)
	if len(inspector.environment.pathEntries) != 0 {
		t.Fatal("startup inspector exposed partial admission")
	}
	_, err = inspector.ObserveExecutableIdentity(t.Context(), "provider")
	assertProtectedStartupError(t, err, home, path, "permission denied", "too many levels", "lstat", "openat")
}

func TestStartupPathSearchPermissionAndDriftAndEmptySearch(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	good := startupTestDir(t, root, "good")
	if os.Geteuid() != 0 {
		denied := startupTestDir(t, root, "denied")
		child := startupTestDir(t, denied, "child")
		if err := os.Chmod(denied, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(denied, 0o700) })
		for _, path := range []string{denied, child} {
			assertRejectedStartupAdmission(t, root, path+":"+good)
		}
	}

	first := startupTestDir(t, root, "first")
	later := startupTestDir(t, root, "later")
	regular := filepath.Join(root, "file")
	writeExecutable(t, regular, []byte("regular"))
	writeExecutable(t, filepath.Join(later, "provider"), []byte("later candidate"))
	startupTestLink(t, regular+"/", filepath.Join(first, "provider"))
	for _, inspector := range startupTestInspectors(t, root, first+":"+later) {
		_, err := inspector.ObserveExecutableIdentity(t.Context(), "provider")
		assertProtectedStartupError(t, err, root, "not a directory")
	}

	executable := filepath.Join(root, "program")
	writeExecutable(t, executable, []byte("explicit"))
	valid := startupTestDir(t, root, "valid")
	for _, value := range []string{"", ":relative:" + root + "/missing:" + executable + ":"} {
		env, err := NewBootstrapEnvironment(root, "", value, root, nil)
		if env != nil || err == nil || err.Error() != "environment bootstrap: no usable PATH directories" {
			t.Fatalf("bootstrap empty search = %v, %v", env, err)
		}
		inspector := NewStartupDiscoveryInspector(value)
		if got, err := inspector.ObserveExecutableIdentity(t.Context(), executable); err != nil || !got.Found() {
			t.Fatalf("explicit executable = %#v, %v", got, err)
		}
		if got, err := inspector.ObserveExecutableIdentity(t.Context(), filepath.Join(valid, "absent")); err != nil || got.Found() {
			t.Fatalf("explicit missing leaf = %#v, %v", got, err)
		}
	}

	directory := startupTestDir(t, root, "directory")
	inspector := NewStartupDiscoveryInspector("")
	got, err := inspector.ObserveExecutableIdentity(t.Context(), directory)
	if kind, ok := ports.IdentityObservationFailure(err); got.Found() || !ok || kind != ports.IdentityObservationUnavailable {
		t.Fatalf("stable explicit directory = %#v, %v", got, err)
	}
	symlink := startupTestLink(t, executable, filepath.Join(root, "symlink"))
	fifo := filepath.Join(root, "explicit-fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{symlink, fifo} {
		_, err := inspector.ObserveExecutableIdentity(t.Context(), path)
		assertProtectedStartupError(t, err, root)
	}
}

func TestSpawnVerifierRejectsReplacementAndNonRegularTargets(t *testing.T) {
	bin := canonicalBootstrapTempDir(t)
	path := filepath.Join(bin, "herdr-zcode")
	contents := []byte("original executable")
	writeExecutable(t, path, contents)
	definition := testZCodeSpawnDefinition(t, path, contents)
	verifier := SpawnVerifier{}
	if err := verifier.VerifyProviderSpawn(t.Context(), definition); err != nil {
		t.Fatalf("original executable did not verify: %v", err)
	}
	original := path + "-original"
	if err := os.Rename(path, original); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyProviderSpawn(t.Context(), definition); !errors.Is(err, ports.ErrProviderSpawnEnvironmentDrift) {
		t.Fatalf("FIFO spawn verification = %v, want executable drift", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(original, path); err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyProviderSpawn(t.Context(), definition); !errors.Is(err, ports.ErrProviderSpawnEnvironmentDrift) {
		t.Fatalf("symlink spawn verification = %v, want executable drift", err)
	}
}
