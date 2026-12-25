//go:build darwin && arm64

package environment

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/providercli"
	"github.com/irootkernel/mulgae/internal/ports"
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

func canonicalBootstrapTempDir(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return root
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
