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
	if err := os.MkdirAll(filepath.Join(realContents, "MacOS"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(realContents, "Resources", "glm"), 0700); err != nil {
		t.Fatal(err)
	}
	runtime := filepath.Join(realContents, "MacOS", "ZCode")
	writeExecutable(t, runtime, []byte("runtime"))
	providerConfig := filepath.Join(realContents, "Resources", "glm", "provider_config.json")
	if err := os.WriteFile(providerConfig, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(root, "ZCode.app")
	if err := os.Mkdir(bundle, 0700); err != nil {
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

func TestObservePermissionRejectsInvalidPath(t *testing.T) {
	root := mustAnchoredRoot(t, "/approved")
	inspector := newInspector(inspectorDependencies{})

	if _, err := inspector.ObservePermission(context.Background(), root, ports.SafeRelativePath{}); err == nil {
		t.Fatal("ObservePermission() accepted an invalid relative path")
	}
	if _, err := ports.NewSafeRelativePath("../outside"); err == nil {
		t.Fatal("NewSafeRelativePath() accepted traversal")
	}
}

func TestObservePermissionUsesCompleteEffectiveAccessResult(t *testing.T) {
	root := mustAnchoredRoot(t, "/approved")
	relative := mustSafeRelativePath(t, "provider")
	for _, test := range []struct {
		name string
		want [3]bool
	}{
		{name: "read-only filesystem", want: [3]bool{true, false, false}},
		{name: "acl denies execute", want: [3]bool{true, true, false}},
		{name: "private executable", want: [3]bool{true, true, true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			inspector := newInspector(inspectorDependencies{
				permission: func(gotRoot ports.AnchoredRoot, gotRelative ports.SafeRelativePath) (bool, bool, bool, error) {
					if gotRoot != root || gotRelative != relative {
						t.Fatal("ObservePermission() supplied an unexpected path")
					}
					return test.want[0], test.want[1], test.want[2], nil
				},
			})

			observation, err := inspector.ObservePermission(context.Background(), root, relative)
			if err != nil {
				t.Fatalf("ObservePermission() error = %v", err)
			}
			got := [3]bool{observation.Readable(), observation.Writable(), observation.Executable()}
			if got != test.want {
				t.Fatalf("access = %v, want %v", got, test.want)
			}
		})
	}
}

func TestObservePermissionPropagatesEffectiveAccessEvaluationFailure(t *testing.T) {
	root := mustAnchoredRoot(t, "/approved")
	relative := mustSafeRelativePath(t, "provider")
	evaluationErr := errors.New("permission observation access failed")
	inspector := newInspector(inspectorDependencies{
		permission: func(ports.AnchoredRoot, ports.SafeRelativePath) (bool, bool, bool, error) {
			return false, false, false, evaluationErr
		},
	})

	_, err := inspector.ObservePermission(context.Background(), root, relative)
	if !errors.Is(err, evaluationErr) {
		t.Fatalf("ObservePermission() error = %v, want propagated evaluation failure", err)
	}
}

func TestObservePermissionPreservesCancellationAfterEvaluation(t *testing.T) {
	root := mustAnchoredRoot(t, "/approved")
	relative := mustSafeRelativePath(t, "provider")
	ctx, cancel := context.WithCancel(context.Background())
	inspector := newInspector(inspectorDependencies{
		permission: func(ports.AnchoredRoot, ports.SafeRelativePath) (bool, bool, bool, error) {
			cancel()
			return true, true, true, nil
		},
	})

	_, err := inspector.ObservePermission(ctx, root, relative)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ObservePermission() error = %v, want context.Canceled", err)
	}
}

func TestObservePermissionUsesDescriptorWalkForRealPaths(t *testing.T) {
	rootPath, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(rootPath, "safe"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootPath, "safe", "artifact.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := mustAnchoredRoot(t, rootPath)
	inspector := NewInspector()

	observation, err := inspector.ObservePermission(
		context.Background(),
		root,
		mustSafeRelativePath(t, "safe/artifact.json"),
	)
	if err != nil {
		t.Fatalf("ObservePermission() descriptor walk error = %v", err)
	}
	if !observation.Readable() || !observation.Writable() || observation.Executable() {
		t.Fatalf(
			"descriptor access = (%t,%t,%t), want read/write only",
			observation.Readable(),
			observation.Writable(),
			observation.Executable(),
		)
	}
	directory, err := inspector.ObservePermission(
		context.Background(),
		root,
		mustSafeRelativePath(t, "safe"),
	)
	if err != nil {
		t.Fatalf("ObservePermission() directory walk error = %v", err)
	}
	if !directory.Readable() || !directory.Writable() || !directory.Executable() {
		t.Fatalf(
			"directory access = (%t,%t,%t), want read/write/execute",
			directory.Readable(),
			directory.Writable(),
			directory.Executable(),
		)
	}

	if err := os.Symlink(filepath.Join(rootPath, "safe"), filepath.Join(rootPath, "linked")); err != nil {
		t.Fatal(err)
	}
	if _, err := inspector.ObservePermission(
		context.Background(),
		root,
		mustSafeRelativePath(t, "linked/artifact.json"),
	); err == nil {
		t.Fatal("ObservePermission() followed an intermediate symlink")
	}
}
func TestRevalidatePermissionTargetRejectsIntermediateDirectoryRename(t *testing.T) {
	rootPath, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	safe := filepath.Join(rootPath, "safe")
	replacement := filepath.Join(rootPath, "replacement")
	if err := os.Mkdir(safe, 0o700); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}
	if err := os.Mkdir(replacement, 0o700); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}
	relative := mustSafeRelativePath(t, "safe/artifact.json")
	if err := os.WriteFile(filepath.Join(safe, "artifact.json"), []byte("{}"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(replacement, "artifact.json"), []byte("{}"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	root := mustAnchoredRoot(t, rootPath)
	target, err := openPermissionTarget(root, relative)
	if err != nil {
		t.Fatalf("openPermissionTarget() error = %v", err)
	}
	defer target.Close()

	if err := os.Rename(safe, filepath.Join(t.TempDir(), "moved")); err != nil {
		t.Fatalf("Rename() error = %v", err)
	}
	if err := os.Rename(replacement, safe); err != nil {
		t.Fatalf("Rename() error = %v", err)
	}

	if err := revalidatePermissionTarget(root, relative, target.identity); err == nil {
		t.Fatal("revalidatePermissionTarget() accepted a target reached through a replaced intermediate directory")
	}
}

func TestObservePermissionRejectsIntermediateRenameBeforeReturn(t *testing.T) {
	rootPath, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	safe := filepath.Join(rootPath, "safe")
	replacement := filepath.Join(rootPath, "replacement")
	if err := os.Mkdir(safe, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(replacement, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, directory := range []string{safe, replacement} {
		if err := os.WriteFile(filepath.Join(directory, "artifact.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	moved := filepath.Join(t.TempDir(), "moved")
	permissionRevalidateHook = func() {
		permissionRevalidateHook = nil
		if err := os.Rename(safe, moved); err != nil {
			t.Fatalf("Rename safe: %v", err)
		}
		if err := os.Rename(replacement, safe); err != nil {
			t.Fatalf("Rename replacement: %v", err)
		}
	}
	t.Cleanup(func() {
		permissionRevalidateHook = nil
	})

	_, err = NewInspector().ObservePermission(
		context.Background(),
		mustAnchoredRoot(t, rootPath),
		mustSafeRelativePath(t, "safe/artifact.json"),
	)
	if err == nil {
		t.Fatal("ObservePermission() accepted an intermediate-directory replacement before return")
	}
}

func TestObservePermissionDescriptorWalkRejectsFinalSymlinks(t *testing.T) {
	rootPath, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(rootPath, "safe"), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(rootPath, "safe", "target.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	inspector := NewInspector()
	root := mustAnchoredRoot(t, rootPath)

	t.Run("symlink to regular file", func(t *testing.T) {
		if err := os.Symlink(target, filepath.Join(rootPath, "safe", "linked.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := inspector.ObservePermission(
			context.Background(),
			root,
			mustSafeRelativePath(t, "safe/linked.json"),
		); err == nil {
			t.Fatal("ObservePermission() followed a final symlink to a regular file")
		}
	})
	t.Run("dangling symlink", func(t *testing.T) {
		missingTarget := filepath.Join(t.TempDir(), "missing.json")
		if err := os.Symlink(missingTarget, filepath.Join(rootPath, "safe", "dangling.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := inspector.ObservePermission(
			context.Background(),
			root,
			mustSafeRelativePath(t, "safe/dangling.json"),
		); err == nil {
			t.Fatal("ObservePermission() accepted a dangling final symlink")
		}
	})
}

func TestEffectiveAccessAtRejectsRenamedTarget(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "provider")
	writeExecutable(t, target, []byte("original"))
	replacement := filepath.Join(directory, "replacement")
	writeExecutable(t, replacement, []byte("replacement"))

	parentFD, err := unix.Open(directory, unix.O_EVTONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer unix.Close(parentFD)
	targetFD, err := unix.Openat(parentFD, "provider", unix.O_EVTONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Openat() error = %v", err)
	}
	defer unix.Close(targetFD)
	var stat unix.Stat_t
	if err := unix.Fstat(targetFD, &stat); err != nil {
		t.Fatalf("Fstat() error = %v", err)
	}
	expected, err := permissionNodeFromStat(stat)
	if err != nil {
		t.Fatalf("permissionNodeFromStat() error = %v", err)
	}

	if err := os.Rename(replacement, target); err != nil {
		t.Fatalf("Rename() error = %v", err)
	}
	if _, err := effectiveAccessAt(parentFD, "provider", expected, unix.R_OK); err == nil {
		t.Fatal("effectiveAccessAt() accepted a renamed target")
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

type synchronizedExecutableDescriptor struct {
	executableDescriptor
	afterFirstRead func()
	once           sync.Once
}

func (descriptor *synchronizedExecutableDescriptor) Read(buffer []byte) (int, error) {
	read, err := descriptor.executableDescriptor.Read(buffer)
	if read > 0 && descriptor.afterFirstRead != nil {
		descriptor.once.Do(descriptor.afterFirstRead)
	}
	return read, err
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

func (descriptor *testExecutableDescriptor) Close() error {
	return nil
}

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

func (read readFunc) Read(buffer []byte) (int, error) {
	return read(buffer)
}

func regularSnapshot(size int64) executableSnapshot {
	return executableSnapshot{
		device:    1,
		inode:     2,
		mode:      unix.S_IFREG | 0o700,
		size:      size,
		mtimeSec:  1,
		mtimeNsec: 2,
		ctimeSec:  3,
		ctimeNsec: 4,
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
	home := filepath.Join(root, "home")
	xdg := filepath.Join(root, "xdg")
	temp := filepath.Join(root, "tmp")
	bin := filepath.Join(root, "bin")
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

func TestFrozenInspectorUsesCapturedPathAndExplicitPath(t *testing.T) {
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
	observation, err := inspector.ObserveExecutable(context.Background(), "provider")
	if err != nil || !observation.Found() || observation.ResolvedPath() != command {
		t.Fatalf("captured PATH observation = %#v, %v", observation, err)
	}
	explicit, err := inspector.ObserveExecutable(context.Background(), command)
	if err != nil || !explicit.Found() || explicit.ResolvedPath() != command {
		t.Fatalf("explicit path observation = %#v, %v", explicit, err)
	}
	absent, err := inspector.ObserveExecutable(context.Background(), "missing")
	if err != nil || absent.Found() {
		t.Fatalf("missing observation = %#v, %v", absent, err)
	}
	absoluteMissing := filepath.Join(root, "missing", "provider")
	if _, err = inspector.ObserveExecutable(context.Background(), absoluteMissing); err == nil {
		t.Fatal("absolute executable with a missing parent was accepted as absent")
	}
	nonDirectory := filepath.Join(root, "bundle-file")
	if err := os.WriteFile(nonDirectory, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	nestedExecutable := filepath.Join(nonDirectory, "Contents", "MacOS", "ZCode")
	if _, err = inspector.ObserveExecutable(context.Background(), nestedExecutable); err == nil {
		t.Fatal("executable below a non-directory parent was accepted as absent")
	}
	readable, err := inspector.ObserveReadableFileIdentity(context.Background(), filepath.Join(nonDirectory, "provider_config.json"))
	if err != nil || readable.Found() {
		t.Fatalf("non-directory readable parent observation = %#v, %v", readable, err)
	}
}

func TestObserveNativeHomeIdentityCapturesDescriptorAndDetectsReplacement(t *testing.T) {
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
	if err != nil || !after.Valid() {
		t.Fatalf("replacement identity = %#v, %v", after, err)
	}
	if before.Device() == after.Device() && before.Inode() == after.Inode() {
		t.Fatal("native home replacement retained descriptor identity")
	}
}

func TestObserveNativeHomeIdentityRejectsSymlinkTraversal(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	realHome := filepath.Join(root, "real-home")
	linkedHome := filepath.Join(root, "linked-home")
	if err := os.Mkdir(realHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realHome, linkedHome); err != nil {
		t.Fatal(err)
	}
	if _, err := NewInspector().ObserveNativeHomeIdentity(context.Background(), linkedHome); err == nil {
		t.Fatal("symlinked native home accepted")
	} else if kind, ok := ports.IdentityObservationFailure(err); !ok || kind != ports.IdentityObservationSecurity {
		t.Fatalf("native home error class = %q, %v", kind, err)
	}
}

func TestObserveExecutableResolvesSymlinkAndHashesExactBytes(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "grok")
	contents := []byte("provider executable\n")
	writeExecutable(t, target, contents)
	link := filepath.Join(directory, "grok-link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}
	resolvedTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		t.Fatalf("EvalSymlinks() error = %v", err)
	}

	inspector := newInspector(inspectorDependencies{
		lookup: func(name string) (string, error) {
			if name != "grok" {
				t.Fatalf("lookup name = %q, want grok", name)
			}
			return link, nil
		},
		version: func(ctx context.Context, path string) ([]byte, error) {
			if path != resolvedTarget {
				t.Fatalf("version path = %q, want %q", path, resolvedTarget)
			}
			if _, hasDeadline := ctx.Deadline(); !hasDeadline {
				t.Fatal("version observation context has no deadline")
			}
			return []byte("  grok 0.23.6  \n"), nil
		},
	})

	observation, err := inspector.ObserveExecutable(context.Background(), "grok")
	if err != nil {
		t.Fatalf("ObserveExecutable() error = %v", err)
	}
	sum := sha256.Sum256(contents)
	if !observation.Found() || observation.ResolvedPath() != resolvedTarget || observation.SHA256() != "sha256:"+hex.EncodeToString(sum[:]) || observation.Version() != "0.23.6" {
		t.Fatalf("observation = found=%t path=%q hash=%q version=%q", observation.Found(), observation.ResolvedPath(), observation.SHA256(), observation.Version())
	}
}

func TestObserveExecutableVersionFailureLeavesExecutableAvailable(t *testing.T) {
	for _, test := range []struct {
		name    string
		version func(context.Context, string) ([]byte, error)
	}{
		{
			name: "timeout",
			version: func(context.Context, string) ([]byte, error) {
				return nil, context.DeadlineExceeded
			},
		},
		{
			name: "failure",
			version: func(context.Context, string) ([]byte, error) {
				return nil, errors.New("version failed")
			},
		},
		{
			name: "malformed output",
			version: func(_ context.Context, _ string) ([]byte, error) {
				return []byte("grok\n0.23.6"), nil
			},
		},
		{
			name: "ANSI output",
			version: func(_ context.Context, _ string) ([]byte, error) {
				return []byte("\x1b[31m0.23.6\x1b[0m"), nil
			},
		},
		{
			name: "ambiguous versions",
			version: func(_ context.Context, _ string) ([]byte, error) {
				return []byte("grok 0.23.6 runtime 1.2.3"), nil
			},
		},
		{
			name: "adjacent ambiguous versions",
			version: func(_ context.Context, _ string) ([]byte, error) {
				return []byte("0.23.6 9.9.9"), nil
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			descriptor := &testExecutableDescriptor{
				snapshots:  []executableSnapshot{regularSnapshot(0)},
				executable: true,
			}
			inspector := injectedExecutableInspector(t, descriptor)
			inspector.version = test.version

			observation, err := inspector.ObserveExecutable(context.Background(), "grok")
			if err != nil {
				t.Fatalf("ObserveExecutable() error = %v", err)
			}
			if !observation.Found() || observation.Version() != "" {
				t.Fatalf("observation = found=%t version=%q, want found with empty version", observation.Found(), observation.Version())
			}
		})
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
		{"grok untagged banner", "#!/bin/sh\n[ \"$1\" = \"--version\" ] || exit 9\nprintf 'grok 1.0.30 (a1b2c3d)\\n'\n", ports.ProviderVersionObserved, "1.0.30"},
		{"grok stable channel banner", "#!/bin/sh\n[ \"$1\" = \"--version\" ] || exit 9\nprintf 'grok 1.0.89 (28be5bb1bf65) [stable]\\n'\n", ports.ProviderVersionObserved, "1.0.89"},
		{"grok beta channel banner", "#!/bin/sh\n[ \"$1\" = \"--version\" ] || exit 9\nprintf 'grok 1.0.90 (a1b2c3d) [beta]\\n'\n", ports.ProviderVersionObserved, "1.0.90"},
		{"grok unified public-version banner", "#!/bin/sh\n[ \"$1\" = \"--version\" ] || exit 9\nprintf 'grok 2.0.25 (d45bc0d81417, public 1.0.116) [unified]\\n'\n", ports.ProviderVersionObserved, "2.0.25"},
		{"malformed", "#!/bin/sh\nprintf 'grok unknown\\n'\n", ports.ProviderVersionMalformed, ""},
		{"execution failure", "#!/bin/sh\nexit 7\n", ports.ProviderVersionExecutionFailed, ""},
		{"timeout", "#!/bin/sh\nsleep 30\n", ports.ProviderVersionTimedOut, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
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

func TestProviderVersionObserverRejectsRetiredAgyAndCodexFamilies(t *testing.T) {
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range []string{"agy", "codex"} {
		path := filepath.Join(directory, family)
		contents := []byte("#!/bin/sh\nprintf '1.4.2\\n'\n")
		writeExecutable(t, path, contents)
		if _, err := NewProviderVersionObserver().ObserveProviderVersion(context.Background(), family, []string{path, "--version"}, ports.ProviderVersionIdentity{ExecutableSHA256: testDigest(contents), LauncherSHA256: testDigest(contents)}); err == nil {
			t.Fatalf("ObserveProviderVersion(%q) succeeded for retired family", family)
		}
	}
}

func TestProviderVersionObserverRejectsIdentityMismatchBeforeExecution(t *testing.T) {
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "grok")
	contents := []byte("#!/bin/sh\nprintf '1.1.4\\n'\n")
	writeExecutable(t, path, contents)
	observation, err := NewProviderVersionObserver().ObserveProviderVersion(context.Background(), "grok", []string{path, "--version"}, ports.ProviderVersionIdentity{ExecutableSHA256: "sha256:" + strings.Repeat("0", 64), LauncherSHA256: testDigest(contents)})
	if err != nil {
		t.Fatal(err)
	}
	if observation.State() != ports.ProviderVersionUnsafeIdentity {
		t.Fatalf("observation state = %q, want unsafe_identity", observation.State())
	}
}

func TestObserveExecutableAcceptsLargeVersionOutput(t *testing.T) {
	descriptor := &testExecutableDescriptor{
		snapshots:  []executableSnapshot{regularSnapshot(0)},
		executable: true,
	}
	inspector := injectedExecutableInspector(t, descriptor)
	inspector.version = func(context.Context, string) ([]byte, error) {
		return append(bytes.Repeat([]byte("x"), 1<<20), []byte(" 0.23.6")...), nil
	}

	observation, err := inspector.ObserveExecutable(context.Background(), "grok")
	if err != nil {
		t.Fatalf("ObserveExecutable() error = %v", err)
	}
	if !observation.Found() || observation.Version() != "0.23.6" {
		t.Fatalf("observation = found=%t version=%q", observation.Found(), observation.Version())
	}
}

func TestObserveExecutableRejectsNonRegularAndNonEffectiveTargets(t *testing.T) {
	for _, test := range []struct {
		name       string
		descriptor *testExecutableDescriptor
	}{
		{
			name: "directory",
			descriptor: &testExecutableDescriptor{
				snapshots: []executableSnapshot{directorySnapshot()},
			},
		},
		{
			name: "non-effective executable",
			descriptor: &testExecutableDescriptor{
				snapshots:  []executableSnapshot{regularSnapshot(0)},
				executable: false,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			inspector := injectedExecutableInspector(t, test.descriptor)

			if _, err := inspector.ObserveExecutable(context.Background(), "grok"); err == nil {
				t.Fatal("ObserveExecutable() succeeded for rejected target")
			}
			if test.descriptor.reads != 0 {
				t.Fatal("ObserveExecutable() hashed a rejected target")
			}
		})
	}
}

func TestObserveExecutableDoesNotObserveVersionBeforeSafetyChecks(t *testing.T) {
	for _, test := range []struct {
		name       string
		descriptor *testExecutableDescriptor
	}{
		{
			name: "non-regular",
			descriptor: &testExecutableDescriptor{
				snapshots: []executableSnapshot{directorySnapshot()},
			},
		},
		{
			name: "not executable",
			descriptor: &testExecutableDescriptor{
				snapshots:  []executableSnapshot{regularSnapshot(0)},
				executable: false,
			},
		},
		{
			name: "oversized",
			descriptor: &testExecutableDescriptor{
				snapshots:  []executableSnapshot{regularSnapshot(maximumExecutableSize + 1)},
				executable: true,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			versionCalls := 0
			inspector := injectedExecutableInspector(t, test.descriptor)
			inspector.version = func(context.Context, string) ([]byte, error) {
				versionCalls++
				return []byte("grok 0.23.6"), nil
			}

			if _, err := inspector.ObserveExecutable(context.Background(), "grok"); err == nil {
				t.Fatal("ObserveExecutable() accepted an unsafe executable")
			}
			if versionCalls != 0 {
				t.Fatalf("version observations = %d, want none before safety checks", versionCalls)
			}
		})
	}
}

func TestObserveExecutableRejectsOversizedTarget(t *testing.T) {
	descriptor := &testExecutableDescriptor{
		snapshots:  []executableSnapshot{regularSnapshot(maximumExecutableSize + 1)},
		executable: true,
	}
	inspector := injectedExecutableInspector(t, descriptor)

	if _, err := inspector.ObserveExecutable(context.Background(), "grok"); err == nil {
		t.Fatal("ObserveExecutable() accepted an oversized target")
	}
	if descriptor.reads != 0 {
		t.Fatal("ObserveExecutable() hashed an oversized target")
	}
}

func TestObserveExecutableRejectsSymlinkResolutionFailures(t *testing.T) {
	for _, test := range []struct {
		name     string
		resolved string
		err      error
	}{
		{name: "cycle", err: errors.New("symlink cycle")},
		{name: "uncanonical target", resolved: "/approved/../provider"},
	} {
		t.Run(test.name, func(t *testing.T) {
			versionCalls := 0
			inspector := newInspector(inspectorDependencies{
				lookup:        func(string) (string, error) { return "/approved/provider", nil },
				evaluateLinks: func(string) (string, error) { return test.resolved, test.err },
				version: func(context.Context, string) ([]byte, error) {
					versionCalls++
					return nil, nil
				},
			})
			if _, err := inspector.ObserveExecutable(context.Background(), "grok"); err == nil {
				t.Fatal("ObserveExecutable() succeeded for unsafe resolution")
			}
			if versionCalls != 0 {
				t.Fatalf("version observations = %d, want none before resolution safety checks", versionCalls)
			}
		})
	}
}

func TestObserveExecutablePreservesCancellationDuringHash(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	descriptor := &testExecutableDescriptor{
		snapshots:  []executableSnapshot{regularSnapshot(3), regularSnapshot(3)},
		executable: true,
		reader: readFunc(func(buffer []byte) (int, error) {
			cancel()
			copy(buffer, "abc")
			return 3, io.EOF
		}),
	}
	inspector := injectedExecutableInspector(t, descriptor)

	_, err := inspector.ObserveExecutable(ctx, "grok")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ObserveExecutable() error = %v, want context.Canceled", err)
	}
	if descriptor.reads != 1 {
		t.Fatalf("hash reads = %d, want one chunk before cancellation", descriptor.reads)
	}
}

func TestObserveExecutableRejectsDescriptorMutationDuringHash(t *testing.T) {
	before := regularSnapshot(3)
	after := before
	after.mtimeNsec++
	descriptor := &testExecutableDescriptor{
		snapshots:  []executableSnapshot{before, after},
		executable: true,
		reader:     bytes.NewReader([]byte("abc")),
	}
	inspector := injectedExecutableInspector(t, descriptor)

	if _, err := inspector.ObserveExecutable(context.Background(), "grok"); err == nil {
		t.Fatal("ObserveExecutable() accepted a descriptor whose mtime changed during hashing")
	}
}

func TestObserveExecutableRejectsEarlyEOF(t *testing.T) {
	descriptor := &testExecutableDescriptor{
		snapshots:  []executableSnapshot{regularSnapshot(3)},
		executable: true,
		reader:     bytes.NewReader([]byte("ab")),
	}
	inspector := injectedExecutableInspector(t, descriptor)

	if _, err := inspector.ObserveExecutable(context.Background(), "grok"); err == nil {
		t.Fatal("ObserveExecutable() accepted a truncated executable")
	}
	if descriptor.reads != 2 {
		t.Fatalf("hash reads = %d, want reads bounded by the snapshotted size", descriptor.reads)
	}
}

func TestObserveExecutableRejectsGrowingReaderWithOneOverflowRead(t *testing.T) {
	var readSizes []int
	descriptor := &testExecutableDescriptor{
		snapshots:  []executableSnapshot{regularSnapshot(3)},
		executable: true,
		reader: readFunc(func(buffer []byte) (int, error) {
			readSizes = append(readSizes, len(buffer))
			switch len(readSizes) {
			case 1:
				copy(buffer, "abc")
				return 3, nil
			case 2:
				buffer[0] = 'd'
				return 1, io.EOF
			default:
				t.Fatalf("Read() called %d times, want exactly two reads", len(readSizes))
				return 0, io.EOF
			}
		}),
	}
	inspector := injectedExecutableInspector(t, descriptor)

	if _, err := inspector.ObserveExecutable(context.Background(), "grok"); err == nil {
		t.Fatal("ObserveExecutable() accepted a growing executable")
	}
	if len(readSizes) != 2 || readSizes[0] != 3 || readSizes[1] != 1 {
		t.Fatalf("read sizes = %v, want [3 1]", readSizes)
	}
}

func TestObserveExecutableRejectsAncestorRenameAndPathReplacement(t *testing.T) {
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ancestor := filepath.Join(directory, "ancestor")
	replacement := filepath.Join(directory, "replacement")
	moved := filepath.Join(directory, "moved")
	if err := os.Mkdir(ancestor, 0o700); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}
	if err := os.Mkdir(replacement, 0o700); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}
	target := filepath.Join(ancestor, "provider")
	writeExecutable(t, target, []byte("original"))
	writeExecutable(t, filepath.Join(replacement, "provider"), []byte("original"))

	descriptor, err := openCanonicalExecutable(target)
	if err != nil {
		t.Fatalf("openCanonicalExecutable() error = %v", err)
	}
	wrapped := &synchronizedExecutableDescriptor{
		executableDescriptor: descriptor,
		afterFirstRead: func() {
			if err := os.Rename(ancestor, moved); err != nil {
				t.Fatalf("Rename() error = %v", err)
			}
			if err := os.Rename(replacement, ancestor); err != nil {
				t.Fatalf("Rename() error = %v", err)
			}
		},
	}

	opens := 0
	inspector := newInspector(inspectorDependencies{
		lookup:        func(string) (string, error) { return target, nil },
		evaluateLinks: func(path string) (string, error) { return path, nil },
		executable: func(path string) (executableDescriptor, error) {
			if path != target {
				t.Fatalf("executable path = %q, want %q", path, target)
			}
			opens++
			if opens == 1 {
				return wrapped, nil
			}
			return openCanonicalExecutable(path)
		},
	})

	if _, err := inspector.ObserveExecutable(context.Background(), "grok"); err == nil {
		t.Fatal("ObserveExecutable() accepted an executable replaced through an ancestor rename")
	}
	if opens != 2 {
		t.Fatalf("executable opens = %d, want initial open and canonical re-open", opens)
	}
}

func TestStartupDiscoveryInspectorRejectsPathSymlinkIntoProject(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	projectDirectory := startupTestDir(t, root, "project")
	later := startupTestDir(t, root, "later")
	target := filepath.Join(projectDirectory, "grok")
	writeExecutable(t, target, []byte("project"))
	laterTarget := filepath.Join(later, "grok")
	writeExecutable(t, laterTarget, []byte("later"))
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
	if err := os.MkdirAll(path, 0700); err != nil {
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
			got, err := inspector.ObserveExecutableIdentity(t.Context(), "provider")
			if err != nil || got.ResolvedPath() != filepath.Join(first, "provider") ||
				got.SHA256() != testDigest([]byte(first)) {
				t.Fatalf("case alias winner = %#v, %v", got, err)
			}
		}
	})

	inspectors := startupTestInspectors(t, root, alias+":"+second)
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	startupTestLink(t, second, alias)
	for _, inspector := range inspectors {
		got, err := inspector.ObserveExecutableIdentity(t.Context(), "provider")
		if err != nil || got.ResolvedPath() != filepath.Join(first, "provider") {
			t.Fatalf("retargeted PATH alias changed lookup = %#v, %v", got, err)
		}
	}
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

func TestStartupPathRejectsProjectTraversal(t *testing.T) {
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

func TestStartupPathReplaysObservedEdges(t *testing.T) {
	for _, terminal := range []string{"directory", "missing", "file"} {
		for _, change := range []string{"move ancestor", "retarget link"} {
			t.Run(terminal+"/"+change, func(t *testing.T) {
				root := canonicalBootstrapTempDir(t)
				ancestor := startupTestDir(t, root, "ancestor")
				leaf := filepath.Join(ancestor, "leaf")
				switch terminal {
				case "directory":
					startupTestDir(t, ancestor, "leaf")
				case "file":
					writeExecutable(t, leaf, []byte("ordinary file"))
				}
				alias := startupTestLink(t, ancestor, filepath.Join(root, "alias"))
				candidate := alias + "/leaf"
				walk, err := walkStartupPath(candidate, startupProjectRoot{}, true, startupPathLookup{})
				if err != nil || terminal == "directory" && walk.absence != 0 ||
					terminal == "missing" && walk.absence != unix.ENOENT || terminal == "file" && walk.absence != unix.ENOTDIR {
					t.Fatalf("provisional %s walk = %#v, %v", terminal, walk, err)
				}
				switch change {
				case "move ancestor":
					dirFD, err := unix.Open(ancestor, unix.O_RDONLY|unix.O_DIRECTORY, 0)
					if err != nil {
						t.Fatal(err)
					}
					defer unix.Close(dirFD)
					if err := os.Rename(ancestor, filepath.Join(root, "moved")); err != nil {
						t.Fatal(err)
					}
					if terminal == "missing" {
						_, err := startupSnapshotAt(dirFD, "leaf")
						if !errors.Is(err, unix.ENOENT) {
							t.Fatalf("held, moved parent did not produce ENOENT: %v", err)
						}
					}
				case "retarget link":
					if err := os.Remove(alias); err != nil {
						t.Fatal(err)
					}
					startupTestLink(t, "ancestor", alias)
				}
				assertProtectedStartupError(t, walk.verify(candidate, startupProjectRoot{}, true), root, "no such file")
			})
		}
	}

	t.Run("replays branch abandoned by dot dot", func(t *testing.T) {
		root := canonicalBootstrapTempDir(t)
		startupTestDir(t, root, "branch")
		startupTestDir(t, root, "bin")
		candidate := root + "/branch/../bin"
		walk, err := walkStartupPath(candidate, startupProjectRoot{}, true, startupPathLookup{})
		if err != nil || walk.absence != 0 {
			t.Fatalf("walk = %#v, %v", walk, err)
		}
		if err := os.Rename(filepath.Join(root, "branch"), filepath.Join(root, "moved")); err != nil {
			t.Fatal(err)
		}
		startupTestDir(t, root, "branch")
		assertProtectedStartupError(t, walk.verify(candidate, startupProjectRoot{}, true), root)
	})
}

func TestStartupPathRejectsProtectedComponents(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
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
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(root, "socket")
	// A relative socket name fits the Darwin Unix socket path limit.
	t.Chdir(root)
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: "socket"}); err != nil {
		t.Fatal(err)
	}
	for _, unsafe := range []string{start, self, cycle, fifo, socket, root + "/" + strings.Repeat("x", 300)} {
		assertRejectedStartupAdmission(t, root, unsafe+":"+good)
	}
}

func TestStartupPathSearchPermissionDenial(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("search-permission check requires a non-root UID")
	}
	root := canonicalBootstrapTempDir(t)
	good := startupTestDir(t, root, "good")
	denied := startupTestDir(t, root, "denied")
	child := startupTestDir(t, denied, "child")
	if err := os.Chmod(denied, 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(denied, 0700); err != nil {
			t.Error(err)
		}
	})
	for _, path := range []string{denied, child} {
		assertRejectedStartupAdmission(t, root, path+":"+good)
	}
}

func TestStartupPathExecutableTrailingSlashRejectsCandidate(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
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
}

func TestStartupPathFrozenDirectoryDriftStopsSearch(t *testing.T) {
	for _, change := range []string{"replace", "remove", "symlink", "metadata"} {
		t.Run(change, func(t *testing.T) {
			root := canonicalBootstrapTempDir(t)
			first := startupTestDir(t, root, "first")
			later := startupTestDir(t, root, "later")
			writeExecutable(t, filepath.Join(later, "provider"), []byte("later candidate"))
			inspectors := startupTestInspectors(t, root, first+":"+later)
			if change == "metadata" {
				if err := os.Chmod(first, 0750); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Rename(first, filepath.Join(root, "moved")); err != nil {
					t.Fatal(err)
				}
				switch change {
				case "replace":
					startupTestDir(t, root, "first")
				case "symlink":
					startupTestLink(t, later, first)
				}
			}
			for _, inspector := range inspectors {
				_, err := inspector.ObserveExecutableIdentity(t.Context(), "provider")
				assertProtectedStartupError(t, err, root)
			}
		})
	}
}

func TestStartupPathEmptySearch(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	executable := filepath.Join(root, "program")
	writeExecutable(t, executable, []byte("explicit"))
	valid := startupTestDir(t, root, "valid")
	for _, value := range []string{"", ":relative:" + root + "/missing:" + executable + ":"} {
		env, err := NewBootstrapEnvironment(root, "", value, root, nil)
		if env != nil || err == nil || err.Error() != "environment bootstrap: no usable PATH directories" {
			t.Fatalf("bootstrap empty search = %v, %v", env, err)
		}
		inspector := NewStartupDiscoveryInspector(value)
		if _, err := inspector.ObservePlatform(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got, err := inspector.ObserveExecutableIdentity(t.Context(), "program"); got.Found() || err == nil ||
			err.Error() != "environment bootstrap: no usable PATH directories" {
			t.Fatalf("bare lookup = %#v, %v", got, err)
		}
		if got, err := inspector.ObserveExecutableIdentity(t.Context(), executable); err != nil || !got.Found() {
			t.Fatalf("explicit executable = %#v, %v", got, err)
		}
		if got, err := inspector.ObserveExecutableIdentity(t.Context(), filepath.Join(valid, "absent")); err != nil || got.Found() {
			t.Fatalf("explicit missing leaf = %#v, %v", got, err)
		}
		t.Setenv("MULGAE_HERDR_ZCODE_BIN", executable)
		if got, err := inspector.ObserveZCodeCompanion(t.Context(), ""); got.PackageVerified() ||
			err == nil || !strings.Contains(err.Error(), "frozen companion search authority unavailable") {
			t.Fatalf("companion empty search = %#v, %v", got, err)
		}
	}
	for _, inspector := range startupTestInspectors(t, root, valid) {
		if got, err := inspector.ObserveExecutableIdentity(t.Context(), "absent"); err != nil || got.Found() {
			t.Fatalf("stable initial miss = %#v, %v", got, err)
		}
	}
}

func TestStartupPathObservedExecutableOpenIsNonblocking(t *testing.T) {
	const childMode = "MULGAE_TEST_STARTUP_FIFO_CHILD"
	if os.Getenv(childMode) != "1" {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStartupPathObservedExecutableOpenIsNonblocking$")
		command.Env = append(os.Environ(), childMode+"=1")
		if out, err := command.CombinedOutput(); err != nil {
			t.Fatalf("FIFO regression subprocess = %v, %s", err, out)
		}
		return
	}
	for _, boundary := range []string{"lookup", "spawn"} {
		t.Run(boundary, func(t *testing.T) {
			checkStartupExecutableOpenBoundary(t, boundary, 1, true, func(path string, fd int, name string) (int, error) {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
				return openExecutableAt(fd, name)
			})
		})
	}
}

func TestStartupPathObservedExecutableOpenErrorsRefuseLookupAndSpawn(t *testing.T) {
	for _, stage := range []struct {
		name, boundary string
		openNumber     int
	}{
		{"lookup initial", "lookup", 1},
		{"lookup reopen after hash", "lookup", 4},
		{"spawn initial", "spawn", 1},
		{"spawn reopen after hash", "spawn", 2},
	} {
		for _, cause := range []unix.Errno{unix.ENOENT, unix.ENOTDIR, unix.EACCES, unix.EPERM, unix.EIO} {
			t.Run(stage.name+"/"+cause.Error(), func(t *testing.T) {
				checkStartupExecutableOpenBoundary(t, stage.boundary, stage.openNumber, cause != unix.EIO, func(path string, _ int, _ string) (int, error) {
					return -1, &os.PathError{Op: "openat", Path: path, Err: cause}
				})
			})
		}
	}
}

func checkStartupExecutableOpenBoundary(t *testing.T, boundary string, openNumber int, wantDrift bool, inject func(string, int, string) (int, error)) {
	t.Helper()
	root := canonicalBootstrapTempDir(t)
	first := startupTestDir(t, root, "first")
	later := startupTestDir(t, root, "later")
	name := "herdr-zcode"
	path := filepath.Join(first, name)
	contents := []byte("original executable")
	writeExecutable(t, path, contents)
	writeExecutable(t, filepath.Join(later, name), []byte("valid later candidate"))
	opens := 0
	openLeaf := func(fd int, leaf string) (int, error) {
		parent, err := startupDescriptorPath(fd)
		if err != nil || parent != first || leaf != name {
			t.Fatalf("unexpected open, including any fallback: parent=%q leaf=%q err=%v", parent, leaf, err)
		}
		opens++
		if opens == openNumber {
			if _, err := executableSnapshotAt(fd, name); err != nil {
				t.Fatalf("injection point did not contain an observed regular file: %v", err)
			}
			return inject(path, fd, name)
		}
		return openExecutableAt(fd, leaf)
	}
	switch boundary {
	case "lookup":
		inspector := NewStartupDiscoveryInspector(first + ":" + later)
		inspector.openLeaf = openLeaf
		observed, err := inspector.ObserveExecutable(t.Context(), name)
		if observed.Found() {
			t.Fatal("startup lookup returned an executable after protected drift")
		}
		assertProtectedStartupError(t, err, root, "openat", "no such file", "not a directory", "permission denied", "operation not permitted")
	case "spawn":
		verifier := SpawnVerifier{openLeaf: openLeaf}
		err := verifier.VerifyProviderSpawn(t.Context(), testZCodeSpawnDefinition(t, path, contents))
		if err == nil || errors.Is(err, ports.ErrProviderSpawnEnvironmentDrift) != wantDrift {
			t.Fatalf("spawn verification must refuse with drift=%t, got %v", wantDrift, err)
		}
		if strings.Contains(err.Error(), root) || strings.Contains(err.Error(), "openat") {
			t.Fatalf("spawn error leaked private lookup detail: %v", err)
		}
	default:
		t.Fatalf("unexpected test boundary %q", boundary)
	}
	if opens != openNumber {
		t.Fatalf("expected injection on open %d, observed %d calls", openNumber, opens)
	}
}

func TestFrozenExplicitPathMissRequiresVerifiedParent(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	for _, replace := range []bool{false, true} {
		t.Run(fmt.Sprintf("replace=%t", replace), func(t *testing.T) {
			parent := startupTestDir(t, root, t.Name())
			candidate := filepath.Join(parent, "missing")
			inspector := NewStartupDiscoveryInspector("")
			observed, err := inspector.ObserveExecutableIdentity(t.Context(), candidate)
			if err != nil || observed.Found() {
				t.Fatalf("stable initial leaf miss = %#v, %v", observed, err)
			}
			checked := false
			inspector.statLeaf = func(fd int, name string) (executableSnapshot, error) {
				actual, err := startupDescriptorPath(fd)
				if err != nil || actual != parent || name != "missing" {
					t.Fatalf("leaf lookup was not through the verified parent: %q, %q, %v", actual, name, err)
				}
				checked = true
				if err := os.Rename(parent, parent+"-moved"); err != nil {
					t.Fatal(err)
				}
				if replace {
					writeExecutable(t, parent, []byte("ordinary file"))
				}
				snapshot, err := startupSnapshotAt(fd, name)
				if !errors.Is(err, unix.ENOENT) {
					t.Fatalf("held parent leaf lookup = %v, want ENOENT", err)
				}
				return snapshot, err
			}
			observed, err = inspector.ObserveExecutableIdentity(t.Context(), candidate)
			if !checked || observed.Found() {
				t.Fatalf("vanished-parent regression did not run: %#v", observed)
			}
			assertProtectedStartupError(t, err, parent, "no such file")
		})
	}
}

func TestFrozenExplicitDirectoryIsUnavailableAndUnsafeTargetsAreRejected(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	directory := startupTestDir(t, root, "directory")
	inspector := NewStartupDiscoveryInspector("")
	got, err := inspector.ObserveExecutableIdentity(t.Context(), directory)
	kind, ok := ports.IdentityObservationFailure(err)
	if got.Found() || !ok || kind != ports.IdentityObservationUnavailable {
		t.Fatalf("stable explicit directory = %#v, %v", got, err)
	}

	regular := filepath.Join(root, "regular")
	writeExecutable(t, regular, []byte("regular executable"))
	symlink := startupTestLink(t, regular, filepath.Join(root, "symlink"))
	fifo := filepath.Join(root, "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{symlink, fifo} {
		_, err := inspector.ObserveExecutableIdentity(t.Context(), path)
		assertProtectedStartupError(t, err, root)
	}
	inspector.openLeaf = func(fd int, name string) (int, error) {
		if err := os.Rename(regular, regular+"-original"); err != nil {
			t.Fatal(err)
		}
		startupTestLink(t, regular+"-original", regular)
		return openExecutableAt(fd, name)
	}
	_, err = inspector.ObserveExecutableIdentity(t.Context(), regular)
	assertProtectedStartupError(t, err, root)
}

func TestFrozenExplicitPathRejectsPostOpenReplacement(t *testing.T) {
	for _, kind := range []string{"FIFO", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			root := canonicalBootstrapTempDir(t)
			path := filepath.Join(root, "grok")
			writeExecutable(t, path, []byte("regular executable"))
			inspector := NewStartupDiscoveryInspector("")
			replaced := false
			inspector.checkExecutable = func(file executableDescriptor, expected executableSnapshot) (bool, error) {
				current, err := file.Stat()
				if err != nil || !expected.isRegular() || !expected.stableSince(current) {
					t.Fatalf("replacement fixture did not reach a verified regular descriptor: %v", err)
				}
				original := path + "-original"
				if err := os.Rename(path, original); err != nil {
					t.Fatal(err)
				}
				if kind == "FIFO" {
					err = unix.Mkfifo(path, 0600)
				} else {
					err = os.Symlink(original, path)
				}
				if err != nil {
					t.Fatal(err)
				}
				replaced = true
				executable, err := file.EffectiveExecutable(expected)
				if executable || !errors.Is(err, ports.ErrProviderSpawnEnvironmentDrift) {
					t.Fatalf("descriptor access check = %t, %v, want confirmed drift", executable, err)
				}
				return executable, err
			}
			got, err := inspector.ObserveExecutableIdentity(t.Context(), path)
			if got.Found() || !replaced {
				t.Fatalf("post-open replacement did not refuse the observed file: %#v, %v", got, err)
			}
			assertProtectedStartupError(t, err, root)
		})
	}
}

func TestStartupPathBindsFrozenLookupParentOnHitAndMiss(t *testing.T) {
	for _, foreignHit := range []bool{true, false} {
		t.Run(fmt.Sprintf("foreign_hit=%t", foreignHit), func(t *testing.T) {
			root := canonicalBootstrapTempDir(t)
			ancestor := startupTestDir(t, root, "ancestor")
			bin := startupTestDir(t, ancestor, "bin")
			inspector := NewStartupDiscoveryInspector(bin)
			if inspector.environment.pathErr != nil {
				t.Fatal(inspector.environment.pathErr)
			}
			entry := inspector.environment.pathEntries[0]
			if err := inspector.environment.revalidatePathEntry(entry); err != nil {
				t.Fatal(err)
			}
			candidate := filepath.Join(bin, "provider")
			moved := filepath.Join(root, "moved")
			if err := os.Rename(ancestor, moved); err != nil {
				t.Fatal(err)
			}
			startupTestDir(t, ancestor, "bin")
			if foreignHit {
				writeExecutable(t, candidate, []byte("foreign executable"))
			}
			unbound, err := resolveStartupPath(candidate, startupProjectRoot{}, false, startupPathLookup{})
			if err != nil || foreignHit && unbound.path != candidate || !foreignHit && unbound.absence != unix.ENOENT {
				t.Fatalf("control walk = %#v, %v", unbound, err)
			}
			_, err = resolveStartupPath(candidate, startupProjectRoot{}, false, startupPathLookup{parent: &entry})
			assertProtectedStartupError(t, err, root)
		})
	}
}

func TestStartupPathAdmittedExecutableReplacementRefusesSpawn(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	bin := startupTestDir(t, root, "bin")
	path := filepath.Join(bin, "provider")
	writeExecutable(t, path, []byte("initial"))
	inspector := NewStartupDiscoveryInspector(bin)
	observed, err := inspector.ObserveExecutableIdentity(t.Context(), "provider")
	if err != nil || !observed.Found() {
		t.Fatalf("admitted executable = %#v, %v", observed, err)
	}
	replacement := filepath.Join(bin, "replacement")
	writeExecutable(t, replacement, []byte("replacement"))
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	if err := verifySpawnIdentity(t.Context(), observed.ResolvedPath(), observed.SHA256()); !errors.Is(err, ports.ErrProviderSpawnEnvironmentDrift) {
		t.Fatalf("spawn verification = %v, want executable drift", err)
	}
}

func TestStartupPathAdmittedNonRegularReplacementRefusesSpawn(t *testing.T) {
	for _, kind := range []string{"FIFO", "symlink"} {
		t.Run(kind, func(t *testing.T) {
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
			if kind == "FIFO" {
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Symlink(original, path); err != nil {
				t.Fatal(err)
			}

			verifier.openLeaf = func(int, string) (int, error) {
				t.Fatal("first type check should refuse the replacement before opening it")
				return -1, unix.EIO
			}
			if err := verifier.VerifyProviderSpawn(t.Context(), definition); !errors.Is(err, ports.ErrProviderSpawnEnvironmentDrift) {
				t.Fatalf("spawn verification = %v, want executable drift", err)
			}
		})
	}
}
