//go:build darwin && arm64

package herdr

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"strings"

	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestStandardAdminApplicationsDirectoryTrust(t *testing.T) {
	for _, test := range []struct {
		name     string
		uid, gid uint32
		mode     uint16
		want     bool
	}{
		{name: "Darwin root admin", gid: 80, mode: unix.S_IFDIR | 0o775, want: true},
		{name: "untrusted owner", uid: 501, gid: 80, mode: unix.S_IFDIR | 0o775},
		{name: "another group", gid: 20, mode: unix.S_IFDIR | 0o775},
		{name: "world writable", gid: 80, mode: unix.S_IFDIR | 0o777},
		{name: "setgid", gid: 80, mode: unix.S_IFDIR | 0o2775},
		{name: "symlink", gid: 80, mode: unix.S_IFLNK | 0o775},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isStandardAdminApplicationsDirectory(unix.Stat_t{Uid: test.uid, Gid: test.gid, Mode: test.mode}); got != test.want {
				t.Fatalf("standard application directory eligibility = %t, want %t", got, test.want)
			}
		})
	}
}

func TestVerifyZCodeAppBundleKeepsCustomPathRestrictions(t *testing.T) {
	root := canonicalTempDir(t)
	bundle := filepath.Join(root, "Custom.app")
	if err := os.Mkdir(bundle, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := VerifyZCodeAppBundle(bundle); err != nil {
		t.Fatalf("admit safe custom bundle: %v", err)
	}
	if err := VerifyZCodeAppBundle(bundle, root); !errors.Is(err, ErrUnsafeExecutable) {
		t.Fatalf("excluded custom bundle = %v", err)
	}
	alias := filepath.Join(root, "Alias.app")
	if err := os.Symlink(bundle, alias); err != nil {
		t.Fatal(err)
	}
	if err := VerifyZCodeAppBundle(alias); !errors.Is(err, ErrUnsafeExecutable) {
		t.Fatalf("symlink bundle = %v", err)
	}
	if err := os.Chmod(bundle, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := VerifyZCodeAppBundle(bundle); !errors.Is(err, ErrUnsafeExecutable) {
		t.Fatalf("group-writable custom bundle = %v", err)
	}
}

func makeZCodePackageFixture(t *testing.T, root, script string) string {
	t.Helper()
	for _, file := range zcodeRuntimeFiles {
		content, mode := file, os.FileMode(0o600)
		if file == "bin/herdr-zcode" {
			content, mode = script, 0o700
		}
		writeFakeBinary(t, filepath.Join(root, file), mode, []byte(content))
	}
	return filepath.Join(root, "bin", "herdr-zcode")
}

func TestResolveZCodePackageIdentity(t *testing.T) {
	base := canonicalTempDir(t)
	root := filepath.Join(base, "package")
	launcher := makeZCodePackageFixture(t, root, "#!/bin/sh\nexit 0\n")
	localBin := filepath.Join(base, "home", ".local", "bin")
	if err := os.MkdirAll(localBin, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(localBin, "herdr-zcode")
	if err := os.Symlink(launcher, link); err != nil {
		t.Fatal(err)
	}
	pathBin := filepath.Join(base, "path")
	pathLauncher := makeZCodePackageFixture(t, pathBin, "#!/bin/sh\nexit 0\n")
	opts := ResolveOptions{NativeHome: filepath.Join(base, "home"), PathEnv: filepath.Dir(pathLauncher)}
	found, err := ResolveZCodePackage(opts)
	if err != nil || found.Launcher.Path != pathLauncher {
		t.Fatalf("PATH result = %v, %v", found, err)
	}
	opts.PathEnv = "."
	found, err = ResolveZCodePackage(opts)
	if err != nil || found.Launcher.Path != launcher || found.Inode() == 0 || found.VerifySpawn() != nil {
		t.Fatalf("fallback result = %v, %v", found, err)
	}
	if len(zcodeRuntimeFiles) != 19 || !slices.IsSorted(zcodeRuntimeFiles[:]) {
		t.Fatal("companion manifest must have 19 byte-ordered files")
	}
	if slices.Contains(zcodeRuntimeFiles[:], "lib/herdr-reporter.mjs") {
		t.Fatal("companion manifest must exclude retired lib/herdr-reporter.mjs")
	}
	hash := sha256.New()
	for _, path := range zcodeRuntimeFiles {
		data, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(hash, "%s\t%d\t%x\n", path, len(data), sha256.Sum256(data))
	}
	if want := fmt.Sprintf("%x", hash.Sum(nil)); found.PackageSHA256 != want {
		t.Fatalf("package digest = %s, want %s", found.PackageSHA256, want)
	}
	opts.HasOverride, opts.OverridePath = true, link
	opts.ExcludedRoots = []string{root}
	opts.PathEnv = filepath.Dir(pathLauncher)
	if _, err := ResolveZCodePackage(opts); !errors.Is(err, ErrUnsafeExecutable) {
		t.Fatalf("excluded explicit override must fail closed: %v", err)
	}
}

func TestResolveZCodePackageRejectsTamper(t *testing.T) {
	cases := map[string]func(string) error{
		"changed bytes": func(path string) error { return os.WriteFile(path, []byte("changed"), 0o600) },
		"symlink": func(path string) error {
			if err := os.Rename(path, path+".original"); err != nil {
				return err
			}
			return os.Symlink(path+".original", path)
		},
		"hardlink":       func(path string) error { return os.Link(path, path+".alias") },
		"group writable": func(path string) error { return os.Chmod(path, 0o664) },
		"world writable": func(path string) error { return os.Chmod(path, 0o666) },
		"missing":        os.Remove,
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			root := canonicalTempDir(t)
			path := makeZCodePackageFixture(t, root, "#!/bin/sh\nexit 0\n")
			pkg, err := ResolveZCodePackage(ResolveOptions{OverridePath: path, HasOverride: true})
			if err != nil {
				t.Fatal(err)
			}
			if err := mutate(filepath.Join(root, "scripts", "desktop-bootstrap.pl")); err != nil {
				t.Fatal(err)
			}
			if err := pkg.VerifySpawn(); !errors.Is(err, ErrUnsafeExecutable) {
				t.Fatalf("post-discovery tamper not rejected: %v", err)
			}
		})
	}
	for _, member := range []string{"scripts/toolchain.sh", "lib/prepare-isolated.mjs", "scripts/desktop-bootstrap.pl"} {
		t.Run("same length edit "+member, func(t *testing.T) {
			root := canonicalTempDir(t)
			path := makeZCodePackageFixture(t, root, "#!/bin/sh\nexit 0\n")
			pkg, err := ResolveZCodePackage(ResolveOptions{OverridePath: path, HasOverride: true})
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(root, member)
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			data[0] ^= 1
			if err := os.WriteFile(file, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := pkg.VerifySpawn(); !errors.Is(err, ErrUnsafeExecutable) {
				t.Fatalf("same-length runtime edit was accepted: %v", err)
			}
		})
	}
	t.Run("same bytes new launcher inode", func(t *testing.T) {
		root := canonicalTempDir(t)
		script := "#!/bin/sh\nexit 0\n"
		path := makeZCodePackageFixture(t, root, script)
		pkg, err := ResolveZCodePackage(ResolveOptions{OverridePath: path, HasOverride: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path, path+".previous"); err != nil {
			t.Fatal(err)
		}
		writeFakeBinary(t, path, 0o700, []byte(script))
		if err := pkg.VerifySpawn(); !errors.Is(err, ErrUnsafeExecutable) {
			t.Fatalf("launcher inode replacement not rejected: %v", err)
		}
	})
}

func TestResolveZCodePackageExplicitEnvironment(t *testing.T) {
	base := canonicalTempDir(t)
	overrideRoot := filepath.Join(base, "override")
	override := makeZCodePackageFixture(t, overrideRoot, "#!/bin/sh\nexit 0\n")
	pathLauncher := makeZCodePackageFixture(t, filepath.Join(base, "path"), "#!/bin/sh\nexit 0\n")
	t.Setenv("PATH", filepath.Dir(pathLauncher))
	t.Setenv(EnvHerdrZCodeBin, override)
	home := filepath.Join(base, "home")
	pkg, err := ResolveZCodePackage(DefaultZCodeResolveOptions(home))
	if err != nil || pkg.Launcher.Path != override {
		t.Fatalf("explicit environment override = %+v, %v", pkg, err)
	}
	badPath := filepath.Join(base, "not-package", "herdr-zcode")
	writeFakeBinary(t, badPath, 0o700, []byte("#!/bin/sh\nexit 0\n"))
	for _, invalid := range []string{"", "relative", badPath} {
		t.Setenv(EnvHerdrZCodeBin, invalid)
		if _, err := ResolveZCodePackage(DefaultZCodeResolveOptions(home)); !errors.Is(err, ErrUnsafeExecutable) {
			t.Fatalf("invalid override %q fell back: %v", invalid, err)
		}
	}
	for _, dir := range []string{overrideRoot, filepath.Join(overrideRoot, "scripts", "tool-bin")} {
		t.Setenv(EnvHerdrZCodeBin, override)
		if err := os.Chmod(dir, 0o770); err != nil {
			t.Fatal(err)
		}
		_, err := ResolveZCodePackage(DefaultZCodeResolveOptions(home))
		if resetErr := os.Chmod(dir, 0o700); resetErr != nil {
			t.Fatal(resetErr)
		}
		if !errors.Is(err, ErrUnsafeExecutable) {
			t.Fatalf("group-writable package directory %q accepted: %v", dir, err)
		}
	}
	if _, err := ResolveZCodePackage(ResolveOptions{NativeHome: home}); !errors.Is(err, ErrExecutableNotFound) {
		t.Fatalf("missing package did not return missing reason: %v", err)
	}
}

func TestObserveZCodeCompanionRejectsInvalidOutput(t *testing.T) {
	const version = `{"name":"herdr-zcode","version":"0.2.0","runtimes":["core"],"osc7501":true,"capabilities":["core","osc7501","catalogFile","prepareIsolated","checkDesktop"]}`
	const desktop = `{"compatible":true,"appVersion":"4.0.0","minZcodeAppVersion":"3.18.2","appBundle":"/Applications/Test.app"}`
	for _, tc := range []struct {
		name, version, desktop string
		versionRetained        bool
	}{
		{"missing capability", strings.Replace(version, `,"checkDesktop"`, "", 1), desktop, false},
		{"incompatible desktop", version, strings.Replace(desktop, "true", "false", 1), true},
		{"mismatched bundle", version, strings.Replace(desktop, "Test.app", "Other.app", 1), true},
		{"noncanonical bundle", version, strings.Replace(desktop, "Test.app", "./Test.app", 1), true},
		{"malformed json", "{", desktop, false},
		{"oversized json", version + strings.Repeat(" ", 128*1024), desktop, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := fmt.Sprintf("#!/bin/sh\ncase \"$1\" in --version) printf '%%s\\n' '%s';; --check-desktop) printf '%%s\\n' '%s';; esac\n", tc.version, tc.desktop)
			launcher := makeZCodePackageFixture(t, canonicalTempDir(t), script)
			pkg, err := ResolveZCodePackage(ResolveOptions{HasOverride: true, OverridePath: launcher})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			observation, err := ObserveZCodeCompanion(ctx, pkg, "/Applications/Test.app")
			if err == nil || observation.AppVersion != "" || (observation.Version == "0.2.0") != tc.versionRetained {
				t.Fatalf("invalid diagnostic projection: observation=%+v, err=%v", observation, err)
			}
			if ctx.Err() != nil {
				t.Fatalf("invalid diagnostic output consumed the caller deadline: %v", ctx.Err())
			}
		})
	}
}
