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
	"strconv"
	"strings"
	"syscall"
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
	if len(zcodeRuntimeFiles) != 20 || !slices.IsSorted(zcodeRuntimeFiles[:]) {
		t.Fatal("companion manifest must have 20 byte-ordered files")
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
	const version = `{"name":"herdr-zcode","version":"0.2.0","runtimes":["tui","core"],"osc7501":true,"capabilities":["core","osc7501","catalogFile","prepareIsolated","checkDesktop"]}`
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

func TestObserveZCodeCompanionReportsClosedDesktopFloor(t *testing.T) {
	const bundle = "/Applications/Test.app"
	const script = `#!/bin/sh
case "$1" in
--version)
  printf '%s\n' '{"name":"herdr-zcode","version":"0.2.0","runtimes":["core"],"osc7501":true,"capabilities":["core","osc7501","catalogFile","prepareIsolated","checkDesktop"]}'
  ;;
--check-desktop)
  printf '%s\n' '{"compatible":false,"reason":"app_version_below_minimum","appVersion":"4.0.0","minZcodeAppVersion":"4.1.0","appBundle":"/Applications/Test.app"}'
  exit 1
  ;;
esac
`
	launcher := makeZCodePackageFixture(t, canonicalTempDir(t), script)
	pkg, err := ResolveZCodePackage(ResolveOptions{HasOverride: true, OverridePath: launcher})
	if err != nil {
		t.Fatal(err)
	}
	observed, err := ObserveZCodeCompanion(t.Context(), pkg, bundle)
	if err != nil || !observed.BelowMinimum || observed.AppVersion != "4.0.0" || observed.MinimumVersion != "4.1.0" {
		t.Fatalf("closed Desktop floor observation = %+v / %v", observed, err)
	}
}

func TestZCodeCompanionCancellationReapsDetachedWorker(t *testing.T) {
	const fixture = `#!/usr/bin/perl
use strict;
use POSIX qw(setsid);
use Errno qw(EINTR);
my $child;
$SIG{TERM} = sub { kill 'TERM', $child if $child; };
$child = fork();
die "fork failed" unless defined $child;
if (!$child) {
    setsid() >= 0 or die "setsid failed";
    $SIG{TERM} = sub { exit 0; };
    open(my $ready, '>', $ARGV[0]) or die "open fixture marker";
    print $ready "$$\n";
    close $ready or die "close fixture marker";
    sleep 30;
    exit 4;
}
my $waited;
do { $waited = waitpid($child, 0); } while ($waited < 0 && $! == EINTR);
exit($waited == $child ? 1 : 3);
`
	dir := canonicalTempDir(t)
	pp := makeZCodePackageFixture(t, filepath.Join(dir, "fixture"), fixture)
	pkg, err := ResolveZCodePackage(ResolveOptions{HasOverride: true, OverridePath: pp})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	marker := filepath.Join(dir, "child-pid")
	done := make(chan error, 1)
	go func() {
		var stdout zcodeDiagnosticCapture
		done <- pkg.RunOfflineCommand(ctx, 8*time.Second, "/private/var/empty", &stdout, marker)
	}()
	var pid int
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if raw, err := os.ReadFile(marker); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
			if pid > 0 {
				break
			}
		}
	}
	if pid <= 0 {
		t.Fatal("detached fixture did not report its owned PID")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cooperative cancellation = %v", err)
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		// This synthetic child is owned solely by the fixture.
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("launcher did not reap its detached fixture worker: %v", err)
	}
}

func TestZCodeCompanionForcedExitIsUnverified(t *testing.T) {
	launcher := makeZCodePackageFixture(t, canonicalTempDir(t), "#!/usr/bin/perl\nkill 'KILL', $$;\n")
	pkg, err := ResolveZCodePackage(ResolveOptions{HasOverride: true, OverridePath: launcher})
	if err != nil {
		t.Fatal(err)
	}
	var stdout zcodeDiagnosticCapture
	if err := pkg.RunOfflineCommand(context.Background(), 5*time.Second, "/private/var/empty", &stdout, "--version"); !errors.Is(err, ErrZCodeCompanionTeardown) {
		t.Fatalf("forced exit incorrectly proved teardown: %v", err)
	}
}

func TestZCodeCompanionForcesVerifiedSurvivorGroup(t *testing.T) {
	const fixture = `#!/usr/bin/perl
use strict;
$SIG{TERM} = 'IGNORE';
my $child = fork();
die "fork failed" unless defined $child;
if (!$child) {
    open(my $ready, '>', $ARGV[0]) or die "open fixture marker";
    print $ready "$$\n";
    close $ready or die "close fixture marker";
    sleep 30;
    exit 4;
}
sleep 30;
exit 3;
`
	dir := canonicalTempDir(t)
	launcher := makeZCodePackageFixture(t, filepath.Join(dir, "fixture"), fixture)
	pkg, err := ResolveZCodePackage(ResolveOptions{HasOverride: true, OverridePath: launcher})
	if err != nil {
		t.Fatal(err)
	}
	var stdout zcodeDiagnosticCapture
	marker := filepath.Join(dir, "worker-pid")
	err = pkg.RunOfflineCommand(context.Background(), 3*time.Second, "/private/var/empty", &stdout, marker)
	if !errors.Is(err, ErrZCodeCompanionTeardown) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("uncooperative launcher classified incorrectly: %v", err)
	}
	data, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || !validTargetPID(pid) {
		t.Fatal("fixture did not report its owned worker")
	}
	info, err := inspectProcess(pid)
	if err != nil || (info.Exists && !info.Zombie) {
		if err == nil && info.Exists {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		t.Fatalf("same-group worker survived verified escalation: %v", err)
	}
}

func TestZCodeCompanionDistinguishesCommandAndParentDeadlines(t *testing.T) {
	const fixture = "#!/usr/bin/perl\n$SIG{TERM} = sub { exit 1; }; sleep 30;\n"
	launcher := makeZCodePackageFixture(t, canonicalTempDir(t), fixture)
	pkg, err := ResolveZCodePackage(ResolveOptions{HasOverride: true, OverridePath: launcher})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name           string
		parentDeadline bool
		want           error
	}{
		{"local", false, ErrZCodeCompanionTimeout},
		{"parent", true, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			limit := 2500 * time.Millisecond
			if tc.parentDeadline {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 500*time.Millisecond)
				defer cancel()
				limit = 5 * time.Second
			}
			var stdout zcodeDiagnosticCapture
			err := pkg.RunOfflineCommand(ctx, limit, "/private/var/empty", &stdout, "--version")
			if !errors.Is(err, tc.want) || (!tc.parentDeadline && errors.Is(err, context.DeadlineExceeded)) {
				t.Fatalf("command interruption = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestObserveZCodeCompanionOffline(t *testing.T) {
	script := `#!/bin/sh
[ "$PWD" = /private/var/empty ] && [ "$HOME" = /private/var/empty ] && [ "$PATH" = /usr/bin:/bin ] &&
[ -z "${NVM_DIR+x}${HC_SOCKET+x}${HERDR_SOCKET+x}${DYLD_LIBRARY_PATH+x}${NODE_OPTIONS+x}" ] || exit 2
case "$0" in /*/bin/herdr-zcode) ;; *) exit 2 ;; esac
[ "$2" = --json ] || exit 2
if [ "$#" -eq 2 ]; then
  bundle=/Applications/ZCode.app
  version=0.2.0
elif [ "$#" -eq 4 ] && [ "$3" = --app-bundle ] && [ "$4" = '/Applications/Fixture ZCode.app' ]; then
  bundle=$4
  version=0.2.1
else
  exit 2
fi
case "$1" in
  --version) printf '{"name":"herdr-zcode","version":"%s","runtimes":["tui","core"],"osc7501":true,"capabilities":["core","osc7501","catalogFile","prepareIsolated","checkDesktop"]}\n' "$version" ;;
  --check-desktop) printf '{"compatible":true,"appVersion":"4.0.0","minZcodeAppVersion":"3.18.2","appBundle":"%s"}\n' "$bundle" ;;
  *) exit 2 ;;
esac
`
	t.Setenv("NVM_DIR", "/ambient")
	t.Setenv("HC_SOCKET", "/ambient")
	t.Setenv("HERDR_SOCKET", "/ambient")
	t.Setenv("DYLD_LIBRARY_PATH", "/ambient")
	t.Setenv("NODE_OPTIONS", "--ambient")
	path := makeZCodePackageFixture(t, canonicalTempDir(t), script)
	pkg, err := ResolveZCodePackage(ResolveOptions{OverridePath: path, HasOverride: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, appBundle, wantBundle, wantVersion string
	}{
		{"omitted bundle", "", "/Applications/ZCode.app", "0.2.0"},
		{"explicit bundle", "/Applications/Fixture ZCode.app", "/Applications/Fixture ZCode.app", "0.2.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observed, err := ObserveZCodeCompanion(context.Background(), pkg, tc.appBundle)
			if err != nil || observed.Version != tc.wantVersion || observed.AppVersion != "4.0.0" ||
				observed.AppBundle != tc.wantBundle || observed.MinimumVersion != "3.18.2" {
				t.Fatalf("offline observation = %+v, %v", observed, err)
			}
		})
	}
}

func TestResolveFrozenZCodePackageRejectsProtectedCandidateWithoutFallback(t *testing.T) {
	root := canonicalTempDir(t)
	first := makeZCodePackageFixture(t, filepath.Join(root, "first"), "#!/bin/sh\nexit 0\n")
	later := makeZCodePackageFixture(t, filepath.Join(root, "later"), "#!/bin/sh\nexit 0\n")
	nativeHome := filepath.Join(root, "home")
	native := makeZCodePackageFixture(t, filepath.Join(nativeHome, ".local"), "#!/bin/sh\nexit 0\n")
	opts := ResolveOptions{NativeHome: nativeHome}
	var stat unix.Stat_t
	if err := unix.Stat(first, &stat); err != nil {
		t.Fatal(err)
	}
	expected := FrozenZCodeLauncher{Path: first, Device: stat.Dev, Inode: stat.Ino}
	for _, test := range []struct {
		name   string
		adjust func(t *testing.T, expected FrozenZCodeLauncher) FrozenZCodeLauncher
		want   string
	}{
		{"path mismatch", func(_ *testing.T, expected FrozenZCodeLauncher) FrozenZCodeLauncher {
			expected.Path = later
			return expected
		}, "launcher path changed"},
		{"device mismatch", func(_ *testing.T, expected FrozenZCodeLauncher) FrozenZCodeLauncher {
			expected.Device++
			return expected
		}, "launcher identity changed"},
		{"inode mismatch", func(_ *testing.T, expected FrozenZCodeLauncher) FrozenZCodeLauncher {
			expected.Inode++
			return expected
		}, "launcher identity changed"},
		{"permission change", func(t *testing.T, expected FrozenZCodeLauncher) FrozenZCodeLauncher {
			if err := os.Chmod(first, 0600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.Chmod(first, 0700); err != nil {
					t.Error(err)
				}
			})
			return expected
		}, "not executable"},
		{"missing package member", func(t *testing.T, expected FrozenZCodeLauncher) FrozenZCodeLauncher {
			if err := os.Remove(filepath.Join(root, "first", "package.json")); err != nil {
				t.Fatal(err)
			}
			return expected
		}, "companion member"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var tried []string
			pkg, err := ResolveFrozenZCodePackage(opts, []string{filepath.Dir(first), filepath.Dir(later)}, func(candidate string) (FrozenZCodeLauncher, error) {
				tried = append(tried, candidate)
				return test.adjust(t, expected), nil
			})
			if pkg != (ZCodePackage{}) || !errors.Is(err, ErrUnsafeExecutable) || !strings.Contains(err.Error(), test.want) ||
				!slices.Equal(tried, []string{first}) {
				t.Fatalf("protected result = %+v, %v, attempted %v", pkg, err, tried)
			}
		})
	}

	pkg, err := ResolveFrozenZCodePackage(opts, []string{filepath.Dir(first)}, func(string) (FrozenZCodeLauncher, error) {
		return FrozenZCodeLauncher{}, nil
	})
	if err != nil || pkg.Launcher.Path != native {
		t.Fatalf("verified miss did not permit native-home fallback: %+v, %v", pkg, err)
	}
}

func TestResolveFrozenZCodePackageBindsObservedLinkTarget(t *testing.T) {
	root := canonicalTempDir(t)
	first := makeZCodePackageFixture(t, filepath.Join(root, "first"), "#!/bin/sh\nexit 0\n")
	later := makeZCodePackageFixture(t, filepath.Join(root, "later"), "#!/bin/sh\nexit 0\n")
	directory := filepath.Join(root, "search")
	intermediate := filepath.Join(root, "target")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(directory, zcodeLauncherName)
	if err := os.Symlink(intermediate, entry); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(first, intermediate); err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(first, &stat); err != nil {
		t.Fatal(err)
	}
	pkg, err := ResolveFrozenZCodePackage(ResolveOptions{}, []string{directory, filepath.Dir(later)}, func(candidate string) (FrozenZCodeLauncher, error) {
		if candidate != entry {
			t.Fatalf("tried later candidate %q after protected drift", candidate)
		}
		if err := os.Remove(intermediate); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(later, intermediate); err != nil {
			t.Fatal(err)
		}
		return FrozenZCodeLauncher{Path: first, Device: stat.Dev, Inode: stat.Ino}, nil
	})
	if pkg != (ZCodePackage{}) || !errors.Is(err, ErrUnsafeExecutable) || !strings.Contains(err.Error(), "launcher path changed") {
		t.Fatalf("retargeted link result = %+v, %v", pkg, err)
	}
}

func TestZCodePackageMemberRejectsLauncherDriftBeforeHash(t *testing.T) {
	root := canonicalTempDir(t)
	const script = "#!/bin/sh\nexit 0\n"
	launcher := makeZCodePackageFixture(t, root, script)
	expected, err := verifyExecutableCandidate(launcher, uint32(unix.Geteuid()), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)

	wrongPath := expected
	wrongPath.Path += "-different"
	size, digest, _, err := hashZCodePackageMember(fd, root, "bin/herdr-zcode", uint32(unix.Geteuid()), &wrongPath)
	if size != 0 || digest != "" || err == nil || !strings.Contains(err.Error(), "launcher path changed before hash") {
		t.Fatalf("second open did not reject the wrong canonical path: %d, %q, %v", size, digest, err)
	}

	replacement := launcher + "-replacement"
	if err := os.WriteFile(replacement, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, launcher); err != nil {
		t.Fatal(err)
	}
	size, digest, _, err = hashZCodePackageMember(fd, root, "bin/herdr-zcode", uint32(unix.Geteuid()), &expected)
	if size != 0 || digest != "" || err == nil || !strings.Contains(err.Error(), "launcher identity changed before hash") {
		t.Fatalf("second open did not reject the replacement inode: %d, %q, %v", size, digest, err)
	}
}
