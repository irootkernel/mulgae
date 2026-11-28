//go:build darwin && arm64

package environment

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/herdr"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/zcodefixture"
)

func TestZCodeCompanionTeardownIsNotIdentityUnavailable(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	observed, err := classifyZCodeCompanionObservationError(ctx, ports.ZCodeCompanionObservation{Executable: "/private/bin/herdr-zcode"}, herdr.ErrZCodeCompanionTeardown)
	if observed != (ports.ZCodeCompanionObservation{}) || !errors.Is(err, ports.ErrProviderDiscoveryDrainUnverified) ||
		!errors.Is(err, herdr.ErrZCodeCompanionTeardown) {
		t.Fatalf("companion teardown lost its cause: %+v / %v", observed, err)
	}
	if kind, _ := ports.IdentityObservationFailure(err); kind == ports.IdentityObservationUnavailable {
		t.Fatal("unverified teardown became provider-local availability")
	}
}

func TestFrozenZCodeCompanionRevalidatesOriginalLauncherBeforeDiagnostics(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	bin := startupTestDir(t, root, "path")
	bundle, launcher, err := zcodefixture.Create(filepath.Join(root, "package"))
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(root, "diagnostic-started")
	writeExecutable(t, launcher, []byte("#!/bin/sh\n: > '"+marker+"'\nexit 1\n"))
	intermediate := startupTestLink(t, launcher, filepath.Join(root, "intermediate"))
	startupTestLink(t, intermediate, filepath.Join(bin, "herdr-zcode"))
	t.Setenv(herdr.EnvHerdrZCodeBin, "")
	if err := os.Unsetenv(herdr.EnvHerdrZCodeBin); err != nil {
		t.Fatal(err)
	}
	for _, inspector := range startupTestInspectors(t, root, bin) {
		changed := false
		inspector.verifyZCodeBundle = func(path string, excluded ...string) error {
			if err := herdr.VerifyZCodeAppBundle(path, excluded...); err != nil {
				return err
			}
			if err := os.Remove(intermediate); err != nil {
				t.Fatal(err)
			}
			startupTestLink(t, "package/bin/herdr-zcode", intermediate)
			if err := inspector.environment.revalidatePathEntry(inspector.environment.pathEntries[0]); err != nil {
				t.Fatalf("link outside the frozen directory changed its snapshot: %v", err)
			}
			changed = true
			return nil
		}
		observed, err := inspector.ObserveZCodeCompanion(t.Context(), bundle)
		if !changed || observed.PackageVerified() {
			t.Fatalf("companion reached unexpected result after link change: changed=%t, observation=%+v, err=%v", changed, observed, err)
		}
		assertProtectedStartupError(t, err, root)
		if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("companion diagnostic ran after the guarded chain changed: %v", err)
		}
		if err := os.Remove(intermediate); err != nil {
			t.Fatal(err)
		}
		startupTestLink(t, launcher, intermediate)
	}
}

func TestFrozenZCodePackagePreservesColonInPhysicalDirectory(t *testing.T) {
	root := canonicalBootstrapTempDir(t)
	const diagnostic = `#!/bin/sh
case "$1" in
  --version) printf '{"name":"herdr-zcode","version":"0.2.0","runtimes":["core"],"osc7501":true,"capabilities":["core","osc7501","catalogFile","prepareIsolated","checkDesktop"]}\n' ;;
  --check-desktop) printf '{"compatible":true,"appVersion":"4.0.0","minZcodeAppVersion":"3.18.2","appBundle":"%s"}\n' "$4" ;;
  *) exit 2 ;;
esac
`
	bundle, launcher, err := zcodefixture.Create(filepath.Join(root, "physical:package"))
	if err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, launcher, []byte(diagnostic))
	alias := startupTestLink(t, filepath.Dir(launcher), filepath.Join(root, "bin-alias"))
	t.Setenv(herdr.EnvHerdrZCodeBin, "")
	if err := os.Unsetenv(herdr.EnvHerdrZCodeBin); err != nil {
		t.Fatal(err)
	}
	for _, inspector := range startupTestInspectors(t, root, ":missing:"+alias+"/:") {
		observed, err := inspector.ObserveZCodeCompanion(t.Context(), bundle)
		if err != nil || !observed.PackageVerified() || observed.Executable != launcher ||
			observed.Version != "0.2.0" || observed.AppBundle != bundle {
			t.Fatalf("frozen colon directory = %+v, %v", observed, err)
		}
	}
}
