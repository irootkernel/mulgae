//go:build darwin && arm64

package providercli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/herdr"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const (
	zcodeFixtureCatalog = `{"schemaVersion":1,"revision":48}`
	zcodeFixtureAuth    = `{"providerId":"account:zai-individual-coding-plan","identity":"synthetic","apiKey":"fixture-only","accountAccess":{"type":"zhipu-account","mode":"individual-coding-plan","accountType":"zai"}}`
)

func zcodeFixtureReceipt(dir string) zcodePreparationReceipt {
	return zcodePreparationReceipt{
		AuthFile: filepath.Join(dir, "auth.json"), CatalogFile: filepath.Join(dir, "catalog.json"),
		CatalogSource: "desktop-cache", MinimumVersion: "3.18.2", ProviderID: zcodeCodingPlanProvider,
		ZCodeTerminalObservation: ZCodeTerminalObservation{
			AppVersion: "4.0.0", CatalogRevision: 48,
			CatalogSHA256:         fmt.Sprintf("%x", sha256.Sum256([]byte(zcodeFixtureCatalog))),
			AccountIdentitySHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("synthetic"))),
		},
	}
}

func TestZCodeTerminalReceiptRejectsInvalidOrSecretFields(t *testing.T) {
	receipt := zcodeFixtureReceipt("/private/tmp/fixture")
	profile := zcodeTerminalProfile{desktop: herdr.ZCodeCompanionObservation{AppVersion: receipt.AppVersion, MinimumVersion: receipt.MinimumVersion}}
	valid, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := profile.validatePreparationReceipt(valid, filepath.Dir(receipt.AuthFile)); err != nil || got != receipt {
		t.Fatalf("valid preparation receipt rejected: %v", err)
	}
	for _, suffix := range []string{`,"apiKey":"fixture-only"}`, `,"appVersion":"4.0.0"}`, `}{}`, `,"APPVERSION":"4.0.0"}`} {
		invalid := append(slices.Clone(valid[:len(valid)-1]), suffix...)
		if _, err := profile.validatePreparationReceipt(invalid, filepath.Dir(receipt.AuthFile)); err == nil || strings.Contains(err.Error(), "fixture-only") {
			t.Fatalf("malformed receipt accepted or disclosed: %v", err)
		}
	}
	drift := receipt.ZCodeTerminalObservation
	drift.CatalogRevision++
	profile.expected = &drift
	if _, err := profile.validatePreparationReceipt(valid, filepath.Dir(receipt.AuthFile)); err == nil {
		t.Fatal("previously qualified catalog drift was accepted")
	}
}

func TestZCodeTerminalPreparedFilesRejectUnsafeInputs(t *testing.T) {
	for _, scenario := range []string{
		"valid", "auth symlink", "auth mode", "auth hardlink", "invalid access", "wrong owner identity",
		"empty auth", "oversized auth", "duplicate auth key", "catalog symlink", "catalog mode", "catalog hardlink",
		"oversized catalog", "wrong digest", "wrong revision", "duplicate catalog key",
	} {
		t.Run(scenario, func(t *testing.T) {
			receipt := zcodeFixtureReceipt(t.TempDir())
			authContents := zcodeFixtureAuth
			authMode := os.FileMode(0o600)
			if scenario == "auth mode" {
				authMode = 0o644
			}
			if scenario == "invalid access" {
				authContents = strings.Replace(authContents, `"mode":"individual-coding-plan"`, `"mode":"invalid-mode"`, 1)
			}
			if scenario == "wrong owner identity" {
				authContents = strings.Replace(authContents, "synthetic", "wrong-identity", 1)
			}
			if scenario == "empty auth" {
				authContents = ""
			}
			if scenario == "oversized auth" {
				authContents = strings.Repeat("x", (64<<10)+1)
			}
			if scenario == "duplicate auth key" {
				authContents = strings.Replace(authContents, `"identity":"synthetic"`, `"identity":"synthetic","identity":"synthetic"`, 1)
			}
			if err := os.WriteFile(receipt.AuthFile, []byte(authContents), authMode); err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "auth symlink":
				outside := filepath.Join(t.TempDir(), "auth")
				if err := os.Rename(receipt.AuthFile, outside); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, receipt.AuthFile); err != nil {
					t.Fatal(err)
				}
			case "auth hardlink":
				if err := os.Link(receipt.AuthFile, filepath.Join(t.TempDir(), "alias")); err != nil {
					t.Fatal(err)
				}
			}
			catalog := []byte(zcodeFixtureCatalog)
			if scenario == "oversized catalog" {
				catalog = make([]byte, (4<<20)+1)
			}
			if scenario == "duplicate catalog key" {
				catalog = []byte(`{"schemaVersion":1,"revision":48,"revision":48}`)
				receipt.CatalogSHA256 = fmt.Sprintf("%x", sha256.Sum256(catalog))
			}
			if scenario == "wrong digest" {
				receipt.CatalogSHA256 = strings.Repeat("a", 64)
			}
			if scenario == "wrong revision" {
				receipt.CatalogRevision++
			}
			catalogMode := os.FileMode(0o400)
			if scenario == "catalog mode" {
				catalogMode = 0o600
			}
			if err := os.WriteFile(receipt.CatalogFile, catalog, catalogMode); err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "catalog symlink":
				outside := filepath.Join(t.TempDir(), "catalog")
				if err := os.Rename(receipt.CatalogFile, outside); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, receipt.CatalogFile); err != nil {
					t.Fatal(err)
				}
			case "catalog hardlink":
				if err := os.Link(receipt.CatalogFile, filepath.Join(t.TempDir(), "alias")); err != nil {
					t.Fatal(err)
				}
			}
			dir, err := os.Open(filepath.Dir(receipt.AuthFile))
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			_, _, err = validateZCodePreparedFiles(dir, receipt)
			if (err == nil) != (scenario == "valid") {
				t.Fatalf("unexpected validation outcome: %v", err)
			}
			if err != nil {
				var failure *ports.ProviderRuntimeError
				if !errors.As(err, &failure) || failure.Cause() != domain.DiagnosticCauseProviderOwnershipViolation {
					t.Fatalf("prepared input refusal lost its protected cause: %v", err)
				}
			}
		})
	}
}

func TestZCodeTerminalDrainZeroesUnconsumedProjection(t *testing.T) {
	ctx := context.Background()
	factory, err := NewNamespaceFactory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	value, err := factory.AcquireProviderNamespace(ctx, "fixture", FamilyGrok)
	if err != nil {
		t.Fatal(err)
	}
	lease := value.(*namespaceLease)
	t.Cleanup(func() { _, _ = lease.DrainTerminal(ctx) })
	lease.terminalMu.Lock()
	dir, err := retainZCodeProjectionDirectory(lease)
	lease.terminalMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	path := dir.Name()

	authPath := filepath.Join(path, "auth.json")
	const partial = "fixture-only partial credential"
	command := exec.Command("/bin/sh", "-c", `umask 077; printf '%s' "$1" > "$2"; kill -KILL "$$"`, "fixture", partial, authPath)
	var killed *exec.ExitError
	if err := command.Run(); !errors.As(err, &killed) || killed.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("fixture producer did not terminate by SIGKILL: %v", err)
	}
	file, err := os.Open(authPath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	receipt, err := lease.DrainTerminal(ctx)
	if err != nil || !receipt.Valid() || !receipt.CredentialsZeroed() || !receipt.TornDown() {
		t.Fatalf("namespace drain did not certify teardown: %v", err)
	}
	retained, err := io.ReadAll(file)
	if err != nil || !bytes.Equal(retained, make([]byte, len(partial))) {
		t.Fatal("unconsumed credential was not zeroed")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("projection directory remains: %v", err)
	}
}

func TestZCodeTerminalArgvKeepsIndependentOmissions(t *testing.T) {
	f := newTerminalTestFixture(t)
	profile := zcodeTerminalProfile{}
	inv := terminalProfileInvocation{
		Definition: f.def, NamespaceRoot: f.namespaceRoot, NeutralCWD: f.neutralCWD, NativeHome: f.nativeHome,
		SourceRoot: f.sourceRoot, PromptPath: "/input/prompt.md", OutputPath: "/output/role-report.md",
		HostArgs: []string{"--auth-file", "/fixture/auth.json", "--consume-auth-file", "--catalog-file", "/fixture/catalog.json", "--no-copy-catalog"},
	}
	for _, purpose := range []terminalInvocationPurpose{terminalPurposeReview, terminalPurposeExtraction, terminalPurposeQualification} {
		inv.Purpose = purpose
		for _, model := range []string{"", "account:zai-individual-coding-plan/GLM-5.4"} {
			inv.Definition.zcodeModel = model
			for _, effort := range []string{"", "max"} {
				inv.Definition.zcodeReasoningEffort = effort
				args, err := profile.BuildArgv(inv)
				if err != nil {
					t.Fatal(err)
				}
				if slices.Contains(args, "--model") != (model != "") || slices.Contains(args, "--reasoning-effort") != (effort != "") ||
					slices.Contains(args, f.sourceRoot.String()) != (purpose == terminalPurposeReview) ||
					!slices.Contains(args, "--consume-auth-file") || slices.Contains(args, "--app-bundle") {
					t.Fatalf("wrong args for %q / %q / %q: %v", purpose, model, effort, args)
				}
			}
		}
	}
}

func TestZCodeTerminalStartupBudget(t *testing.T) {
	profile := zcodeTerminalProfile{}
	for _, purpose := range []terminalInvocationPurpose{terminalPurposeReview, terminalPurposeExtraction, terminalPurposeQualification} {
		if got := profile.StartupTimeout(purpose); got != 120*time.Second {
			t.Fatalf("StartupTimeout(%q) = %s, want 2m0s", purpose, got)
		}
	}
	for _, tc := range []struct {
		name    string
		purpose terminalInvocationPurpose
		total   time.Duration
		want    time.Duration
	}{
		{"review at the default provider timeout", terminalPurposeReview, 60 * time.Minute, 120 * time.Second},
		{"qualification probe", terminalPurposeQualification, boundedProbeTimeout(60 * time.Minute), 90 * time.Second},
		{"heartbeat qualification probe", terminalPurposeQualification, boundedProbeTimeout(2 * time.Minute), 60 * time.Second},
	} {
		got, err := carveTerminalStartupTimeout(tc.total, profile.StartupTimeout(tc.purpose))
		if err != nil || got != tc.want {
			t.Fatalf("%s: carve(%s) = %s, %v; want %s", tc.name, tc.total, got, err, tc.want)
		}
	}
}

func TestZCodeTerminalPreparationFailureClassification(t *testing.T) {
	for _, reason := range []string{"desktop_account_unavailable", "desktop_keychain_unavailable"} {
		err := zcodePreparationFailure(reason)
		var failure *ports.ProviderRuntimeError
		if !errors.As(err, &failure) || failure.Cause() != domain.DiagnosticCauseLoginRequired || !errors.Is(err, ports.ErrProviderLoginRequired) {
			t.Fatalf("incorrect classification for %s: %v", reason, err)
		}
	}
	reasons := map[domain.RuntimeDiagnosticCause][]string{
		domain.DiagnosticCauseProviderOwnershipViolation: {"catalog_invalid", "output_exists", "output_dir_invalid", "projection_failed", "fixture-only arbitrary error"},
		domain.DiagnosticCauseTimedOut:                   {"preparation_timeout"},
		domain.DiagnosticCauseProviderExecutionFailed:    {"preparation_interrupted"},
		domain.DiagnosticCauseProviderSpawnFailed:        {"app_bundle_missing", "app_bundle_invalid", "app_version_below_minimum", "embedded_runtime_invalid", "invalid_arguments"},
	}
	for want, group := range reasons {
		for _, reason := range group {
			err := zcodePreparationFailure(reason)
			var failure *ports.ProviderRuntimeError
			if !errors.As(err, &failure) || failure.Cause() != want || strings.Contains(err.Error(), "fixture-only") ||
				errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("closed reason %q was misclassified or disclosed: %v", reason, err)
			}
		}
	}
	timeout := zcodePreparationFailure("preparation_timeout")
	if status, _ := providerFailureProjection(domain.DiagnosticCauseTimedOut); status != ports.ProviderExecutionStatusTimedOut {
		t.Fatalf("wrong transport timeout status: %s", status)
	}
	var timeoutFailure *domain.Failure
	if !errors.As(classifyProbeFailure(context.Background(), FamilyZcode, timeout, nil), &timeoutFailure) ||
		timeoutFailure.Class() != domain.FailureTimeout {
		t.Fatalf("wrong qualifier timeout class: %v", timeoutFailure)
	}
}

func TestZCodeTerminalModelFailureClassification(t *testing.T) {
	for _, screen := range []string{
		"Requested model is absent from the projected account catalog (revision 48). The session stopped with no fallback model.",
		"Selected reasoning level was not applied",
	} {
		var failure *domain.Failure
		err := zcodeTerminalConfigurationFailure([]byte(screen))
		if !errors.As(err, &failure) || failure.Stage() != "zcode_model_selection" || failure.Class() != domain.FailureConfiguration {
			t.Fatalf("incorrect model configuration classification: %v", err)
		}
	}
}

func fixtureZCodePackage(t *testing.T, launcher string) herdr.ZCodePackage {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range strings.Fields(`
		bin/herdr-zcode bin/herdr-zcode-app.mjs
		lib/app-server-client.mjs lib/app-server-controller.mjs lib/desktop-account.mjs
		lib/desktop-catalog.mjs lib/desktop-keychain.mjs lib/desktop-runtime.mjs
		lib/error-classification.mjs lib/herdr-reporter.mjs lib/osc7501-reporter.mjs
		lib/prepare-isolated.mjs lib/runtime-profile.mjs lib/toolchain.mjs
		package.json scripts/desktop-bootstrap.pl scripts/tool-bin/npm scripts/tool-bin/npx
		scripts/toolchain.sh toolchains.env`) {
		path = filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		content, mode := "offline fixture", os.FileMode(0o600)
		if filepath.Base(path) == "herdr-zcode" {
			content, mode = launcher, 0o700
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	pkg, err := herdr.ResolveZCodePackage(herdr.ResolveOptions{
		HasOverride: true, OverridePath: filepath.Join(root, "bin", "herdr-zcode"),
	})
	if err != nil {
		t.Fatal(err)
	}
	return pkg
}

func fixtureZCodePreparationScript() string {
	receipt := zcodeFixtureReceipt("/unused")
	return fmt.Sprintf(`#!/bin/sh
[ "$#" -eq 6 ] && [ "$1" = prepare-isolated ] && [ "$2" = --out-dir ] &&
[ "$4" = --json ] && [ "$5" = --app-bundle ] && [ "$6" = '/Applications/Fixture ZCode.app' ] &&
[ "$PWD" = /private/var/empty ] && [ "$PATH" = /usr/bin:/bin ] && [ "$TMPDIR" = /tmp ] &&
[ -d "$HOME/.mulgae/home" ] &&
[ -z "${NVM_DIR+x}${HC_SOCKET+x}${HERDR_SOCKET+x}${DYLD_LIBRARY_PATH+x}${NODE_OPTIONS+x}" ] || exit 2
case "$0" in /*/bin/herdr-zcode) ;; *) exit 2 ;; esac
umask 077
printf '%%s' '%s' > "$3/auth.json" || exit 2
printf '%%s' '%s' > "$3/catalog.json" || exit 2
chmod 0400 "$3/catalog.json" || exit 2
printf '{"authFile":"%%s/auth.json","catalogFile":"%%s/catalog.json","catalogSource":"desktop-cache","catalogRevision":48,"catalogSHA256":"%s","appVersion":"4.0.0","minZcodeAppVersion":"3.18.2","providerId":"%s","accountIdentitySHA256":"%s"}\n' "$3" "$3"
`, zcodeFixtureAuth, zcodeFixtureCatalog, receipt.CatalogSHA256, receipt.ProviderID, receipt.AccountIdentitySHA256)
}

type beforeZCodeSpawnProfile struct {
	zcodeTerminalProfile
	beforeVerify func(*terminalProfileInvocation) error
}

func (profile beforeZCodeSpawnProfile) PrepareHost(ctx context.Context, inv *terminalProfileInvocation) (terminalHostPreparation, error) {
	preparation, err := profile.zcodeTerminalProfile.PrepareHost(ctx, inv)
	if err != nil {
		return terminalHostPreparation{}, err
	}
	verify := preparation.verifySpawn
	preparation.verifySpawn = func() error {
		if err := profile.beforeVerify(inv); err != nil {
			return err
		}
		return verify()
	}
	return preparation, nil
}
