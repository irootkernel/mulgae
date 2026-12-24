//go:build darwin && arm64

package filesystem

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/irootkernel/mulgae/internal/ports"
)

func TestInstallConfigBundleInstallsProjectAndLocalAtomically(t *testing.T) {
	rootPath := configInstallTestRoot(t)
	root := mustRoot(t, rootPath)
	writer := NewSecureWriter()
	prepared, err := writer.PrepareConfigDirectory(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	projectBytes := []byte("version: 2\nproject: true\n")
	localBytes := []byte("version: 2\nlocal: true\n")
	receipt, err := writer.InstallConfigBundle(context.Background(), root, prepared, projectBytes, localBytes)
	if err != nil || !receipt.Installed() {
		t.Fatalf("InstallConfigBundle() = (%#v, %v)", receipt, err)
	}
	if got, err := os.ReadFile(filepath.Join(rootPath, ".mulgae", "config.yaml")); err != nil || string(got) != string(projectBytes) {
		t.Fatalf("project config = %q, %v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(rootPath, ".mulgae", "local.yaml")); err != nil || string(got) != string(localBytes) {
		t.Fatalf("local config = %q, %v", got, err)
	}
}

func TestInstallConfigBundlePreservesConcurrentLocalOnPartialCollision(t *testing.T) {
	rootPath := configInstallTestRoot(t)
	root := mustRoot(t, rootPath)
	writer := NewSecureWriter()
	prepared, err := writer.PrepareConfigDirectory(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	localPath := filepath.Join(rootPath, ".mulgae", "local.yaml")
	if err := os.WriteFile(localPath, []byte("external\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	receipt, installErr := writer.InstallConfigBundle(context.Background(), root, prepared, []byte("version: 2\nproject: true\n"), []byte("version: 2\nlocal: true\n"))
	var typed *ports.ConfigInstallError
	if installErr == nil || !receipt.Installed() || !errors.As(installErr, &typed) || typed.Stage() != ports.ConfigInstallStageBundlePartial {
		t.Fatalf("InstallConfigBundle() = (%#v, %v), want installed project/bundle_partial", receipt, installErr)
	}
	contents, readErr := os.ReadFile(localPath)
	if readErr != nil || string(contents) != "external\n" {
		t.Fatalf("concurrent local config changed: %q, %v", contents, readErr)
	}
}

func TestInstallConfigRejectsPreparedDirectorySubstitutionBeforeTempCreation(t *testing.T) {
	rootPath := configInstallTestRoot(t)
	root := mustRoot(t, rootPath)
	writer := NewSecureWriter()
	prepared, err := writer.PrepareConfigDirectory(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(rootPath, ".mulgae"), filepath.Join(rootPath, ".mulgae-original")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(rootPath, ".mulgae"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootPath, ".mulgae", "config.yaml"), []byte("replacement\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	receipt, err := writer.InstallConfig(context.Background(), root, prepared, []byte("version: 1\n"))
	if err == nil || receipt.Installed() {
		t.Fatalf("InstallConfig() = (%#v, %v), want identity rejection", receipt, err)
	}
	var installErr *ports.ConfigInstallError
	if !errors.As(err, &installErr) || installErr.Stage() != ports.ConfigInstallStagePreparedIdentity {
		t.Fatalf("InstallConfig() error = %v, want prepared-identity rejection", err)
	}
	if installErr.DestinationState() != ports.ConfigDestinationPresent {
		t.Fatalf("InstallConfig() destination = %s, want present", installErr.DestinationState())
	}
	contents, readErr := os.ReadFile(filepath.Join(rootPath, ".mulgae", "config.yaml"))
	if readErr != nil || string(contents) != "replacement\n" {
		t.Fatalf("replacement config changed: %q, %v", contents, readErr)
	}
}

func TestRefreshLocalConfigAtomicallyReplacesPrivateFile(t *testing.T) {
	rootPath := configInstallTestRoot(t)
	root := mustRoot(t, rootPath)
	writer := NewSecureWriter()
	prepared, err := writer.PrepareConfigDirectory(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	localPath := filepath.Join(rootPath, ".mulgae", "local.yaml")
	if err := os.WriteFile(localPath, []byte("version: 2\nold: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	newData := []byte("version: 2\nnew: true\n")
	receipt, err := writer.RefreshLocalConfig(context.Background(), root, prepared, newData)
	if err != nil || !receipt.Installed() {
		t.Fatalf("RefreshLocalConfig() = (%#v, %v)", receipt, err)
	}
	contents, err := os.ReadFile(localPath)
	if err != nil || string(contents) != string(newData) {
		t.Fatalf("local config = %q, %v", contents, err)
	}
	info, err := os.Stat(localPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("local config mode = %v, %v", info, err)
	}
}

func configInstallTestRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, privateDirectoryMode); err != nil {
		t.Fatal(err)
	}
	return root
}
