//go:build darwin && arm64

package e2e

import (
	"os"
	"testing"

	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
)

func TestMain(m *testing.M) {
	code := m.Run()
	binaryfixture.CleanupSharedAssets()
	os.Exit(code)
}

func ensureFakeZCodeMaster(root string) (string, error) {
	return binaryfixture.EnsureFakeZCodeMaster(root)
}

func ensureFakeHerdrCoreMaster(root string) (string, error) {
	return binaryfixture.EnsureFakeHerdrCoreMaster(root)
}

func copyExecutableFile(src, dst string) error {
	return binaryfixture.CopyExecutableFile(src, dst)
}
