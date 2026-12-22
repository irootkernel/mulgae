//go:build darwin && arm64

package releasefixture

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
