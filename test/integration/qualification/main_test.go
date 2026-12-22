//go:build darwin && arm64

package qualification

import (
	"fmt"
	"os"
	"testing"

	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
)

func TestMain(m *testing.M) {
	code := m.Run()
	mulgaeBuilds := binaryfixture.SharedBinaryBuildCount()
	grokBuilds := binaryfixture.FakeGrokMasterBuildCount()
	fmt.Fprintf(os.Stderr, "[qualification] build_counts mulgae=%d fake_grok=%d\n", mulgaeBuilds, grokBuilds)
	if code == 0 && (mulgaeBuilds > 1 || grokBuilds > 1) {
		fmt.Fprintf(os.Stderr, "[qualification] unexpected build counts: mulgae=%d fake_grok=%d (want <= 1 each)\n", mulgaeBuilds, grokBuilds)
		code = 1
	}
	binaryfixture.CleanupSharedAssets()
	os.Exit(code)
}
