//go:build darwin && arm64

package cockpit

import (
	"context"
	"fmt"
	"testing"

	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
)

// TestIntegrationObservedReviewBinary observes a CLI review and an attached
// MCP review, each with an explicit context ref, from new directories with
// only PATH set. A holder review on another project keeps the review lock, so
// each observed review stays queued until the holder is interrupted; then it
// commits, and Gul's consumer bodies are replayed on its root.
func TestIntegrationObservedReviewBinary(t *testing.T) {
	source := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	native := binaryfixture.IntegrationNativeHome(t, binary)
	controller := haeparifixture.New(t)
	binaryfixture.ObservedReviewScenario(t, binaryfixture.ObservedReviewSetup{
		Binary: binary,
		Source: source,
		Environment: func(providers string) []string {
			return binaryfixture.WithHaepariHome(binaryfixture.IsolatedMulgaeEnvWith(t, native, providers), controller.Home)
		},
		LockStates: func(context.Context) ([]string, []byte) {
			requests := controller.Requests()
			states := make([]string, len(requests))
			for index, request := range requests {
				states[index] = request.State
			}
			return states, fmt.Appendf(nil, "%+v", requests)
		},
	})
}
