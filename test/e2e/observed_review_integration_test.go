//go:build darwin && arm64

package e2e

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
)

const (
	observedCLIRef = binaryfixture.ObservedCLIRef
	observedMCPRef = binaryfixture.ObservedMCPRef
)

// observedReviewSetup supplies the lock controller behind an observed-review
// scenario and the observer's cadence floors.
type observedReviewSetup struct {
	binary string
	source string
	// environment returns the review environment for a provider directory.
	environment func(providers string) []string
	// lockStates returns the state of every review-lock request and a
	// document that shows them.
	lockStates func(ctx context.Context) ([]string, []byte)
	// onHeld, when set, inspects the lock document once a holder is granted.
	onHeld      func(document []byte)
	statusFloor time.Duration
	runsFloor   time.Duration
}

// TestIntegrationObservedReviewBinary observes a CLI review and an attached
// MCP review, each with an explicit context ref, from new directories with
// only PATH set. A holder review on another project keeps the review lock, so
// each observed review stays queued until the holder is interrupted; then it
// commits, and Gul's consumer bodies are replayed on its root.
func TestIntegrationObservedReviewBinary(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	native := integrationNativeHome(t, binary)
	controller := haeparifixture.New(t)
	observedReviewScenario(t, observedReviewSetup{
		binary: binary,
		source: source,
		environment: func(providers string) []string {
			return withHaepariHome(isolatedMulgaeEnvWith(t, native, providers), controller.Home)
		},
		lockStates: func(context.Context) ([]string, []byte) {
			requests := controller.Requests()
			states := make([]string, len(requests))
			for index, request := range requests {
				states[index] = request.State
			}
			return states, fmt.Appendf(nil, "%+v", requests)
		},
	})
}

func observedReviewScenario(t *testing.T, setup observedReviewSetup) {
	t.Helper()
	binaryfixture.ObservedReviewScenario(t, binaryfixture.ObservedReviewSetup{
		Binary:      setup.binary,
		Source:      setup.source,
		Environment: setup.environment,
		LockStates:  setup.lockStates,
		OnHeld:      setup.onHeld,
		StatusFloor: setup.statusFloor,
		RunsFloor:   setup.runsFloor,
	})
}

func startReviewTakesContextRefs(listed []byte) bool {
	return binaryfixture.StartReviewTakesContextRefs(listed)
}
