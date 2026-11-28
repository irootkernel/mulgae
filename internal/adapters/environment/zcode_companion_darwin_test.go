//go:build darwin && arm64

package environment

import (
	"context"
	"errors"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/herdr"
	"github.com/irootkernel/mulgae/internal/ports"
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
