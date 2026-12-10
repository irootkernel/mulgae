//go:build !darwin || !arm64

package filesystem

import (
	"context"
	"errors"

	"github.com/irootkernel/mulgae/internal/ports"
)

var errRunListingUnsupportedPlatform = errors.New("run listing requires darwin/arm64 secure filesystem primitives")

// RunListing is unavailable without the darwin/arm64 filesystem primitives.
type RunListing struct{}

// NewRunListing constructs the unsupported-platform enumerator.
func NewRunListing() *RunListing { return &RunListing{} }

func (*RunListing) EnumerateRuns(context.Context, ports.AnchoredRoot) (ports.RunEnumeration, error) {
	return ports.RunEnumeration{}, errRunListingUnsupportedPlatform
}

func (*RunListing) CandidatePresent(context.Context, ports.AnchoredRoot, ports.RunCandidate) (bool, error) {
	return false, errRunListingUnsupportedPlatform
}

func (store *PublicationStore) WithRunView(context.Context, ports.AnchoredRoot, ports.RunEnumeration, func(ports.PublicationRunView) error) error {
	return errRunListingUnsupportedPlatform
}
