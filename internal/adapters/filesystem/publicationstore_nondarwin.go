//go:build !darwin || !arm64

package filesystem

import (
	"context"
	"errors"

	"github.com/irootkernel/mulgae/internal/ports"
)

var errPublicationStoreUnsupportedPlatform = errors.New("publication store requires darwin/arm64 secure filesystem primitives")

var _ ports.PublicationStore = (*PublicationStore)(nil)
var _ ports.PublicationEpochCommitStore = (*PublicationStore)(nil)

func (store *PublicationStore) IssueReviewID(context.Context, ports.IssueReviewIDRequest) (ports.IssuedReviewID, error) {
	return ports.IssuedReviewID{}, errPublicationStoreUnsupportedPlatform
}

func (store *PublicationStore) ResolveRun(context.Context, ports.ResolvePublicationRunRequest) (ports.PublicationRun, error) {
	return ports.PublicationRun{}, errPublicationStoreUnsupportedPlatform
}

func (store *PublicationStore) ObserveRun(context.Context, ports.ObserveRunRequest) (ports.PublicationObservation, error) {
	return ports.PublicationObservation{}, errPublicationStoreUnsupportedPlatform
}

func (store *PublicationStore) PersistAuxiliaryArtifact(context.Context, ports.PersistAuxiliaryArtifactRequest) (ports.PersistAuxiliaryArtifactResult, error) {
	return ports.PersistAuxiliaryArtifactResult{}, errPublicationStoreUnsupportedPlatform
}

func (store *PublicationStore) ReadAuxiliaryArtifact(context.Context, ports.ReadAuxiliaryArtifactRequest) (ports.ImmutablePublicationArtifact, error) {
	return ports.ImmutablePublicationArtifact{}, errPublicationStoreUnsupportedPlatform
}

func (store *PublicationStore) InstallFinalReview(context.Context, ports.PublicationRun, ports.FinalReviewArtifact) (ports.SecureWriteReceipt, error) {
	return ports.SecureWriteReceipt{}, errPublicationStoreUnsupportedPlatform
}

func (store *PublicationStore) CommitPublication(context.Context, ports.CommitCompositeRequest) (ports.SecureWriteReceipt, error) {
	return ports.SecureWriteReceipt{}, errPublicationStoreUnsupportedPlatform
}

func (store *PublicationStore) ReadCommittedSnapshot(context.Context, ports.ReadCommittedSnapshotRequest) (ports.CommittedPublicationSnapshot, error) {
	return ports.CommittedPublicationSnapshot{}, errPublicationStoreUnsupportedPlatform
}

func (store *PublicationStore) WithNextPublicationEpoch(context.Context, ports.AnchoredRoot, func(context.Context, uint64) error) error {
	return errPublicationStoreUnsupportedPlatform
}
