//go:build darwin && arm64

package filesystem

import (
	"context"
	"errors"
	"fmt"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

var _ ports.ReadOnlyPublicationReader = (*PublicationStore)(nil)

// WithRunView runs read inside one read-only hold with the lock discipline of
// WithResumePreflightStore: a shared flock on an existing store lock, or a
// lockless read that is revalidated and then checked for a lock that appeared.
// It creates no lock file, journal, or directory. When a lock appears during a
// lockless hold, read runs once more under that lock. enumeration must be the
// request's complete enumeration of every listable session.
func (store *PublicationStore) WithRunView(ctx context.Context, root ports.AnchoredRoot, enumeration ports.RunEnumeration, read func(ports.PublicationRunView) error) error {
	if ctx == nil || read == nil {
		return errors.New("read-only run view: missing context or reader")
	}
	hold := func() error {
		return store.WithResumePreflightStore(ctx, root, func(preflight ResumePreflightStore) error {
			return read(readOnlyRunView{preflight: preflight, enumeration: enumeration})
		})
	}
	err := hold()
	if errors.Is(err, errPublicationLockAppeared) {
		err = hold()
	}
	return err
}

// readOnlyRunView serves the publication reads of one listing row.
type readOnlyRunView struct {
	preflight   ResumePreflightStore
	enumeration ports.RunEnumeration
}

// ResolveRun classifies one run ID over the hold's enumeration in
// resolveRunLocked's order: presence per enumerated session, ascending; any
// presence error fails; otherwise exactly one present record resolves. A
// session that could not be listed holds no candidates, so it is skipped and
// lineage sources elsewhere still resolve. When every session can be listed,
// the result equals resolveRunLocked's.
func (view readOnlyRunView) ResolveRun(ctx context.Context, request ports.ResolvePublicationRunRequest) (ports.PublicationRun, error) {
	if err := view.preflight.check(ctx, request.Root()); err != nil {
		return ports.PublicationRun{}, err
	}
	if !request.Root().Valid() || request.MaxReadBytes() <= 0 {
		return ports.PublicationRun{}, fmt.Errorf("resolve publication run: invalid request")
	}
	var matches []ports.PublicationRun
	for _, sessionID := range view.enumeration.PublicationSessions(request.RunID()) {
		run, err := ports.NewPublicationRun(request.Root(), sessionID, request.RunID())
		if err != nil {
			return ports.PublicationRun{}, fmt.Errorf("resolve publication run: scope: %w", err)
		}
		present, err := view.preflight.store.publicationRunPresence(ctx, run, request.MaxReadBytes())
		if err != nil {
			return ports.PublicationRun{}, err
		}
		if present {
			matches = append(matches, run)
		}
	}
	if len(matches) == 0 {
		return ports.PublicationRun{}, fmt.Errorf("resolve publication run: %w", ports.ErrPublicationRunNotFound)
	}
	if len(matches) != 1 {
		return ports.PublicationRun{}, errors.New("resolve publication run: multiple matching runs")
	}
	return matches[0], nil
}

// ObserveRun sends an exact-inspection request down status's resume-preflight
// path and observes every other request in the read-only cleanup mode, which
// never adopts or repairs.
func (view readOnlyRunView) ObserveRun(ctx context.Context, request ports.ObserveRunRequest) (ports.PublicationObservation, error) {
	if request.ExactInspection() {
		return view.preflight.ObserveRun(ctx, request)
	}
	if err := view.ordinary(ctx, request.Run(), request.MaxReadBytes()); err != nil {
		return ports.PublicationObservation{}, err
	}
	observation, _, err := view.preflight.store.observePublication(ctx, request, true)
	return observation, err
}

func (view readOnlyRunView) ReadCommittedSnapshot(ctx context.Context, request ports.ReadCommittedSnapshotRequest) (ports.CommittedPublicationSnapshot, error) {
	if request.ExactInspection() {
		return view.preflight.ReadCommittedSnapshot(ctx, request)
	}
	if err := view.ordinary(ctx, request.Run(), request.MaxReadBytes()); err != nil {
		return ports.CommittedPublicationSnapshot{}, err
	}
	observe, err := ports.NewObserveRunRequest(request.Run(), request.MaxReadBytes())
	if err != nil {
		return ports.CommittedPublicationSnapshot{}, fmt.Errorf("read committed snapshot: observation request: %w", err)
	}
	observation, snapshot, err := view.preflight.store.observePublication(ctx, observe, true)
	if err != nil {
		return ports.CommittedPublicationSnapshot{}, err
	}
	if observation.ClassifierInput().Observation() != domain.DurableObservationP2Committed || snapshot == nil {
		return ports.CommittedPublicationSnapshot{}, fmt.Errorf("read committed snapshot: P2 composite is absent")
	}
	return *snapshot, nil
}

func (view readOnlyRunView) ReadAuxiliaryArtifact(ctx context.Context, request ports.ReadAuxiliaryArtifactRequest) (ports.ImmutablePublicationArtifact, error) {
	return view.preflight.ReadAuxiliaryArtifact(ctx, request)
}

func (view readOnlyRunView) ordinary(ctx context.Context, run ports.PublicationRun, maxReadBytes int64) error {
	if err := view.preflight.check(ctx, run.Root()); err != nil {
		return err
	}
	if err := view.preflight.store.valid(); err != nil {
		return err
	}
	if !run.Valid() || maxReadBytes <= 0 {
		return fmt.Errorf("read-only run view: invalid request")
	}
	return nil
}
