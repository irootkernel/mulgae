//go:build darwin && arm64

package filesystem

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/app/clean"
)

type resumeLockWaitContext struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func (ctx *resumeLockWaitContext) Done() <-chan struct{} {
	ctx.once.Do(func() { close(ctx.waiting) })
	return ctx.Context.Done()
}

func TestIntegrationResumeCleanupLockOrdering(t *testing.T) {
	for _, resumeFirst := range []bool{true, false} {
		name := "cleanup-first"
		if resumeFirst {
			name = "resume-first"
		}
		t.Run(name, func(t *testing.T) {
			fixture := newLiveCompositeStoreFixture(t)
			store, root := fixture.store, fixture.child.Root()
			cleanup, err := NewCleanupStore(root, store, publicationStoreTestClock{})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			dryRun := persistResumeRaceDryRun(t, ctx, cleanup)
			apply, err := clean.ApplyPlan(dryRun)
			if err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			wait := &resumeLockWaitContext{Context: ctx, waiting: make(chan struct{})}
			pinned := make(chan error, 1)
			cleaned := make(chan error, 1)
			startResume := func(ctx context.Context) {
				pin, err := store.PinResume(ctx, fixture.child, fixture.material.Parent, fixture.binding, func(tx context.Context, _ ResumePreflightStore) error {
					if resumeFirst {
						close(entered)
						select {
						case <-release:
						case <-tx.Done():
							return tx.Err()
						}
					}
					_, err := store.resumeParentVerifier(tx, root, fixture.parent.RunID())
					return err
				})
				if pin != nil {
					err = errors.Join(err, pin.Close())
				}
				pinned <- err
			}
			if resumeFirst {
				go startResume(ctx)
				awaitResumeRaceBarrier(t, ctx, entered)
				go func() { cleaned <- clean.ExecuteApply(wait, cleanup, apply) }()
			} else {
				go func() {
					cleaned <- cleanup.WithCleanupTransaction(ctx, func(transaction clean.CleanupTransaction) error {
						close(entered)
						select {
						case <-release:
						case <-ctx.Done():
							return ctx.Err()
						}
						if _, err := transaction.Snapshot(ctx); err != nil {
							return err
						}
						tombstone := clean.Tombstone{RunID: fixture.parent.RunID().String(), PlanHash: dryRun.PlanHash}
						if err := transaction.Tombstone(ctx, tombstone); err != nil {
							return err
						}
						return transaction.DeleteTombstoned(ctx, tombstone)
					})
				}()
				awaitResumeRaceBarrier(t, ctx, entered)
				go startResume(wait)
			}
			awaitResumeRaceBarrier(t, ctx, wait.waiting)
			close(release)
			pinErr, cleanErr := <-pinned, <-cleaned
			parentPath := filepath.Join(root.String(), publicationManifestPath(fixture.parent).String())
			_, parentErr := os.Stat(parentPath)
			if resumeFirst {
				if pinErr != nil || !clean.IsFailure(cleanErr, clean.FailureStalePlan) || parentErr != nil {
					t.Fatalf("stale cleanup overtook protected admission: %v / %v / %v", pinErr, cleanErr, parentErr)
				}
			} else if cleanErr != nil || pinErr == nil || !os.IsNotExist(parentErr) {
				t.Fatalf("resume used a deleted parent: %v / %v / %v", pinErr, cleanErr, parentErr)
			}
		})
	}
}

func persistResumeRaceDryRun(t *testing.T, ctx context.Context, cleanup *CleanupStore) clean.CleanPlan {
	t.Helper()
	var plan clean.CleanPlan
	err := cleanup.WithCleanupTransaction(ctx, func(transaction clean.CleanupTransaction) error {
		snapshot, err := transaction.Snapshot(ctx)
		if err != nil {
			return err
		}
		snapshot.Now = publicationStoreTestClock{}.Now().Add(48 * time.Hour)
		snapshot.Policy = clean.Policy{RetentionAgeSeconds: 1, TargetBytes: 1, ExplicitKeepRunIDs: []string{}}
		snapshot.InputPolicySHA256 = cleanupTestHash("resume-race-policy")
		plan, err = clean.Plan(snapshot)
		if err != nil {
			return err
		}
		return transaction.PersistDryRunPlan(ctx, plan)
	})
	if err != nil || len(plan.OrderedActions) == 0 {
		t.Fatalf("fixture did not produce a deletion plan: %v", err)
	}
	return plan
}

func awaitResumeRaceBarrier(t *testing.T, ctx context.Context, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
