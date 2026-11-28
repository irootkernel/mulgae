//go:build darwin && arm64

package filesystem

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/clean"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestResumeSiblingPinsProtectThroughSettlement(t *testing.T) {
	fixture := canonicalV6StoreFixture(t)
	prepared := prepareOrdinaryFixture(t, fixture)
	installUndurableOrdinaryEpoch(t, fixture, prepared)
	store, publisher := restartOrdinaryFixture(t, fixture)
	if _, err := publisher.Recover(t.Context(), fixture.run); err != nil {
		t.Fatal(err)
	}
	cleanup, err := NewCleanupStore(fixture.run.Root(), store, publicationStoreTestClock{})
	if err != nil {
		t.Fatal(err)
	}
	parent := artifactwire.LiveCompositeParent{
		SessionID: fixture.run.SessionID().String(), RunID: fixture.run.RunID().String(),
		ReviewID: fixture.final.Identity().ReviewID().String(), Receipt: cleanupTestHash("receipt"),
	}
	binding, err := domain.ParseProjectBinding(cleanupTestHash("root"))
	if err != nil {
		t.Fatal(err)
	}
	makePin := func(text string) (*ResumePin, ports.PublicationRun) {
		t.Helper()
		id, err := domain.ParseRunID(text)
		if err != nil {
			t.Fatal(err)
		}
		run, err := ports.NewPublicationRun(fixture.run.Root(), fixture.run.SessionID(), id)
		if err != nil {
			t.Fatal(err)
		}
		pin, err := store.PinResume(t.Context(), run, parent, binding, func(context.Context, ResumePreflightStore) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pin.Close() })
		writeCleanupDiagnosticFixture(t, run.Root().String(), run.SessionID().String(), text, domain.RunFailed, cleanupP2CompletedAt, "")
		return pin, run
	}
	first, _ := makePin("r_019f596a-cfe4-7c9c-b82e-7149158243de")
	second, run := makePin("r_019f596a-cfe4-7c9c-b82e-7149158243df")
	protects := func(want bool) {
		t.Helper()
		snapshot, err := cleanup.Observe(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		snapshot.Now = publicationStoreTestClock{}.Now()
		snapshot.Policy = clean.Policy{RetentionAgeSeconds: 1, TargetBytes: 1, ExplicitKeepRunIDs: []string{}}
		snapshot.InputPolicySHA256 = cleanupTestHash("policy")
		plan, err := clean.Plan(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range snapshot.Runs {
			if item.RunID == parent.RunID {
				if item.Active != want || !item.Committed {
					t.Fatalf("unexpected protected parent: %+v", item)
				}
				for _, decision := range plan.RunDecisions {
					if decision.RunID == item.RunID && slices.Contains(decision.Reasons, clean.ReasonActive) != want {
						t.Fatalf("clean-plan active reason does not match parent protection: %+v", decision)
					}
				}
				return
			}
		}
		t.Fatal("protected committed parent is absent")
	}
	protects(true)
	if err := first.Settle(t.Context()); err != nil {
		t.Fatal(err)
	}
	protects(true)
	if err := cleanup.WithCleanupTransaction(t.Context(), func(clean.CleanupTransaction) error { return nil }); err != nil {
		t.Fatal(err)
	}
	protects(true)
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cleanup.WithCleanupTransaction(t.Context(), func(clean.CleanupTransaction) error { return nil }); err != nil {
		t.Fatal(err)
	}
	protects(false)
	if _, err := os.Stat(filepath.Join(run.Root().String(), resumePinsDir, run.SessionID().String(), run.RunID().String())); !os.IsNotExist(err) {
		t.Fatalf("verified settlement did not retire child pin: %v", err)
	}
}

func TestResumeReservedEpochIsSkippedAfterOwnerExit(t *testing.T) {
	fixture := canonicalV6StoreFixture(t)
	root := fixture.run.Root()
	id, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243de")
	child, err := ports.NewPublicationRun(root, fixture.run.SessionID(), id)
	if err != nil {
		t.Fatal(err)
	}
	binding, _ := domain.ParseProjectBinding(cleanupTestHash("binding"))
	parent := artifactwire.LiveCompositeParent{
		SessionID: fixture.run.SessionID().String(), RunID: fixture.run.RunID().String(),
		ReviewID: fixture.final.Identity().ReviewID().String(), Receipt: cleanupTestHash("receipt"),
	}
	pin, err := fixture.store.PinResume(t.Context(), child, parent, binding, func(context.Context, ResumePreflightStore) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pin.Close() })
	err = fixture.store.withLockContext(t.Context(), root, func(_ context.Context) error {
		record, err := loadResumePin(child)
		if err != nil {
			return err
		}
		directory, err := walkPrivateDirectory(root, resumePinPath(child), false)
		if err != nil {
			return err
		}
		defer closeFD(directory)
		record.Phase, record.DrainProof = resumePinDrained, cleanupTestHash("fixture drain")
		record.Reservation = &resumeReservation{Epoch: 24, CandidateSHA256: cleanupTestHash("final"), ManifestSHA256: cleanupTestHash("manifest"),
			LineageEdgeSHA256: cleanupTestHash("edge"), EpochSHA256: cleanupTestHash("epoch")}
		if err := writeResumePinState(child, directory, record, true); err != nil {
			return err
		}
		current, err := loadResumePin(child)
		if err != nil || current.Owner != record.Owner {
			return errors.Join(errors.New("reserving the epoch replaced the flock inode"), err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, _ := restartOrdinaryFixture(t, fixture)
	if err := restarted.WithNextPublicationEpoch(t.Context(), root, func(_ context.Context, epoch uint64) error {
		if epoch != 25 {
			t.Fatalf("ordinary publication selected epoch %d while resume epoch 24 is reserved", epoch)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
