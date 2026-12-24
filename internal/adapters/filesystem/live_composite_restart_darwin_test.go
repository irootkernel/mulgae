//go:build darwin && arm64

package filesystem

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/app/clean"
	"github.com/irootkernel/mulgae/internal/app/publication"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

func TestResumePinFIFORejectsPublicationEpoch(t *testing.T) {
	for _, name := range []string{resumePinState, resumePinLock} {
		t.Run(name, func(t *testing.T) {
			fixture := newLiveCompositeStoreFixture(t)
			run := fixture.child
			pin, err := fixture.store.PinResume(t.Context(), run, fixture.material.Parent, fixture.binding, func(context.Context, ResumePreflightStore) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			if err := pin.Close(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(run.Root().String(), filepath.Join(resumePinPath(run)...), name)
			if err := os.Rename(path, path+".original"); err != nil {
				t.Fatal(err)
			}
			if err := unix.Mkfifo(path, privateFileMode); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				done <- fixture.store.WithNextPublicationEpoch(t.Context(), run.Root(), func(context.Context, uint64) error { return nil })
			}()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "not a regular file") {
					t.Fatalf("publication failed to reject the FIFO: %v", err)
				}
			case <-time.After(3 * time.Second):
				fd, err := unix.Open(path, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
				if err == nil {
					defer closeFD(fd)
					select {
					case <-done:
					case <-time.After(time.Second):
					}
				}
				t.Fatal("publication epoch hung opening a resume pin FIFO")
			}
		})
	}
}

func TestIntegrationLiveCompositeRestartFaults(t *testing.T) {
	for _, version := range liveCompositeFixtureVersions {
		t.Run(version.name, func(t *testing.T) {
			testLiveCompositeRestartFaults(t, version.fixture)
		})
	}
}

func testLiveCompositeRestartFaults(t *testing.T, newFixture func(*testing.T) liveCompositeStoreFixture) {
	for _, phase := range []string{
		"uncommitted-before-manifest",
		"committed-manifest-settles",
		"cancelled-before-p2",
		"failed-before-p2",
		"unsafe-owner",
		"missing-owner",
		"unknown-pin-version",
		"malformed-sibling",
		"unknown-sibling",
		"changed-parent",
		"missing-drain",
	} {
		t.Run(phase, func(t *testing.T) {
			fixture := newFixture(t)
			pin, _, prepared := fixture.prepare(t)
			ctx, run, root := t.Context(), fixture.child, fixture.child.Root()
			wantsP2, wantsRetired := false, false
			switch phase {
			case "uncommitted-before-manifest":
				installPublicationFinal(t, prepared)
				wantsRetired = true
			case "committed-manifest-settles":
				installCompositeFixtureEpoch(t, fixture, prepared)
				wantsP2 = true
			case "cancelled-before-p2", "failed-before-p2":
				state := domain.RunCancelled
				if phase == "failed-before-p2" {
					state = domain.RunFailed
				}
				writeCleanupDiagnosticFixture(t, root.String(), run.SessionID().String(), run.RunID().String(), state, cleanupP2CompletedAt, "")
				wantsRetired = true
			default:
				installCompositeFixtureEpoch(t, fixture, prepared)
				fixture.injectRestartFault(t, phase)
			}
			if err := pin.Close(); err != nil {
				t.Fatal(err)
			}
			store, publisher, cleanup := fixture.restart(t)
			request, err := ports.NewObserveRunRequest(run, publicationMaximumReadBytes)
			if err != nil {
				t.Fatal(err)
			}
			if phase == "committed-manifest-settles" || (!wantsP2 && !wantsRetired) {
				assertLiveCompositeAdoptionGuards(t, store, request, phase == "committed-manifest-settles")
			}
			recoveries := 0
			cleanup.SetResumeRecovery(func(ctx context.Context, target ports.PublicationRun) error {
				if target != run {
					t.Fatalf("unexpected provider-free recovery target: %v", target)
				}
				recoveries++
				_, err := publisher.Recover(ctx, target)
				return err
			})
			reconcile := func() error {
				return cleanup.WithCleanupTransaction(ctx, func(clean.CleanupTransaction) error { return nil })
			}
			err = reconcile()
			read, _ := ports.NewReadCommittedSnapshotRequest(run, publicationMaximumReadBytes)
			snapshot, snapshotErr := store.ReadCommittedSnapshot(ctx, read.ForExactInspection())
			pinPath := filepath.Join(root.String(), filepath.Join(resumePinPath(run)...))
			_, pinErr := os.Stat(pinPath)
			switch {
			case wantsP2:
				if err != nil || snapshotErr != nil || recoveries != 1 || !os.IsNotExist(pinErr) ||
					snapshot.Epoch().Value() != fixture.bundle.Epoch().Value() ||
					!bytes.Equal(snapshot.Final().Bytes(), fixture.bundle.Final().Bytes()) ||
					!bytes.Equal(snapshot.Manifest().Bytes(), fixture.bundle.Manifest().Bytes()) {
					t.Fatalf("restart changed P2 or its pin: reconcile=%v snapshot=%v count=%d pin=%v", err, snapshotErr, recoveries, pinErr)
				}
				if err := reconcile(); err != nil || recoveries != 1 {
					t.Fatalf("restart settlement is not idempotent: %v (%d calls)", err, recoveries)
				}
			case wantsRetired:
				if err != nil || recoveries != 0 || snapshotErr == nil || !os.IsNotExist(pinErr) {
					t.Fatalf("abandoned child was published or remained pinned: %v %v (%d calls), pin=%v", err, snapshotErr, recoveries, pinErr)
				}
				if _, err := publisher.Recover(ctx, run); err != nil {
					t.Fatal(err)
				}
				if _, err := store.ReadCommittedSnapshot(ctx, read.ForExactInspection()); err == nil {
					t.Fatal("direct recovery resurrected an abandoned child")
				}
			default:
				if snapshotErr == nil || recoveries != 0 || pinErr != nil {
					t.Fatalf("unsafe restart gained authority or lost protection: %v %v (%d calls), pin=%v", err, snapshotErr, recoveries, pinErr)
				}
			}
		})
	}
}

func assertLiveCompositeAdoptionGuards(t *testing.T, store *PublicationStore, request ports.ObserveRunRequest, allow bool) {
	t.Helper()
	ctx, root := t.Context(), request.Run().Root()
	err := store.withLockContext(ctx, root, func(tx context.Context) error {
		_, snapshot, _, _, err := store.discoverImmutableP2(tx, request, inspectPublicationForResume)
		if snapshot != nil || err == nil {
			t.Fatalf("read-only inspection adopted an unsettled pin: %v", err)
		}
		_, snapshot, _, _, err = store.discoverImmutableP2(tx, request, adoptPublication)
		if (snapshot != nil) != allow || (err == nil) != allow {
			t.Fatalf("immutable adoption: snapshot=%v %v, want allow=%t", snapshot != nil, err, allow)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (fixture liveCompositeStoreFixture) injectRestartFault(t *testing.T, phase string) {
	t.Helper()
	run, root := fixture.child, fixture.child.Root()
	pin := filepath.Join(resumePinPath(run)...)
	switch phase {
	case "unsafe-owner", "missing-owner":
		name := filepath.Join(root.String(), pin, resumePinLock)
		if err := os.Rename(name, name+".old"); err != nil {
			t.Fatal(err)
		}
		if phase == "unsafe-owner" {
			if err := os.WriteFile(name, nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
	case "unknown-pin-version":
		path := filepath.Join(root.String(), pin, resumePinState)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		body := bytes.Replace(raw, []byte(resumePinSchema), []byte("mulgae-resume-pin.v999"), 1)
		if bytes.Equal(raw, body) {
			t.Fatal("pin version was absent")
		}
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
	case "malformed-sibling", "unknown-sibling":
		siblingID, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243de")
		sibling, err := ports.NewPublicationRun(root, run.SessionID(), siblingID)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(root.String(), filepath.Join(resumePinPath(sibling)...))
		if phase == "unknown-sibling" {
			owner, err := fixture.store.PinResume(t.Context(), sibling, fixture.material.Parent, fixture.binding, func(context.Context, ResumePreflightStore) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			if err := owner.Close(); err != nil {
				t.Fatal(err)
			}
			name := filepath.Join(dir, resumePinState)
			body, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			body = bytes.Replace(body, []byte(resumePinSchema), []byte("mulgae-resume-pin.v999"), 1)
			if err := os.WriteFile(name, body, 0600); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, resumePinState), []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		newID, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243df")
		newChild, err := ports.NewPublicationRun(root, run.SessionID(), newID)
		if err != nil {
			t.Fatal(err)
		}
		called := false
		_, err = fixture.store.PinResume(t.Context(), newChild, fixture.material.Parent, fixture.binding, func(context.Context, ResumePreflightStore) error {
			called = true
			return nil
		})
		if err == nil || called {
			t.Fatalf("malformed sibling admitted a new owner: %v (verifier called %t)", err, called)
		}
	case "changed-parent":
		removeCompositeFixtureFile(t, root, artifactwire.RunPath(fixture.parent.SessionID().String(), fixture.parent.RunID().String(), artifactwire.RoleReportPath("logic")))
	case "missing-drain":
		removeCompositeFixtureFile(t, root, filepath.Join("diagnostics", run.SessionID().String(), run.RunID().String(), artifactwire.HaepariLockIntentFilename))
	}
}

func installCompositeFixtureEpoch(t *testing.T, fixture liveCompositeStoreFixture, test publicationStoreTestFixture) {
	t.Helper()
	installPublicationFinal(t, test)
	err := fixture.store.withLockContext(t.Context(), fixture.child.Root(), func(tx context.Context) error {
		return fixture.store.checkLiveResumeCommit(
			tx,
			fixture.child,
			test.composite.Manifest(),
			test.composite.LineageEdge(),
			test.composite.Epoch().Record(),
			test.final.Bytes(),
			test.composite.Epoch().Value(),
			true,
		)
	})
	if err != nil {
		t.Fatal(err)
	}
	writePrivatePublicationTestFile(t, test.writer, fixture.child.Root(), test.composite.Manifest().Path(), test.composite.Manifest().Bytes())
}

func removeCompositeFixtureFile(t *testing.T, root ports.AnchoredRoot, relative string) {
	t.Helper()
	if err := os.Remove(filepath.Join(root.String(), relative)); err != nil {
		t.Fatal(err)
	}
}

func (fixture liveCompositeStoreFixture) restart(t *testing.T) (*PublicationStore, *publication.Service, *CleanupStore) {
	t.Helper()
	store, publisher := restartOrdinaryFixture(t, publicationStoreTestFixture{store: fixture.store})
	configureLiveCompositeTestVerifier(store, fixture.schema)
	cleanup, err := NewCleanupStore(fixture.child.Root(), store, publicationStoreTestClock{})
	if err != nil {
		t.Fatal(err)
	}
	return store, publisher, cleanup
}

func TestIntegrationLiveCompositePreReservationCrashSettlesWithoutDiagnostic(t *testing.T) {
	fixture := newLiveCompositeStoreFixture(t)
	pin, _ := fixture.prepareInputs(t)
	run := fixture.child
	record, err := loadResumePin(run)
	if err != nil || record.Phase != resumePinDrained || record.Outcome != "" || record.Reservation != nil {
		t.Fatalf("crashed preparation unexpectedly reached an epoch or abort: %+v %v", record, err)
	}
	if _, err := readSessionDiagnosticRunStatus(run.Root(), run.SessionID(), run.RunID()); !errors.Is(err, ports.ErrRuntimeDiagnosticRunNotFound) {
		t.Fatalf("crash fixture has a diagnostic: %v", err)
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	store, _, cleanup := fixture.restart(t)
	cleanup.SetResumeRecovery(func(context.Context, ports.PublicationRun) error {
		t.Error("unreserved aborted child reached publication recovery")
		return nil
	})
	if err := cleanup.WithCleanupTransaction(t.Context(), func(clean.CleanupTransaction) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := loadResumePin(run); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("abandoned child kept its pin: %v", err)
	}
	if _, present, err := listPublicationDirectory(run.Root(), publicationRunDirectory(run)); err != nil || present {
		t.Fatalf("aborted preparation survived: present=%t %v", present, err)
	}
	observe, _ := ports.NewObserveRunRequest(run, publicationMaximumReadBytes)
	if result, err := store.ObserveRun(t.Context(), observe); err != nil || result.ClassifierInput().Observation() == domain.DurableObservationP2Committed {
		t.Fatalf("unreserved abort gained publication authority: %v %v", result, err)
	}
}

func TestIntegrationLiveCompositeRejectsUnsettledPinInRetiredNamespace(t *testing.T) {
	for _, namespace := range []string{"settled-name", "retired-directory"} {
		t.Run(namespace, func(t *testing.T) {
			fixture := newLiveCompositeStoreFixture(t)
			pin := fixture.preparePin(t)
			run := fixture.child
			active := filepath.Join(run.Root().String(), filepath.Join(resumePinPath(run)...))
			retired := filepath.Join(filepath.Dir(active), settledResumePinPrefix+run.RunID().String())
			if namespace == "retired-directory" {
				retired = filepath.Join(run.Root().String(), filepath.Join(retiredResumePinPath(run)...))
				if err := os.MkdirAll(filepath.Dir(retired), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Rename(active, retired); err != nil {
				t.Fatal(err)
			}
			_, _, cleanup := fixture.restart(t)
			assertProtected := func() {
				t.Helper()
				if _, err := observeResumePins(run.Root()); err == nil {
					t.Fatal("retired name hid an unsettled pin")
				}
				if _, _, err := readActiveResumePin(run); err == nil {
					t.Fatal("exact lookup ignored an unsettled retired pin")
				}
				if err := cleanup.WithCleanupTransaction(t.Context(), func(clean.CleanupTransaction) error {
					t.Error("cleanup proceeded past an unsettled pin")
					return nil
				}); err == nil {
					t.Fatal("cleanup accepted misnamed unsettled pin")
				}
				if _, err := os.Stat(filepath.Join(retired, resumePinState)); err != nil {
					t.Fatalf("cleanup removed unsettled pin: %v", err)
				}
			}
			assertProtected()
			if err := pin.Close(); err != nil {
				t.Fatal(err)
			}
			assertProtected()
			if err := os.WriteFile(filepath.Join(retired, resumePinState), []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
			assertProtected()
		})
	}
}

func TestIntegrationLiveCompositeCancellationRecordsAbortBeforeDiagnostics(t *testing.T) {
	fixture := newLiveCompositeStoreFixture(t)
	pin := fixture.preparePin(t)
	run := fixture.child
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sawFailure := false
	observer := resumePublicationObserver(func(observation publication.LifecycleObservation) error {
		switch observation.Event() {
		case publication.LifecycleInstalled:
			cancel()
		case publication.LifecycleFailed:
			sawFailure = true
			record, err := loadResumePin(run)
			if err != nil || record.Outcome != resumePublicationAborted {
				t.Fatalf("failure reached diagnostics before the durable abort: %v", err)
			}
			return errors.New("injected terminal diagnostics failure")
		}
		return nil
	})
	if _, err := fixture.publisher.PublishLiveCompositeObserved(ctx, run.Root(), fixture.candidate, observer); err == nil || !sawFailure {
		t.Fatalf("pre-P2 cancellation did not reach diagnostics: %v", err)
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	store, _, cleanup := fixture.restart(t)
	cleanup.SetResumeRecovery(func(context.Context, ports.PublicationRun) error {
		t.Error("cancelled child reached publication recovery")
		return nil
	})
	if err := cleanup.WithCleanupTransaction(t.Context(), func(clean.CleanupTransaction) error { return nil }); err != nil {
		t.Fatal(err)
	}
	read, _ := ports.NewReadCommittedSnapshotRequest(run, publicationMaximumReadBytes)
	if _, err := store.ReadCommittedSnapshot(t.Context(), read.ForExactInspection()); err == nil {
		t.Fatal("cancelled child gained P2 authority")
	}
	if _, err := loadResumePin(run); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("cancelled child remained pinned: %v", err)
	}
}

type resumePublicationObserver func(publication.LifecycleObservation) error

func (observer resumePublicationObserver) ObservePublicationLifecycle(_ context.Context, observation publication.LifecycleObservation) error {
	return observer(observation)
}

func TestIntegrationLiveCompositeAbortWriteFailureDeniesRestart(t *testing.T) {
	fixture := newLiveCompositeStoreFixture(t)
	pin, _, prepared := fixture.prepare(t)
	installCompositeFixtureEpoch(t, fixture, prepared)
	ctx, run := t.Context(), fixture.child
	active := filepath.Join(run.Root().String(), filepath.Join(resumePinPath(run)...))
	state, owner := filepath.Join(active, resumePinState), filepath.Join(active, resumePinLock)
	for _, path := range []string{state, owner} {
		if err := unix.Chflags(path, unix.UF_IMMUTABLE); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := unix.Chflags(path, 0); err != nil {
				t.Error(err)
			}
		})
	}
	for _, abort := range []func() error{
		func() error { return fixture.store.AbortResumePublication(ctx, run) },
		func() error { return pin.Abort(ctx) },
	} {
		if err := abort(); !errors.Is(err, ports.ErrResumePinIntegrity) {
			t.Fatalf("expected failed abort persistence: %v", err)
		}
	}
	if err := pin.Close(); !errors.Is(err, ports.ErrResumePinIntegrity) {
		t.Fatalf("owner lock released without persisted abort: %v", err)
	}
	if _, err := readSessionDiagnosticRunStatus(run.Root(), run.SessionID(), run.RunID()); !errors.Is(err, ports.ErrRuntimeDiagnosticRunNotFound) {
		t.Fatalf("fault fixture unexpectedly has terminal diagnostics: %v", err)
	}
	request, _ := ports.NewObserveRunRequest(run, publicationMaximumReadBytes)
	store, _, cleanup := fixture.restart(t)
	assertLiveCompositeAdoptionGuards(t, store, request, false)
	assertNoRecovery := func() {
		t.Helper()
		cleanup.SetResumeRecovery(func(context.Context, ports.PublicationRun) error {
			t.Error("cleanup attempted to publish an aborted child")
			return nil
		})
		_ = cleanup.WithCleanupTransaction(ctx, func(clean.CleanupTransaction) error { return nil })
	}
	assertNoRecovery()

	if err := unix.Chflags(owner, 0); err != nil {
		t.Fatal(err)
	}
	if err := pin.Abort(ctx); err != nil {
		t.Fatalf("abort fallback could not be persisted: %v", err)
	}
	raw, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	var durableState resumePinRecord
	if err := json.Unmarshal(raw, &durableState); err != nil || durableState.Outcome != "" {
		t.Fatalf("fault fixture did not retain the original state: %q %v", raw, err)
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	store, _, cleanup = fixture.restart(t)
	assertLiveCompositeAdoptionGuards(t, store, request, false)
	assertNoRecovery()
}
