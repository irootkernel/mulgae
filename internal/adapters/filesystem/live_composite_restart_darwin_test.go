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
				// A writer unblocks a regressed blocking open so the test can exit.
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

// TestIntegrationLiveCompositeRestartFaults runs every restart phase over
// the legacy composite run manifest v3 and the current v4. The v3 run is the
// record a release before context refs left behind: every phase that writes
// no diagnostic of its own also carries that release's runtime run status v4
// companion, which an adopted run leaves unchanged and readable.
func TestIntegrationLiveCompositeRestartFaults(t *testing.T) {
	for _, version := range liveCompositeFixtureVersions {
		t.Run(version.name, func(t *testing.T) {
			testLiveCompositeRestartFaults(t, version.fixture, version.name == "v3")
		})
	}
}

func testLiveCompositeRestartFaults(t *testing.T, newFixture func(*testing.T) liveCompositeStoreFixture, legacy bool) {
	for _, phase := range []string{
		"pre-journal-complete", "pre-journal-partial", "staged-final", "unproven-epoch", "durable-witness",
		"cancelled-before-p2", "failed-before-p2", "cancelled-unproven-epoch", "unsafe-owner", "missing-owner", "unknown-pin-version",
		"malformed-sibling", "unknown-sibling", "changed-parent", "changed-parent-visible-witness", "missing-drain",
	} {
		t.Run(phase, func(t *testing.T) {
			fixture := newFixture(t)
			pin, _, prepared := fixture.prepare(t)
			ctx, run, root := t.Context(), fixture.child, fixture.child.Root()
			wantsP2, wantsRetired := false, false
			switch phase {
			case "pre-journal-complete":
				wantsP2 = true
			case "pre-journal-partial":
				removeCompositeFixtureFile(t, root, prepared.prepare.StagedEpochPath().String())
				wantsRetired = true
			case "staged-final":
				if _, err := fixture.store.StageFinal(ctx, mustStageFinalRequest(t, prepared, fixture.issued(t))); err != nil {
					t.Fatal(err)
				}
				fixture.writeJournal(t, domain.JournalFinalStaged)
				wantsP2 = true
			case "cancelled-before-p2", "failed-before-p2":
				state := domain.RunCancelled
				if phase == "failed-before-p2" {
					state = domain.RunFailed
					fixture.writeJournal(t, domain.JournalContentValidated)
				}
				writeCleanupDiagnosticFixture(t, root.String(), run.SessionID().String(), run.RunID().String(), state, cleanupP2CompletedAt, "")
				wantsRetired = true
			default:
				installCompositeFixtureEpoch(t, fixture, prepared)
				state := domain.JournalFinalFileInstalled
				if phase == "durable-witness" || phase == "changed-parent-visible-witness" {
					state = domain.JournalManifestCommitted
				}
				fixture.writeJournal(t, state)
				wantsP2 = phase == "unproven-epoch" || phase == "durable-witness"
				fixture.injectRestartFault(t, phase)
				if phase == "cancelled-unproven-epoch" {
					writeCleanupDiagnosticFixture(t, root.String(), run.SessionID().String(), run.RunID().String(), domain.RunCancelled, cleanupP2CompletedAt, "")
				}
			}
			var legacyStatus []byte
			if legacy && phase != "cancelled-before-p2" && phase != "failed-before-p2" && phase != "cancelled-unproven-epoch" {
				legacyStatus = writeLegacyCompanionStatus(t, root.String(), run, domain.RunRunning)
			}
			if err := pin.Close(); err != nil {
				t.Fatal(err)
			}
			store, publisher, cleanup := fixture.restart(t)
			request, err := ports.NewObserveRunRequest(run, publicationMaximumReadBytes)
			if err != nil {
				t.Fatal(err)
			}
			if phase == "unproven-epoch" || !wantsP2 && !wantsRetired {
				assertLiveCompositeAdoptionGuards(t, store, request, phase == "unproven-epoch")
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
				if legacyStatus != nil {
					assertLegacyCompanionStatus(t, root.String(), run, legacyStatus)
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
		files, reasons := store.readPublicationJournal(request)
		if len(reasons) != 0 || files.facts == nil {
			t.Fatalf("invalid fixture journal: %v", reasons)
		}
		syncs := 0
		store.operations.fsync = func(fd int) error { syncs++; return unix.Fsync(fd) }
		defer func() { store.operations.fsync = nil }()
		_, snapshot, _, _, err := store.discoverImmutableP2(tx, request, inspectPublicationForResume)
		if snapshot != nil || err == nil || syncs != 0 {
			t.Fatalf("read-only inspection adopted an unproven epoch: %v (%d syncs)", err, syncs)
		}
		_, snapshot, err = store.observeWithJournal(tx, request, files, false)
		if err != nil || (snapshot != nil) != allow {
			t.Fatalf("journal adoption: snapshot=%v %v", snapshot != nil, err)
		}
		_, snapshot, _, _, err = store.discoverImmutableP2(tx, request, adoptPublication)
		if (snapshot != nil) != allow || (err == nil) != allow || !allow && syncs != 0 {
			t.Fatalf("immutable adoption: snapshot=%v %v (%d syncs)", snapshot != nil, err, syncs)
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
		// Rename the old inode aside so it cannot be reused by the replacement.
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
	case "changed-parent", "changed-parent-visible-witness":
		removeCompositeFixtureFile(t, root, artifactwire.RunPath(fixture.parent.SessionID().String(), fixture.parent.RunID().String(), artifactwire.RoleReportPath("logic")))
	case "missing-drain":
		removeCompositeFixtureFile(t, root, filepath.Join("diagnostics", run.SessionID().String(), run.RunID().String(), artifactwire.HaepariLockIntentFilename))
	}
}

func installCompositeFixtureEpoch(t *testing.T, fixture liveCompositeStoreFixture, test publicationStoreTestFixture) {
	t.Helper()
	ctx, run := t.Context(), fixture.child
	staged, err := fixture.store.StageFinal(ctx, mustStageFinalRequest(t, test, fixture.issued(t)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.InstallFinal(ctx, mustPublicationInstallRequest(t, run, staged)); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]ports.SafeRelativePath{
		{test.prepare.StagedManifestPath(), test.composite.Manifest().Path()},
		{test.prepare.StagedLineageEdgePath(), test.composite.LineageEdge().Path()},
		{test.prepare.StagedEpochPath(), test.composite.Epoch().Record().Path()},
	} {
		from, to := filepath.Join(test.root, pair[0].String()), filepath.Join(test.root, pair[1].String())
		if err := os.MkdirAll(filepath.Dir(to), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
	}
}

func removeCompositeFixtureFile(t *testing.T, root ports.AnchoredRoot, relative string) {
	t.Helper()
	if err := os.Remove(filepath.Join(root.String(), relative)); err != nil {
		t.Fatal(err)
	}
}

func (fixture liveCompositeStoreFixture) issued(t *testing.T) ports.IssuedReviewID {
	t.Helper()
	journal := fixture.decodeJournal(t)
	issued, err := ports.NewIssuedReviewID(fixture.bundle.Final().Identity().ReviewID(), journal.ValidatedCandidateSHA256)
	if err != nil {
		t.Fatal(err)
	}
	return issued
}

func (fixture liveCompositeStoreFixture) writeJournal(t *testing.T, state domain.PersistedJournalState) {
	t.Helper()
	wire := fixture.decodeJournal(t)
	wire.PersistedJournalState = string(state)
	writePrivatePublicationTestFile(t, fixture.store.writer.(*SecureWriter), fixture.child.Root(), publicationJournalPath(fixture.child), append(cleanupJSON(t, wire), '\n'))
}

func (fixture liveCompositeStoreFixture) decodeJournal(t *testing.T) artifactwire.PublicationJournal {
	t.Helper()
	var wire artifactwire.PublicationJournal
	if err := json.Unmarshal(fixture.bundle.Journal().Bytes(), &wire); err != nil {
		t.Fatal(err)
	}
	return wire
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

func TestIntegrationLiveCompositeJournalSyncFailureKeepsPin(t *testing.T) {
	fixture := newLiveCompositeStoreFixture(t)
	pin, _, prepared := fixture.prepare(t)
	installCompositeFixtureEpoch(t, fixture, prepared)
	fixture.writeJournal(t, domain.JournalFinalFileInstalled)
	ctx, run := t.Context(), fixture.child
	request, err := ports.NewObserveRunRequest(run, publicationMaximumReadBytes)
	if err != nil {
		t.Fatal(err)
	}
	assertLiveCompositeAdoptionGuards(t, fixture.store, request, false)
	journalDir := filepath.Dir(filepath.Join(prepared.root, publicationJournalPath(run).String()))
	var directory unix.Stat_t
	if err := unix.Stat(journalDir, &directory); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected journal directory sync failure")
	fixture.store.operations.fsync = func(fd int) error {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		if st.Dev == directory.Dev && st.Ino == directory.Ino {
			return injected
		}
		return unix.Fsync(fd)
	}
	path := publicationJournalPath(run)
	replace := fixture.journalReplacement(t, domain.JournalManifestCommitted)
	body := replace.Replacement()
	if _, err := fixture.store.ReplaceMutable(ctx, replace); !errors.Is(err, injected) {
		t.Fatalf("rename-before-sync fault did not fire: %v", err)
	}
	visible, err := readPublicationFile(run.Root(), path, publicationMaximumReadBytes)
	if err != nil || !bytes.Equal(visible.bytes, body) {
		t.Fatalf("failed journal replacement was not visible: %v", err)
	}
	read, err := ports.NewReadCommittedSnapshotRequest(run, publicationMaximumReadBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.ReadCommittedSnapshot(ctx, read.ForExactInspection()); err == nil || errors.Is(err, injected) {
		t.Fatalf("read-only inspection accepted or synced the visible witness: %v", err)
	}
	record, err := loadResumePin(run)
	if err != nil || record.Outcome != resumePublicationAborted {
		t.Fatalf("sync failure did not durably abort the pin: %+v %v", record, err)
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	// Restart without a terminal diagnostic, as after a failed status write.
	store, publisher, cleanup := fixture.restart(t)
	assertLiveCompositeAdoptionGuards(t, store, request, false)
	recoveries := 0
	cleanup.SetResumeRecovery(func(ctx context.Context, run ports.PublicationRun) error {
		recoveries++
		_, err := publisher.Recover(ctx, run)
		return err
	})
	if err := cleanup.WithCleanupTransaction(ctx, func(clean.CleanupTransaction) error { return nil }); err == nil ||
		recoveries != 0 {
		t.Fatalf("restart tried to publish a pre-P2 abort: %v (%d calls)", err, recoveries)
	}
	if pin, err := loadResumePin(run); err != nil || pin.Outcome != resumePublicationAborted {
		t.Fatalf("unproven installed epoch lost its protection: %v", err)
	}
}

func TestIntegrationLiveCompositePinRetirementSurvivesInterruptedUnlink(t *testing.T) {
	fixture := newLiveCompositeStoreFixture(t)
	pin, _, prepared := fixture.prepare(t)
	installCompositeFixtureEpoch(t, fixture, prepared)
	fixture.writeJournal(t, domain.JournalFinalFileInstalled)
	run := fixture.child
	if _, err := fixture.store.ReplaceMutable(t.Context(), fixture.journalReplacement(t, domain.JournalManifestCommitted)); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(run.Root().String(), filepath.Join(resumePinPath(run)...))
	retired := filepath.Join(filepath.Dir(active), settledResumePinPrefix+run.RunID().String())
	var session unix.Stat_t
	if err := unix.Stat(filepath.Dir(active), &session); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("interrupted pin retirement after rename")
	fixture.store.operations.fsync = func(fd int) error {
		var current unix.Stat_t
		if err := unix.Fstat(fd, &current); err != nil {
			return err
		}
		if current.Dev == session.Dev && current.Ino == session.Ino {
			return injected
		}
		return unix.Fsync(fd)
	}
	if err := pin.Settle(t.Context()); !errors.Is(err, injected) {
		t.Fatalf("retirement fault did not fire: %v", err)
	}
	if _, err := os.Stat(filepath.Join(retired, resumePinLock)); err != nil {
		t.Fatalf("retired owner was changed before durable rename: %v", err)
	}
	if _, err := observeResumePins(run.Root()); err == nil {
		t.Fatal("retired path bypassed protection while its owner was locked")
	}
	trashDir := filepath.Join(run.Root().String(), retiredResumePinsDir, run.SessionID().String())
	if err := os.MkdirAll(trashDir, 0700); err != nil {
		t.Fatal(err)
	}
	retiredPin := filepath.Join(trashDir, run.RunID().String())
	if err := os.Rename(retired, retiredPin); err != nil {
		t.Fatal(err)
	}
	if _, err := observeResumePins(run.Root()); err == nil {
		t.Fatal("retired directory accepted a still-locked owner with a settlement record")
	}
	if err := os.Rename(retiredPin, retired); err != nil {
		t.Fatal(err)
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	var trashIdentity unix.Stat_t
	if err := unix.Stat(trashDir, &trashIdentity); err != nil {
		t.Fatal(err)
	}
	store, _, cleanup := fixture.restart(t)
	store.operations.fsync = func(fd int) error {
		var current unix.Stat_t
		if err := unix.Fstat(fd, &current); err != nil {
			return err
		}
		if current.Dev == trashIdentity.Dev && current.Ino == trashIdentity.Ino {
			return injected
		}
		return unix.Fsync(fd)
	}
	if err := cleanup.WithCleanupTransaction(t.Context(), func(clean.CleanupTransaction) error { return nil }); !errors.Is(err, injected) {
		t.Fatalf("retired pin did not reach the garbage namespace: %v", err)
	}
	if _, err := observeResumePins(run.Root()); err != nil {
		t.Fatalf("valid retired proof blocked the scan: %v", err)
	}
	// Stop after detachment, before the recursive unlink can split the proof.
	storeDir := filepath.Join(run.Root().String(), "store")
	var storeIdentity unix.Stat_t
	if err := unix.Stat(storeDir, &storeIdentity); err != nil {
		t.Fatal(err)
	}
	store, _, cleanup = fixture.restart(t)
	store.operations.fsync = func(fd int) error {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		if st.Dev == storeIdentity.Dev && st.Ino == storeIdentity.Ino {
			return injected
		}
		return unix.Fsync(fd)
	}
	if err := cleanup.WithCleanupTransaction(t.Context(), func(clean.CleanupTransaction) error { return nil }); !errors.Is(err, injected) {
		t.Fatalf("verified retired pin did not detach: %v", err)
	}
	entries, err := os.ReadDir(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	detached := ""
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".resume-pin-discard-") {
			detached = filepath.Join(storeDir, entry.Name())
		}
	}
	if detached == "" {
		t.Fatal("missing detached pin proof")
	}
	if err := os.Remove(filepath.Join(detached, resumePinLock)); err != nil {
		t.Fatal(err)
	}
	_, _, cleanup = fixture.restart(t)
	if err := cleanup.WithCleanupTransaction(t.Context(), func(clean.CleanupTransaction) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{retired, filepath.Join(trashDir, run.RunID().String())} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("settled directory survived restart: %s: %v", path, err)
		}
	}
}

func (fixture liveCompositeStoreFixture) journalReplacement(t *testing.T, state domain.PersistedJournalState) ports.MutableReplaceRequest {
	t.Helper()
	run, path := fixture.child, publicationJournalPath(fixture.child)
	prior, err := readPublicationFile(run.Root(), path, publicationMaximumReadBytes)
	if err != nil {
		t.Fatal(err)
	}
	cas, err := ports.ExpectMutableSHA256(prior.sha256)
	if err != nil {
		t.Fatal(err)
	}
	wire := fixture.decodeJournal(t)
	wire.PersistedJournalState = string(state)
	body := append(cleanupJSON(t, wire), '\n')
	replace, err := ports.NewMutableReplaceRequest(run, ports.MutablePublicationJournal, path, cas, body, publicationSHA256(body))
	if err != nil {
		t.Fatal(err)
	}
	return replace
}

func TestIntegrationLiveCompositePostP2StatusCancellationPreservesP2(t *testing.T) {
	fixture := newLiveCompositeStoreFixture(t)
	pin := fixture.preparePin(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fault := &postP2CancelStore{PublicationStore: fixture.store, cancel: cancel}
	publisher, err := publication.NewService(fault, fixture.schema, publicationStoreTestClock{}, publicationMaximumReadBytes)
	if err != nil {
		t.Fatal(err)
	}
	run := fixture.child
	if _, err := publisher.PublishLiveCompositeObserved(ctx, run.Root(), fixture.candidate, nil); err == nil || !fault.hit {
		t.Fatalf("did not cancel during P2 status replacement: %v", err)
	}
	if err := pin.Abort(t.Context()); err != nil {
		t.Fatal(err)
	}
	writeCleanupDiagnosticFixture(t, run.Root().String(), run.SessionID().String(), run.RunID().String(), domain.RunCancelled, cleanupP2CompletedAt, "")
	read, _ := ports.NewReadCommittedSnapshotRequest(run, publicationMaximumReadBytes)
	if _, err := fixture.store.ReadCommittedSnapshot(t.Context(), read.ForExactInspection()); err != nil {
		t.Fatalf("cancelled diagnostic hid durable P2: %v", err)
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	store, recovered, cleanup := fixture.restart(t)
	cleanup.SetResumeRecovery(func(ctx context.Context, run ports.PublicationRun) error {
		result, err := recovered.Recover(ctx, run)
		if err == nil && result.Decision().Authority() != domain.PublicationAuthorityP2 {
			return errors.New("restart lost committed P2")
		}
		return err
	})
	if err := cleanup.WithCleanupTransaction(t.Context(), func(clean.CleanupTransaction) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadCommittedSnapshot(t.Context(), read.ForExactInspection()); err != nil {
		t.Fatalf("restart hid durable P2: %v", err)
	}
	if _, err := loadResumePin(run); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("committed pin did not settle: %v", err)
	}
}

type postP2CancelStore struct {
	*PublicationStore
	cancel context.CancelFunc
	hit    bool
}

func (store *postP2CancelStore) ReplaceMutable(ctx context.Context, request ports.MutableReplaceRequest) (ports.MutableReplaceResult, error) {
	if request.Document() == ports.MutablePublicationStatus {
		store.hit = true
		store.cancel()
	}
	return store.PublicationStore.ReplaceMutable(ctx, request)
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

func TestIntegrationLiveCompositeEpochSyncFailureAbortsBeforeDiagnostic(t *testing.T) {
	fixture := newLiveCompositeStoreFixture(t)
	pin, prepared, test := fixture.prepare(t)
	ctx, run := t.Context(), fixture.child
	staged, err := fixture.store.StageFinal(ctx, mustStageFinalRequest(t, test, fixture.issued(t)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.InstallFinal(ctx, mustPublicationInstallRequest(t, run, staged)); err != nil {
		t.Fatal(err)
	}
	fixture.writeJournal(t, domain.JournalFinalFileInstalled)
	epoch := test.composite.Epoch().Record().Path()
	epochDir := filepath.Dir(filepath.Join(run.Root().String(), epoch.String()))
	var directory unix.Stat_t
	if err := unix.Stat(epochDir, &directory); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected epoch directory sync failure")
	fixture.store.operations.fsync = func(fd int) error {
		var current unix.Stat_t
		if err := unix.Fstat(fd, &current); err != nil {
			return err
		}
		if current.Dev == directory.Dev && current.Ino == directory.Ino {
			return injected
		}
		return unix.Fsync(fd)
	}
	if result, err := fixture.store.CommitPreparedComposite(ctx, prepared); !errors.Is(err, injected) ||
		result.Phase() != ports.CompositeEpochInstalledUndurable {
		t.Fatalf("epoch rename fault did not fire: %s %v", result.Phase(), err)
	}
	if _, err := readPublicationFile(run.Root(), epoch, publicationMaximumReadBytes); err != nil {
		t.Fatalf("expected an installed but unproven epoch: %v", err)
	}
	if pin, err := loadResumePin(run); err != nil || pin.Outcome != resumePublicationAborted {
		t.Fatalf("epoch failure was not recorded before releasing the store lock: %v", err)
	}
	if _, err := readSessionDiagnosticRunStatus(run.Root(), run.SessionID(), run.RunID()); !errors.Is(err, ports.ErrRuntimeDiagnosticRunNotFound) {
		t.Fatalf("regression depends on a terminal diagnostic: %v", err)
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	store, _, _ := fixture.restart(t)
	request, _ := ports.NewObserveRunRequest(run, publicationMaximumReadBytes)
	assertLiveCompositeAdoptionGuards(t, store, request, false)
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
	fixture.writeJournal(t, domain.JournalFinalFileInstalled)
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

	// Allow only the independent owner inode write. The normal state
	// replacement must still fail, and no terminal diagnostic is available.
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

func writeLegacyCompanionStatus(t *testing.T, root string, run ports.PublicationRun, state domain.RunState) []byte {
	t.Helper()
	runPath := writeCleanupDiagnosticFixture(t, root, run.SessionID().String(), run.RunID().String(), state, cleanupP2CompletedAt, "")
	path := filepath.Join(runPath, "status.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{"context_refs", "parent_run_id", "scope", "base_oid", "head_oid", "head_state"} {
		delete(document, member)
	}
	document["schema_version"] = ports.RuntimeDiagnosticRunStatusSchemaV4
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	return encoded
}

// assertLegacyCompanionStatus checks that a run status v4 companion survived
// adoption byte-for-byte and that both status readers still decode it as
// recording no admission.
func assertLegacyCompanionStatus(t *testing.T, root string, run ports.PublicationRun, want []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "diagnostics", run.SessionID().String(), run.RunID().String(), "status.json"))
	if err != nil || !bytes.Equal(raw, want) {
		t.Fatalf("adoption changed the v4 companion status: %v", err)
	}
	decoded, err := decodeDiagnosticRunStatus(raw, run.SessionID(), run.RunID())
	if err != nil || !decoded.Admission().Equal(ports.UnknownRunAdmission()) {
		t.Fatalf("v4 companion status is unreadable after adoption: %v", err)
	}
	if _, err := decodeCleanupDiagnosticStatus(raw, run.SessionID(), run.RunID()); err != nil {
		t.Fatalf("cleanup cannot read the v4 companion status: %v", err)
	}
}

// TestIntegrationContextRefsPreUpgradeOrdinaryAdoption is the ordinary part
// of I-3. An ordinary publication that a release before context refs left
// interrupted (manifest v6 visible but not durable, runtime run status v4) is
// adopted and committed after the upgrade with its stored bytes, and its v4
// status stays unchanged and readable. A v7 record of this release is adopted
// the same way and keeps the refs it recorded first.
func TestIntegrationContextRefsPreUpgradeOrdinaryAdoption(t *testing.T) {
	refs, err := domain.ParseContextRefs([]string{"aq:test:ref:2", "aq:test:ref:1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		fixture func(*testing.T) publicationStoreTestFixture
		version string
		refs    []string
	}{
		{"v6 with v4 status", canonicalV6StoreFixture, artifactwire.RunManifestV7, nil},
		{"v7 with refs", func(t *testing.T) publicationStoreTestFixture { return canonicalOrdinaryStoreFixture(t, &refs) }, artifactwire.RunManifestV7, refs.RawValues()},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()
			fixture := test.fixture(t)
			prepared := prepareOrdinaryFixture(t, fixture)
			installUndurableOrdinaryEpoch(t, fixture, prepared)
			var legacyStatus []byte
			if test.refs == nil {
				legacyStatus = writeLegacyCompanionStatus(t, fixture.root, fixture.run, domain.RunRunning)
			}
			store, service := restartOrdinaryFixture(t, fixture)
			result, err := service.Recover(ctx, fixture.run)
			if err != nil || result.Decision().Authority() != domain.PublicationAuthorityP2 {
				t.Fatalf("pre-upgrade record was not adopted: %v", err)
			}
			read, err := ports.NewReadCommittedSnapshotRequest(fixture.run, publicationMaximumReadBytes)
			if err != nil {
				t.Fatal(err)
			}
			snapshot, err := store.ReadCommittedSnapshot(ctx, read.ForExactInspection())
			if err != nil || !bytes.Equal(snapshot.Manifest().Bytes(), fixture.composite.Manifest().Bytes()) {
				t.Fatalf("adoption changed the stored manifest: %v", err)
			}
			var manifest struct {
				SchemaVersion string    `json:"schema_version"`
				ContextRefs   *[]string `json:"context_refs"`
			}
			if err := json.Unmarshal(snapshot.Manifest().Bytes(), &manifest); err != nil || manifest.SchemaVersion != test.version ||
				(test.refs == nil) != (manifest.ContextRefs == nil) || test.refs != nil && !bytes.Equal(mustJSON(t, *manifest.ContextRefs), mustJSON(t, test.refs)) {
				t.Fatalf("committed manifest = %+v, %v", manifest, err)
			}
			if legacyStatus != nil {
				assertLegacyCompanionStatus(t, fixture.root, fixture.run, legacyStatus)
			}
		})
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
