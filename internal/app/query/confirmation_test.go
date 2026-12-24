package query

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// armIdentityChangeAfterSnapshot swaps the only observed publication's
// identity for an epoch-2 observation at its first snapshot read. No read
// between the snapshot read and the final confirmation observes the store
// again, so only that confirmation can detect the change.
func armIdentityChangeAfterSnapshot(t *testing.T, store *queryStore, run ports.PublicationRun) {
	t.Helper()
	store.afterSnapshot = func() {
		store.afterSnapshot = nil
		store.observation = queryP2Observation(t, run, querySnapshotAtEpoch(t, store.snapshot, 2), domain.JournalCompleted, domain.ExitCommittedCIRejected, 2)
	}
}

// armRunIdentityChangeAfterSnapshot arms the identity change for one consumed
// publication in a per-run store, at that publication's snapshot read.
func armRunIdentityChangeAfterSnapshot(t *testing.T, store *queryStore, run ports.PublicationRun) {
	t.Helper()
	runID := run.RunID().String()
	store.afterSnapshot = func() {
		if store.snapshotRunIDs[len(store.snapshotRunIDs)-1] != runID {
			return
		}
		store.afterSnapshot = nil
		store.observationsByRun[runID] = queryP2Observation(t, run, querySnapshotAtEpoch(t, store.snapshotsByRun[runID], 2), domain.JournalCompleted, domain.ExitCommittedCIRejected, 2)
	}
}

// runtimeLeg is one queryRuntimeFixture publication ready for a stable or
// mutated entry-point call.
type runtimeLeg struct {
	service   *Service
	store     *queryStore
	run       ports.PublicationRun
	attempt   domain.AttemptID
	targetSHA string
}

func newRuntimeLeg(t *testing.T) *runtimeLeg {
	t.Helper()
	service, store, run, _ := liveCommittedFixture(t, 1, 1)
	return &runtimeLeg{
		service: service,
		store:   store,
		run:     run,
	}
}

// liveImageFixture retains one verified PNG observation on the live fixture.
// The normalized finding metadata is rebound together with the raster, since
// live support verification requires it to mirror the final's finding.
func liveImageFixture(t *testing.T) (*Service, *queryStore, ports.PublicationRun) {
	t.Helper()
	png := []byte{137, 80, 78, 71, 13, 10, 26, 10, 0}
	service, store, run, _ := liveCommittedFixture(t, 1, 1)
	final, err := decodeFinalDTO(store.snapshot.Final().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := decodeManifestDTO(store.snapshot.Manifest().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	digest := querySHA(png)
	imageArtifactPath := "evidence/images/sha256-" + strings.TrimPrefix(digest, "sha256:") + ".png"
	final.Findings[0].Evidence[0].Visual = &visualEvidenceDTO{Path: "diagram.png", SHA256: digest, BBox: visualBBoxDTO{Width: 1, Height: 1}, Verification: "verified"}
	final.Target.LiveSource.BinaryEvidence = []evidence.LiveBinaryObservation{{
		Side: "worktree", Path: "diagram.png", SHA256: digest, MediaType: "image/png",
		ByteLength: len(png), ArtifactPath: run.SessionID().String() + "/" + run.RunID().String() + "/" + imageArtifactPath,
	}}
	normalized, err := json.Marshal(final.Findings[0])
	if err != nil {
		t.Fatal(err)
	}
	bindContentFixture(t, store, run, final, manifest, map[string][]byte{imageArtifactPath: png, "excerpts/F001.json": normalized})
	return service, store, run
}

func TestEntryPointsConfirmConsumedPublicationsBeforeReturning(t *testing.T) {
	entries := []struct {
		name            string
		stable, mutated func(*testing.T)
	}{
		{
			name: "ListFindings",
			stable: func(t *testing.T) {
				service, _, run, _ := inspectionFixture(t, 1)
				findings, err := service.ListFindings(context.Background(), run, domain.SeverityLow)
				if err != nil || len(findings) != 1 {
					t.Fatalf("stable ListFindings = %v (%v)", findings, err)
				}
			},
			mutated: func(t *testing.T) {
				service, store, run, _ := inspectionFixture(t, 1)
				armIdentityChangeAfterSnapshot(t, store, run)
				findings, err := service.ListFindings(context.Background(), run, domain.SeverityLow)
				if failureClass(t, err) != domain.FailureArtifact || len(findings) != 0 {
					t.Fatalf("changed publication listed findings: %v (%v)", findings, err)
				}
			},
		},
		{
			name: "ReadCommittedRoleReport",
			stable: func(t *testing.T) {
				service, _, run, _ := inspectionFixture(t, 1)
				review, err := service.ReadCommitted(context.Background(), run)
				if err != nil {
					t.Fatal(err)
				}
				content, err := service.ReadCommittedRoleReport(context.Background(), run, review.RoleReports()[0])
				if err != nil || len(content) == 0 {
					t.Fatalf("stable role report = %q (%v)", content, err)
				}
			},
			mutated: func(t *testing.T) {
				service, store, run, _ := inspectionFixture(t, 1)
				review, err := service.ReadCommitted(context.Background(), run)
				if err != nil {
					t.Fatal(err)
				}
				armIdentityChangeAfterSnapshot(t, store, run)
				content, err := service.ReadCommittedRoleReport(context.Background(), run, review.RoleReports()[0])
				if failureClass(t, err) != domain.FailureArtifact || len(content) != 0 {
					t.Fatalf("changed publication served a role report: %q (%v)", content, err)
				}
			},
		},

		{
			name: "ReadSourceImageArtifact",
			stable: func(t *testing.T) {
				service, _, run := liveImageFixture(t)
				review, err := service.ReadCommitted(context.Background(), run)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := service.ReadSourceImageArtifact(context.Background(), run, review.FinalSHA256(), review.SourceIdentitySHA256(), "worktree", "diagram.png"); err != nil {
					t.Fatalf("stable source image = %v", err)
				}
			},
			mutated: func(t *testing.T) {
				service, store, run := liveImageFixture(t)
				review, err := service.ReadCommitted(context.Background(), run)
				if err != nil {
					t.Fatal(err)
				}
				armIdentityChangeAfterSnapshot(t, store, run)
				artifact, err := service.ReadSourceImageArtifact(context.Background(), run, review.FinalSHA256(), review.SourceIdentitySHA256(), "worktree", "diagram.png")
				if failureClass(t, err) != domain.FailureArtifact || artifact.Valid() {
					t.Fatalf("changed publication served a source image: %+v (%v)", artifact, err)
				}
			},
		},
	}
	// Each runtime call reports whether it returned data, so the mutated leg
	// can assert the failure carried none.
	for _, spec := range []struct {
		name string
		call func(*runtimeLeg) (bool, error)
	}{
		{name: "RenderExcerptAt", call: func(leg *runtimeLeg) (bool, error) {
			excerpt, err := leg.service.RenderExcerpt(context.Background(), leg.run, "F001", leg.targetSHA)
			return len(excerpt) != 0, err
		}},
	} {
		spec := spec
		entries = append(entries, struct {
			name            string
			stable, mutated func(*testing.T)
		}{
			name: spec.name,
			stable: func(t *testing.T) {
				leg := newRuntimeLeg(t)
				if returned, err := spec.call(leg); err != nil || !returned {
					t.Fatalf("stable %s = returned %t, %v", spec.name, returned, err)
				}
			},
			mutated: func(t *testing.T) {
				leg := newRuntimeLeg(t)
				armIdentityChangeAfterSnapshot(t, leg.store, leg.run)
				returned, err := spec.call(leg)
				if failureClass(t, err) != domain.FailureArtifact || returned {
					t.Fatalf("%s accepted a changed consumed publication: returned %t, %v", spec.name, returned, err)
				}
			},
		})
	}
	for _, entry := range entries {
		t.Run(entry.name, func(t *testing.T) {
			entry.stable(t)
		})
		t.Run(entry.name+"/changed_consumed_publication", entry.mutated)
	}
}
