package publication

import (
	"context"
	"testing"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestRetainedLiveRecoverP0NoneHasNoTerminalExit(t *testing.T) {
	t.Parallel()

	fixture := retainedLiveServiceFixture(t)
	store := &publicationServiceScriptedStore{}
	store.observe = func() (ports.PublicationObservation, error) {
		return publicationServiceObservation(
			t,
			domain.JournalCollecting,
			domain.DurableObservationP0None,
			nil,
			nil,
			fixture.bundle.Epoch().Value(),
		), nil
	}
	service, err := NewService(store, retainedSchema(t), publicationServiceClock{now: publicationTestTime()}, publicationServiceTestMaxBytes)
	if err != nil {
		t.Fatal(err)
	}

	result, err := service.Recover(context.Background(), fixture.run)
	if err != nil {
		t.Fatal(err)
	}
	if result.Exit() != nil {
		t.Fatal("P0_NONE recovery exposed an operational exit")
	}
	if _, ok := result.TerminalExit(); ok {
		t.Fatal("P0_NONE recovery exposed a terminal exit decision")
	}
}

func TestRetainedLiveP2ResultRejectsIssuedCandidateBindingMismatch(t *testing.T) {
	t.Parallel()

	fixture := retainedLiveServiceFixture(t)
	store := newPublicationServiceHappyStore(t, fixture)
	service, err := NewService(store, retainedSchema(t), publicationServiceClock{now: publicationTestTime()}, publicationServiceTestMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	mismatchedIssued, err := ports.NewIssuedReviewID(
		fixture.issued.ReviewID(),
		sha256Identifier([]byte("different validation-bound candidate")),
	)
	if err != nil {
		t.Fatal(err)
	}

	_, err = service.p2Result(context.Background(), fixture.run, &mismatchedIssued, nil, nil)
	publicationServiceRequireFailureClass(t, err, domain.FailureArtifact)
	if !publicationServiceCallsEqual(store.calls, []string{"observe"}) {
		t.Fatalf("P2 binding mismatch calls = %#v", store.calls)
	}
}

func TestRetainedLiveP2ResultRejectsSnapshotWarningsOutsidePolicy(t *testing.T) {
	t.Parallel()

	fixture := retainedLiveServiceFixture(t)
	var manifest runManifestWire
	if err := unmarshalCanonicalPublicationRecord(fixture.bundle.Manifest().Bytes(), &manifest, "manifest"); err != nil {
		t.Fatal(err)
	}
	manifest.Warnings = []string{"unexpected_warning"}
	manifestBytes, err := marshalCanonical(manifest)
	if err != nil {
		t.Fatal(err)
	}
	updatedManifest, err := ports.NewImmutablePublicationArtifact(
		fixture.bundle.Manifest().Path(),
		sha256Identifier(manifestBytes),
		manifestBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	var epochWire publicationEpochWire
	if err := unmarshalCanonicalPublicationRecord(fixture.bundle.Epoch().Record().Bytes(), &epochWire, "epoch"); err != nil {
		t.Fatal(err)
	}
	epochWire.Manifest.SHA256 = updatedManifest.SHA256()
	epochBytes, err := marshalCanonical(epochWire)
	if err != nil {
		t.Fatal(err)
	}
	updatedEpochRecord, err := ports.NewImmutablePublicationArtifact(
		fixture.bundle.Epoch().Record().Path(),
		sha256Identifier(epochBytes),
		epochBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	updatedEpoch, err := ports.NewPublicationEpoch(fixture.bundle.Epoch().Value(), updatedEpochRecord)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := ports.NewCommittedPublicationSnapshot(
		fixture.bundle.Final(),
		updatedManifest,
		fixture.bundle.LineageEdge(),
		updatedEpoch,
	)
	if err != nil {
		t.Fatal(err)
	}
	store := newPublicationServiceHappyStore(t, fixture)
	store.observe = func() (ports.PublicationObservation, error) {
		return publicationServiceP2Observation(
			t,
			domain.JournalCompleted,
			domain.ExitCommittedPass,
			fixture.bundle.Epoch().Value(),
			snapshot,
		), nil
	}
	service, err := NewService(store, retainedSchema(t), publicationServiceClock{now: publicationTestTime()}, publicationServiceTestMaxBytes)
	if err != nil {
		t.Fatal(err)
	}

	_, err = service.p2Result(context.Background(), fixture.run, nil, nil, nil)
	publicationServiceRequireFailureClass(t, err, domain.FailureArtifact)
	if !publicationServiceCallsEqual(store.calls, []string{"observe"}) {
		t.Fatalf("semantic snapshot rejection calls = %#v", store.calls)
	}
}

func TestRetainedLiveRecoverAmbiguousObservationReturnsArtifactFailureExitSeven(t *testing.T) {
	t.Parallel()

	fixture := retainedLiveServiceFixture(t)
	observation := publicationServiceObservation(
		t,
		domain.JournalCollecting,
		domain.DurableObservationAmbiguousOrMismatch,
		nil,
		[]string{"composite_mismatch"},
		fixture.bundle.Epoch().Value(),
	)
	store := &publicationServiceScriptedStore{}
	store.observe = func() (ports.PublicationObservation, error) { return observation, nil }
	service, err := NewService(store, retainedSchema(t), publicationServiceClock{now: publicationTestTime()}, publicationServiceTestMaxBytes)
	if err != nil {
		t.Fatal(err)
	}

	result, recoverErr := service.Recover(context.Background(), fixture.run)
	publicationServiceRequireFailureClass(t, recoverErr, domain.FailureArtifact)
	if exit := result.Exit(); exit == nil || exit.Code() != domain.ExitArtifactFailure {
		t.Fatalf("corruption recovery exit = %#v, want artifact exit 7", exit)
	}
	if !publicationServiceCallsEqual(store.calls, []string{"observe"}) {
		t.Fatalf("corruption recovery calls = %#v", store.calls)
	}
}
