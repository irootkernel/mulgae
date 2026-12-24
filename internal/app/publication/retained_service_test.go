package publication

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func retainedLiveServiceFixture(t *testing.T) publicationServiceFixture {
	t.Helper()
	return retainedLiveFindingServiceFixture(t, false)
}

func retainedLiveFindingServiceFixture(t *testing.T, withFinding bool) publicationServiceFixture {
	t.Helper()
	candidate := retainedLiveCandidate(t, withFinding)
	root, err := ports.NewAnchoredRoot("/private/retained-live-service")
	if err != nil {
		t.Fatal(err)
	}
	run, err := ports.NewPublicationRun(root, candidate.SessionID(), candidate.RunID())
	if err != nil {
		t.Fatal(err)
	}
	issued, err := ports.NewIssuedReviewID(publicationIssuedReviewID(t), candidate.ValidatedCandidateSHA256())
	if err != nil {
		t.Fatal(err)
	}
	live := PreparedLiveCandidate{candidate: candidate}
	if !live.Valid() || candidate.target.live == nil || len(candidate.capturedArchive) != 0 || withFinding && len(candidate.findings) != 1 {
		t.Fatal("live fixture positive admission failed")
	}
	bundle, err := live.Build(context.Background(), retainedSchema(t), issued.ReviewID(), publicationTestTime(), 1)
	if err != nil {
		t.Fatal(err)
	}
	return publicationServiceFixture{root: root, run: run, candidate: candidate, issued: issued, bundle: bundle}
}

type retainedLiveServiceStore struct {
	*publicationServiceScriptedStore
	initial bool
}

func (store *retainedLiveServiceStore) ObserveRun(ctx context.Context, request ports.ObserveRunRequest) (ports.PublicationObservation, error) {
	if !store.initial {
		store.initial = true
		store.calls = append(store.calls, "observe_live_start")
		return ports.NewPublicationObservation(domain.JournalCollecting, domain.DurableObservationP0None, nil, nil, 1)
	}
	return store.publicationServiceScriptedStore.ObserveRun(ctx, request)
}

type retainedFailAfterSchema struct {
	base  *retainedRecordingSchema
	calls int
}

func (validator *retainedFailAfterSchema) Validate(ctx context.Context, id ports.AssetID, raw []byte) error {
	if err := validator.base.Validate(ctx, id, raw); err != nil {
		return err
	}
	validator.calls++
	if validator.calls > 2 {
		return errors.New("issued publication build rejected")
	}
	return nil
}

func publishRetainedLive(t *testing.T, service *Service, ctx context.Context, fixture publicationServiceFixture, observers ...LifecycleObserver) (PublicationResult, error) {
	t.Helper()
	store, ok := service.store.(*publicationServiceScriptedStore)
	if !ok {
		t.Fatal("expected original scripted store")
	}
	service.store = &retainedLiveServiceStore{publicationServiceScriptedStore: store}
	if store.withNextEpoch == nil {
		store.withNextEpoch = func(commitCtx context.Context, root ports.AnchoredRoot, publish func(context.Context, uint64) error) error {
			if root != fixture.root {
				t.Fatal("live epoch transaction rebound artifact root")
			}
			return publish(commitCtx, fixture.bundle.Epoch().Value())
		}
	}
	if len(observers) == 1 {
		return service.PublishLiveNextObserved(ctx, fixture.root, PreparedLiveCandidate{candidate: fixture.candidate}, observers[0])
	}
	return service.PublishLiveNext(ctx, fixture.root, PreparedLiveCandidate{candidate: fixture.candidate})
}

func retainedLiveCallsEqual(actual, want []string) bool {
	expected := append([]string{"next_epoch", "observe_live_start"}, want...)
	return publicationServiceCallsEqual(actual, expected)
}

func TestRetainedLivePublishPersistsAndPublishesInDurableOrder(t *testing.T) {
	t.Parallel()

	fixture := retainedLiveServiceFixture(t)
	store := newPublicationServiceHappyStore(t, fixture)
	service, err := NewService(store, retainedSchema(t), publicationServiceClock{now: publicationTestTime()}, publicationServiceTestMaxBytes)
	if err != nil {
		t.Fatal(err)
	}

	result, err := publishRetainedLive(t, service, context.Background(), fixture)
	if err != nil {
		t.Fatal(err)
	}
	if !retainedLiveCallsEqual(store.calls, publicationServiceExpectedPersistCalls(fixture, "install", "commit", "observe")) {
		t.Fatalf("publication calls = %#v", store.calls)
	}
	if len(store.installedFinal) != 1 ||
		!bytes.Equal(store.installedFinal[0].Bytes(), fixture.bundle.Final().Bytes()) ||
		store.installedFinal[0].Identity() != fixture.bundle.Final().Identity() {
		t.Fatal("final installation did not retain the issued final bytes")
	}
	if reviewID, ok := result.IssuedReviewID(); !ok || reviewID != fixture.issued {
		t.Fatalf("IssuedReviewID() = (%#v, %t), want (%#v, true)", reviewID, ok, fixture.issued)
	}
	if final, ok := result.Final(); !ok || final != fixture.bundle.Final().Identity() {
		t.Fatalf("Final() = (%#v, %t), want (%#v, true)", final, ok, fixture.bundle.Final().Identity())
	}
	if result.Decision().Authority() != domain.PublicationAuthorityP2 {
		t.Fatalf("authority = %q, want P2", result.Decision().Authority())
	}
}

func TestRetainedLivePublishRejectsIssuanceError(t *testing.T) {
	t.Parallel()

	fixture := retainedLiveServiceFixture(t)
	store := newPublicationServiceHappyStore(t, fixture)
	store.issue = func(ports.IssueReviewIDRequest) (ports.IssuedReviewID, error) {
		return fixture.issued, errors.New("issuance failed")
	}
	service, err := NewService(store, retainedSchema(t), publicationServiceClock{now: publicationTestTime()}, publicationServiceTestMaxBytes)
	if err != nil {
		t.Fatal(err)
	}

	_, err = publishRetainedLive(t, service, context.Background(), fixture)
	publicationServiceRequireFailureClass(t, err, domain.FailureArtifact)
	if !retainedLiveCallsEqual(store.calls, []string{"issue"}) {
		t.Fatalf("issuance failure calls = %#v", store.calls)
	}
}

func TestRetainedLivePublishPreventsP2WhenPersistedRunSupportCannotBeRead(t *testing.T) {
	t.Parallel()

	fixture := retainedLiveFindingServiceFixture(t, true)
	store := newPublicationServiceHappyStore(t, fixture)
	store.readAuxiliary = func(ports.ReadAuxiliaryArtifactRequest) (ports.ImmutablePublicationArtifact, error) {
		return ports.ImmutablePublicationArtifact{}, errors.New("run support artifact is absent")
	}
	service, err := NewService(
		store,
		retainedSchema(t),
		publicationServiceClock{now: publicationTestTime()},
		publicationServiceTestMaxBytes,
	)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := publishRetainedLive(t, service, context.Background(), fixture); err == nil {
		t.Fatal("Publish committed P2 with missing run support")
	}
	if want := []string{"issue", "auxiliary", "read_auxiliary"}; !retainedLiveCallsEqual(store.calls, want) {
		t.Fatalf("calls = %#v, want %#v", store.calls, want)
	}
}

func TestRetainedLivePublishRejectsInstallAndCommitReceiptLengthMismatches(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		inject func(*publicationServiceScriptedStore, publicationServiceFixture)
	}{
		{
			name: "install",
			inject: func(store *publicationServiceScriptedStore, fixture publicationServiceFixture) {
				store.install = func(_ ports.PublicationRun, final ports.FinalReviewArtifact) (ports.SecureWriteReceipt, error) {
					return ports.NewSecureWriteReceipt(
						fixture.root,
						final.Identity().Path(),
						final.Identity().SHA256(),
						int64(len(final.Bytes())+1),
						"publication",
						[]string{"publication_final_install"},
					)
				}
			},
		},
		{
			name: "commit",
			inject: func(store *publicationServiceScriptedStore, fixture publicationServiceFixture) {
				store.commit = func(request ports.CommitCompositeRequest) (ports.SecureWriteReceipt, error) {
					return ports.NewSecureWriteReceipt(
						fixture.root,
						request.Manifest().Path(),
						request.Manifest().SHA256(),
						int64(len(request.Manifest().Bytes())+1),
						"publication",
						[]string{"publication_manifest"},
					)
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := retainedLiveServiceFixture(t)
			store := newPublicationServiceHappyStore(t, fixture)
			test.inject(store, fixture)
			service, err := NewService(
				store,
				retainedSchema(t),
				publicationServiceClock{now: publicationTestTime()},
				publicationServiceTestMaxBytes,
			)
			if err != nil {
				t.Fatal(err)
			}

			_, err = publishRetainedLive(t, service, context.Background(), fixture)
			publicationServiceRequireFailureClass(t, err, domain.FailureArtifact)
		})
	}
}

func TestRetainedLivePublishStopsAtCancellationBoundaryAfterIDIssuance(t *testing.T) {
	t.Parallel()

	fixture := retainedLiveServiceFixture(t)
	store := newPublicationServiceHappyStore(t, fixture)
	ctx, cancel := context.WithCancel(context.Background())
	store.issue = func(ports.IssueReviewIDRequest) (ports.IssuedReviewID, error) {
		cancel()
		return fixture.issued, nil
	}
	service, err := NewService(store, retainedSchema(t), publicationServiceClock{now: publicationTestTime()}, publicationServiceTestMaxBytes)
	if err != nil {
		t.Fatal(err)
	}

	_, err = publishRetainedLive(t, service, ctx, fixture)
	publicationServiceRequireFailureClass(t, err, domain.FailureCancelled)
	if !retainedLiveCallsEqual(store.calls, []string{"issue"}) {
		t.Fatalf("publication calls after cancellation = %#v", store.calls)
	}
}

func TestRetainedLiveObservedReportsDurableLifecycle(t *testing.T) {
	t.Parallel()

	fixture := retainedLiveServiceFixture(t)
	store := newPublicationServiceHappyStore(t, fixture)
	store.withNextEpoch = func(ctx context.Context, root ports.AnchoredRoot, publish func(context.Context, uint64) error) error {
		return publish(ctx, fixture.bundle.Epoch().Value())
	}
	service, err := NewService(store, retainedSchema(t), publicationServiceClock{now: publicationTestTime()}, publicationServiceTestMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	observer := &publicationLifecycleRecorder{}

	result, err := publishRetainedLive(t, service, context.Background(), fixture, observer)
	if err != nil {
		t.Fatal(err)
	}
	if result.Decision().Authority() != domain.PublicationAuthorityP2 {
		t.Fatalf("authority = %q, want P2", result.Decision().Authority())
	}
	observer.requireEvents(t, LifecyclePreparationStarted, LifecycleStaged, LifecycleInstalled, LifecycleCommitted)
}

func TestRetainedLiveObservedPersistenceFailureStopsBeforeInstall(t *testing.T) {
	t.Parallel()

	fixture := retainedLiveServiceFixture(t)
	store := newPublicationServiceHappyStore(t, fixture)
	store.withNextEpoch = func(ctx context.Context, root ports.AnchoredRoot, publish func(context.Context, uint64) error) error {
		return publish(ctx, fixture.bundle.Epoch().Value())
	}
	service, err := NewService(store, retainedSchema(t), publicationServiceClock{now: publicationTestTime()}, publicationServiceTestMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	observer := &publicationLifecycleRecorder{failOn: LifecycleStaged}

	returned, err := publishRetainedLive(t, service, context.Background(), fixture, observer)
	if err == nil {
		t.Fatal("PublishNextObserved succeeded after lifecycle persistence failure")
	}
	publicationServiceRequireFailureClass(t, err, domain.FailureArtifact)
	if diagnostic, ok := FailureDiagnosticFromError(err); ok {
		t.Fatalf("diagnostic persistence failure was misclassified as publication failure: %#v", diagnostic)
	}
	if returned.Decision().Authority() != "" {
		t.Fatalf("returned authority = %q, want no successful result alongside error", returned.Decision().Authority())
	}
	observer.requireEvents(t, LifecyclePreparationStarted, LifecycleStaged, LifecycleFailed)
	for _, call := range store.calls {
		if call == "install" {
			t.Fatal("publication installed a final after staged lifecycle persistence failed")
		}
	}
}

func TestRetainedLiveObservedClassifiesStoreLockFailure(t *testing.T) {
	t.Parallel()

	fixture := retainedLiveServiceFixture(t)
	store := newPublicationServiceHappyStore(t, fixture)
	store.withNextEpoch = func(context.Context, ports.AnchoredRoot, func(context.Context, uint64) error) error {
		return errors.New("lock unavailable at /private/store")
	}
	service, err := NewService(store, retainedSchema(t), publicationServiceClock{now: publicationTestTime()}, publicationServiceTestMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	observer := &publicationLifecycleRecorder{}

	if _, err := publishRetainedLive(t, service, context.Background(), fixture, observer); err == nil {
		t.Fatal("PublishNextObserved succeeded after store lock failure")
	}
	observer.requireEvents(t, LifecycleFailed)
	if len(observer.diagnostics) != 1 {
		t.Fatalf("failure diagnostics = %#v, want one", observer.diagnostics)
	}
	diagnostic := observer.diagnostics[0]
	if diagnostic.Phase() != domain.DiagnosticPhasePublicationStoreLock ||
		diagnostic.Cause() != domain.DiagnosticCausePublicationStoreLockFailed ||
		strings.Contains(diagnostic.Failure(), "/private/store") {
		t.Fatalf("failure diagnostic = %#v, want redacted store-lock classification", diagnostic)
	}
}

func TestRetainedLiveObservedClassifiesInstallationFailure(t *testing.T) {
	t.Parallel()

	fixture := retainedLiveServiceFixture(t)
	store := newPublicationServiceHappyStore(t, fixture)
	store.withNextEpoch = func(ctx context.Context, root ports.AnchoredRoot, publish func(context.Context, uint64) error) error {
		return publish(ctx, fixture.bundle.Epoch().Value())
	}
	store.install = func(ports.PublicationRun, ports.FinalReviewArtifact) (ports.SecureWriteReceipt, error) {
		return ports.SecureWriteReceipt{}, errors.New("installation failed at /private/store")
	}
	service, err := NewService(store, retainedSchema(t), publicationServiceClock{now: publicationTestTime()}, publicationServiceTestMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	observer := &publicationLifecycleRecorder{}

	if _, err := publishRetainedLive(t, service, context.Background(), fixture, observer); err == nil {
		t.Fatal("PublishNextObserved succeeded after installation failure")
	}
	observer.requireEvents(t, LifecyclePreparationStarted, LifecycleStaged, LifecycleFailed)
	if len(observer.diagnostics) != 1 {
		t.Fatalf("failure diagnostics = %#v, want one", observer.diagnostics)
	}
	diagnostic := observer.diagnostics[0]
	if diagnostic.Phase() != domain.DiagnosticPhasePublicationInstallation ||
		diagnostic.Cause() != domain.DiagnosticCausePublicationInstallationFailed ||
		strings.Contains(diagnostic.Failure(), "/private/store") {
		t.Fatalf("failure diagnostic = %#v, want redacted installation classification", diagnostic)
	}
}

func TestRetainedLiveObservedCommittedPersistenceFailureRetainsP2Evidence(t *testing.T) {
	t.Parallel()

	fixture := retainedLiveServiceFixture(t)
	store := newPublicationServiceHappyStore(t, fixture)
	store.withNextEpoch = func(ctx context.Context, root ports.AnchoredRoot, publish func(context.Context, uint64) error) error {
		return publish(ctx, fixture.bundle.Epoch().Value())
	}
	service, err := NewService(store, retainedSchema(t), publicationServiceClock{now: publicationTestTime()}, publicationServiceTestMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	observer := &publicationLifecycleRecorder{failOn: LifecycleCommitted}

	returned, err := publishRetainedLive(t, service, context.Background(), fixture, observer)
	if err == nil {
		t.Fatal("PublishNextObserved succeeded after committed lifecycle persistence failure")
	}
	publicationServiceRequireFailureClass(t, err, domain.FailureArtifact)
	if returned.Decision().Authority() != "" {
		t.Fatalf("returned authority = %q, want failure result kept only as error evidence", returned.Decision().Authority())
	}
	committed, ok := committedPublicationResultFromError(err)
	if !ok || committed.Decision().Authority() != domain.PublicationAuthorityP2 {
		t.Fatalf("committed result = (%#v, %t), want retained P2 evidence", committed, ok)
	}
	snapshot, hasSnapshot := committed.Snapshot()
	if !hasSnapshot || !snapshot.Valid() || snapshot.Final().Identity() != fixture.bundle.Final().Identity() ||
		snapshot.Manifest().Path() != fixture.bundle.Manifest().Path() || snapshot.Manifest().SHA256() != fixture.bundle.Manifest().SHA256() {
		t.Fatal("committed diagnostic failure did not retain the authoritative snapshot")
	}
	manifestPath, hasManifestPath := CommittedPublicationManifestPathFromError(err)
	if !hasManifestPath || manifestPath != fixture.bundle.Manifest().Path() {
		t.Fatalf("committed manifest path = (%q, %t), want (%q, true)", manifestPath.String(), hasManifestPath, fixture.bundle.Manifest().Path().String())
	}
	observer.requireEvents(t, LifecyclePreparationStarted, LifecycleStaged, LifecycleInstalled, LifecycleCommitted)
}
