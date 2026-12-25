package publication

import (
	"bytes"
	"context"
	"errors"

	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestRunSupportContractRejectsArbitraryPathsAndRejectedSecretBytes(t *testing.T) {
	t.Parallel()

	fixture := retainedLiveServiceFixture(t)
	data := []byte("support")
	for _, value := range []string{
		fixture.run.SessionID().String() + "/" + fixture.run.RunID().String() + "/notes/support.raw",
		fixture.run.SessionID().String() + "/" + fixture.run.RunID().String() + "/excerpts/nested/F001_1.md",
		fixture.run.SessionID().String() + "/" + fixture.run.RunID().String() + "/attempts/not-an-attempt/status.json",
	} {
		path, err := ports.NewSafeRelativePath(value)
		if err != nil {
			t.Fatal(err)
		}
		artifact, err := ports.NewImmutablePublicationArtifact(path, sha256Identifier(data), data)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ports.NewPersistRunSupportArtifactRequest(fixture.run, artifact); err == nil {
			t.Fatalf("arbitrary run-support path %q was accepted", value)
		}
	}
	if _, err := ports.NewCapturedAttemptArtifact(ports.AttemptArtifactStderr, []byte("secret"), true); err == nil {
		t.Fatal("security-rejected secret bytes were accepted")
	}
}

func TestRunSupportContractAcceptsOnlyCanonicalRuntimeInventoryPaths(t *testing.T) {
	t.Parallel()

	fixture := retainedLiveServiceFixture(t)
	data := []byte("runtime inventory")
	base := fixture.run.SessionID().String() + "/" + fixture.run.RunID().String() + "/"
	attemptID := retainedLiveCandidate(t, false).roles[0].attempts[0].id.String()
	cases := []struct {
		path string
		kind ports.RunSupportArtifactKind
	}{
		{base + "target/target.bytes", ports.RunSupportArtifactTargetBytes},
		{base + "target/target-manifest.json", ports.RunSupportArtifactTargetManifest},
		{base + "prompts/" + attemptID + "/001-initial.stdin", ports.RunSupportArtifactPromptStdin},
		{base + "prompts/" + attemptID + "/001-initial.manifest.json", ports.RunSupportArtifactPromptManifest},
		{base + "prompts/" + attemptID + "/002-retry.stdin", ports.RunSupportArtifactPromptStdin},
		{base + "prompts/" + attemptID + "/002-retry.manifest.json", ports.RunSupportArtifactPromptManifest},
	}
	for _, test := range cases {
		path, err := ports.NewSafeRelativePath(test.path)
		if err != nil {
			t.Fatal(err)
		}
		artifact, err := ports.NewImmutablePublicationArtifact(path, sha256Identifier(data), data)
		if err != nil {
			t.Fatal(err)
		}
		request, err := ports.NewPersistRunSupportArtifactRequest(fixture.run, artifact)
		if err != nil || request.Kind() != test.kind {
			t.Fatalf("runtime inventory path %q was not accepted as %q: %v", test.path, test.kind, err)
		}
	}
	for _, value := range []string{
		base + "target/other.bytes",
		base + "prompts/" + attemptID + "/1-initial.stdin",
		base + "prompts/" + attemptID + "/001-initial.json",
	} {
		path, err := ports.NewSafeRelativePath(value)
		if err != nil {
			t.Fatal(err)
		}
		artifact, err := ports.NewImmutablePublicationArtifact(path, sha256Identifier(data), data)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ports.NewPersistRunSupportArtifactRequest(fixture.run, artifact); err == nil {
			t.Fatalf("non-canonical runtime inventory path %q was accepted", value)
		}
	}
}

func TestPublicationVariableSizedSupportPathsUseCanonicalKindPolicy(t *testing.T) {
	t.Parallel()
	candidate := retainedLiveCandidate(t, false)
	base := candidate.sessionID.String() + "/" + candidate.runID.String() + "/"
	attemptID := candidate.roles[0].attempts[0].id.String()
	for _, test := range []struct {
		path string
		want bool
	}{
		{base + "target/target.bytes", true},
		{base + "target/target-manifest.json", true},
		{base + "target/captured-review.json", true},
		{base + "target/blobs/sha256-" + strings.Repeat("a", 64), true},
		{base + "inputs/artist-brief.md", true},
		{base + "inputs/artist-visual-assets.json", true},
		{base + "prompts/" + attemptID + "/001-initial.stdin", true},
		{base + "attempts/" + attemptID + "/invocations/001-initial/stdout.raw", true},
		{base + "attempts/" + attemptID + "/invocations/001-initial/stderr.raw", true},
		{base + "support/index.json", true},
		{base + "prompts/" + attemptID + "/001-initial.manifest.json", false},
		{base + "role-reports/logic.md", false},
		{base + "excerpts/F001.json", false},
	} {
		path, err := ports.NewSafeRelativePath(test.path)
		if err != nil {
			t.Fatal(err)
		}
		if got := publicationVariableSizedSupportPath(path); got != test.want {
			t.Fatalf("publicationVariableSizedSupportPath(%q) = %t, want %t", test.path, got, test.want)
		}
	}
}

func TestRepairedCandidateAndPatchStdoutHaveDistinctCanonicalArtifacts(t *testing.T) {
	t.Parallel()

	candidate := retainedLiveCandidate(t, false)
	attempt := &candidate.roles[0].attempts[0]
	attempt.invocations = append(attempt.invocations, preparedInvocation{
		sequence: 2, purpose: domain.InvocationRepair, state: domain.InvocationSucceeded,
	})
	reconstructed := []byte(`{"schema_version":"mulgae-provider-review-output.v1","findings":[]}`)
	patch := []byte(`{"schema_version":"mulgae-repair-patch.v1","repairs":[]}`)
	repaired, err := ports.NewCapturedAttemptArtifact(ports.AttemptArtifactRepairedCandidate, reconstructed, false)
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := ports.NewCapturedAttemptArtifact(ports.AttemptArtifactStdout, patch, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := candidate.bindAttemptArtifacts([]AttemptArtifactInput{
		{AttemptID: attempt.id, InvocationSequence: 2, Artifact: repaired},
		{AttemptID: attempt.id, InvocationSequence: 2, Artifact: stdout},
	}); err != nil {
		t.Fatal(err)
	}
	bundle, err := candidate.Build(context.Background(), publicationServiceValidator{}, publicationTestReviewID(t), publicationTestTime(), 1)
	if err != nil {
		t.Fatal(err)
	}
	var candidateArtifact, stdoutArtifact []byte
	for _, artifact := range bundle.Excerpts() {
		switch artifact.Path().String() {
		case candidate.sessionID.String() + "/" + candidate.runID.String() + "/attempts/" + attempt.id.String() + "/candidate.repaired.001.json":
			candidateArtifact = artifact.Bytes()
		case candidate.sessionID.String() + "/" + candidate.runID.String() + "/attempts/" + attempt.id.String() + "/invocations/002-repair/stdout.raw":
			stdoutArtifact = artifact.Bytes()
		}
	}
	if !bytes.Equal(candidateArtifact, reconstructed) || !bytes.Equal(stdoutArtifact, patch) ||
		bytes.Equal(candidateArtifact, stdoutArtifact) {
		t.Fatalf("repaired candidate and patch stdout artifacts are not distinct: candidate=%q stdout=%q", candidateArtifact, stdoutArtifact)
	}
}

func TestChildPublicationContextRejectsInvalidTruthTable(t *testing.T) {
	t.Parallel()

	runID, err := domain.ParseRunID("r_019f596a-cf81-7c67-b265-f37053d51ccf")
	if err != nil {
		t.Fatal(err)
	}
	reviewID, err := domain.ParseReviewID("019f596a-cf83-7c67-b265-f37053d51ccf")
	if err != nil {
		t.Fatal(err)
	}
	finding := "F001"
	if _, err := NewChildPublicationContext(domain.RunTypeFollowup, runID, runID, reviewID, nil, nil, nil); err == nil {
		t.Fatal("followup without finding was accepted")
	}
	if _, err := NewChildPublicationContext(domain.RunTypeDelta, runID, runID, reviewID, nil, &finding, nil); err == nil {
		t.Fatal("delta with finding was accepted")
	}
	if _, err := NewChildPublicationContext(domain.RunTypeRerun, runID, runID, reviewID, nil, nil, nil); err == nil {
		t.Fatal("rerun without replay mode was accepted")
	}
	replay := ReplayModeExact
	if _, err := NewChildPublicationContext(domain.RunTypeRerun, runID, runID, reviewID, nil, nil, &replay); err == nil {
		t.Fatal("rerun without exact source attempt was accepted")
	}
	attempt, err := domain.ParseAttemptID("a_019f596a-d048-79e7-b2b7-59822f012273")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewChildPublicationContext(domain.RunTypeDelta, runID, runID, reviewID, &attempt, nil, nil); err == nil {
		t.Fatal("delta with a rerun source attempt was accepted")
	}
}

const publicationServiceTestMaxBytes int64 = 8 << 20

func TestNewServiceRejectsNilAndTypedNilDependencies(t *testing.T) {
	t.Parallel()

	validator := publicationServiceValidator{}
	clock := publicationServiceClock{now: time.Date(2026, time.July, 16, 12, 0, 0, 0, time.UTC)}
	if service, err := NewService(nil, validator, clock, publicationServiceTestMaxBytes); err == nil || service != nil {
		t.Fatalf("NewService(nil, ...) = (%#v, %v), want nil service and error", service, err)
	}
	var typedNil *publicationServiceStore
	if service, err := NewService(typedNil, validator, clock, publicationServiceTestMaxBytes); err == nil || service != nil {
		t.Fatalf("NewService(typed nil, ...) = (%#v, %v), want nil service and error", service, err)
	}
	if service, err := NewService(&publicationServiceStore{}, validator, clock, 0); err == nil || service != nil {
		t.Fatalf("NewService(zero cap) = (%#v, %v), want nil service and error", service, err)
	}
}

type publicationServiceValidator struct{}

func (publicationServiceValidator) Validate(context.Context, ports.AssetID, []byte) error { return nil }

type publicationServiceClock struct{ now time.Time }

func (clock publicationServiceClock) Now() time.Time { return clock.now }

type publicationServiceStore struct{ issueCalls int }

func (store *publicationServiceStore) IssueReviewID(context.Context, ports.IssueReviewIDRequest) (ports.IssuedReviewID, error) {
	store.issueCalls++
	return ports.IssuedReviewID{}, errors.New("unexpected issue")
}

func (*publicationServiceStore) ResolveRun(context.Context, ports.ResolvePublicationRunRequest) (ports.PublicationRun, error) {
	return ports.PublicationRun{}, errors.New("unexpected resolve")
}

func (*publicationServiceStore) ObserveRun(context.Context, ports.ObserveRunRequest) (ports.PublicationObservation, error) {
	return ports.PublicationObservation{}, errors.New("unexpected observe")
}

func (*publicationServiceStore) PersistAuxiliaryArtifact(context.Context, ports.PersistAuxiliaryArtifactRequest) (ports.PersistAuxiliaryArtifactResult, error) {
	return ports.PersistAuxiliaryArtifactResult{}, errors.New("unexpected auxiliary persistence")
}

func (*publicationServiceStore) ReadAuxiliaryArtifact(context.Context, ports.ReadAuxiliaryArtifactRequest) (ports.ImmutablePublicationArtifact, error) {
	return ports.ImmutablePublicationArtifact{}, errors.New("unexpected auxiliary read")
}

func (*publicationServiceStore) InstallFinalReview(context.Context, ports.PublicationRun, ports.FinalReviewArtifact) (ports.SecureWriteReceipt, error) {
	return ports.SecureWriteReceipt{}, errors.New("unexpected install")
}

func (*publicationServiceStore) CommitPublication(context.Context, ports.CommitCompositeRequest) (ports.SecureWriteReceipt, error) {
	return ports.SecureWriteReceipt{}, errors.New("unexpected commit")
}

func (*publicationServiceStore) ReadCommittedSnapshot(context.Context, ports.ReadCommittedSnapshotRequest) (ports.CommittedPublicationSnapshot, error) {
	return ports.CommittedPublicationSnapshot{}, errors.New("unexpected snapshot")
}

var _ ports.PublicationStore = (*publicationServiceStore)(nil)

type publicationServiceFailingValidator struct{}

func (publicationServiceFailingValidator) Validate(context.Context, ports.AssetID, []byte) error {
	return errors.New("schema rejected final candidate")
}

type publicationServiceFailAfterPreflightValidator struct {
	calls int
}

func (validator *publicationServiceFailAfterPreflightValidator) Validate(context.Context, ports.AssetID, []byte) error {
	validator.calls++
	if validator.calls > 2 {
		return errors.New("issued publication build rejected")
	}
	return nil
}

type publicationServiceClassifiedFailure struct {
	class domain.FailureClass
}

func (failure publicationServiceClassifiedFailure) Error() string {
	return "classified publication failure"
}

func (failure publicationServiceClassifiedFailure) PublicationFailureClass() domain.FailureClass {
	return failure.class
}

type publicationServiceFixture struct {
	root      ports.AnchoredRoot
	run       ports.PublicationRun
	candidate PreparedCandidate
	issued    ports.IssuedReviewID
	bundle    PublicationBundle
}

type publicationServiceScriptedStore struct {
	calls          []string
	issueRequests  []ports.IssueReviewIDRequest
	installedFinal []ports.FinalReviewArtifact
	commitRequests []ports.CommitCompositeRequest

	issue            func(ports.IssueReviewIDRequest) (ports.IssuedReviewID, error)
	observe          func() (ports.PublicationObservation, error)
	persistAuxiliary func(ports.PersistAuxiliaryArtifactRequest) (ports.PersistAuxiliaryArtifactResult, error)
	readAuxiliary    func(ports.ReadAuxiliaryArtifactRequest) (ports.ImmutablePublicationArtifact, error)
	install          func(ports.PublicationRun, ports.FinalReviewArtifact) (ports.SecureWriteReceipt, error)
	commit           func(ports.CommitCompositeRequest) (ports.SecureWriteReceipt, error)
	snapshot         func() (ports.CommittedPublicationSnapshot, error)
	withNextEpoch    func(context.Context, ports.AnchoredRoot, func(context.Context, uint64) error) error
}

type publicationLifecycleRecorder struct {
	events      []LifecycleEvent
	failOn      LifecycleEvent
	diagnostics []FailureDiagnostic
}

func (recorder *publicationLifecycleRecorder) ObservePublicationLifecycle(_ context.Context, observation LifecycleObservation) error {
	event := observation.Event()
	recorder.events = append(recorder.events, event)
	if diagnostic, ok := observation.FailureDiagnostic(); ok {
		recorder.diagnostics = append(recorder.diagnostics, diagnostic)
	}
	if event == recorder.failOn {
		return errors.New("diagnostic persistence unavailable")
	}
	return nil
}

func (recorder *publicationLifecycleRecorder) requireEvents(t *testing.T, want ...LifecycleEvent) {
	t.Helper()
	if len(recorder.events) != len(want) {
		t.Fatalf("lifecycle events = %#v, want %#v", recorder.events, want)
	}
	for index := range want {
		if recorder.events[index] != want[index] {
			t.Fatalf("lifecycle event %d = %q, want %q", index, recorder.events[index], want[index])
		}
	}
}

func (store *publicationServiceScriptedStore) WithNextPublicationEpoch(
	ctx context.Context,
	root ports.AnchoredRoot,
	publish func(context.Context, uint64) error,
) error {
	store.calls = append(store.calls, "next_epoch")
	if store.withNextEpoch == nil {
		return errors.New("unexpected next epoch transaction")
	}
	return store.withNextEpoch(ctx, root, publish)
}

func (store *publicationServiceScriptedStore) IssueReviewID(_ context.Context, request ports.IssueReviewIDRequest) (ports.IssuedReviewID, error) {
	store.calls = append(store.calls, "issue")
	store.issueRequests = append(store.issueRequests, request)
	if store.issue == nil {
		return ports.IssuedReviewID{}, errors.New("unexpected issue")
	}
	return store.issue(request)
}

func (store *publicationServiceScriptedStore) ResolveRun(context.Context, ports.ResolvePublicationRunRequest) (ports.PublicationRun, error) {
	store.calls = append(store.calls, "resolve")
	return ports.PublicationRun{}, errors.New("unexpected resolve")
}

func (store *publicationServiceScriptedStore) ObserveRun(_ context.Context, _ ports.ObserveRunRequest) (ports.PublicationObservation, error) {
	store.calls = append(store.calls, "observe")
	if store.observe == nil {
		return ports.PublicationObservation{}, errors.New("unexpected observe")
	}
	return store.observe()
}

func (store *publicationServiceScriptedStore) PersistAuxiliaryArtifact(_ context.Context, request ports.PersistAuxiliaryArtifactRequest) (ports.PersistAuxiliaryArtifactResult, error) {
	store.calls = append(store.calls, "auxiliary")
	if store.persistAuxiliary == nil {
		return ports.PersistAuxiliaryArtifactResult{}, errors.New("unexpected auxiliary persistence")
	}
	return store.persistAuxiliary(request)
}

func (store *publicationServiceScriptedStore) ReadAuxiliaryArtifact(_ context.Context, request ports.ReadAuxiliaryArtifactRequest) (ports.ImmutablePublicationArtifact, error) {
	store.calls = append(store.calls, "read_auxiliary")
	if store.readAuxiliary == nil {
		return ports.ImmutablePublicationArtifact{}, errors.New("unexpected auxiliary read")
	}
	return store.readAuxiliary(request)
}

func (store *publicationServiceScriptedStore) InstallFinalReview(_ context.Context, run ports.PublicationRun, final ports.FinalReviewArtifact) (ports.SecureWriteReceipt, error) {
	store.calls = append(store.calls, "install")
	store.installedFinal = append(store.installedFinal, final)
	if store.install == nil {
		return ports.SecureWriteReceipt{}, errors.New("unexpected install")
	}
	return store.install(run, final)
}

func (store *publicationServiceScriptedStore) CommitPublication(_ context.Context, request ports.CommitCompositeRequest) (ports.SecureWriteReceipt, error) {
	store.calls = append(store.calls, "commit")
	store.commitRequests = append(store.commitRequests, request)
	if store.commit == nil {
		return ports.SecureWriteReceipt{}, errors.New("unexpected commit")
	}
	return store.commit(request)
}

func (store *publicationServiceScriptedStore) ReadCommittedSnapshot(context.Context, ports.ReadCommittedSnapshotRequest) (ports.CommittedPublicationSnapshot, error) {
	store.calls = append(store.calls, "snapshot")
	if store.snapshot == nil {
		return ports.CommittedPublicationSnapshot{}, errors.New("unexpected snapshot")
	}
	return store.snapshot()
}

var _ ports.PublicationStore = (*publicationServiceScriptedStore)(nil)

func publicationServiceRequireFailureClass(t *testing.T, err error, want domain.FailureClass) {
	t.Helper()

	var failure *domain.Failure
	if !errors.As(err, &failure) {
		t.Fatalf("error %v is not a typed publication failure", err)
	}
	if failure.Class() != want {
		t.Fatalf("failure class = %q, want %q", failure.Class(), want)
	}
}
