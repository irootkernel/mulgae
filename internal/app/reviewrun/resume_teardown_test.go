package reviewrun

import (
	"context"
	"errors"
	"testing"
	"time"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/publication"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type resumeTeardownHome struct{ promptLiveHome }

func (resumeTeardownHome) Guide() []byte { return []byte("guide") }

type teardownPinFixture struct {
	dispatched bool
	drained    bool
	closed     bool
	settled    bool
	abortErr   error
}

func (pin *teardownPinFixture) Close() error {
	pin.closed = true
	return nil
}
func (pin *teardownPinFixture) MarkDispatched(context.Context) error {
	pin.dispatched = true
	return nil
}
func (pin *teardownPinFixture) MarkDrained(context.Context) error {
	pin.drained = true
	return nil
}
func (pin *teardownPinFixture) Abort(context.Context) error { return pin.abortErr }

func (pin *teardownPinFixture) Settle(context.Context) error {
	pin.settled = true
	return errors.New("pending verified native termination")
}
func (pin *teardownPinFixture) PinResumeExecution(_ context.Context, _ ports.PublicationRun, parent ResumeParent) (ResumeExecutionPin, *coreapp.LiveCompositeParentMaterial, error) {
	identity, _ := parent.Identity()
	return pin, &coreapp.LiveCompositeParentMaterial{Parent: identity}, nil
}

type teardownResumePublisher struct{ called bool }

func (publisher *teardownResumePublisher) PublishLiveCompositeObserved(context.Context, ports.AnchoredRoot, publication.LiveCompositeCandidate, publication.LifecycleObserver) (publication.PublicationResult, error) {
	publisher.called = true
	return publication.PublicationResult{}, errors.New("unverified teardown reached publication")
}

func TestResumeDiscoveryTeardownRemainsProtectedAndUnsettled(t *testing.T) {
	verifyResumeDiscoveryTeardown(t, nil)
}

func TestResumeAbortPersistenceFailureKeepsOwner(t *testing.T) {
	verifyResumeDiscoveryTeardown(t, errors.New("injected abort persistence failure"))
}

func verifyResumeDiscoveryTeardown(t *testing.T, abortErr error) {
	t.Helper()
	source, input, policy := makeResumeFixture(t, domain.RoleSecurity)
	parent, err := NewResumeParent(input)
	if err != nil {
		t.Fatal(err)
	}
	request, err := NewResumeRequest(ResumeRequestInput{ParentRunID: input.RunID.String()})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 19, 12, 0, 0, 0, time.UTC)
	registry := newAuthorityRegistry(t)
	qualified, err := NewQualifiedRunFactory(authorityQualifier(t, now), qualifierRegistryFactory{registry: registry}, qualifierClock{now: now})
	if err != nil {
		t.Fatal(err)
	}
	build := BuildIdentity{Product: "mulgae", Version: "1.0.0", Module: "github.com/irootkernel/mulgae", VCSRevision: "abc123"}
	authority, err := NewRunAuthorityAdapter(qualified, authorityCandidateSource{err: ports.ErrProviderDiscoveryDrainUnverified}, policy.Planner, build)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, intents, _ := newOwnerTestCoordinator(t)
	neutral, _ := ports.NewAnchoredRoot("/neutral")
	credentials, _ := ports.NewAnchoredRoot("/credentials")
	pin := &teardownPinFixture{abortErr: abortErr}
	publisher := &teardownResumePublisher{}
	var calls []string
	service, err := NewLiveService(LiveDependencies{
		Coordination: coordinator, Sources: source, ReviewerHome: resumeTeardownHome{promptLiveHome{root: neutral}},
		CredentialRoots: []ports.AnchoredRoot{credentials}, Admission: resumeFixturePolicy{policy},
		Clock: serviceClock{}, IDs: &serviceIDs{}, Build: build, Authority: authority,
		Validator: &validation.ReviewValidator{}, Publication: &serviceLivePublisher{t: t},
		Templates: policy.Templates, Common: policy.Common, Diagnostics: &serviceDiagnosticFactory{calls: &calls},
		Detector: &packetDetectorFake{},
		Resume: &ResumeExecutionDependencies{
			Admission: ResumeAdmissionService{Parents: resumeFixtureParent{parent}, Projects: source, Policy: resumeFixturePolicy{policy}},
			Pins:      pin, Publisher: publisher,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.ExecuteResume(t.Context(), request, source.Root())
	if !errors.Is(err, ports.ErrProviderDiscoveryDrainUnverified) || runtimeDiagnosticFailureClass(err) != domain.FailureArtifact ||
		!pin.dispatched || pin.drained || intents.record.LocalDrainState != ports.ReviewLocalDrainUnverified ||
		publisher.called {
		t.Fatalf("unverified teardown gained drain or publication authority: %v, pin=%+v, local=%s", err, pin, intents.record.LocalDrainState)
	}
	wantRelease := abortErr == nil
	if pin.closed != wantRelease || pin.settled != wantRelease || abortErr != nil && !errors.Is(err, abortErr) {
		t.Fatalf("unexpected ownership after abort: pin=%+v, err=%v", pin, err)
	}
	if proof, exists := ProviderRunTerminalReceiptFromError(err); exists || proof.Valid() {
		t.Fatal("discovery failure carried an empty terminal receipt")
	}
}
