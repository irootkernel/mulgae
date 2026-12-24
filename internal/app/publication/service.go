package publication

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"time"

	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// Service owns publication ordering and recovery classification. PublicationStore
// owns mechanics and single-manifest atomic P2 observation.
type Service struct {
	store     ports.PublicationStore
	validator SchemaValidator
	clock     ports.Clock
	maxBytes  int64
}

type publicationCandidate interface {
	Valid() bool
	SessionID() domain.SessionID
	RunID() domain.RunID
	ValidatedCandidateSHA256() string
	Build(context.Context, SchemaValidator, domain.ReviewID, time.Time, uint64) (PublicationBundle, error)
}

// PublicationResult is a defensive result of a completed P2 publication or a
// recovery observation that must resume collection. Snapshot is present only
// when P2 is authoritative.
type PublicationResult struct {
	issued           *ports.IssuedReviewID
	final            *ports.FinalReviewIdentity
	decision         domain.PublicationDecision
	exit             *domain.OperationalExitDecision
	snapshot         *ports.CommittedPublicationSnapshot
	supportArtifacts []RunSupportArtifactIdentity
}

// IssuedReviewID returns the post-validation issued ID when this invocation
// created one. Recovery never invents an ID.
func (result PublicationResult) IssuedReviewID() (ports.IssuedReviewID, bool) {
	if result.issued == nil {
		return ports.IssuedReviewID{}, false
	}
	return *result.issued, true
}

// Final returns the immutable final identity when it is known.
func (result PublicationResult) Final() (ports.FinalReviewIdentity, bool) {
	if result.final == nil {
		return ports.FinalReviewIdentity{}, false
	}
	return *result.final, true
}

// Decision returns the app-owned durable classification.
func (result PublicationResult) Decision() domain.PublicationDecision { return result.decision }

// Exit returns the optional exact domain-reduced terminal exit decision.
func (result PublicationResult) Exit() *domain.OperationalExitDecision {
	if result.exit == nil {
		return nil
	}
	exit := *result.exit
	return &exit
}

// TerminalExit returns the terminal exit decision only when this result can
// project one. Normal content exits 0, 1, and 4 are available only from P2.
func (result PublicationResult) TerminalExit() (domain.OperationalExitDecision, bool) {
	if result.exit == nil {
		return domain.OperationalExitDecision{}, false
	}
	return *result.exit, true
}

// Snapshot returns the exact P2 snapshot with defensive byte accessors.
func (result PublicationResult) Snapshot() (ports.CommittedPublicationSnapshot, bool) {
	if result.snapshot == nil {
		return ports.CommittedPublicationSnapshot{}, false
	}
	return *result.snapshot, true
}

// PersistedRunSupportArtifacts returns defensive copies of the exact support
// artifact identities persisted and re-read by this invocation before P2.
func (result PublicationResult) PersistedRunSupportArtifacts() []RunSupportArtifactIdentity {
	return append([]RunSupportArtifactIdentity(nil), result.supportArtifacts...)
}

// PromptManifestArtifact returns the exact persisted prompt-manifest identity
// for one attempt invocation.
func (result PublicationResult) PromptManifestArtifact(
	attemptID domain.AttemptID,
	invocationSequence uint64,
) (RunSupportArtifactIdentity, bool) {
	if result.decision.Authority() != domain.PublicationAuthorityP2 || invocationSequence == 0 {
		return RunSupportArtifactIdentity{}, false
	}
	var match RunSupportArtifactIdentity
	for _, identity := range result.supportArtifacts {
		artifactAttemptID, artifactSequence, ok := identity.promptManifestBinding()
		if !ok || artifactAttemptID != attemptID || artifactSequence != invocationSequence {
			continue
		}
		if match.valid() {
			return RunSupportArtifactIdentity{}, false
		}
		match = identity
	}
	if !match.valid() {
		return RunSupportArtifactIdentity{}, false
	}
	return match, true
}

// NewService constructs a publication service.
func NewService(
	store ports.PublicationStore,
	validator SchemaValidator,
	clock ports.Clock,
	maxBytes int64,
) (*Service, error) {
	if nilPublicationDependency(store) {
		return nil, fmt.Errorf("publication service: publication store is required")
	}
	if nilPublicationDependency(validator) {
		return nil, fmt.Errorf("publication service: schema validator is required")
	}
	if nilPublicationDependency(clock) {
		return nil, fmt.Errorf("publication service: clock is required")
	}
	if maxBytes <= 0 {
		return nil, fmt.Errorf("publication service: max bytes must be positive")
	}
	return &Service{store: store, validator: validator, clock: clock, maxBytes: maxBytes}, nil
}

func (service *Service) publishNextCandidate(
	ctx context.Context,
	artifactRoot ports.AnchoredRoot,
	candidate publicationCandidate,
	observer LifecycleObserver,
) (result PublicationResult, err error) {
	p2Committed := false
	defer func() {
		if err == nil || observer == nil || p2Committed {
			return
		}
		if observationErr := observePublicationLifecycle(ctx, observer, LifecycleFailed, err); observationErr != nil {
			result = PublicationResult{}
			err = errors.Join(err, observationErr)
		}
	}()
	if service == nil {
		return PublicationResult{}, fmt.Errorf("publish next: nil service")
	}
	if err := service.ready(ctx, "publish-next.validate"); err != nil {
		return PublicationResult{}, err
	}
	if !artifactRoot.Valid() || !candidate.Valid() {
		return PublicationResult{}, publicationFailure("publish-next.validate", domain.FailureConfiguration, "invalid publication input", nil)
	}
	committer, ok := service.store.(ports.PublicationEpochCommitStore)
	if !ok {
		return PublicationResult{}, publicationFailure("publish-next.validate", domain.FailureConfiguration, "publication store does not support atomic epoch commits", nil)
	}

	called := false
	err = committer.WithNextPublicationEpoch(ctx, artifactRoot, func(commitCtx context.Context, epoch uint64) error {
		if called {
			return publicationFailure("publish-next.commit", domain.FailureArtifact, "publication store invoked epoch commit callback more than once", nil)
		}
		called = true
		if commitCtx == nil {
			return publicationFailure("publish-next.commit", domain.FailureConfiguration, "publication store supplied nil commit context", nil)
		}
		if epoch == 0 {
			return publicationFailure("publish-next.commit", domain.FailureArtifact, "publication store supplied zero epoch", nil)
		}
		published, publishErr := service.publishCandidate(commitCtx, artifactRoot, candidate, epoch, observer)
		if publishErr != nil {
			if live, ok := candidate.(LiveCompositeCandidate); ok {
				publishErr = errors.Join(publishErr, service.abortLiveComposite(commitCtx, artifactRoot, live))
			}
			return publishErr
		}
		result = published
		return nil
	})
	if err != nil {
		var classified *domain.Failure
		if !errors.As(err, &classified) {
			err = service.storeFailure(ctx, "publish-next.lock", "publication store lock failed", err)
		}
		return PublicationResult{}, fmt.Errorf("publish next: %w", err)
	}
	if !called {
		return PublicationResult{}, publicationFailure("publish-next.commit", domain.FailureArtifact, "publication store did not commit an epoch", nil)
	}
	if result.Decision().Authority() == domain.PublicationAuthorityP2 {
		p2Committed = true
		if err := observePublicationLifecycle(ctx, observer, LifecycleCommitted, nil); err != nil {
			return PublicationResult{}, newCommittedDiagnosticFailure(result, err)
		}
	}
	return result, nil
}

func (service *Service) publishCandidate(
	ctx context.Context,
	artifactRoot ports.AnchoredRoot,
	candidate publicationCandidate,
	epoch uint64,
	observer LifecycleObserver,
) (PublicationResult, error) {
	if err := service.ready(ctx, "publish.validate"); err != nil {
		return PublicationResult{}, err
	}
	if !artifactRoot.Valid() || !candidate.Valid() || epoch == 0 {
		return PublicationResult{}, publicationFailure("publish.validate", domain.FailureConfiguration, "invalid publication input", nil)
	}
	run, err := ports.NewPublicationRun(artifactRoot, candidate.SessionID(), candidate.RunID())
	if err != nil {
		return PublicationResult{}, publicationFailure("publish.validate", domain.FailureConfiguration, "invalid publication run", err)
	}
	candidateHash := candidate.ValidatedCandidateSHA256()
	if candidateHash == "" {
		return PublicationResult{}, publicationFailure("publish.validate", domain.FailureConfiguration, "invalid validated candidate", nil)
	}
	if _, isLiveCandidate := candidate.(PreparedLiveCandidate); isLiveCandidate {
		existing, decision, observeErr := service.observe(ctx, run)
		if observeErr != nil {
			return PublicationResult{}, observeErr
		}
		if decision.Authority() == domain.PublicationAuthorityP2 {
			snapshot, ok := existing.CommittedSnapshot()
			if !ok {
				return PublicationResult{}, publicationFailure("publish.validate", domain.FailureArtifact, "committed composition omitted snapshot", nil)
			}
			bound, bindingErr := committedSnapshotValidatedCandidateSHA256(snapshot)
			if bindingErr != nil || bound != candidateHash {
				return PublicationResult{}, publicationFailure("publish.validate", domain.FailureArtifact, "run identity is already bound to different composition inputs", bindingErr)
			}
			return service.p2ResultFromDecision(ctx, run, existing, decision, nil, nil, true)
		}
		if decision.Status() == domain.PublicationCorrupt {
			return service.Recover(ctx, run)
		}
	}
	if err := observePublicationLifecycle(ctx, observer, LifecyclePreparationStarted, nil); err != nil {
		return PublicationResult{}, err
	}
	if err := service.checkpoint(ctx, "publish.preflight"); err != nil {
		return PublicationResult{}, err
	}
	createdAt := service.clock.Now()
	preflightID, err := domain.ParseReviewID("019f596a-d174-7321-b920-c2d312c82cc2")
	if err != nil {
		return PublicationResult{}, publicationFailure("publish.preflight", domain.FailureInternal, "preflight review ID is invalid", err)
	}
	bind := candidate.Build
	if live, ok := candidate.(PreparedLiveCandidate); ok {
		builder, builderErr := newLivePublicationBuilder(live)
		if builderErr != nil {
			return PublicationResult{}, service.classifyBuildFailure(ctx, builderErr)
		}
		bind = builder.bind
	}
	preflightBundle, err := bind(ctx, service.validator, preflightID, createdAt, epoch)
	if err != nil {
		return PublicationResult{}, service.classifyBuildFailure(ctx, err)
	}
	if err := validatePublicationBundleSize(preflightBundle, service.maxBytes); err != nil {
		return PublicationResult{}, publicationFailure("publish.preflight", domain.FailureArtifact, "publication bundle exceeds configured byte limits", err)
	}
	if err := service.checkpoint(ctx, "publish.issue_review_id"); err != nil {
		return PublicationResult{}, err
	}
	issueRequest, err := ports.NewIssueReviewIDRequest(run, candidateHash)
	if err != nil {
		return PublicationResult{}, publicationFailure("publish.issue_review_id", domain.FailureConfiguration, "invalid issuance request", err)
	}
	issued, issueErr := service.store.IssueReviewID(ctx, issueRequest)
	if !issued.Valid() || issued.ValidatedCandidateSHA256() != candidateHash {
		if issueErr != nil {
			return PublicationResult{}, service.storeFailure(ctx, "publish.issue_review_id", "review ID issuance failed without a valid binding", issueErr)
		}
		return PublicationResult{}, publicationFailure("publish.issue_review_id", domain.FailureArtifact, "store returned inconsistent review ID", nil)
	}
	if issueErr != nil {
		return PublicationResult{}, service.storeFailure(ctx, "publish.issue_review_id", "review ID issuance returned an error", issueErr)
	}

	if err := service.checkpoint(ctx, "publish.build"); err != nil {
		return PublicationResult{}, err
	}
	bundle, err := bind(ctx, service.validator, issued.ReviewID(), createdAt, epoch)
	if err != nil {
		return PublicationResult{}, service.classifyBuildFailure(ctx, err)
	}
	if !bundle.Valid() {
		return PublicationResult{}, publicationFailure("publish.build", domain.FailureArtifact, "publication bundle is inconsistent", nil)
	}
	if err := validatePublicationBundleSize(bundle, service.maxBytes); err != nil {
		return PublicationResult{}, publicationFailure("publish.build", domain.FailureInternal, "issued publication bundle changed preflight size bounds", err)
	}

	persistedSupportArtifacts := make([]ports.ImmutablePublicationArtifact, 0, len(bundle.SupportArtifacts()))
	for _, support := range bundle.SupportArtifacts() {
		request, err := ports.NewPersistRunSupportArtifactRequest(run, support)
		if err != nil {
			return PublicationResult{}, publicationFailure("publish.persist_support", domain.FailureInternal, "run support request is invalid", err)
		}
		if err := service.checkpoint(ctx, "publish.persist_support"); err != nil {
			return PublicationResult{}, err
		}
		readMaximum := max(service.maxBytes, int64(support.ByteLength()))
		readRequest, err := ports.NewReadRunSupportArtifactRequest(run, support.Path(), support.SHA256(), readMaximum)
		if err != nil {
			return PublicationResult{}, publicationFailure("publish.verify_support", domain.FailureInternal, "run support read request is invalid", err)
		}
		persisted, persistErr := service.store.PersistAuxiliaryArtifact(ctx, request)
		if persistErr != nil {
			observed, readErr := service.store.ReadAuxiliaryArtifact(ctx, readRequest)
			if readErr != nil || !sameImmutableArtifact(observed, support) {
				return PublicationResult{}, service.storeFailure(ctx, "publish.persist_support", "run support persistence failed", persistErr)
			}
			persistedSupportArtifacts = append(persistedSupportArtifacts, observed)
			continue
		}
		if persisted.Durability() != ports.AuxiliaryArtifactDurable ||
			!persistedAuxiliaryMatches(persisted, run, support) {
			return PublicationResult{}, publicationFailure("publish.persist_support", domain.FailureArtifact, "store returned inconsistent run support receipt", nil)
		}
		observed, readErr := service.store.ReadAuxiliaryArtifact(ctx, readRequest)
		if readErr != nil {
			return PublicationResult{}, service.storeFailure(ctx, "publish.verify_support", "run support verification failed", readErr)
		}
		if !sameImmutableArtifact(observed, support) {
			return PublicationResult{}, publicationFailure("publish.verify_support", domain.FailureArtifact, "store returned inconsistent run support bytes", nil)
		}
		persistedSupportArtifacts = append(persistedSupportArtifacts, observed)
	}

	if err := observePublicationLifecycle(ctx, observer, LifecycleStaged, nil); err != nil {
		return PublicationResult{}, err
	}
	if err := service.checkpoint(ctx, "publish.install_final"); err != nil {
		return PublicationResult{}, err
	}
	finalReceipt, installErr := service.store.InstallFinalReview(ctx, run, bundle.Final())
	if installErr != nil {
		return PublicationResult{}, service.storeFailure(ctx, "publish.install_final", "final installation failed", installErr)
	}
	if !receiptMatchesFinal(finalReceipt, run, bundle.Final()) {
		return PublicationResult{}, publicationFailure("publish.install_final", domain.FailureArtifact, "store returned inconsistent final receipt", nil)
	}
	if err := observePublicationLifecycle(ctx, observer, LifecycleInstalled, nil); err != nil {
		return PublicationResult{}, err
	}

	composite, err := ports.NewCommitCompositeRequest(run, bundle.Final().Identity(), bundle.Manifest(), bundle.LineageEdge(), bundle.Epoch())
	if err != nil {
		return PublicationResult{}, publicationFailure("publish.commit_publication", domain.FailureInternal, "composite request is invalid", err)
	}
	if err := service.checkpoint(ctx, "publish.commit_publication"); err != nil {
		return PublicationResult{}, err
	}
	manifestReceipt, commitErr := service.store.CommitPublication(ctx, composite)
	if commitErr != nil {
		return PublicationResult{}, service.storeFailure(ctx, "publish.commit_publication", "manifest commit failed", commitErr)
	}
	if !receiptMatchesImmutable(manifestReceipt, run, bundle.Manifest()) {
		return PublicationResult{}, publicationFailure("publish.commit_publication", domain.FailureArtifact, "store returned inconsistent manifest receipt", nil)
	}

	final := bundle.Final().Identity()
	return service.p2Result(ctx, run, &issued, &final, persistedSupportArtifacts)
}

// Recover classifies the run from its single-manifest durable observation.
func (service *Service) Recover(ctx context.Context, run ports.PublicationRun) (PublicationResult, error) {
	if err := service.ready(ctx, "recover.observe"); err != nil {
		return PublicationResult{}, err
	}
	if !run.Valid() {
		return PublicationResult{}, publicationFailure("recover.observe", domain.FailureConfiguration, "invalid publication run", nil)
	}
	observation, decision, err := service.observe(ctx, run)
	if err != nil {
		return PublicationResult{}, err
	}
	switch decision.Action() {
	case domain.RecoveryActionResumeCollection:
		return PublicationResult{decision: decision}, nil
	case domain.RecoveryActionReconstructCompletedStatus:
		return service.p2ResultFromDecision(ctx, run, observation, decision, nil, nil, true)
	case domain.RecoveryActionEmitImmutableCorruptionDiagnostic:
		exit := artifactExit(decision.Reasons())
		return PublicationResult{decision: decision, exit: &exit}, publicationFailure("recover.corruption", domain.FailureArtifact, "publication corruption observed", nil)
	default:
		return PublicationResult{}, publicationFailure("recover.classify", domain.FailureArtifact, "unsupported recovery action", nil)
	}
}

func (service *Service) p2Result(
	ctx context.Context,
	run ports.PublicationRun,
	issued *ports.IssuedReviewID,
	final *ports.FinalReviewIdentity,
	supportArtifacts []ports.ImmutablePublicationArtifact,
) (PublicationResult, error) {
	observation, decision, err := service.observe(ctx, run)
	if err != nil {
		return PublicationResult{}, err
	}
	result, err := service.p2ResultFromDecision(ctx, run, observation, decision, issued, final, false)
	if err != nil {
		return result, err
	}
	result.supportArtifacts = make([]RunSupportArtifactIdentity, len(supportArtifacts))
	for index, artifact := range supportArtifacts {
		result.supportArtifacts[index] = runSupportArtifactIdentity(artifact)
	}
	return result, nil
}

func (service *Service) p2ResultFromDecision(
	ctx context.Context,
	run ports.PublicationRun,
	observation ports.PublicationObservation,
	decision domain.PublicationDecision,
	issued *ports.IssuedReviewID,
	final *ports.FinalReviewIdentity,
	reloadSupportArtifacts bool,
) (PublicationResult, error) {
	if !observation.Valid() || !decision.Valid() {
		return PublicationResult{}, publicationFailure("publication.p2", domain.FailureArtifact, "P2 observation or decision is invalid", nil)
	}
	observedDecision, err := domain.ClassifyPublication(observation.ClassifierInput())
	if err != nil {
		return PublicationResult{}, publicationFailure("publication.p2", domain.FailureArtifact, "P2 observation could not be classified", err)
	}
	if !reflect.DeepEqual(observedDecision, decision) {
		return PublicationResult{}, publicationFailure("publication.p2", domain.FailureArtifact, "P2 decision does not match the observation", nil)
	}
	if decision.Authority() != domain.PublicationAuthorityP2 || decision.Status() != domain.PublicationCommitted {
		return PublicationResult{decision: decision}, publicationFailure("publication.p2", domain.FailureArtifact, "P2 authority was not observed", nil)
	}
	storedExit, ok := decision.ExitCode()
	if !ok {
		return PublicationResult{}, publicationFailure("publication.p2", domain.FailureArtifact, "P2 observation omitted normal exit", nil)
	}
	snapshot, ok := observation.CommittedSnapshot()
	if !ok || !snapshot.Valid() {
		return PublicationResult{}, publicationFailure("publication.snapshot", domain.FailureArtifact, "P2 observation omitted a valid committed snapshot", nil)
	}
	snapshotExit, err := validateCommittedSnapshotSemantics(run, snapshot)
	if err != nil {
		return PublicationResult{}, publicationFailure("publication.snapshot", domain.FailureArtifact, "committed snapshot semantics are inconsistent", err)
	}
	if snapshotExit != storedExit {
		return PublicationResult{}, publicationFailure("publication.snapshot", domain.FailureArtifact, "committed snapshot exit does not match the P2 observation", nil)
	}
	exitReasons, err := committedExitReasons(snapshot, storedExit)
	if err != nil {
		return PublicationResult{}, publicationFailure("publication.p2", domain.FailureArtifact, "normal exit reason is invalid", err)
	}
	exit, err := reduceExitReasons(exitReasons)
	if err != nil {
		return PublicationResult{}, publicationFailure("publication.p2", domain.FailureInternal, "normal exit reduction failed", err)
	}
	snapshotCandidateSHA256, err := committedSnapshotValidatedCandidateSHA256(snapshot)
	if err != nil {
		return PublicationResult{}, publicationFailure("publication.snapshot", domain.FailureArtifact, "committed snapshot candidate binding is invalid", err)
	}
	snapshotFinal := snapshot.Final().Identity()
	if issued != nil && (!issued.Valid() ||
		issued.ReviewID() != snapshotFinal.ReviewID() ||
		issued.ValidatedCandidateSHA256() != snapshotCandidateSHA256) {
		return PublicationResult{}, publicationFailure("publication.snapshot", domain.FailureArtifact, "issued review ID does not match committed snapshot", nil)
	}
	if final != nil && *final != snapshotFinal {
		return PublicationResult{}, publicationFailure("publication.snapshot", domain.FailureArtifact, "caller final does not match committed snapshot", nil)
	}
	result := PublicationResult{decision: decision, exit: &exit, snapshot: &snapshot, final: &snapshotFinal}
	if reloadSupportArtifacts {
		supportArtifacts, err := service.readManifestBoundSupportArtifacts(ctx, run, snapshot)
		if err != nil {
			return service.p2RecoveryFailure(ctx, result, "publication.support", "committed support inventory is invalid", err)
		}
		result.supportArtifacts = supportArtifacts
	}
	if issued != nil {
		issuedCopy := *issued
		result.issued = &issuedCopy
	}
	return result, nil
}

func committedExitReasons(snapshot ports.CommittedPublicationSnapshot, code domain.OperationalExitCode) ([]domain.ExitReason, error) {
	if code == domain.ExitCommittedPass {
		reason, err := domain.NewExitReason(domain.ExitCommittedPass, "publication_committed")
		if err != nil {
			return nil, err
		}
		return []domain.ExitReason{reason}, nil
	}
	var manifest runManifestWire
	if err := json.Unmarshal(snapshot.Manifest().Bytes(), &manifest); err != nil {
		return nil, err
	}
	reasons := make([]domain.ExitReason, 0, len(manifest.Failures)+len(manifest.CIReasonCodes))
	seen := make(map[string]struct{}, cap(reasons))
	appendReason := func(exitCode domain.OperationalExitCode, reasonCode string) error {
		if !validReasonCode(reasonCode) {
			return nil
		}
		key := fmt.Sprintf("%d:%s", exitCode, reasonCode)
		if _, duplicate := seen[key]; duplicate {
			return nil
		}
		reason, err := domain.NewExitReason(exitCode, reasonCode)
		if err != nil {
			return err
		}
		seen[key] = struct{}{}
		reasons = append(reasons, reason)
		return nil
	}
	if code == domain.ExitIncompleteCoverage {
		terminalReasons := terminalManifestFailureReasons(manifest)
		if len(terminalReasons) == 0 {
			return nil, fmt.Errorf("incomplete coverage manifest has no terminal role failure reason")
		}
		for _, reasonCode := range terminalReasons {
			reason, err := domain.NewExitReason(domain.ExitIncompleteCoverage, reasonCode)
			if err != nil {
				return nil, err
			}
			reasons = append(reasons, reason)
		}
		for _, reason := range manifest.CIReasonCodes {
			exitCode := domain.ExitCommittedCIRejected
			if reason == "required_role_incomplete" {
				exitCode = domain.ExitIncompleteCoverage
			}
			if err := appendReason(exitCode, reason); err != nil {
				return nil, err
			}
		}
		return reasons, nil
	}
	if code == domain.ExitCommittedCIRejected {
		for _, reason := range manifest.CIReasonCodes {
			if err := appendReason(domain.ExitCommittedCIRejected, reason); err != nil {
				return nil, err
			}
		}
		if len(reasons) == 0 {
			return nil, fmt.Errorf("CI-rejected manifest has no policy reason")
		}
		return reasons, nil
	}
	return nil, fmt.Errorf("unsupported committed exit")
}

func terminalManifestFailureReasons(manifest runManifestWire) []string {
	finalAttemptByRole := make(map[string]string, len(manifest.SelectedRoles))
	attemptByID := make(map[string]manifestAttemptWire, len(manifest.Attempts))
	for _, attempt := range manifest.Attempts {
		attemptByID[attempt.AttemptID] = attempt
		finalAttemptByRole[attempt.Role] = attempt.AttemptID
	}
	blocked := make(map[string]string)
	if manifest.QualificationBlocks != nil {
		for _, block := range *manifest.QualificationBlocks {
			blocked[block.Role] = block.QualificationFailure.ReasonCode
		}
	}
	reasons := make([]string, 0, len(manifest.SelectedRoles))
	for _, role := range manifest.SelectedRoles {
		if reason := blocked[role]; reason != "" {
			reasons = append(reasons, reason)
			continue
		}
		finalAttemptID, present := finalAttemptByRole[role]
		if !present {
			continue
		}
		attempt := attemptByID[finalAttemptID]
		if attempt.State == string(domain.AttemptSucceeded) {
			continue
		}
		for _, failure := range manifest.Failures {
			if failure.AttemptID != nil && *failure.AttemptID == finalAttemptID && validReasonCode(failure.ReasonCode) {
				reasons = append(reasons, failure.ReasonCode)
				break
			}
		}
	}
	return reasons
}

func (service *Service) readManifestBoundSupportArtifacts(
	ctx context.Context,
	run ports.PublicationRun,
	snapshot ports.CommittedPublicationSnapshot,
) ([]RunSupportArtifactIdentity, error) {
	var manifest runManifestWire
	var envelope struct {
		SchemaVersion string `json:"schema_version"`
	}
	_ = json.Unmarshal(snapshot.Manifest().Bytes(), &envelope)
	if err := unmarshalCanonicalPublicationRecord(snapshot.Manifest().Bytes(), &manifest, "committed manifest"); err != nil {
		return nil, publicationFailure("publication.support", domain.FailureArtifact, "committed manifest is invalid", err)
	}
	index := manifest.CompositeIdentity.SupportIndex
	if !validSHA256(index.SHA256) {
		return nil, publicationFailure("publication.support", domain.FailureArtifact, "committed manifest support index is invalid", nil)
	}
	indexPath, err := ports.NewSafeRelativePath(index.Path)
	if err != nil {
		return nil, publicationFailure("publication.support", domain.FailureArtifact, "committed manifest support index path is invalid", err)
	}
	readIndex, err := ports.NewReadRunSupportArtifactRequest(run, indexPath, index.SHA256, math.MaxInt64-1)
	if err != nil {
		return nil, publicationFailure("publication.support", domain.FailureArtifact, "committed manifest support index request is invalid", err)
	}
	indexArtifact, err := service.store.ReadAuxiliaryArtifact(ctx, readIndex)
	if err != nil {
		return nil, service.storeFailure(ctx, "publication.support", "committed manifest support index read failed", err)
	}
	if !indexArtifact.Valid() || indexArtifact.Path() != indexPath || indexArtifact.SHA256() != index.SHA256 {
		return nil, publicationFailure("publication.support", domain.FailureArtifact, "committed manifest support index does not match", nil)
	}
	var supportIndex runSupportIndexWire
	if err := unmarshalCanonicalPublicationRecord(indexArtifact.Bytes(), &supportIndex, "committed support index"); err != nil {
		return nil, publicationFailure("publication.support", domain.FailureArtifact, "committed support index is invalid", err)
	}
	live := artifactwire.LiveManifestFormat(envelope.SchemaVersion) || artifactwire.CompositeManifestFormat(envelope.SchemaVersion)
	expectedLiveIndex := artifactwire.LiveSupportIndexVersion(envelope.SchemaVersion)
	if artifactwire.CompositeManifestFormat(envelope.SchemaVersion) {
		expectedLiveIndex = artifactwire.SupportIndexV6
	}
	if !live || supportIndex.SchemaVersion != expectedLiveIndex {
		return nil, publicationFailure("publication.support", domain.FailureArtifact, "committed support index schema is invalid", nil)
	}
	captureArtifacts := make(map[string]ports.ImmutablePublicationArtifact)
	identities := make([]RunSupportArtifactIdentity, 0, len(supportIndex.Artifacts)+1)
	identities = append(identities, runSupportArtifactIdentity(indexArtifact))
	seen := map[string]struct{}{indexPath.String(): {}}
	roleReportLengths := make(map[string]int64, len(manifest.RoleReports))
	for _, report := range manifest.RoleReports {
		roleReportLengths[run.SessionID().String()+"/"+run.RunID().String()+"/"+report.Path] = int64(report.ByteLength)
	}
	for _, item := range supportIndex.Artifacts {
		if !validSHA256(item.SHA256) {
			return nil, publicationFailure("publication.support", domain.FailureArtifact, "committed support identity is invalid", nil)
		}
		path, err := ports.NewSafeRelativePath(item.Path)
		if err != nil {
			return nil, publicationFailure("publication.support", domain.FailureArtifact, "committed support path is invalid", err)
		}
		if _, duplicate := seen[path.String()]; duplicate {
			return nil, publicationFailure("publication.support", domain.FailureArtifact, "committed support paths are ambiguous", nil)
		}
		seen[path.String()] = struct{}{}
		readMaximum := service.maxBytes
		if publicationVariableSizedSupportPath(path) {
			readMaximum = math.MaxInt64 - 1
		}
		if reportLength := roleReportLengths[path.String()]; reportLength > readMaximum {
			readMaximum = reportLength
		}
		request, err := ports.NewReadRunSupportArtifactRequest(run, path, item.SHA256, readMaximum)
		if err != nil {
			return nil, publicationFailure("publication.support", domain.FailureArtifact, "committed support read request is invalid", err)
		}
		artifact, err := service.store.ReadAuxiliaryArtifact(ctx, request)
		if err != nil {
			return nil, service.storeFailure(ctx, "publication.support", "committed support read failed", err)
		}
		if !artifact.Valid() || artifact.Path() != path || artifact.SHA256() != item.SHA256 {
			return nil, publicationFailure("publication.support", domain.FailureArtifact, "committed support artifact does not match", nil)
		}
		identities = append(identities, runSupportArtifactIdentity(artifact))
		kind, classifyErr := ports.ClassifyRunSupportArtifactPath(run.SessionID(), run.RunID(), path)
		if classifyErr != nil {
			return nil, publicationFailure("publication.support", domain.FailureArtifact, "committed support path invalid", classifyErr)
		}
		if kind == ports.RunSupportArtifactSelectiveRecovery && expectedLiveIndex != artifactwire.SupportIndexV5 && expectedLiveIndex != artifactwire.SupportIndexV6 {
			return nil, publicationFailure("publication.support", domain.FailureArtifact, "legacy index declares recovery support", nil)
		}
		if kind == ports.RunSupportArtifactCaptureManifest || kind == ports.RunSupportArtifactCompositeMetadata || kind == ports.RunSupportArtifactSourceFinding {
			return nil, publicationFailure("publication.support", domain.FailureArtifact, "legacy capture or composite support is unsupported", nil)
		}
		captureArtifacts[path.String()] = artifact
	}
	if artifactwire.LiveManifestFormat(envelope.SchemaVersion) {
		var final finalReviewWire
		if err := unmarshalCanonicalPublicationRecord(snapshot.Final().Bytes(), &final, "committed live final"); err != nil {
			return nil, err
		}
		if err := validateLiveSupport(final, captureArtifacts); err != nil {
			return nil, publicationFailure("publication.support", domain.FailureArtifact, "committed source support is invalid", err)
		}
	}
	return identities, nil
}

func (service *Service) p2RecoveryFailure(
	ctx context.Context,
	result PublicationResult,
	stage string,
	reason string,
	cause error,
) (PublicationResult, error) {
	recoveryErr := publicationFailureFromCause(ctx, stage, domain.FailureArtifact, reason, cause)
	storedExit := result.Exit()
	recoveryExit := publicationExitFromError(recoveryErr)
	if storedExit == nil || recoveryExit == nil {
		result.exit = nil
		return result, recoveryErr
	}
	exit := combineExitDecisions(*storedExit, recoveryExit)
	result.exit = &exit
	return result, recoveryErr
}

func committedSnapshotValidatedCandidateSHA256(snapshot ports.CommittedPublicationSnapshot) (string, error) {
	var manifest runManifestWire
	if err := unmarshalCanonicalPublicationRecord(snapshot.Manifest().Bytes(), &manifest, "committed manifest"); err != nil {
		return "", err
	}
	candidateSHA256 := manifest.RecoveryJournal.ValidatedCandidateSHA256
	if !validSHA256(candidateSHA256) {
		return "", fmt.Errorf("manifest candidate binding is invalid")
	}
	return candidateSHA256, nil
}

func (service *Service) observe(ctx context.Context, run ports.PublicationRun) (ports.PublicationObservation, domain.PublicationDecision, error) {
	if err := service.checkpoint(ctx, "publication.observe"); err != nil {
		return ports.PublicationObservation{}, domain.PublicationDecision{}, err
	}
	request, err := ports.NewObserveRunRequest(run, service.maxBytes)
	if err != nil {
		return ports.PublicationObservation{}, domain.PublicationDecision{}, publicationFailure("publication.observe", domain.FailureInternal, "observation request is invalid", err)
	}
	observation, err := service.store.ObserveRun(ctx, request)
	if err != nil {
		return ports.PublicationObservation{}, domain.PublicationDecision{}, service.storeFailure(ctx, "publication.observe", "publication observation failed", err)
	}
	if !observation.Valid() {
		return ports.PublicationObservation{}, domain.PublicationDecision{}, publicationFailure("publication.observe", domain.FailureArtifact, "store returned invalid observation", nil)
	}
	decision, err := domain.ClassifyPublication(observation.ClassifierInput())
	if err != nil {
		return ports.PublicationObservation{}, domain.PublicationDecision{}, publicationFailure("publication.observe", domain.FailureArtifact, "publication classification failed", err)
	}
	return observation, decision, nil
}

func sameImmutableArtifact(left, right ports.ImmutablePublicationArtifact) bool {
	return left.Equal(right)
}

func persistedAuxiliaryMatches(
	result ports.PersistAuxiliaryArtifactResult,
	run ports.PublicationRun,
	expected ports.ImmutablePublicationArtifact,
) bool {
	return result.Valid() &&
		result.Receipt().Root() == run.Root() &&
		sameImmutableArtifact(result.Artifact(), expected)
}

func receiptMatchesFinal(
	receipt ports.SecureWriteReceipt,
	run ports.PublicationRun,
	expected ports.FinalReviewArtifact,
) bool {
	return receipt.Root() == run.Root() &&
		receipt.Destination() == expected.Identity().Path() &&
		receipt.SHA256() == expected.Identity().SHA256() &&
		receipt.ByteLength() == int64(expected.ByteLength())
}

func receiptMatchesImmutable(
	receipt ports.SecureWriteReceipt,
	run ports.PublicationRun,
	expected ports.ImmutablePublicationArtifact,
) bool {
	return receipt.Root() == run.Root() &&
		receipt.Destination() == expected.Path() &&
		receipt.SHA256() == expected.SHA256() &&
		receipt.ByteLength() == int64(expected.ByteLength())
}

func validatePublicationBundleSize(bundle PublicationBundle, maximum int64) error {
	if !bundle.Valid() || maximum <= 0 {
		return fmt.Errorf("invalid publication bundle or byte limit")
	}
	members := []struct {
		name  string
		bytes []byte
	}{
		{name: "final", bytes: bundle.Final().Bytes()},
		{name: "staged final", bytes: bundle.StagedFinal().Bytes()},
		{name: "manifest", bytes: bundle.Manifest().Bytes()},
		{name: "lineage edge", bytes: bundle.LineageEdge().Bytes()},
		{name: "epoch", bytes: bundle.Epoch().Record().Bytes()},
		{name: "journal", bytes: bundle.Journal().Bytes()},
		{name: "status", bytes: bundle.Status().Bytes()},
	}
	for index, excerpt := range bundle.Excerpts() {
		if publicationRoleReportPath(excerpt.Path()) || publicationVariableSizedSupportPath(excerpt.Path()) {
			continue
		}
		members = append(members, struct {
			name  string
			bytes []byte
		}{
			name:  fmt.Sprintf("excerpt %d", index+1),
			bytes: excerpt.Bytes(),
		})
	}
	for _, member := range members {
		if len(member.bytes) == 0 || int64(len(member.bytes)) > maximum {
			return fmt.Errorf("%s byte length %d exceeds limit %d", member.name, len(member.bytes), maximum)
		}
	}
	return nil
}

func publicationVariableSizedSupportPath(path ports.SafeRelativePath) bool {
	kind, ok := publicationSupportArtifactKind(path)
	return ok && kind.IsVariableSized()
}

func publicationSupportArtifactKind(path ports.SafeRelativePath) (ports.RunSupportArtifactKind, bool) {
	parts := strings.Split(path.String(), "/")
	if len(parts) < 3 {
		return "", false
	}
	sessionID, sessionErr := domain.ParseSessionID(parts[0])
	runID, runErr := domain.ParseRunID(parts[1])
	if sessionErr != nil || runErr != nil {
		return "", false
	}
	kind, err := ports.ClassifyRunSupportArtifactPath(sessionID, runID, path)
	if err != nil {
		return "", false
	}
	return kind, true
}

func publicationRoleReportPath(path ports.SafeRelativePath) bool {
	kind, ok := publicationSupportArtifactKind(path)
	return ok && kind == ports.RunSupportArtifactRoleReport
}

func reduceExit(code domain.OperationalExitCode, reason string) (domain.OperationalExitDecision, error) {
	exitReason, err := domain.NewExitReason(code, reason)
	if err != nil {
		return domain.OperationalExitDecision{}, err
	}
	return reduceExitReasons([]domain.ExitReason{exitReason})
}

func reduceExitReasons(reasons []domain.ExitReason) (domain.OperationalExitDecision, error) {
	input, err := domain.NewOperationalExitInput(reasons)
	if err != nil {
		return domain.OperationalExitDecision{}, err
	}
	return domain.ReduceOperationalExit(input)
}

func artifactExit(reasons []string) domain.OperationalExitDecision {
	reason := "publication_corrupt"
	if len(reasons) != 0 {
		reason = reasons[0]
	}
	exit, err := reduceExit(domain.ExitArtifactFailure, reason)
	if err != nil {
		panic(err)
	}
	return exit
}

type publicationFailureClassCarrier interface {
	PublicationFailureClass() domain.FailureClass
}

type publicationOperationalFailure struct {
	failure *domain.Failure
	exit    domain.OperationalExitDecision
}

func (failure *publicationOperationalFailure) Error() string {
	return failure.failure.Error()
}

func (failure *publicationOperationalFailure) Unwrap() error {
	return failure.failure
}

func (failure *publicationOperationalFailure) OperationalExit() domain.OperationalExitDecision {
	return failure.exit
}

func publicationExitFromError(err error) *domain.OperationalExitDecision {
	var failure *publicationOperationalFailure
	if !errors.As(err, &failure) {
		return nil
	}
	exit := failure.OperationalExit()
	return &exit
}

func combineExitDecisions(
	primary domain.OperationalExitDecision,
	additional *domain.OperationalExitDecision,
) domain.OperationalExitDecision {
	if additional == nil {
		return primary
	}
	reasons := append(primary.Reasons(), additional.Reasons()...)
	input, err := domain.NewOperationalExitInput(reasons)
	if err != nil {
		panic(err)
	}
	exit, err := domain.ReduceOperationalExit(input)
	if err != nil {
		panic(err)
	}
	return exit
}

func publicationFailureFromCause(
	ctx context.Context,
	stage string,
	fallback domain.FailureClass,
	reason string,
	cause error,
) error {
	cause = annotateFailure(stage, reason, cause)
	classes := publicationFailureClasses(cause)
	if len(classes) == 0 {
		classes = []domain.FailureClass{fallback}
	}
	reasons := make([]domain.ExitReason, 0, len(classes)+1)
	for _, class := range classes {
		reasons = append(reasons, publicationExitReason(class))
	}
	if ctx != nil && ctx.Err() != nil && !containsPublicationFailureClass(classes, domain.FailureCancelled) {
		reasons = append(reasons, publicationExitReason(domain.FailureCancelled))
		cause = errors.Join(cause, ctx.Err())
	}
	input, err := domain.NewOperationalExitInput(reasons)
	if err != nil {
		return publicationFailure(stage, domain.FailureInternal, "operational exit input is invalid", errors.Join(cause, err))
	}
	exit, err := domain.ReduceOperationalExit(input)
	if err != nil {
		return publicationFailure(stage, domain.FailureInternal, "operational exit reduction failed", errors.Join(cause, err))
	}
	failure, err := domain.NewFailure(stage, failureClassForExit(exit.Code()), reason, cause)
	if err != nil {
		return publicationFailure(stage, domain.FailureInternal, "operational failure construction failed", errors.Join(cause, err))
	}
	return &publicationOperationalFailure{failure: failure, exit: exit}
}

func publicationFailureClasses(cause error) []domain.FailureClass {
	classes := make([]domain.FailureClass, 0, 2)
	var visit func(error)
	visit = func(current error) {
		if current == nil {
			return
		}
		switch typed := current.(type) {
		case publicationFailureClassCarrier:
			if class := typed.PublicationFailureClass(); class.Valid() && !containsPublicationFailureClass(classes, class) {
				classes = append(classes, class)
			}
		case *domain.Failure:
			if class := typed.Class(); class.Valid() && !containsPublicationFailureClass(classes, class) {
				classes = append(classes, class)
			}
		}
		switch unwrapped := current.(type) {
		case interface{ Unwrap() []error }:
			for _, nested := range unwrapped.Unwrap() {
				visit(nested)
			}
			return
		case interface{ Unwrap() error }:
			visit(unwrapped.Unwrap())
			return
		}
		if errors.Is(current, context.Canceled) || errors.Is(current, context.DeadlineExceeded) {
			if !containsPublicationFailureClass(classes, domain.FailureCancelled) {
				classes = append(classes, domain.FailureCancelled)
			}
		}
	}
	visit(cause)
	return classes
}

func containsPublicationFailureClass(classes []domain.FailureClass, want domain.FailureClass) bool {
	for _, class := range classes {
		if class == want {
			return true
		}
	}
	return false
}

func publicationExitReason(class domain.FailureClass) domain.ExitReason {
	code := domain.ExitArtifactFailure
	reason := "publication_store_failure"
	switch class {
	case domain.FailureSecurityPolicy:
		code = domain.ExitSecurityViolation
		reason = "security_policy_violation"
	case domain.FailureConfiguration:
		code = domain.ExitConfiguration
		reason = "configuration_violation"
	case domain.FailureArtifact:
		reason = "artifact_failure"
	case domain.FailureInternal:
		code = domain.ExitInternalError
		reason = "mulgae_internal_error"
	case domain.FailureCancelled:
		code = domain.ExitCancelled
		reason = "user_cancelled"
	}
	exitReason, err := domain.NewExitReason(code, reason)
	if err != nil {
		panic(err)
	}
	return exitReason
}

func failureClassForExit(code domain.OperationalExitCode) domain.FailureClass {
	switch code {
	case domain.ExitInternalError:
		return domain.FailureInternal
	case domain.ExitArtifactFailure:
		return domain.FailureArtifact
	case domain.ExitSecurityViolation:
		return domain.FailureSecurityPolicy
	case domain.ExitCancelled:
		return domain.FailureCancelled
	case domain.ExitConfiguration:
		return domain.FailureConfiguration
	default:
		return domain.FailureInternal
	}
}

func (service *Service) ready(ctx context.Context, stage string) error {
	if service == nil || nilPublicationDependency(service.store) || nilPublicationDependency(service.validator) || nilPublicationDependency(service.clock) || service.maxBytes <= 0 {
		return publicationFailure(stage, domain.FailureInternal, "publication service is unavailable", nil)
	}
	return service.checkpoint(ctx, stage)
}

func (service *Service) checkpoint(ctx context.Context, stage string) error {
	if ctx == nil {
		return publicationFailure(stage, domain.FailureConfiguration, "context is required", nil)
	}
	if err := ctx.Err(); err != nil {
		return publicationFailure(stage, domain.FailureCancelled, "context cancelled", err)
	}
	return nil
}

func (service *Service) storeFailure(ctx context.Context, stage, reason string, cause error) error {
	return publicationFailureFromCause(ctx, stage, domain.FailureArtifact, reason, cause)
}

func (service *Service) classifyBuildFailure(ctx context.Context, cause error) error {
	return publicationFailureFromCause(
		ctx,
		"publish.build",
		domain.FailureArtifact,
		"publication bundle build failed",
		cause,
	)
}

func publicationFailure(stage string, class domain.FailureClass, reason string, cause error) error {
	cause = annotateFailure(stage, reason, cause)
	failure, err := domain.NewFailure(stage, class, reason, cause)
	if err != nil {
		return fmt.Errorf("publication failure construction: %w", err)
	}
	return failure
}

func nilPublicationDependency(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
