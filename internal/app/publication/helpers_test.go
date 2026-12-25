package publication

import (
	"context"
	"errors"
	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"strings"
	"sync"
	"testing"
)

func publicationIssuedReviewID(t *testing.T) domain.ReviewID {
	t.Helper()
	id, err := domain.ParseReviewID("019f596a-cf80-7c67-b265-f37053d51ccf")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

type publicationCountingScope struct{}

func (scope publicationCountingScope) reset() {
	publicationDigestHelperCalls.Store(0)
	publicationEvidenceExcerptConstructions.Store(0)
	publicationAttemptArtifactConstructions.Store(0)
	publicationRoleReportConstructions.Store(0)
	publicationLiveSupportConstructions.Store(0)
}

func (scope publicationCountingScope) digests() int64 {
	return publicationDigestHelperCalls.Load()
}

func (scope publicationCountingScope) evidenceExcerpts() int64 {
	return publicationEvidenceExcerptConstructions.Load()
}

func (scope publicationCountingScope) attemptArtifacts() int64 {
	return publicationAttemptArtifactConstructions.Load()
}

func (scope publicationCountingScope) roleReports() int64 {
	return publicationRoleReportConstructions.Load()
}

func (scope publicationCountingScope) liveSupport() int64 {
	return publicationLiveSupportConstructions.Load()
}

var (
	sharedPublicationAssetsOnce sync.Once
	sharedPublicationCatalog    *builtin.Catalog
	sharedPublicationValidator  *jsonschema.Validator
	sharedPublicationAssetsErr  error
)

func sharedPublicationTestAssets() (*builtin.Catalog, *jsonschema.Validator, error) {
	sharedPublicationAssetsOnce.Do(func() {
		catalog := builtin.NewCatalog()
		validator, err := jsonschema.New(context.Background(), catalog)
		if err != nil {
			sharedPublicationAssetsErr = err
			return
		}
		sharedPublicationCatalog = catalog
		sharedPublicationValidator = validator
	})
	return sharedPublicationCatalog, sharedPublicationValidator, sharedPublicationAssetsErr
}

func mustSharedPublicationTestValidator(t *testing.T) *jsonschema.Validator {
	t.Helper()
	_, validator, err := sharedPublicationTestAssets()
	if err != nil {
		t.Fatal(err)
	}
	return validator
}

type retainedRecordingSchema struct {
	validator *jsonschema.Validator
	ids       []ports.AssetID
}

func retainedSchema(t *testing.T) *retainedRecordingSchema {
	t.Helper()
	return &retainedRecordingSchema{validator: mustSharedPublicationTestValidator(t)}
}

func (validator *retainedRecordingSchema) Validate(ctx context.Context, id ports.AssetID, raw []byte) error {
	validator.ids = append(validator.ids, id)
	return validator.validator.Validate(ctx, id, raw)
}

func retainedLiveCandidate(t *testing.T, withFinding bool) PreparedCandidate {
	t.Helper()
	sessionID, err := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	if err != nil {
		t.Fatal(err)
	}
	runID, err := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	if err != nil {
		t.Fatal(err)
	}
	logicAttempt, err := domain.ParseAttemptID("a_019f596a-d048-79e7-b2b7-59822f012273")
	if err != nil {
		t.Fatal(err)
	}
	securityAttempt, err := domain.ParseAttemptID("a_019f596a-d0ac-7c12-8b68-0bd73e911b2e")
	if err != nil {
		t.Fatal(err)
	}
	selector, err := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	if err != nil {
		t.Fatal(err)
	}
	path, err := ports.NewSafeRelativePath("internal/app/review.go")
	if err != nil {
		t.Fatal(err)
	}
	target, err := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, ports.GitObjectID{}, false, []ports.LiveSourceChange{{Kind: "included", After: path}})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := evidence.NewLiveSourceIdentity(target)
	if err != nil {
		t.Fatal(err)
	}
	shaA := identity.SHA256()
	excerptBytes := []byte("reviewed line\n")
	excerptClaim, err := evidence.NewLiveClaim(identity, evidence.SideWorktree, path.String(), 1, 1, string(excerptBytes))
	if err != nil {
		t.Fatal(err)
	}
	excerptSHA256, err := excerptClaim.ExcerptSHA256(excerptBytes)
	if err != nil {
		t.Fatal(err)
	}
	roles := []preparedRole{
		{
			role: domain.RoleLogic, required: true, state: domain.RoleTaskSucceeded, valid: true, outcome: "completed",
			attempts: []preparedAttempt{{
				id: logicAttempt, kind: review.AttemptKindPrimary, provider: "zcode-logic", state: domain.AttemptSucceeded,
				parseState: domain.ParseValid, validationState: domain.ValidationValid,
				invocations: []preparedInvocation{{sequence: 1, purpose: domain.InvocationInitial, state: domain.InvocationSucceeded}},
			}},
			validFindingIDs: []string{}, limitations: []string{},
			reportMarkdown:  []byte("# logic review\n\nStructured provider review accepted.\n"),
			outputTransport: ports.ProviderOutputTransportStdout,
		},
		{
			role: domain.RoleSecurity, required: true, state: domain.RoleTaskSucceeded, valid: true, outcome: "completed",
			attempts: []preparedAttempt{{
				id: securityAttempt, kind: review.AttemptKindPrimary, provider: "grok-security", state: domain.AttemptSucceeded,
				parseState: domain.ParseValid, validationState: domain.ValidationValid,
				invocations: []preparedInvocation{{sequence: 1, purpose: domain.InvocationInitial, state: domain.InvocationSucceeded}},
			}},
			validFindingIDs: []string{}, limitations: []string{},
			reportMarkdown:  []byte("# security review\n\nStructured provider review accepted.\n"),
			outputTransport: ports.ProviderOutputTransportStdout,
		},
	}
	candidate := PreparedCandidate{
		sessionID: sessionID,
		runID:     runID,
		runState:  domain.RunCompleted,
		target: preparedTarget{
			sha256: shaA,
		},
		threshold: domain.SeverityHigh,
		mulgae:    preparedMulgae{version: "0.1.0", commit: "0123456789abcdef"},

		axes: preparedAxes{
			content: domain.ContentNoFindings, coverage: domain.CoverageComplete, ci: domain.CIPass,
			structuredExtraction: domain.StructuredExtractionStructured,
		},
		roles:    roles,
		findings: []preparedFinding{},
		failures: []preparedFailure{},
		limits:   []string{},
		reasons:  []string{"policy_evaluated"},
		exitCode: int(domain.ExitCommittedPass),
	}
	provenance := LiveProductionProvenance{BuildProduct: "mulgae", BuildVersion: "0.1.0", BuildCommit: "0123456789abcdef", SourceIdentitySHA256: identity.SHA256(), SourceTerminalReceipt: "source-terminal:v1:" + sha256Identifier([]byte("workspace-terminal")), Providers: retainedProviderProvenance()}
	source, err := prepareLiveSource(target, provenance, nil)
	if err != nil {
		t.Fatal(err)
	}
	candidate.target.live = source
	if withFinding {
		candidate.axes = preparedAxes{
			content: domain.ContentRequestChanges, coverage: domain.CoverageComplete, ci: domain.CIFail,
			structuredExtraction: domain.StructuredExtractionStructured,
		}
		candidate.reasons = []string{"request_changes_threshold"}
		candidate.exitCode = int(domain.ExitCommittedCIRejected)
		candidate.roles[0].validFindingIDs = []string{"F001"}
		candidate.findings = []preparedFinding{{
			id: "F001", fingerprint: "sha256:" + strings.Repeat("b", 64), role: domain.RoleLogic, provider: "zcode-logic",
			severity: domain.SeverityHigh, title: "Trusted finding", description: "The verifier accepted this evidence.",
			recommendation: "Correct the reviewed implementation.", confidence: domain.ConfidenceHigh, lifecycle: domain.FindingOpen,
			evidence: []preparedEvidence{{
				targetSHA256: shaA, liveSource: identity, side: evidence.SideWorktree, path: "internal/app/review.go", lineStart: 1, lineEnd: 1,
				quote: string(excerptBytes), currentExcerptSHA256: excerptSHA256, excerpt: excerptBytes,
			}},
		}}
	}
	if err := candidate.validate(); err != nil {
		t.Fatalf("test candidate is not valid: %v", err)
	}
	return candidate
}

func retainedProviderProvenance() []ProductionProviderProvenance {
	return []ProductionProviderProvenance{
		{Family: "grok", Instance: "grok-security", Version: "1.0.30", Executable: "/private/bin/grok", ExecutableSHA256: sha256Identifier([]byte("grok")), Launcher: "/private/bin/grok", LauncherSHA256: sha256Identifier([]byte("grok")), ProfileGeneration: "generation-1", AdapterProfile: "grok-default", QualificationReceiptIDs: []string{sha256Identifier([]byte("grok-qualification"))}, PacketTransportReceiptIDs: []string{sha256Identifier([]byte("grok-transport"))}, NamespaceTerminalReceipt: sha256Identifier([]byte("grok-terminal"))},
		{Family: "zcode", Instance: "zcode-logic", Version: "0.16.5", Executable: "/usr/bin/node", ExecutableSHA256: sha256Identifier([]byte("node")), Launcher: "/private/bin/zcode.cjs", LauncherSHA256: sha256Identifier([]byte("zcode")), ProfileGeneration: "generation-1", AdapterProfile: "zcode-default", QualificationReceiptIDs: []string{sha256Identifier([]byte("zcode-qualification"))}, PacketTransportReceiptIDs: []string{sha256Identifier([]byte("zcode-transport"))}, NamespaceTerminalReceipt: sha256Identifier([]byte("zcode-terminal"))},
	}
}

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
