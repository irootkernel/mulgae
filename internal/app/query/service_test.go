package query

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestNewServiceRequiresStoreValidatorAndPositiveLimit(t *testing.T) {
	t.Parallel()
	store := &queryStore{}
	validator := &queryValidator{}
	for name, call := range map[string]func() error{
		"nil store": func() error {
			_, err := NewService(nil, validator, 1)
			return err
		},
		"nil validator": func() error {
			_, err := NewService(store, nil, 1)
			return err
		},
		"zero limit": func() error {
			_, err := NewService(store, validator, 0)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := call(); err == nil {
				t.Fatal("NewService accepted an invalid dependency set")
			}
		})
	}
}

func TestValidateProductionProvenanceRejectsMutations(t *testing.T) {
	t.Parallel()
	valid := queryProductionFinalDTO()
	if err := validateProductionProvenance(valid); err != nil {
		t.Fatalf("valid production provenance rejected: %v", err)
	}
	for name, mutate := range map[string]func(*finalDTO){
		"build product":    func(final *finalDTO) { final.Provenance.Production.BuildProduct = "other" },
		"build version":    func(final *finalDTO) { final.Provenance.Production.BuildVersion = "0.2.0" },
		"build commit":     func(final *finalDTO) { final.Provenance.Production.BuildCommit = "other" },
		"objective pair":   func(final *finalDTO) { final.Provenance.Production.ObjectivePresent = false },
		"objective digest": func(final *finalDTO) { value := "sha256:invalid"; final.Provenance.Production.ObjectiveSHA256 = &value },
		"snapshot digest":  func(final *finalDTO) { final.Provenance.Production.SnapshotManifestSHA256 = "sha256:invalid" },
		"workspace receipt grammar": func(final *finalDTO) {
			final.Provenance.Production.WorkspaceTerminalReceipt = "Workspace:" + strings.Repeat("a", 64)
		},
		"provider family":     func(final *finalDTO) { final.Provenance.Production.Providers[0].Family = "" },
		"provider instance":   func(final *finalDTO) { final.Provenance.Production.Providers[0].Instance = "1invalid" },
		"provider version":    func(final *finalDTO) { final.Provenance.Production.Providers[0].Version = "" },
		"executable":          func(final *finalDTO) { final.Provenance.Production.Providers[0].Executable = "" },
		"executable digest":   func(final *finalDTO) { final.Provenance.Production.Providers[0].ExecutableSHA256 = "sha256:invalid" },
		"launcher pair":       func(final *finalDTO) { final.Provenance.Production.Providers[0].LauncherSHA256 = "" },
		"profile generation":  func(final *finalDTO) { final.Provenance.Production.Providers[0].ProfileGeneration = "" },
		"adapter profile":     func(final *finalDTO) { final.Provenance.Production.Providers[0].AdapterProfile = "" },
		"qualification empty": func(final *finalDTO) { final.Provenance.Production.Providers[0].QualificationReceiptIDs = nil },
		"qualification order": func(final *finalDTO) {
			receipts := final.Provenance.Production.Providers[0].QualificationReceiptIDs
			receipts[0], receipts[1] = receipts[1], receipts[0]
		},
		"qualification receipt grammar": func(final *finalDTO) {
			final.Provenance.Production.Providers[0].QualificationReceiptIDs[0] = "bad:" + strings.Repeat("A", 64)
		},
		"transport empty": func(final *finalDTO) { final.Provenance.Production.Providers[0].PacketTransportReceiptIDs = nil },
		"transport order": func(final *finalDTO) {
			receipts := final.Provenance.Production.Providers[0].PacketTransportReceiptIDs
			receipts[0], receipts[1] = receipts[1], receipts[0]
		},
		"transport receipt grammar": func(final *finalDTO) {
			final.Provenance.Production.Providers[0].PacketTransportReceiptIDs[0] = "bad:" + strings.Repeat("A", 64)
		},
		"namespace receipt grammar": func(final *finalDTO) {
			final.Provenance.Production.Providers[0].NamespaceTerminalReceipt = "bad:" + strings.Repeat("A", 64)
		},
		"provider order": func(final *finalDTO) {
			providers := final.Provenance.Production.Providers
			providers[0], providers[1] = providers[1], providers[0]
		},
		"child": func(final *finalDTO) { final.RunType = string(domain.RunTypeDelta) },
		"no change": func(final *finalDTO) {
			final.Target.ContentSHA256 = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		},
	} {
		t.Run(name, func(t *testing.T) {
			final := queryProductionFinalDTO()
			mutate(&final)
			if err := validateProductionProvenance(final); err == nil {
				t.Fatal("mutated production provenance was accepted")
			}
		})
	}
}
func TestValidateProductionProvenanceAllowsOptionalPairs(t *testing.T) {
	t.Parallel()
	final := queryProductionFinalDTO()
	final.Provenance.Production.ObjectivePresent = false
	final.Provenance.Production.ObjectiveSHA256 = nil
	final.Provenance.Production.Providers[0].Launcher = ""
	final.Provenance.Production.Providers[0].LauncherSHA256 = ""
	if err := validateProductionProvenance(final); err != nil {
		t.Fatalf("valid optional production provenance pairs rejected: %v", err)
	}
}
func TestValidateProductionProvenanceAllowsLegacyNonproductionRoot(t *testing.T) {
	t.Parallel()
	final := queryProductionFinalDTO()
	final.Provenance.Production = nil
	if err := validateProductionProvenance(final); err != nil {
		t.Fatalf("legacy nonproduction root rejected: %v", err)
	}
}

func queryProductionFinalDTO() finalDTO {
	receipt := func(kind, suffix string) string { return kind + ":" + strings.Repeat(suffix, 64) }
	commit := "0123456789abcdef"
	objective := "sha256:" + strings.Repeat("a", 64)
	provider := func(family, instance string) productionProviderDTO {
		return productionProviderDTO{
			Family: family, Instance: instance, Version: "1.0.0", Executable: "/private/bin/" + instance,
			ExecutableSHA256: "sha256:" + strings.Repeat("b", 64), Launcher: "/private/bin/launcher",
			LauncherSHA256: "sha256:" + strings.Repeat("c", 64), ProfileGeneration: "generation",
			AdapterProfile: "default", QualificationReceiptIDs: []string{receipt("qualification-a", "1"), receipt("qualification-b", "2")},
			PacketTransportReceiptIDs: []string{receipt("transport-a", "3"), receipt("transport-b", "4")},
			NamespaceTerminalReceipt:  receipt("namespace", "5"),
		}
	}
	return finalDTO{
		RunType: string(domain.RunTypeReview), Mulgae: finalMulgaeDTO{Version: "0.1.0", Commit: &commit},
		Target: finalTargetDTO{ContentSHA256: "sha256:" + strings.Repeat("d", 64)},
		Provenance: provenanceDTO{Production: &productionProvenanceDTO{
			BuildProduct: "mulgae", BuildVersion: "0.1.0", BuildCommit: commit, ObjectiveSHA256: &objective, ObjectivePresent: true,
			SnapshotManifestSHA256: "sha256:" + strings.Repeat("e", 64), WorkspaceTerminalReceipt: receipt("workspace", "6"),
			Providers: []productionProviderDTO{provider("alpha", "alpha-main"), provider("beta", "beta-main")},
		}},
	}
}
func TestCanonicalEvidenceItemsSupportsBoundedDeterministicEvidence(t *testing.T) {
	makeEvidence := func(index int) Evidence {
		return Evidence{
			sourceExcerptSHA256: fmt.Sprintf("sha256:%064x", index+1),
			targetSHA256:        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			lineStart:           index + 1,
			lineEnd:             index + 1,
			verification:        evidence.ReceiptVerified,
		}
	}
	for _, count := range []int{1, 2, 20} {
		items := make([]Evidence, count)
		for index := range items {
			items[index] = makeEvidence(index + 1)
		}
		ordered, err := canonicalEvidenceItems(items)
		if err != nil || len(ordered) != count {
			t.Fatalf("canonicalEvidenceItems(%d) = %d items, %v", count, len(ordered), err)
		}
		for index := 1; index < len(ordered); index++ {
			if canonicalEvidenceKey(ordered[index-1]) >= canonicalEvidenceKey(ordered[index]) {
				t.Fatalf("canonical evidence order is not strict at %d", index)
			}
		}
	}
	collision := makeEvidence(1)
	if _, err := canonicalEvidenceItems([]Evidence{collision, collision}); err == nil {
		t.Fatal("canonicalEvidenceItems accepted a full-tuple collision")
	}
}
func TestResolveRunUsesPublicationStoreBoundary(t *testing.T) {
	t.Parallel()
	run, _, _ := queryCommittedFixture(t, domain.ExitCommittedCIRejected)
	store := &queryStore{resolved: run}
	service := mustQueryService(t, store, &queryValidator{})

	resolved, err := service.ResolveRun(context.Background(), run.Root(), run.RunID())
	if err != nil {
		t.Fatalf("ResolveRun() error = %v", err)
	}
	if resolved != run || store.resolveCalls != 1 {
		t.Fatalf("ResolveRun() = %#v, calls=%d", resolved, store.resolveCalls)
	}
}

func TestReadCommittedListFindingsAndRenderExcerpt(t *testing.T) {
	t.Parallel()
	service, store, run, _ := liveCommittedFixture(t, 1, 1)

	review, err := service.ReadCommitted(context.Background(), run)
	if err != nil {
		t.Fatalf("ReadCommitted() error = %v", err)
	}
	if review.PublicationStatus() != domain.PublicationCommitted || review.CIDecision() != domain.CIFail {
		t.Fatalf("committed axes = (%q, %q)", review.PublicationStatus(), review.CIDecision())
	}
	if got := len(review.Findings()); got != 1 {
		t.Fatalf("finding count = %d, want 1", got)
	}
	final := review.FinalBytes()
	final[0] = '!'
	if review.FinalBytes()[0] == '!' {
		t.Fatal("ReadCommitted exposed mutable final bytes")
	}

	findings, err := service.ListFindings(context.Background(), run, domain.SeverityHigh)
	if err != nil || len(findings) != 1 || findings[0].ID() != "F001" {
		t.Fatalf("ListFindings(high) = %#v, %v", findings, err)
	}
	findings, err = service.ListFindings(context.Background(), run, domain.SeverityCritical)
	if err != nil || len(findings) != 0 {
		t.Fatalf("ListFindings(critical) = %#v, %v", findings, err)
	}

	store.auxiliaryRequests = nil
	excerpt, err := service.RenderExcerpt(context.Background(), run, "F001", review.TargetSHA256())
	if err != nil || string(excerpt) != "line one\nline two" {
		t.Fatalf("RenderExcerpt() = %q, %v", excerpt, err)
	}
	indexed, err := service.RenderExcerptAt(context.Background(), run, "F001", review.TargetSHA256(), 1)
	if err != nil || string(indexed) != "line one\nline two" {
		t.Fatalf("RenderExcerptAt(1) = %q, %v", indexed, err)
	}
	if _, err := service.RenderExcerptAt(context.Background(), run, "F001", review.TargetSHA256(), 2); err == nil {
		t.Fatal("RenderExcerptAt accepted an unbound evidence index")
	}
	if got := supportIndexReads(store); got != 3 {
		t.Fatalf("RenderExcerpt support index reads = %d, want 3", got)
	}
}
func TestCommittedReviewLineageProjection(t *testing.T) {
	t.Parallel()
	pointer := func(value string) *string { return &value }
	parent := "r_019f596a-cfe4-7c9c-b82e-7149158243bb"
	source := "r_019f596a-cfe4-7c9c-b82e-7149158243bc"
	sourceReview := "019f596a-d174-7321-b920-c2d312c82cc3"
	current, err := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243bd")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		runType domain.RunType
		value   lineageDTO
		finding string
		replay  ReplayMode
	}{
		{name: "root", runType: domain.RunTypeReview},
		{name: "followup", runType: domain.RunTypeFollowup, value: lineageDTO{
			ParentRunID: pointer(parent), SourceRunID: pointer(source), SourceReviewID: pointer(sourceReview),
			SourceFindingRef: pointer("F001"),
		}, finding: "F001"},
		{name: "delta", runType: domain.RunTypeDelta, value: lineageDTO{
			ParentRunID: pointer(parent), SourceRunID: pointer(source), SourceReviewID: pointer(sourceReview),
		}},
		{name: "rerun", runType: domain.RunTypeRerun, value: lineageDTO{
			ParentRunID: pointer(parent), SourceRunID: pointer(source), SourceReviewID: pointer(sourceReview),
			ReplayMode: pointer(string(ReplayModeExact)),
		}, replay: ReplayModeExact},
	} {
		t.Run(test.name, func(t *testing.T) {
			lineage, err := buildCommittedLineage(test.runType, current, test.value)
			if err != nil {
				t.Fatal(err)
			}
			view := (CommittedReview{lineage: lineage}).Lineage()
			parentRunID, hasParent := view.ParentRunID()
			sourceRunID, hasSource := view.SourceRunID()
			sourceReviewID, hasReview := view.SourceReviewID()
			if test.runType == domain.RunTypeReview {
				if hasParent || hasSource || hasReview {
					t.Fatalf("root lineage exposes source identities: %#v", view)
				}
			} else if !hasParent || !hasSource || !hasReview ||
				parentRunID.String() != parent || sourceRunID.String() != source || sourceReviewID.String() != sourceReview {
				t.Fatalf("child lineage source identities = %#v", view)
			}
			finding, hasFinding := view.SourceFindingRef()
			if hasFinding != (test.finding != "") || finding != test.finding {
				t.Fatalf("source finding = (%q, %t), want (%q, %t)", finding, hasFinding, test.finding, test.finding != "")
			}
			replay, hasReplay := view.ReplayMode()
			if hasReplay != (test.replay != "") || replay != test.replay {
				t.Fatalf("replay mode = (%q, %t), want (%q, %t)", replay, hasReplay, test.replay, test.replay != "")
			}
		})
	}
}

type queryStore struct {
	observation                 ports.PublicationObservation
	observations                []ports.PublicationObservation
	observationsByRun           map[string]ports.PublicationObservation
	snapshot                    ports.CommittedPublicationSnapshot
	snapshotsByRun              map[string]ports.CommittedPublicationSnapshot
	resolved                    ports.PublicationRun
	auxiliaryArtifact           ports.ImmutablePublicationArtifact
	auxiliaryArtifacts          map[string]ports.ImmutablePublicationArtifact
	observeErr                  error
	readErr                     error
	resolveErr                  error
	auxiliaryErr                error
	returnZeroAuxiliaryArtifact bool
	snapshotReads               int
	resolveCalls                int
	observeCalls                int
	auxiliaryReads              int
	auxiliaryRequest            ports.ReadAuxiliaryArtifactRequest
	auxiliaryRequests           []ports.ReadAuxiliaryArtifactRequest
	snapshotReadsByRun          map[string]int
	auxiliaryReadsByRun         map[string]int
	snapshotRunIDs              []string
	afterSnapshot               func()
	afterAuxiliary              func()
	afterAuxiliaryFor           map[string]func()
	resolutionsByRun            map[string]ports.PublicationRun
	observeOrder                []string
}

func (store *queryStore) ResolveRun(_ context.Context, request ports.ResolvePublicationRunRequest) (ports.PublicationRun, error) {
	store.resolveCalls++
	if resolved, ok := store.resolutionsByRun[request.RunID().String()]; ok {
		return resolved, store.resolveErr
	}
	return store.resolved, store.resolveErr
}

func (store *queryStore) ObserveRun(_ context.Context, request ports.ObserveRunRequest) (ports.PublicationObservation, error) {
	store.observeOrder = append(store.observeOrder, request.Run().RunID().String())
	if observation, ok := store.observationsByRun[request.Run().RunID().String()]; ok {
		store.observeCalls++
		return observation, store.observeErr
	}
	index := store.observeCalls
	store.observeCalls++
	if len(store.observations) != 0 {
		if index >= len(store.observations) {
			index = len(store.observations) - 1
		}
		return store.observations[index], store.observeErr
	}
	return store.observation, store.observeErr
}

func (store *queryStore) ReadAuxiliaryArtifact(_ context.Context, request ports.ReadAuxiliaryArtifactRequest) (ports.ImmutablePublicationArtifact, error) {
	store.auxiliaryReads++
	if store.auxiliaryReadsByRun == nil {
		store.auxiliaryReadsByRun = map[string]int{}
	}
	store.auxiliaryReadsByRun[request.Run().RunID().String()]++
	store.auxiliaryRequest = request
	store.auxiliaryRequests = append(store.auxiliaryRequests, request)
	if store.afterAuxiliary != nil {
		store.afterAuxiliary()
	}
	if hook := store.afterAuxiliaryFor[request.Path().String()]; hook != nil {
		hook()
	}
	if store.auxiliaryErr != nil {
		return ports.ImmutablePublicationArtifact{}, store.auxiliaryErr
	}
	if store.returnZeroAuxiliaryArtifact {
		return ports.ImmutablePublicationArtifact{}, nil
	}
	if artifact, ok := store.auxiliaryArtifacts[request.Path().String()]; ok {
		return artifact, nil
	}
	if !store.auxiliaryArtifact.Valid() {
		return ports.ImmutablePublicationArtifact{}, fs.ErrNotExist
	}
	return store.auxiliaryArtifact, nil
}

func (store *queryStore) ReadCommittedSnapshot(_ context.Context, request ports.ReadCommittedSnapshotRequest) (ports.CommittedPublicationSnapshot, error) {
	store.snapshotReads++
	if store.snapshotReadsByRun == nil {
		store.snapshotReadsByRun = map[string]int{}
	}
	store.snapshotReadsByRun[request.Run().RunID().String()]++
	store.snapshotRunIDs = append(store.snapshotRunIDs, request.Run().RunID().String())
	if store.afterSnapshot != nil {
		store.afterSnapshot()
	}
	if snapshot, ok := store.snapshotsByRun[request.Run().RunID().String()]; ok {
		return snapshot, store.readErr
	}
	return store.snapshot, store.readErr
}

type queryValidator struct {
	err   error
	calls int
}

func (validator *queryValidator) Validate(context.Context, ports.AssetID, []byte) error {
	validator.calls++
	return validator.err
}

func mustQueryService(t *testing.T, store PublicationReadStore, validator SchemaValidator) *Service {
	t.Helper()
	service, err := NewService(store, validator, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func queryCommittedFixture(t *testing.T, exit domain.OperationalExitCode) (ports.PublicationRun, ports.CommittedPublicationSnapshot, ports.PublicationObservation) {
	t.Helper()
	return queryCommittedFixtureWithSourceExcerptSHA256(t, exit, querySourceExcerptSHA256(t))
}

func queryCommittedFixtureWithSourceExcerptSHA256(
	t *testing.T,
	exit domain.OperationalExitCode,
	sourceExcerptSHA256 string,
) (ports.PublicationRun, ports.CommittedPublicationSnapshot, ports.PublicationObservation) {
	t.Helper()
	root, err := ports.NewAnchoredRoot("/private/query-test")
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	if err != nil {
		t.Fatal(err)
	}
	runID, err := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	if err != nil {
		t.Fatal(err)
	}
	reviewID, err := domain.ParseReviewID("019f596a-d174-7321-b920-c2d312c82cc2")
	if err != nil {
		t.Fatal(err)
	}
	run, err := ports.NewPublicationRun(root, sessionID, runID)
	if err != nil {
		t.Fatal(err)
	}
	prefix := sessionID.String() + "/" + runID.String()
	finalPath := mustQueryPath(t, prefix+"/review_"+reviewID.String()+".json")
	manifestPath := mustQueryPath(t, prefix+"/manifest.json")
	edgePath := mustQueryPath(t, "store/lineage-edges/e_"+reviewID.String()+".json")
	epochPath := mustQueryPath(t, "store/epochs/epoch_00000000000000000001.json")
	edgeBytes := []byte(`{"schema_version":"mulgae-lineage-edge.v1"}`)
	epochBytes := []byte(`{"schema_version":"mulgae-publication-epoch.v1"}`)
	edge := mustQueryArtifact(t, edgePath, edgeBytes)
	epochRecord := mustQueryArtifact(t, epochPath, epochBytes)
	epoch, err := ports.NewPublicationEpoch(1, epochRecord)
	if err != nil {
		t.Fatal(err)
	}
	finalBytes := []byte(fmt.Sprintf(`{
		"schema_version":"mulgae-review-artifact.v1","session_id":%q,"run_id":%q,"review_id":%q,"run_type":"review","created_at":"2026-07-13T03:00:00Z",
		"mulgae":{"version":"0.1.0","commit":null},
		"immutable_lineage":{"parent_run_id":null,"source_run_id":null,"source_review_id":null,"source_finding_ref":null,"replay_mode":null,"lineage_edge_path":%q,"lineage_edge_sha256":%q},
		"target":{"content_sha256":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","manifest_path":"target/target-manifest.json","base_oid":null,"head_oid":null},
		"validation":{"status":"valid","schema_validation":"passed","semantic_validation":"passed","evidence_validation":"passed"},
		"content_verdict":"request_changes","coverage_status":"complete","structured_extraction_status":"structured","publication_status":"committed","ci_decision":"fail","ci_reason_codes":["request_changes_threshold"],
		"severity_threshold":{"request_changes_at_or_above":"high","policy_source":"project_local"},
		"role_outcomes":[
			{"role":"logic","required":true,"outcome":"completed","attempt_id":"a_019f596a-d048-79e7-b2b7-59822f012273","provider_instance":"logic-provider","selected_via":"primary","valid_finding_ids":["F001"],"failure_reason":null,"limitations":[]},
			{"role":"security","required":true,"outcome":"completed","attempt_id":"a_019f596a-d0ac-7c12-8b68-0bd73e911b2e","provider_instance":"security-provider","selected_via":"primary","valid_finding_ids":[],"failure_reason":null,"limitations":[]}
		],
		"findings":[{"id":"F001","fingerprint":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","role":"logic","provider_instance":"logic-provider","severity":"high","title":"title","description":"description","evidence":[{"source":{"session_id":%q,"run_id":%q,"review_id":%q,"finding_id":"F001","source_target_sha256":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","source_excerpt_sha256":%q},"current":{"target_sha256":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","side":"worktree","path":"internal/example.go","line_start":1,"line_end":2,"quote":"line one\nline two","current_excerpt_sha256":%q,"verification":"verified"}}],"recommendation":"recommendation","confidence":"high","lifecycle":"open"}],
		"limitations":[],"provenance":{"aggregation_path":"aggregation.json","final_validation_path":"validation/final.json","manifest_path":"manifest.json"}
	}`, sessionID.String(), runID.String(), reviewID.String(), edgePath.String(), edge.SHA256(), sessionID.String(), runID.String(), reviewID.String(), sourceExcerptSHA256, queryCurrentExcerptSHA256(t)))
	finalIdentity, err := ports.NewFinalReviewIdentity(reviewID, finalPath, querySHA(finalBytes))
	if err != nil {
		t.Fatal(err)
	}
	final, err := ports.NewFinalReviewArtifact(finalIdentity, finalBytes)
	if err != nil {
		t.Fatal(err)
	}
	manifestBytes := []byte(fmt.Sprintf(`{
		"schema_version":"mulgae-run-manifest.v1","session_id":%q,"run_id":%q,"run_type":"review","state":"completed","sealed":true,"created_at":"2026-07-13T03:00:00Z","started_at":null,"completed_at":"2026-07-13T03:01:00Z","mulgae_version":"0.1.0",
		"immutable_lineage":{"parent_run_id":null,"source_run_id":null,"source_review_id":null,"source_finding_ref":null,"replay_mode":null,"lineage_edge_path":%q,"lineage_edge_sha256":%q},
		"target":{"manifest_path":"target/target-manifest.json","content_sha256":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"selected_roles":["logic","security"],"required_roles":["logic","security"],"attempts":[
			{"attempt_id":"a_019f596a-d048-79e7-b2b7-59822f012273","role":"logic","provider_instance":"logic-provider","selected_as":"primary","state":"succeeded","parse_state":"valid","validation_state":"valid","path":"attempts/a_019f596a-d048-79e7-b2b7-59822f012273/status.json","invocation_count":1},
			{"attempt_id":"a_019f596a-d0ac-7c12-8b68-0bd73e911b2e","role":"security","provider_instance":"security-provider","selected_as":"primary","state":"succeeded","parse_state":"valid","validation_state":"valid","path":"attempts/a_019f596a-d0ac-7c12-8b68-0bd73e911b2e/status.json","invocation_count":1}
		],
		"content_verdict":"request_changes","coverage_status":"complete","structured_extraction_status":"structured","publication_status":"committed","ci_decision":"fail","ci_reason_codes":["request_changes_threshold"],"persisted_journal_state":"completed","durable_observation_class":"P2_COMMITTED","derived_publication_status":"committed","publication_authority":"P2",
		"recovery_journal":{"expected_staged":null,"expected_final":{"path":%q,"sha256":%q},"validated_candidate_sha256":%q},
		"composite_identity":{"manifest":{"path":%q},"lineage_edge":{"path":%q,"sha256":%q},"epoch":{"path":%q}},"recovery_action":"reconstruct_completed_status",
		"final_review":{"review_id":%q,"path":%q,"sha256":%q},
		"role_reports":[
			{"role":"logic","path":"role-reports/logic.md","sha256":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","byte_length":12,"provider_instance":"logic-provider","attempt_id":"a_019f596a-d048-79e7-b2b7-59822f012273","content_type":"text/markdown"},
			{"role":"security","path":"role-reports/security.md","sha256":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","byte_length":16,"provider_instance":"security-provider","attempt_id":"a_019f596a-d0ac-7c12-8b68-0bd73e911b2e","content_type":"text/markdown"}
		],
		"failures":[],"warnings":[],"exit_code":1
	}`, sessionID.String(), runID.String(), edgePath.String(), edge.SHA256(), finalPath.String(), finalIdentity.SHA256(), finalIdentity.SHA256(), manifestPath.String(), edgePath.String(), edge.SHA256(), epochPath.String(), reviewID.String(), finalPath.String(), finalIdentity.SHA256()))
	manifest := mustQueryArtifact(t, manifestPath, manifestBytes)
	snapshot, err := ports.NewCommittedPublicationSnapshot(final, manifest, edge, epoch)
	if err != nil {
		t.Fatal(err)
	}
	observation := queryP2Observation(t, run, snapshot, domain.JournalCompleted, exit, 1)
	return run, snapshot, observation
}
func queryP2Observation(
	t *testing.T,
	_ ports.PublicationRun,
	snapshot ports.CommittedPublicationSnapshot,
	journalState domain.PersistedJournalState,
	exit domain.OperationalExitCode,
	epoch uint64,
) ports.PublicationObservation {
	t.Helper()
	observation, err := ports.NewCommittedPublicationObservation(journalState, exit, epoch, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return observation
}

func querySnapshotAtEpoch(
	t *testing.T,
	snapshot ports.CommittedPublicationSnapshot,
	epochValue uint64,
) ports.CommittedPublicationSnapshot {
	t.Helper()
	path := mustQueryPath(t, fmt.Sprintf("store/epochs/epoch_%020d.json", epochValue))
	epochBytes := []byte(fmt.Sprintf(`{"schema_version":"mulgae-publication-epoch.v1","store_epoch":%d}`, epochValue))
	record := mustQueryArtifact(t, path, epochBytes)
	epoch, err := ports.NewPublicationEpoch(epochValue, record)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := ports.NewCommittedPublicationSnapshot(
		snapshot.Final(),
		snapshot.Manifest(),
		snapshot.LineageEdge(),
		epoch,
	)
	if err != nil {
		t.Fatal(err)
	}
	return updated
}

func querySnapshotWithManifestMutation(
	t *testing.T,
	snapshot ports.CommittedPublicationSnapshot,
) ports.CommittedPublicationSnapshot {
	t.Helper()
	mutatedBytes := append(snapshot.Manifest().Bytes(), '\n')
	mutated, err := ports.NewImmutablePublicationArtifact(
		snapshot.Manifest().Path(),
		querySHA(mutatedBytes),
		mutatedBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := ports.NewCommittedPublicationSnapshot(
		snapshot.Final(),
		mutated,
		snapshot.LineageEdge(),
		snapshot.Epoch(),
	)
	if err != nil {
		t.Fatal(err)
	}
	return updated
}

func querySourceExcerptSHA256(t *testing.T) string {
	t.Helper()
	return querySHA([]byte("historical source excerpt"))
}

func queryCurrentExcerptSHA256(t *testing.T) string {
	t.Helper()
	claim, err := evidence.NewCurrentClaim(evidence.CurrentClaimInput{
		TargetSHA256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Side:         evidence.SideWorktree,
		Path:         "internal/example.go",
		LineStart:    1,
		LineEnd:      2,
		Quote:        "line one\nline two",
	})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := claim.ExcerptSHA256([]byte("line one\nline two"))
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func queryNoChangeCommittedFixture(
	t *testing.T,
) (ports.PublicationRun, ports.CommittedPublicationSnapshot, ports.PublicationObservation, map[string]ports.ImmutablePublicationArtifact) {
	t.Helper()
	_, baseStore, run, _ := liveCommittedFixture(t, 0, 0)
	baseSnapshot := baseStore.snapshot
	selector, err := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	if err != nil {
		t.Fatal(err)
	}
	target, err := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, ports.GitObjectID{}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := evidence.NewLiveSourceIdentity(target)
	if err != nil {
		t.Fatal(err)
	}
	finalRecord, err := decodeFinalDTO(baseSnapshot.Final().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	for index := range finalRecord.RoleOutcomes {
		finalRecord.RoleOutcomes[index].Outcome = "not_applicable"
		finalRecord.RoleOutcomes[index].AttemptID = nil
		finalRecord.RoleOutcomes[index].ProviderInstance = nil
		finalRecord.RoleOutcomes[index].SelectedVia = nil
		finalRecord.RoleOutcomes[index].ValidFindingIDs = []string{}
		finalRecord.RoleOutcomes[index].FailureReason = nil
		finalRecord.RoleOutcomes[index].Limitations = []string{evidence.LiveNoChangeLimitation}
	}
	finalRecord.Findings = []finalFindingDTO{}
	finalRecord.Target.LiveSource = &evidence.LiveSourceMetadata{
		Identity:             identity.Bytes(),
		SourceIdentitySHA256: identity.SHA256(),
		Changes:              []evidence.LiveSourceChange{},
		NoChange:             true,
		Consistency:          "caller_maintained",
		ReplayAvailability:   "unsupported",
		BinaryEvidence:       []evidence.LiveBinaryObservation{},
	}
	finalRecord.Provenance.LiveProduction.SourceIdentitySHA256 = identity.SHA256()
	finalRecord.Provenance.LiveProduction.ObjectivePresent = false
	finalRecord.Provenance.LiveProduction.ObjectiveSHA256 = nil
	finalRecord.Provenance.LiveProduction.Providers = []productionProviderDTO{}
	finalRecord.ContentVerdict = string(domain.ContentNoFindings)
	finalRecord.CoverageStatus = string(domain.CoverageComplete)
	finalRecord.StructuredExtractionStatus = string(domain.StructuredExtractionStructured)
	finalRecord.CIDecision = string(domain.CIPass)
	finalRecord.CIReasonCodes = []string{"policy_evaluated"}
	finalBytes, err := json.Marshal(finalRecord)
	if err != nil {
		t.Fatal(err)
	}
	finalIdentity, err := ports.NewFinalReviewIdentity(baseSnapshot.Final().Identity().ReviewID(), baseSnapshot.Final().Identity().Path(), querySHA(finalBytes))
	if err != nil {
		t.Fatal(err)
	}
	final, err := ports.NewFinalReviewArtifact(finalIdentity, finalBytes)
	if err != nil {
		t.Fatal(err)
	}
	prefix := run.SessionID().String() + "/" + run.RunID().String()
	sourcePath := prefix + "/source/source.json"
	sourceArtifact := mustQueryArtifact(t, mustQueryPath(t, sourcePath), identity.Bytes())
	supportPath := prefix + "/support/index.json"
	supportBytes := []byte(fmt.Sprintf(`{"schema_version":%q,"artifacts":[{"path":%q,"sha256":%q}]}`, "mulgae-run-support-index.v5", sourcePath, sourceArtifact.SHA256()))
	support := mustQueryArtifact(t, mustQueryPath(t, supportPath), supportBytes)

	manifestRecord, err := decodeManifestDTO(baseSnapshot.Manifest().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	manifestRecord.Attempts = []manifestAttemptDTO{}
	manifestRecord.RoleReports = []manifestRoleReportDTO{}
	manifestRecord.Failures = []manifestFailureDTO{}
	manifestRecord.State = string(domain.RunCompleted)
	manifestRecord.Target.SourceIdentitySHA256 = identity.SHA256()
	manifestRecord.ContentVerdict = string(domain.ContentNoFindings)
	manifestRecord.CoverageStatus = string(domain.CoverageComplete)
	manifestRecord.StructuredExtractionStatus = string(domain.StructuredExtractionStructured)
	manifestRecord.CIDecision = string(domain.CIPass)
	manifestRecord.CIReasonCodes = []string{"policy_evaluated"}
	manifestRecord.ExitCode = int(domain.ExitCommittedPass)
	manifestRecord.FinalReview.SHA256 = finalIdentity.SHA256()
	manifestRecord.RecoveryJournal.ExpectedFinal.SHA256 = finalIdentity.SHA256()
	manifestRecord.CompositeIdentity.SupportIndex = &artifactIdentityDTO{Path: supportPath, SHA256: support.SHA256()}
	manifestBytes, err := json.Marshal(manifestRecord)
	if err != nil {
		t.Fatal(err)
	}
	manifest := mustQueryArtifact(t, baseSnapshot.Manifest().Path(), manifestBytes)
	snapshot, err := ports.NewCommittedPublicationSnapshot(final, manifest, baseSnapshot.LineageEdge(), baseSnapshot.Epoch())
	if err != nil {
		t.Fatal(err)
	}
	observation := queryP2Observation(t, run, snapshot, domain.JournalCompleted, domain.ExitCommittedPass, 1)
	return run, snapshot, observation, map[string]ports.ImmutablePublicationArtifact{
		sourcePath:  sourceArtifact,
		supportPath: support,
	}
}

func mustQueryPath(t *testing.T, value string) ports.SafeRelativePath {
	t.Helper()
	path, err := ports.NewSafeRelativePath(value)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func mustQueryArtifact(t *testing.T, path ports.SafeRelativePath, bytes []byte) ports.ImmutablePublicationArtifact {
	t.Helper()
	artifact, err := ports.NewImmutablePublicationArtifact(path, querySHA(bytes), bytes)
	if err != nil {
		t.Fatal(err)
	}
	return artifact
}

func querySHA(bytes []byte) string {
	sum := sha256.Sum256(bytes)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func failureClass(t *testing.T, err error) domain.FailureClass {
	t.Helper()
	var failure *domain.Failure
	if !errors.As(err, &failure) {
		t.Fatalf("error %v is not a domain failure", err)
	}
	return failure.Class()
}

func supportIndexReads(store *queryStore) int {
	count := 0
	for _, request := range store.auxiliaryRequests {
		if strings.HasSuffix(request.Path().String(), "/support/index.json") {
			count++
		}
	}
	return count
}
