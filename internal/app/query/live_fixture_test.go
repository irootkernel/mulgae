package query

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func baseLiveRoleReportSeed(t *testing.T) (ports.PublicationRun, ports.CommittedPublicationSnapshot, map[string]ports.ImmutablePublicationArtifact) {
	t.Helper()
	rootDir, err := ports.NewAnchoredRoot("/private/query-test")
	if err != nil {
		t.Fatal(err)
	}
	sessionID, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	runID, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	reviewID, _ := domain.ParseReviewID("019f596a-d174-7321-b920-c2d312c82cc2")
	run, err := ports.NewPublicationRun(rootDir, sessionID, runID)
	if err != nil {
		t.Fatal(err)
	}
	prefix := sessionID.String() + "/" + runID.String()
	finalPath := mustQueryPath(t, prefix+"/review_"+reviewID.String()+".json")
	manifestPath := mustQueryPath(t, prefix+"/manifest.json")
	edgePath := mustQueryPath(t, "store/lineage-edges/e_"+reviewID.String()+".json")
	epochPath := mustQueryPath(t, "store/epochs/epoch_00000000000000000001.json")
	edge := mustQueryArtifact(t, edgePath, []byte(`{"schema_version":"mulgae-lineage-edge.v1"}`))
	epochRecord := mustQueryArtifact(t, epochPath, []byte(`{"schema_version":"mulgae-publication-epoch.v1"}`))
	epoch, err := ports.NewPublicationEpoch(1, epochRecord)
	if err != nil {
		t.Fatal(err)
	}
	logicPath := prefix + "/role-reports/logic.md"
	securityPath := prefix + "/role-reports/security.md"
	logic := mustQueryArtifact(t, mustQueryPath(t, logicPath), []byte("# logic\n\nreport\n"))
	security := mustQueryArtifact(t, mustQueryPath(t, securityPath), []byte("# security\n\nreport\n"))
	placeholderDigest := "sha256:" + strings.Repeat("a", 64)
	finalBytes := []byte(fmt.Sprintf(`{
		"schema_version":"mulgae-review-artifact.v6","session_id":%q,"run_id":%q,"review_id":%q,"run_type":"review","created_at":"2026-07-13T03:00:00Z",
		"mulgae":{"version":"0.1.0","commit":null},
		"immutable_lineage":{"parent_run_id":null,"source_run_id":null,"source_review_id":null,"source_finding_ref":null,"replay_mode":null,"lineage_edge_path":%q,"lineage_edge_sha256":%q},
		"target":{"manifest_path":"source/source.json","base_oid":null,"head_oid":null},
		"validation":{"status":"valid","schema_validation":"passed","semantic_validation":"passed","evidence_validation":"passed"},
		"content_verdict":"request_changes","coverage_status":"complete","structured_extraction_status":"structured","publication_status":"committed","ci_decision":"fail","ci_reason_codes":["request_changes_threshold"],
		"severity_threshold":{"request_changes_at_or_above":"high","policy_source":"project_local"},
		"role_outcomes":[
			{"role":"logic","required":true,"outcome":"completed","attempt_id":"a_019f596a-d048-79e7-b2b7-59822f012273","provider_instance":"zcode-logic","selected_via":"primary","valid_finding_ids":["F001"],"failure_reason":null,"limitations":[]},
			{"role":"security","required":true,"outcome":"completed","attempt_id":"a_019f596a-d0ac-7c12-8b68-0bd73e911b2e","provider_instance":"zcode-security","selected_via":"primary","valid_finding_ids":[],"failure_reason":null,"limitations":[]}
		],
		"findings":[{"id":"F001","fingerprint":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","role":"logic","provider_instance":"zcode-logic","severity":"high","title":"title","description":"description","evidence":[{"source":{"session_id":%q,"run_id":%q,"review_id":%q,"finding_id":"F001","source_identity_sha256":%q,"source_excerpt_sha256":%q},"current":{"source_identity_sha256":%q,"side":"worktree","path":"internal/example.go","line_start":1,"line_end":2,"quote":"line one\nline two","current_excerpt_sha256":%q,"verification":"verified"}}],"recommendation":"recommendation","confidence":"high","lifecycle":"open"}],
		"limitations":[],"provenance":{"aggregation_path":"aggregation.json","final_validation_path":"validation/final.json","manifest_path":"manifest.json"}
	}`, sessionID.String(), runID.String(), reviewID.String(), edgePath.String(), edge.SHA256(), sessionID.String(), runID.String(), reviewID.String(), placeholderDigest, placeholderDigest, placeholderDigest, placeholderDigest))
	finalIdentity, err := ports.NewFinalReviewIdentity(reviewID, finalPath, querySHA(finalBytes))
	if err != nil {
		t.Fatal(err)
	}
	final, err := ports.NewFinalReviewArtifact(finalIdentity, finalBytes)
	if err != nil {
		t.Fatal(err)
	}
	manifestBytes := []byte(fmt.Sprintf(`{
		"schema_version":"mulgae-run-manifest.v7","session_id":%q,"run_id":%q,"run_type":"review","state":"completed","sealed":true,"created_at":"2026-07-13T03:00:00Z","started_at":null,"completed_at":"2026-07-13T03:01:00Z","mulgae_version":"0.1.0",
		"immutable_lineage":{"parent_run_id":null,"source_run_id":null,"source_review_id":null,"source_finding_ref":null,"replay_mode":null,"lineage_edge_path":%q,"lineage_edge_sha256":%q},
		"target":{"manifest_path":"source/source.json","source_identity_sha256":%q},"selected_roles":["logic","security"],"required_roles":["logic","security"],"attempts":[
			{"attempt_id":"a_019f596a-d048-79e7-b2b7-59822f012273","role":"logic","provider_instance":"zcode-logic","selected_as":"primary","state":"succeeded","parse_state":"valid","validation_state":"valid","path":"attempts/a_019f596a-d048-79e7-b2b7-59822f012273/status.json","invocation_count":1},
			{"attempt_id":"a_019f596a-d0ac-7c12-8b68-0bd73e911b2e","role":"security","provider_instance":"zcode-security","selected_as":"primary","state":"succeeded","parse_state":"valid","validation_state":"valid","path":"attempts/a_019f596a-d0ac-7c12-8b68-0bd73e911b2e/status.json","invocation_count":1}
		],
		"content_verdict":"request_changes","coverage_status":"complete","structured_extraction_status":"structured","publication_status":"committed","ci_decision":"fail","ci_reason_codes":["request_changes_threshold"],"persisted_journal_state":"completed","durable_observation_class":"P2_COMMITTED","derived_publication_status":"committed","publication_authority":"P2",
		"recovery_journal":{"expected_staged":null,"expected_final":{"path":%q,"sha256":%q},"validated_candidate_sha256":%q},
		"composite_identity":{"manifest":{"path":%q},"lineage_edge":{"path":%q,"sha256":%q},"epoch":{"path":%q}},"recovery_action":"reconstruct_completed_status",
		"final_review":{"review_id":%q,"path":%q,"sha256":%q},
		"role_reports":[
			{"role":"logic","path":"role-reports/logic.md","sha256":%q,"byte_length":%d,"provider_instance":"zcode-logic","attempt_id":"a_019f596a-d048-79e7-b2b7-59822f012273","content_type":"text/markdown","transport":"stdout"},
			{"role":"security","path":"role-reports/security.md","sha256":%q,"byte_length":%d,"provider_instance":"zcode-security","attempt_id":"a_019f596a-d0ac-7c12-8b68-0bd73e911b2e","content_type":"text/markdown","transport":"stdout"}
		],
		"failures":[],"warnings":[],"exit_code":1
	}`, sessionID.String(), runID.String(), edgePath.String(), edge.SHA256(), placeholderDigest, finalPath.String(), finalIdentity.SHA256(), finalIdentity.SHA256(), manifestPath.String(), edgePath.String(), edge.SHA256(), epochPath.String(), reviewID.String(), finalPath.String(), finalIdentity.SHA256(), logic.SHA256(), len(logic.Bytes()), security.SHA256(), len(security.Bytes())))
	manifest := mustQueryArtifact(t, manifestPath, manifestBytes)
	snapshot, err := ports.NewCommittedPublicationSnapshot(final, manifest, edge, epoch)
	if err != nil {
		t.Fatal(err)
	}
	return run, snapshot, map[string]ports.ImmutablePublicationArtifact{
		logicPath:    logic,
		securityPath: security,
	}
}

func liveCommittedFixture(t *testing.T, findingCount, evidenceCount int) (*Service, *queryStore, ports.PublicationRun, domain.ProjectBinding) {
	t.Helper()
	run, snapshot, artifacts := baseLiveRoleReportSeed(t)
	final, err := decodeFinalDTO(snapshot.Final().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := decodeManifestDTO(snapshot.Manifest().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	prototype := final.Findings[0].Evidence[0]
	paths := make([]string, 0, max(1, findingCount*evidenceCount))
	if findingCount == 0 || evidenceCount == 0 {
		paths = append(paths, prototype.Current.Path)
	}
	for f := 0; f < findingCount; f++ {
		for e := 0; e < evidenceCount; e++ {
			path := prototype.Current.Path
			if findingCount > 1 || evidenceCount > 1 {
				path = fmt.Sprintf("internal/example-%d-%d.go", f, e)
			}
			paths = append(paths, path)
		}
	}
	changes := make([]ports.LiveSourceChange, 0, len(paths))
	metadataChanges := make([]evidence.LiveSourceChange, 0, len(paths))
	for _, value := range paths {
		changes = append(changes, ports.LiveSourceChange{Kind: "included", After: mustQueryPath(t, value)})
		metadataChanges = append(metadataChanges, evidence.LiveSourceChange{Kind: "included", After: value})
	}
	selector, err := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	if err != nil {
		t.Fatal(err)
	}
	target, err := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, ports.GitObjectID{}, false, changes)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := evidence.NewLiveSourceIdentity(target)
	if err != nil {
		t.Fatal(err)
	}
	digestFor := func(path string, item finalEvidenceDTO) (string, finalEvidenceDTO) {
		claim, err := evidence.NewLiveClaim(identity, evidence.SideWorktree, path, item.Current.LineStart, item.Current.LineEnd, item.Current.Quote)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := claim.ExcerptSHA256([]byte(item.Current.Quote))
		if err != nil {
			t.Fatal(err)
		}
		item.Current.Path = path
		item.Current.TargetSHA256, item.Source.SourceTargetSHA256 = "", ""
		item.Current.SourceIdentitySHA256, item.Source.SourceIdentitySHA256 = identity.SHA256(), identity.SHA256()
		item.Current.CurrentExcerptSHA256, item.Source.SourceExcerptSHA256 = digest, digest
		return digest, item
	}
	final.SchemaVersion = artifactwire.ReviewArtifactV6
	final.RecoverySupport = json.RawMessage("null")
	final.RequirementsSupport = json.RawMessage("null")
	final.Target.ContentSHA256, final.Target.ManifestPath = "", "source/source.json"
	final.Target.BaseOID, final.Target.HeadOID = nil, nil
	final.Target.LiveSource = &evidence.LiveSourceMetadata{Identity: identity.Bytes(), SourceIdentitySHA256: identity.SHA256(), Changes: metadataChanges, Consistency: "caller_maintained", ReplayAvailability: "unsupported", BinaryEvidence: []evidence.LiveBinaryObservation{}}
	productionFinal := queryProductionFinalDTO()
	final.Mulgae = productionFinal.Mulgae
	production := productionFinal.Provenance.Production
	providers := append([]productionProviderDTO(nil), production.Providers...)
	for i, role := range []string{"logic", "security"} {
		providers[i].Family, providers[i].Instance, providers[i].Version = "zcode", "zcode-"+role, "0.16.5"
	}
	final.Provenance.Production = nil
	final.Provenance.RecoverySourceComparison = json.RawMessage("null")
	final.Provenance.LiveProduction = &liveProductionProvenanceDTO{BuildProduct: production.BuildProduct, BuildVersion: production.BuildVersion, BuildCommit: production.BuildCommit, ObjectiveSHA256: production.ObjectiveSHA256, ObjectivePresent: production.ObjectivePresent, SourceIdentitySHA256: identity.SHA256(), SourceTerminalReceipt: "source-terminal:v1:sha256:" + strings.Repeat("b", 64), Providers: providers}
	for i := range final.RoleOutcomes {
		instance := "zcode-" + final.RoleOutcomes[i].Role
		final.RoleOutcomes[i].ProviderInstance = &instance
	}
	prefix := run.SessionID().String() + "/" + run.RunID().String() + "/"
	support := map[string]ports.ImmutablePublicationArtifact{}
	for _, report := range manifest.RoleReports {
		support[prefix+report.Path] = artifacts[prefix+report.Path]
	}
	sourcePath := mustQueryPath(t, prefix+"source/source.json")
	support[sourcePath.String()] = mustQueryArtifact(t, sourcePath, identity.Bytes())
	findings := make([]finalFindingDTO, 0, findingCount)
	validIDs := make([]string, 0, findingCount)
	for f := 0; f < findingCount; f++ {
		finding := final.Findings[0]
		finding.ID = fmt.Sprintf("F%03d", f+1)
		finding.Fingerprint = querySHA([]byte(finding.ID))
		finding.ProviderInstance = "zcode-logic"
		finding.Evidence = nil
		for e := 0; e < evidenceCount; e++ {
			_, item := digestFor(paths[f*evidenceCount+e], prototype)
			item.Source.FindingID = finding.ID
			finding.Evidence = append(finding.Evidence, item)
			excerptPath := mustQueryPath(t, fmt.Sprintf("%sexcerpts/%s_%d.md", prefix, finding.ID, e+1))
			support[excerptPath.String()] = mustQueryArtifact(t, excerptPath, []byte(item.Current.Quote))
		}
		ev := finding.Evidence
		sort.Slice(ev, func(i, j int) bool {
			if ev[i].Current.CurrentExcerptSHA256 != ev[j].Current.CurrentExcerptSHA256 {
				return ev[i].Current.CurrentExcerptSHA256 < ev[j].Current.CurrentExcerptSHA256
			}
			return ev[i].Current.Path < ev[j].Current.Path
		})
		finding.Evidence = ev
		normalized, err := json.Marshal(finding)
		if err != nil {
			t.Fatal(err)
		}
		metadataPath := mustQueryPath(t, fmt.Sprintf("%sexcerpts/%s.json", prefix, finding.ID))
		support[metadataPath.String()] = mustQueryArtifact(t, metadataPath, normalized)
		findings = append(findings, finding)
		validIDs = append(validIDs, finding.ID)
	}
	final.Findings = findings
	if findingCount == 0 {
		final.ContentVerdict = string(domain.ContentNoFindings)
		final.CIDecision = string(domain.CIPass)
		final.CIReasonCodes = []string{"policy_evaluated"}
		manifest.ContentVerdict = final.ContentVerdict
		manifest.CIDecision = final.CIDecision
		manifest.CIReasonCodes = final.CIReasonCodes
		manifest.ExitCode = int(domain.ExitCommittedPass)
	}
	for i := range final.RoleOutcomes {
		if final.RoleOutcomes[i].Role == "logic" {
			final.RoleOutcomes[i].ValidFindingIDs = validIDs
		}
	}
	emptyRefs := []string{}
	emptyBlocks := []artifactwire.QualificationBlock{}
	manifest.SchemaVersion = artifactwire.RunManifestV7
	manifest.ContextRefs = &emptyRefs
	manifest.QualificationBlocks = &emptyBlocks
	manifest.RecoverySupport = json.RawMessage("null")
	manifest.RequirementsSupport = json.RawMessage("null")
	manifest.Target.ContentSHA256, manifest.Target.ManifestPath, manifest.Target.SourceIdentitySHA256 = "", "source/source.json", identity.SHA256()
	for i := range manifest.Attempts {
		manifest.Attempts[i].ProviderInstance = "zcode-" + manifest.Attempts[i].Role
	}
	for i := range manifest.RoleReports {
		manifest.RoleReports[i].ProviderInstance = "zcode-" + manifest.RoleReports[i].Role
		manifest.RoleReports[i].Transport = "stdout"
	}
	index := runtimeSupportIndexDTO{SchemaVersion: artifactwire.SupportIndexV5}
	for name, artifact := range support {
		index.Artifacts = append(index.Artifacts, artifactIdentityDTO{Path: name, SHA256: artifact.SHA256()})
	}
	sort.Slice(index.Artifacts, func(i, j int) bool { return index.Artifacts[i].Path < index.Artifacts[j].Path })
	indexBytes, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	indexPath := mustQueryPath(t, prefix+"support/index.json")
	support[indexPath.String()] = mustQueryArtifact(t, indexPath, indexBytes)
	manifest.CompositeIdentity.SupportIndex = &artifactIdentityDTO{Path: indexPath.String(), SHA256: querySHA(indexBytes)}
	store := &queryStore{snapshot: snapshot, auxiliaryArtifacts: support}
	rebindInspection(t, store, run, final, manifest)
	binding, err := domain.ParseProjectBinding("sha256:" + strings.Repeat("1", 64))
	if err != nil {
		t.Fatal(err)
	}
	return mustQueryService(t, store, &queryValidator{}), store, run, binding
}

func TestLiveCommittedReadInspectionAndReports(t *testing.T) {
	service, _, run, binding := liveCommittedFixture(t, 1, 1)
	review, err := service.ReadCommitted(context.Background(), run)
	if err != nil {
		t.Fatalf("full committed read: %v", err)
	}
	if _, live := review.LiveSource(); !live || review.SourceIdentitySHA256() == "" || len(review.RoleReports()) != 2 {
		t.Fatal("current live read lost live identity or reports")
	}
	page, err := service.Inspect(context.Background(), run, binding, InspectionRequest{QueryKind: "inspect", MinimumSeverity: domain.SeverityLow, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page.CaptureAvailability != "not_captured" || page.SourceIdentitySHA256 != review.SourceIdentitySHA256() || len(page.Findings) != 1 || page.Findings[0].Provider != "zcode-logic" || page.Findings[0].Evidence[0].Availability != "verified" {
		t.Fatalf("live inspection: %#v", page)
	}
	if body, err := service.RenderExcerpt(context.Background(), run, "F001", ""); err != nil || !strings.Contains(string(body), "line one") {
		t.Fatalf("live excerpt: %q %v", body, err)
	}
	if report, err := service.ReadReport(context.Background(), run, binding, "logic", ContentContinuation{}, nil); err != nil || string(report.Content) != "# logic\n\nreport\n" {
		t.Fatalf("live report: %#v %v", report, err)
	}
}

var sharedQueryTestValidator = sync.OnceValues(func() (*jsonschema.Validator, error) {
	return jsonschema.New(context.Background(), builtin.NewCatalog())
})

func assertCorruptRunStatus(t *testing.T, status RunStatus, run ports.PublicationRun) {
	t.Helper()
	if status.SessionID() != run.SessionID() || status.RunID() != run.RunID() || status.PublicationStatus() != domain.PublicationCorrupt || status.Authority() != domain.PublicationAuthorityNone || status.RecoveryAction() != domain.RecoveryActionEmitImmutableCorruptionDiagnostic {
		t.Fatalf("safe corrupt identity lost: %+v", status)
	}
	if _, ok := status.FinalPath(); ok || len(status.RoleReportURIs()) != 0 {
		t.Fatal("corrupt status exposed final authority or role reports")
	}
	recovery := status.FailedRunRecovery()
	if recovery.Available || recovery.UnavailableReason == nil || *recovery.UnavailableReason != "source_invalid" || recovery.ValidateFor(run.RunID()) != nil {
		t.Fatalf("invalid recovery status: %+v", recovery)
	}
}

func assertZeroRunStatus(t *testing.T, status RunStatus) {
	t.Helper()
	if status.SessionID().String() != "" || status.RunID().String() != "" || status.PublicationStatus() != "" || status.Authority() != "" || status.RecoveryAction() != "" {
		t.Fatalf("non-artifact failure returned an unverified status identity: %+v", status)
	}
	if _, ok := status.RunState(); ok {
		t.Fatal("non-artifact failure returned run state")
	}
	if _, ok := status.ContentVerdict(); ok {
		t.Fatal("non-artifact failure returned content verdict")
	}
	if _, ok := status.CoverageStatus(); ok {
		t.Fatal("non-artifact failure returned coverage status")
	}
	if _, ok := status.CIDecision(); ok {
		t.Fatal("non-artifact failure returned CI decision")
	}
	if _, ok := status.FinalPath(); ok || len(status.RoleReportURIs()) != 0 {
		t.Fatal("non-artifact failure returned final or role-report authority")
	}
	recovery := status.FailedRunRecovery()
	if recovery.Available || recovery.SourceKind != nil || recovery.RunID != nil || recovery.ManifestSHA256 != nil || len(recovery.AcceptedRoles) != 0 || len(recovery.RetryAttempts) != 0 || recovery.UnavailableReason != nil {
		t.Fatalf("non-artifact failure returned recovery projection: %+v", recovery)
	}
}

func mustSharedQueryTestValidator(t *testing.T) *jsonschema.Validator {
	t.Helper()
	v, err := sharedQueryTestValidator()
	if err != nil {
		t.Fatal(err)
	}
	return v
}
