package mulgae

import (
	"bytes"
	"context"

	"encoding/json"
	"errors"
	"github.com/irootkernel/mulgae/internal/app"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func (fake *g006QueryFake) Inspect(ctx context.Context, run ports.PublicationRun, binding domain.ProjectBinding, request query.InspectionRequest) (query.Inspection, error) {
	view, err := fake.ListFindings(ctx, run, request.MinimumSeverity)
	if err != nil {
		return query.Inspection{}, err
	}
	page := query.Inspection{FailedRunRecovery: domain.UnavailableFailedRunRecovery("published_review"), RunID: view.RunID, ReviewArtifactURI: view.ReviewArtifactURI, FindingCount: len(view.Findings), ReturnedCount: len(view.Findings), Findings: []query.FindingSummary{}, RoleReports: []query.InspectionRoleReport{}}
	receipt := query.InspectionReceipt{SchemaVersion: query.InspectionReceiptVersion, ProjectBinding: binding.String(), SessionID: run.SessionID().String(), RunID: run.RunID().String(), ReviewID: "019f596a-d048-79e7-b2b7-59822f012273", RunType: string(domain.RunTypeReview), TargetSHA256: "sha256:" + strings.Repeat("a", 64), FinalSHA256: "sha256:" + strings.Repeat("b", 64), ManifestSHA256: "sha256:" + strings.Repeat("c", 64), SupportSHA256: "sha256:" + strings.Repeat("d", 64), LineageSHA256: "sha256:" + strings.Repeat("e", 64), Epoch: 1, CaptureAvailability: "capture_identity_unavailable"}
	identity, err := receipt.Identity()
	if err != nil {
		return query.Inspection{}, err
	}
	page.SessionID, page.ReviewID, page.RunType = receipt.SessionID, receipt.ReviewID, receipt.RunType
	page.TargetSHA256, page.CaptureAvailability = receipt.TargetSHA256, receipt.CaptureAvailability
	page.PublicationReceipt, page.Receipt, page.Capabilities = identity.String(), &receipt, query.ImplementedReadCapabilities()
	page.Requirements = &query.RequirementsRead{SchemaVersion: query.RequirementsReadVersion, Receipt: receipt, Availability: domain.AssessmentUnavailable, Items: []query.RequirementItem{}}
	page.RequirementContentURIs = map[string]string{}
	for _, f := range view.Findings {
		page.Findings = append(page.Findings, query.FindingSummary{ID: f.ID, Title: f.Title, Severity: string(f.Severity), Evidence: []query.FindingEvidenceReference{}})
	}
	return page, nil
}
func (fake *g006QueryFake) ReadRequirement(context.Context, ports.PublicationRun, domain.ProjectBinding, string, query.ContentContinuation) (query.ContentChunk, error) {
	return query.ContentChunk{}, errors.New("unexpected requirement content read")
}

func (fake *g006QueryFake) ReadFinding(context.Context, ports.PublicationRun, domain.ProjectBinding, string, query.ContentContinuation) (query.ContentChunk, error) {
	return query.ContentChunk{}, errors.New("unexpected finding detail read")
}

func mustVerifiedReadContexts(t *testing.T) *query.ProjectContextService {
	t.Helper()
	service, err := query.NewProjectContextService(gittarget.ProjectBindingObserver{})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestVerifiedReadParserSelectors(t *testing.T) {
	digest := "sha256:" + strings.Repeat("1", 64)
	invocation, err := Parse([]string{"inspect", "--run", testRunID, "--limit", "2", "--cursor", "opaque", "--expected-project-binding", digest, "--expected-publication-receipt", digest, "--output", "json"}, "/project", "i_01234567-89ab-7cde-8f01-23456789abcd")
	if err != nil {
		t.Fatal(err)
	}
	if invocation.verifiedRead.Page.Limit != 2 || invocation.verifiedRead.Page.MinimumSeverity != domain.SeverityLow || invocation.verifiedRead.Page.Cursor != "opaque" || invocation.verifiedRead.ExpectedProjectBinding != digest {
		t.Fatalf("lost selectors: %+v", invocation.verifiedRead)
	}
	for _, arguments := range [][]string{
		{"inspect", "--run", testRunID, "--limit", "1001"},
		{"inspect", "--run", "latest"},
		{"read-finding", "--run", testRunID, "--finding", "F001", "--offset", "01"},
		{"read-finding", "--run", testRunID, "--finding", "F001", "--offset", "9223372036854775808"},
		{"findings", "--run", testRunID},
	} {
		if _, err := Parse(arguments, "/project", "i_01234567-89ab-7cde-8f01-23456789abcd"); err == nil {
			t.Fatalf("accepted %v", arguments)
		}
	}
	invocation, err = Parse([]string{"read-finding", "--run", testRunID, "--finding", "F1000", "--offset", "9223372036854775807", "--expected-publication-receipt", digest, "--expected-content-sha256", digest}, "/project", "i_01234567-89ab-7cde-8f01-23456789abcd")
	if err != nil || invocation.verifiedRead.Continuation.Offset != math.MaxInt64 {
		t.Fatalf("64-bit offset: %v", err)
	}
}

func TestLiveEvidenceRequestPreservesZeroIndex(t *testing.T) {
	digest := "sha256:" + strings.Repeat("1", 64)
	invocation, err := Parse([]string{"excerpt", "--run", testRunID, "--finding", "F001", "--source-identity-sha256", digest, "--evidence-index", "0"}, "/project", "i_01234567-89ab-7cde-8f01-23456789abcd")
	if err != nil {
		t.Fatal(err)
	}
	var request map[string]any
	if err := json.Unmarshal(invocation.requestJSON, &request); err != nil {
		t.Fatal(err)
	}
	index, present := request["evidence_index"]
	if !present || index != float64(0) || request["source_identity_sha256"] != digest {
		t.Fatalf("first live evidence selector lost its canonical zero index: %s", invocation.requestJSON)
	}
}

func TestVerifiedReadBindingAndContinuationRejectBeforeQuery(t *testing.T) {
	fake := newG006QueryFake()
	fixture := newG006Fixture(t, fake, newG006ReportFake())
	root := testAnchoredRoot(t)
	result := fixture.application.Run(context.Background(), []string{"inspect", "--run", testRunID, "--expected-project-binding", "sha256:" + strings.Repeat("9", 64), "--output", "json"}, root)
	assertFoundationEnvelope(t, fixture, result, app.ExitCodeUsage)
	if len(fake.resolveRoots) != 0 || !bytes.Contains(result.Stdout(), []byte("project_binding_mismatch")) {
		t.Fatalf("binding guard did not precede query: %s", result.Stdout())
	}
	result = fixture.application.Run(context.Background(), []string{"read-finding", "--run", testRunID, "--finding", "F001", "--offset", "16384"}, root)
	if result.ExitCode() != app.ExitCodeUsage || !bytes.Contains(result.Stderr(), []byte("read_continuation_incomplete")) || len(fake.resolveRoots) != 0 {
		t.Fatalf("incomplete continuation: %d %s", result.ExitCode(), result.Stderr())
	}
}

func TestInspectionDiagnosticFallbackDoesNotHideCorruption(t *testing.T) {
	fake := &g006QueryFake{resolveErr: ports.ErrPublicationRunNotFound}
	fixture := newG006Fixture(t, fake, newG006ReportFake())
	root := testAnchoredRoot(t)
	session, _ := domain.ParseSessionID(g006SessionID)
	run, _ := domain.ParseRunID(testRunID)
	now := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	status, err := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{SessionID: session, RunID: run, State: domain.RunFailed, StartedAt: now, UpdatedAt: now, CompletedAt: now, HasCompletedAt: true, SelectedRoles: []domain.Role{domain.RoleLogic}, RolePathTotal: 1, RolePathFailed: 1, LastSequence: 1, TerminalCause: domain.DiagnosticCauseProviderSpawnFailed})
	if err != nil {
		t.Fatal(err)
	}
	fixture.application.diagnosticQueries = diagnosticQueryFake{status: status}
	argv := []string{"inspect", "--run", testRunID, "--output", "json"}
	result := fixture.application.Run(context.Background(), argv, root)
	assertFoundationEnvelope(t, fixture, result, app.ExitCodeSuccess)
	if commandResultKind(t, result.Stdout()) != "diagnostic_status_read" || bytes.Contains(result.Stdout(), []byte("publication_receipt")) {
		t.Fatalf("diagnostic authority: %s", result.Stdout())
	}
	fake.resolveErr = errors.Join(ports.ErrPublicationRunNotFound, errors.New("corrupt publication"))
	result = fixture.application.Run(context.Background(), argv, root)
	assertFoundationEnvelope(t, fixture, result, app.ExitCodeArtifact)
	if commandResultKind(t, result.Stdout()) == "diagnostic_status_read" {
		t.Fatal("corruption fell back to diagnostic status")
	}
}

type FindingView struct {
	ID          string
	Severity    domain.Severity
	Title       string
	HasEvidence bool
}

type FindingsView struct {
	RunID             string
	Findings          []FindingView
	ReviewArtifactURI string
	TargetSHA256      string
}

func TestVerifiedReadEnvelopeRejectsUnknownContractFields(t *testing.T) {
	fixture := newFoundationFixture(t)
	schema := mustFoundationAssetID(t, commandSchemaID)
	ones := "sha256:" + strings.Repeat("1", 64)
	envelopeDoc := map[string]any{
		"schema_version": "mulgae-command-result.v27",
		"command":        "inspect",
		"request": map[string]any{
			"request_id":       "i_019f596a-cf80-7c67-b265-f37053d51ccf",
			"command":          "inspect",
			"run_id":           "r_01900000-0000-7000-8000-000000000002",
			"minimum_severity": "low",
			"output_format":    "json",
		},
		"completed_at": "2026-09-04T06:00:00Z",
		"exit":         map[string]any{"code": 0, "kind": "success"},
		"reasons":      []any{},
		"result": map[string]any{
			"session_id":                   "s_01900000-0000-7000-8000-000000000001",
			"run_id":                       "r_01900000-0000-7000-8000-000000000002",
			"review_id":                    "01900000-0000-7000-8000-000000000003",
			"run_type":                     "review",
			"run_state":                    "completed",
			"publication_state":            "committed",
			"publication_authority":        "P2",
			"recovery_action":              "reconstruct_completed_status",
			"content_verdict":              "no_findings",
			"coverage_status":              "complete",
			"structured_extraction_status": "structured",
			"ci_decision":                  "pass",
			"target_sha256":                "",
			"source_identity_sha256":       ones,
			"review_artifact_uri":          ".mulgae/s_01900000-0000-7000-8000-000000000001/r_01900000-0000-7000-8000-000000000002/review_01900000-0000-7000-8000-000000000003.json",
			"capture_availability":         "not_captured",
			"capture_identity":             "",
			"minimum_severity":             "low",
			"kind":                         "review_inspected",
			"publication_receipt":          ones,
			"receipt": map[string]any{
				"schema_version":         "mulgae-publication-receipt.v2",
				"project_binding":        ones,
				"session_id":             "s_01900000-0000-7000-8000-000000000001",
				"run_id":                 "r_01900000-0000-7000-8000-000000000002",
				"review_id":              "01900000-0000-7000-8000-000000000003",
				"run_type":               "review",
				"source_identity_sha256": ones,
				"final_sha256":           ones,
				"manifest_sha256":        ones,
				"support_sha256":         ones,
				"lineage_sha256":         ones,
				"epoch":                  1,
				"capture_identity":       "",
				"capture_availability":   "not_captured",
			},
			"capabilities": map[string]any{
				"project_binding":         "v1",
				"execution_guard":         "",
				"capture_identity":        "",
				"inspection":              "v1",
				"finding_pages":           "v1",
				"finding_details":         "v1",
				"report_content":          "v1",
				"indexed_evidence":        "v1",
				"composite_evidence":      "v1",
				"live_source":             "v1",
				"source_evidence":         "v1",
				"requirements_assessment": "v1",
			},
			"role_reports":    []any{},
			"finding_count":   0,
			"returned_count":  0,
			"findings":        []any{},
			"next_cursor":     "",
			"diagnostic_only": false,
			"failed_run_recovery": map[string]any{
				"available":          false,
				"source_kind":        nil,
				"run_id":             nil,
				"manifest_sha256":    nil,
				"accepted_roles":     []any{},
				"retry_attempts":     []any{},
				"unavailable_reason": "published_review",
			},
			"requirements": map[string]any{
				"schema_version":  "mulgae-requirements-read.v1",
				"availability":    "not_requested",
				"input_sha256":    nil,
				"selected_count":  0,
				"evaluated_count": 0,
				"items":           []any{},
				"next_cursor":     nil,
				"receipt": map[string]any{
					"schema_version":         "mulgae-publication-receipt.v2",
					"project_binding":        ones,
					"session_id":             "s_01900000-0000-7000-8000-000000000001",
					"run_id":                 "r_01900000-0000-7000-8000-000000000002",
					"review_id":              "01900000-0000-7000-8000-000000000003",
					"run_type":               "review",
					"source_identity_sha256": ones,
					"final_sha256":           ones,
					"manifest_sha256":        ones,
					"support_sha256":         ones,
					"lineage_sha256":         ones,
					"epoch":                  1,
					"capture_identity":       "",
					"capture_availability":   "not_captured",
				},
			},
			"requirement_content_uris": map[string]any{},
		},
	}
	raw, err := json.Marshal(envelopeDoc)
	if err != nil {
		t.Fatal(err)
	}
	if err = fixture.validator.Validate(context.Background(), schema, raw); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(map[string]any){
		"unknown page field": func(doc map[string]any) { doc["result"].(map[string]any)["raw_final"] = map[string]any{} },
		"unimplemented capability": func(doc map[string]any) {
			doc["result"].(map[string]any)["capabilities"].(map[string]any)["capture_identity"] = "v1"
		},
		"unknown receipt version": func(doc map[string]any) {
			doc["result"].(map[string]any)["receipt"].(map[string]any)["schema_version"] = "mulgae-publication-receipt.v999"
		},
		"oversized page": func(doc map[string]any) { doc["request"].(map[string]any)["limit"] = 1001 },
	} {
		t.Run(name, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			mutate(doc)
			changed, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if err = fixture.validator.Validate(context.Background(), schema, changed); err == nil {
				t.Fatal("invalid public contract accepted")
			}
		})
	}
}

func (fake *g006QueryFake) ReadReport(context.Context, ports.PublicationRun, domain.ProjectBinding, string, query.ContentContinuation) (query.ContentChunk, error) {
	return query.ContentChunk{}, errors.New("unexpected report content read")
}
func (fake *g006QueryFake) ReadEvidence(context.Context, ports.PublicationRun, domain.ProjectBinding, string, string, int, query.ContentContinuation) (query.ContentChunk, error) {
	return query.ContentChunk{}, errors.New("unexpected indexed evidence read")
}

func (fake *g006QueryFake) ReadSourceEvidence(context.Context, ports.PublicationRun, domain.ProjectBinding, string, string, int, query.ContentContinuation) (query.ContentChunk, error) {
	return query.ContentChunk{}, errors.New("unexpected source evidence read")
}

func (fake *g006QueryFake) ReadSourceImage(context.Context, ports.PublicationRun, domain.ProjectBinding, string, string, string, query.ContentContinuation) (query.ContentChunk, error) {
	return query.ContentChunk{}, errors.New("unexpected source image read")
}

func TestVerifiedContentParserPreservesSelectorsAndLegacyExcerpt(t *testing.T) {
	digest := "sha256:" + strings.Repeat("1", 64)
	requestID := "i_01234567-89ab-7cde-8f01-23456789abcd"
	base := []string{"excerpt", "--run", testRunID, "--finding", "F001", "--current-target-sha256", digest}
	legacy, err := Parse(base, "/project", requestID)
	if err != nil || legacy.verifiedRead != nil || legacy.excerpt == nil {
		t.Fatalf("legacy excerpt changed: %v", err)
	}
	for _, index := range []string{"0", "19"} {
		arguments := append(append([]string{}, base...), "--evidence-index", index)
		invocation, err := Parse(arguments, "/project", requestID)
		if err != nil || invocation.verifiedRead == nil || invocation.verifiedRead.TargetSHA256 != digest {
			t.Fatalf("lost indexed selector: %v", err)
		}
	}
	for _, arguments := range [][]string{
		append(append([]string{}, base...), "--evidence-index", "20"),
		append(append([]string{}, base...), "--evidence-index", "01"),
		append(append([]string{}, base...), "--offset", "16384"),
		{"read-report", "--run", testRunID, "--role", "unknown"},
		{"read-report", "--run", testRunID, "--output-path", "report.md"},
		{"read-report", "--run", testRunID, "--offset", "16384"},
	} {
		if _, err := Parse(arguments, "/project", requestID); err == nil {
			t.Fatalf("accepted %v", arguments)
		}
	}
	invocation, err := Parse([]string{"read-report", "--run", testRunID, "--role", "logic", "--offset", "16384", "--expected-publication-receipt", digest, "--expected-content-sha256", digest}, "/project", requestID)
	if err != nil || invocation.verifiedRead.Role != "logic" || invocation.verifiedRead.Continuation.Offset != 16384 {
		t.Fatalf("lost report selectors: %v", err)
	}
}

type malformedInspectionQuery struct {
	*g006QueryFake
	page query.Inspection
}

func (fake malformedInspectionQuery) Inspect(context.Context, ports.PublicationRun, domain.ProjectBinding, query.InspectionRequest) (query.Inspection, error) {
	return fake.page, nil
}
