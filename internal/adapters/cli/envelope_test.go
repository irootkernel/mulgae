package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestEnvelopeRendererRendersCanonicalEnvelopeInContractOrder(t *testing.T) {
	t.Parallel()

	validator := &envelopeValidator{}
	renderer := mustEnvelopeRenderer(t, validator)
	request := []byte(`{"source":{"value":"origin/main...HEAD","kind":"diff"},"request_id":"i_019f596a-e201-7a4b-8d76-1cf503a1849e","role":"logic","output_format":"json","objective":"Review the selected original source.","command":"review"}`)
	result := mustCommandSuccess(t, app.CommandReview, []byte(`{"run_id":"r_019f596a-e254-7b6f-93cd-4c67cf3d4b2e","session_id":"s_019f596a-cf80-7c67-b265-f37053d51ccf","kind":"review_started"}`))

	got, err := renderer.Render(context.Background(), result, request, nil)
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	want := []byte("{\"schema_version\":\"mulgae-command-result.v27\",\"command\":\"review\",\"request\":{\"command\":\"review\",\"objective\":\"Review the selected original source.\",\"output_format\":\"json\",\"request_id\":\"i_019f596a-e201-7a4b-8d76-1cf503a1849e\",\"role\":\"logic\",\"source\":{\"kind\":\"diff\",\"value\":\"origin/main...HEAD\"}},\"completed_at\":\"2026-07-13T03:10:00.123Z\",\"exit\":{\"code\":0,\"kind\":\"success\"},\"reasons\":[],\"result\":{\"kind\":\"review_started\",\"run_id\":\"r_019f596a-e254-7b6f-93cd-4c67cf3d4b2e\",\"session_id\":\"s_019f596a-cf80-7c67-b265-f37053d51ccf\"}}\n")
	if !bytes.Equal(got, want) {
		t.Fatalf("Render() = %s\nwant     = %s", got, want)
	}
	if validator.calls != 1 {
		t.Fatalf("validator calls = %d, want 1", validator.calls)
	}
	if !bytes.Equal(validator.raw, want[:len(want)-1]) {
		t.Fatalf("validator input = %s\nwant            = %s", validator.raw, want[:len(want)-1])
	}
}

func TestEnvelopeRendererMapsEveryExitCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		code app.ExitCode
		kind string
	}{
		{name: "success", code: app.ExitCodeSuccess, kind: "success"},
		{name: "policy", code: app.ExitCodePolicy, kind: "policy"},
		{name: "usage", code: app.ExitCodeUsage, kind: "usage"},
		{name: "readiness", code: app.ExitCodeReadiness, kind: "readiness"},
		{name: "artifact", code: app.ExitCodeArtifact, kind: "artifact"},
		{name: "security", code: app.ExitCodeSecurity, kind: "security"},
		{name: "cancellation", code: app.ExitCodeCancellation, kind: "cancellation"},
		{name: "internal", code: app.ExitCodeInternal, kind: "internal"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			validator := &envelopeValidator{}
			renderer := mustEnvelopeRenderer(t, validator)
			result := commandResultForExit(t, test.code)
			raw, err := renderer.Render(context.Background(), result, []byte(`{}`), []byte(`{}`))
			if err != nil {
				t.Fatalf("Render() error = %v", err)
			}

			var envelope struct {
				Exit commandExit `json:"exit"`
			}
			if err := json.Unmarshal(raw, &envelope); err != nil {
				t.Fatalf("decode envelope: %v", err)
			}
			if envelope.Exit.Code != int(test.code) || envelope.Exit.Kind != test.kind {
				t.Fatalf("exit = %#v, want code %d kind %q", envelope.Exit, test.code, test.kind)
			}
			if validator.calls != 1 {
				t.Fatalf("validator calls = %d, want 1", validator.calls)
			}
		})
	}
}

func TestEnvelopeRendererHonorsCommandOwnedRetryability(t *testing.T) {
	t.Parallel()
	diagnostic, err := app.NewDiagnosticWithRetryable(
		"cli.init",
		domain.FailureArtifact,
		"init_write_failed",
		"The project-local Mulgae configuration could not be written.",
		true,
	)
	if err != nil {
		t.Fatal(err)
	}
	result, err := app.NewCommandFailure(app.CommandInit, app.ExitCodeArtifact, diagnostic)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := mustEnvelopeRenderer(t, &envelopeValidator{}).Render(context.Background(), result, []byte(`{}`), []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Reasons []commandReason `json:"reasons"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	if len(envelope.Reasons) != 1 || !envelope.Reasons[0].Retryable {
		t.Fatalf("reasons = %#v, want retryable init artifact", envelope.Reasons)
	}
}

func TestEnvelopeRendererRedactsDiagnosticInternals(t *testing.T) {
	t.Parallel()

	attemptID, err := domain.ParseAttemptID("a_019f596a-e254-7b6f-93cd-4c67cf3d4b2e")
	if err != nil {
		t.Fatalf("ParseAttemptID() error = %v", err)
	}
	diagnostic, err := app.NewDiagnostic(
		"provider_internal_stage",
		domain.FailureSecurityPolicy,
		"secret_guard_triggered",
		"The guarded input cannot be transmitted.",
		"security_reviewer",
		"remote-provider.internal",
		attemptID,
		".mulgae/diagnostics/guard.json",
		"mulgae doctor --internal-debug",
	)
	if err != nil {
		t.Fatalf("NewDiagnostic() error = %v", err)
	}
	result, err := app.NewCommandFailure(app.CommandDoctor, app.ExitCodeSecurity, diagnostic)
	if err != nil {
		t.Fatalf("NewCommandFailure() error = %v", err)
	}

	raw, err := mustEnvelopeRenderer(t, &envelopeValidator{}).Render(context.Background(), result, []byte(`{}`), []byte(`{}`))
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	for _, forbidden := range []string{
		"provider_internal_stage",
		"security_reviewer",
		"remote-provider.internal",
		attemptID.String(),
		"mulgae doctor --internal-debug",
		"provider_fault",
	} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("envelope leaks diagnostic internals %q: %s", forbidden, raw)
		}
	}

	var envelope struct {
		Reasons []commandReason `json:"reasons"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	want := commandReason{
		Category:    "security",
		Code:        "secret_guard_triggered",
		Message:     "The guarded input cannot be transmitted.",
		Retryable:   false,
		ArtifactURI: stringPointer(".mulgae/diagnostics/guard.json"),
	}
	if len(envelope.Reasons) != 1 || !equalReason(envelope.Reasons[0], want) {
		t.Fatalf("reasons = %#v, want %#v", envelope.Reasons, want)
	}
}

func TestEnvelopeRendererMapsDiagnosticClassesInInputOrder(t *testing.T) {
	t.Parallel()

	tests := []struct {
		class     domain.FailureClass
		category  string
		retryable bool
	}{
		{class: domain.FailureProviderUnavailable, category: "readiness", retryable: true},
		{class: domain.FailureInvalidOutput, category: "evidence", retryable: true},
		{class: domain.FailureTimeout, category: "readiness", retryable: true},
		{class: domain.FailureAuthentication, category: "readiness", retryable: true},
		{class: domain.FailureQuota, category: "readiness", retryable: true},
		{class: domain.FailureRateLimit, category: "readiness", retryable: true},
		{class: domain.FailureSecurityPolicy, category: "security", retryable: false},
		{class: domain.FailureConfiguration, category: "configuration", retryable: false},
		{class: domain.FailureArtifact, category: "artifact", retryable: false},
		{class: domain.FailureInternal, category: "internal", retryable: false},
		{class: domain.FailureCancelled, category: "cancellation", retryable: false},
	}
	for _, test := range tests {
		category, err := diagnosticCategory(test.class)
		if err != nil {
			t.Fatalf("diagnosticCategory(%q) error = %v", test.class, err)
		}
		if category != test.category {
			t.Fatalf("diagnosticCategory(%q) = %q, want %q", test.class, category, test.category)
		}
	}

	diagnostics := make([]app.Diagnostic, 0, len(tests))
	for _, test := range tests {
		diagnostic, err := app.NewDiagnostic(
			"cli_test",
			test.class,
			string(test.class),
			"The command failed.",
			"",
			"",
			domain.AttemptID{},
			"",
			"",
		)
		if err != nil {
			t.Fatalf("NewDiagnostic(%q) error = %v", test.class, err)
		}
		diagnostics = append(diagnostics, diagnostic)
	}
	result, err := app.NewCommandFailure(app.CommandReview, app.ExitCodeInternal, diagnostics...)
	if err != nil {
		t.Fatalf("NewCommandFailure() error = %v", err)
	}

	raw, err := mustEnvelopeRenderer(t, &envelopeValidator{}).Render(context.Background(), result, []byte(`{}`), []byte(`{}`))
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	var envelope struct {
		Reasons []commandReason `json:"reasons"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if len(envelope.Reasons) != len(tests) {
		t.Fatalf("reason count = %d, want %d", len(envelope.Reasons), len(tests))
	}
	for index, test := range tests {
		reason := envelope.Reasons[index]
		if reason.Category != test.category || reason.Code != string(test.class) || reason.Message != "The command failed." || reason.Retryable != test.retryable || reason.ArtifactURI != nil {
			t.Fatalf("reason %d = %#v, want category %q code %q retryable %t without artifact", index, reason, test.category, test.class, test.retryable)
		}
	}
}

func TestDiagnosticCategoryFailsClosedForUnmappedClass(t *testing.T) {
	t.Parallel()

	category, err := diagnosticCategory(domain.FailureClass("future_failure_class"))
	if err == nil {
		t.Fatal("diagnosticCategory() error = nil, want unmapped-class rejection")
	}
	if category != "" {
		t.Fatalf("diagnosticCategory() = %q, want empty category", category)
	}
}

func TestEnvelopeRendererRejectsInvalidRawObjects(t *testing.T) {
	t.Parallel()

	success := mustCommandSuccess(t, app.CommandReview, []byte(`{}`))
	failure := mustCommandFailure(t, app.CommandReview, app.ExitCodeUsage)
	tests := []struct {
		name       string
		result     app.CommandResult
		request    []byte
		projection []byte
	}{
		{name: "nil request", result: success},
		{name: "malformed request", result: success, request: []byte(`{`)},
		{name: "null request", result: success, request: []byte(`null`)},
		{name: "request is array", result: success, request: []byte(`[]`)},
		{name: "duplicate request keys", result: success, request: []byte(`{"kind":"first","kind":"second"}`)},
		{name: "nested duplicate request keys", result: success, request: []byte(`{"request":{"kind":"first","kind":"second"}}`)},
		{name: "trailing request", result: success, request: []byte(`{}{}`)},
		{name: "nil failure projection", result: failure, request: []byte(`{}`)},
		{name: "malformed failure projection", result: failure, request: []byte(`{}`), projection: []byte(`{`)},
		{name: "null failure projection", result: failure, request: []byte(`{}`), projection: []byte(`null`)},
		{name: "failure projection is array", result: failure, request: []byte(`{}`), projection: []byte(`[]`)},
		{name: "duplicate failure projection keys", result: failure, request: []byte(`{}`), projection: []byte(`{"kind":"first","kind":"second"}`)},
		{name: "nested duplicate failure projection keys", result: failure, request: []byte(`{}`), projection: []byte(`{"result":{"kind":"first","kind":"second"}}`)},
		{name: "trailing failure projection", result: failure, request: []byte(`{}`), projection: []byte(`{}{}`)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			validator := &envelopeValidator{}
			got, err := mustEnvelopeRenderer(t, validator).Render(context.Background(), test.result, test.request, test.projection)
			if err == nil {
				t.Fatal("Render() error = nil, want JSON rejection")
			}
			if got != nil {
				t.Fatalf("Render() output = %q, want nil", got)
			}
			if validator.calls != 0 {
				t.Fatalf("validator calls = %d, want 0", validator.calls)
			}
		})
	}
}

func TestEnvelopeRendererFailsClosedWhenValidationFailsAndCopiesOutput(t *testing.T) {
	t.Parallel()

	validator := &envelopeValidator{err: errors.New("schema rejected"), mutate: true}
	renderer := mustEnvelopeRenderer(t, validator)
	result := mustCommandSuccess(t, app.CommandReview, []byte(`{"kind":"review_started"}`))
	got, err := renderer.Render(context.Background(), result, []byte(`{"command":"review"}`), nil)
	if err == nil {
		t.Fatal("Render() error = nil, want validation error")
	}
	if got != nil {
		t.Fatalf("Render() output = %q, want nil", got)
	}
	if validator.calls != 1 {
		t.Fatalf("validator calls = %d, want 1", validator.calls)
	}
	if validator.schemaID.String() != commandResultContractURI {
		t.Fatalf("validator schema ID = %q, want %q", validator.schemaID.String(), commandResultContractURI)
	}
	if len(validator.raw) == 0 || validator.raw[0] != '[' {
		t.Fatalf("validator did not receive its own mutable copy: %q", validator.raw)
	}

	validator.err = nil
	validator.mutate = false
	output, err := renderer.Render(context.Background(), result, []byte(`{"command":"review"}`), nil)
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	if len(output) == 0 || output[0] != '{' || output[len(output)-1] != '\n' {
		t.Fatalf("output was mutated through validator input: %q", output)
	}
	validator.raw[0] = '['
	if output[0] != '{' {
		t.Fatalf("output aliases validator input: %q", output)
	}
}

func TestEnvelopeRendererKeepsAttributedCommittedReasonInsideClosedShape(t *testing.T) {
	reason, err := app.NewCommittedReason(
		"provider_output_missing",
		"Stage provider.execute; role logic; provider zcode-logic; reason provider_output_missing; hint: run mulgae doctor.",
	)
	if err != nil {
		t.Fatal(err)
	}
	result, err := app.NewCommittedCommandOutcomeWithReasons(
		app.CommandReview, app.ExitCodeReadiness, []byte(`{"kind":"review_started"}`), []app.CommittedReason{reason},
	)
	if err != nil {
		t.Fatal(err)
	}
	output, err := mustEnvelopeRenderer(t, &envelopeValidator{}).Render(
		context.Background(), result, []byte(`{"command":"review"}`), nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		SchemaVersion string          `json:"schema_version"`
		Reasons       []commandReason `json:"reasons"`
	}
	if err := json.Unmarshal(output, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.SchemaVersion != "mulgae-command-result.v27" || len(envelope.Reasons) != 1 ||
		envelope.Reasons[0].Code != reason.Code() || envelope.Reasons[0].Message != reason.Message() {
		t.Fatalf("committed envelope = %#v", envelope)
	}
}

type envelopeClock struct {
	now time.Time
}

func (clock envelopeClock) Now() time.Time {
	return clock.now
}

type envelopeValidator struct {
	calls    int
	schemaID ports.AssetID
	raw      []byte
	err      error
	mutate   bool
}

func (validator *envelopeValidator) Validate(_ context.Context, schemaID ports.AssetID, raw []byte) error {
	validator.calls++
	validator.schemaID = schemaID
	validator.raw = raw
	if validator.mutate && len(raw) != 0 {
		raw[0] = '['
	}
	return validator.err
}

func mustEnvelopeRenderer(t *testing.T, validator SchemaValidator) *EnvelopeRenderer {
	t.Helper()
	renderer, err := NewEnvelopeRenderer(envelopeClock{now: time.Date(2026, 7, 13, 3, 10, 0, 123456789, time.UTC)}, validator)
	if err != nil {
		t.Fatalf("NewEnvelopeRenderer() error = %v", err)
	}
	return renderer
}

func mustCommandSuccess(t *testing.T, command app.CommandName, data []byte) app.CommandResult {
	t.Helper()
	result, err := app.NewCommandSuccess(command, data)
	if err != nil {
		t.Fatalf("NewCommandSuccess() error = %v", err)
	}
	return result
}

func mustCommandFailure(t *testing.T, command app.CommandName, code app.ExitCode) app.CommandResult {
	t.Helper()
	diagnostic, err := app.NewDiagnostic(
		"cli_test",
		domain.FailureConfiguration,
		"command_failed",
		"The command failed.",
		"",
		"",
		domain.AttemptID{},
		"",
		"",
	)
	if err != nil {
		t.Fatalf("NewDiagnostic() error = %v", err)
	}
	result, err := app.NewCommandFailure(command, code, diagnostic)
	if err != nil {
		t.Fatalf("NewCommandFailure() error = %v", err)
	}
	return result
}

func commandResultForExit(t *testing.T, code app.ExitCode) app.CommandResult {
	t.Helper()
	if code == app.ExitCodeSuccess {
		return mustCommandSuccess(t, app.CommandReview, []byte(`{}`))
	}
	return mustCommandFailure(t, app.CommandReview, code)
}

func stringPointer(value string) *string {
	return &value
}

func equalReason(left, right commandReason) bool {
	if left.Category != right.Category || left.Code != right.Code || left.Message != right.Message || left.Retryable != right.Retryable {
		return false
	}
	if left.ArtifactURI == nil || right.ArtifactURI == nil {
		return left.ArtifactURI == nil && right.ArtifactURI == nil
	}
	return *left.ArtifactURI == *right.ArtifactURI
}

const runsSemanticDocument = `{
  "schema_version": "mulgae-command-result.v27",
  "command": "runs",
  "request": {"request_id": "i_019f596a-e201-7a4b-8d76-1cf503a1849e", "command": "runs", "output_format": "json", "limit": 20, "cursor": null},
  "completed_at": "2026-07-13T03:10:00.123Z",
  "exit": {"code": 0, "kind": "success"},
  "reasons": [],
  "result": {
    "project_ref": "aq:git:repo:def1d916aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "project_binding": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "runs": [
      {"run_id": "r_019f596a-e254-7b6f-93cd-4c67cf3d4b2e", "session_id": "s_019f596a-cf80-7c67-b265-f37053d51ccf", "run_ref": "aq:mulgae:run:r_019f596a-e254-7b6f-93cd-4c67cf3d4b2e",
       "kind": "status_read", "diagnostic_only": false, "run_state": "completed", "publication_status": "committed", "coverage_status": "complete", "content_verdict": "no_findings", "ci_decision": "pass",
       "run_type": "rerun", "selected_roles": ["logic"], "role_path_total": 1, "role_path_completed": 1, "role_path_failed": 0, "last_seq": 4,
       "started_at": "2026-07-13T03:00:00Z", "updated_at": "2026-07-13T03:05:00Z", "completed_at": "2026-07-13T03:05:00Z",
       "scope": "diff", "base_oid": "1111111111111111111111111111111111111111", "head_oid": "2222222222222222222222222222222222222222", "head_state": "resolved",
       "parent_run_id": "r_019f596a-cfe4-7c9c-b82e-7149158243ba", "parent_run_ref": "aq:mulgae:run:r_019f596a-cfe4-7c9c-b82e-7149158243ba"},
      {"run_id": "r_019f596a-e254-7b6f-93cd-4c67cf3d4b2d", "session_id": "s_019f596a-cf80-7c67-b265-f37053d51ccf", "run_ref": "aq:mulgae:run:r_019f596a-e254-7b6f-93cd-4c67cf3d4b2d",
       "kind": "diagnostic_status_read", "diagnostic_only": true, "run_state": "failed", "publication_status": null, "coverage_status": null, "content_verdict": null, "ci_decision": null,
       "run_type": null, "selected_roles": null, "role_path_total": null, "role_path_completed": null, "role_path_failed": null, "last_seq": 2,
       "started_at": "2026-07-13T02:00:00Z", "updated_at": "2026-07-13T02:01:00Z", "completed_at": null,
       "scope": null, "base_oid": null, "head_oid": null, "head_state": "unknown", "parent_run_id": null, "parent_run_ref": null},
      {"run_id": "r_019f596a-e254-7b6f-93cd-4c67cf3d4b2c", "session_id": "s_019f596a-cf80-7c67-b265-f37053d51ccf", "run_ref": "aq:mulgae:run:r_019f596a-e254-7b6f-93cd-4c67cf3d4b2c",
       "kind": "status_read", "diagnostic_only": false, "run_state": "degraded", "publication_status": "committed", "coverage_status": "degraded", "content_verdict": "findings_present", "ci_decision": "fail",
       "run_type": "review", "selected_roles": ["logic", "security"], "role_path_total": 2, "role_path_completed": 1, "role_path_failed": 1, "last_seq": null,
       "started_at": null, "updated_at": null, "completed_at": "2026-07-13T01:05:00Z",
       "scope": "workspace", "base_oid": null, "head_oid": null, "head_state": "not_applicable", "parent_run_id": null, "parent_run_ref": null},
      {"run_id": "r_019f596a-e254-7b6f-93cd-4c67cf3d4b2b", "session_id": "s_019f596a-cf80-7c67-b265-f37053d51ccf", "run_ref": "aq:mulgae:run:r_019f596a-e254-7b6f-93cd-4c67cf3d4b2b",
       "kind": "status_read", "diagnostic_only": false, "run_state": "running", "publication_status": "not_published", "coverage_status": null, "content_verdict": null, "ci_decision": null,
       "run_type": "review", "selected_roles": ["logic"], "role_path_total": null, "role_path_completed": null, "role_path_failed": null, "last_seq": 1,
       "started_at": "2026-07-13T00:00:00Z", "updated_at": "2026-07-13T00:00:01Z", "completed_at": null,
       "scope": "stage", "base_oid": null, "head_oid": null, "head_state": "unborn", "parent_run_id": null, "parent_run_ref": null},
      {"run_id": "r_019f596a-e254-7b6f-93cd-4c67cf3d4b2a", "session_id": "s_019f596a-cf80-7c67-b265-f37053d51ccf", "run_ref": "aq:mulgae:run:r_019f596a-e254-7b6f-93cd-4c67cf3d4b2a",
       "kind": "status_read", "diagnostic_only": false, "run_state": null, "publication_status": "committed", "coverage_status": "incomplete", "content_verdict": "reports_only", "ci_decision": null,
       "run_type": "composite", "selected_roles": ["logic"], "role_path_total": 1, "role_path_completed": 0, "role_path_failed": 1, "last_seq": null,
       "started_at": null, "updated_at": null, "completed_at": "2026-07-12T23:00:00Z",
       "scope": "commit", "base_oid": null, "head_oid": null, "head_state": "unknown", "parent_run_id": null, "parent_run_ref": null}
    ],
    "omitted_count": 0,
    "next_cursor": "eyJ2IjoxfQ.0123456789abcdef",
    "revision": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
  }
}`

var (
	sharedCLITestAssetsOnce sync.Once
	sharedCLITestCatalog    *builtin.Catalog
	sharedCLITestValidator  *jsonschema.Validator
	sharedCLITestAssetsErr  error
)

// sharedCLITestAssets initializes one package-shared default embedded Catalog
// and catalog-verified JSON Schema Validator using context.Background() without
// retaining any caller *testing.T (DF-029).
func sharedCLITestAssets() (*builtin.Catalog, *jsonschema.Validator, error) {
	sharedCLITestAssetsOnce.Do(func() {
		catalog := builtin.NewCatalog()
		validator, err := jsonschema.New(context.Background(), catalog)
		if err != nil {
			sharedCLITestAssetsErr = err
			return
		}
		sharedCLITestCatalog = catalog
		sharedCLITestValidator = validator
	})
	return sharedCLITestCatalog, sharedCLITestValidator, sharedCLITestAssetsErr
}

func mustSharedCLITestAssets(t *testing.T) (*builtin.Catalog, *jsonschema.Validator) {
	t.Helper()
	catalog, validator, err := sharedCLITestAssets()
	if err != nil {
		t.Fatal(err)
	}
	return catalog, validator
}

func runsSemanticValidator(t *testing.T) (*jsonschema.Validator, ports.AssetID) {
	t.Helper()
	_, validator := mustSharedCLITestAssets(t)
	schemaID, err := ports.ParseAssetID(commandResultContractURI)
	if err != nil {
		t.Fatal(err)
	}
	return validator, schemaID
}

func runsDocument(t *testing.T) map[string]any {
	t.Helper()
	var document map[string]any
	if err := json.Unmarshal([]byte(runsSemanticDocument), &document); err != nil {
		t.Fatal(err)
	}
	return document
}

func runsResult(document map[string]any) map[string]any {
	return document["result"].(map[string]any)
}

func runsRow(document map[string]any, index int) map[string]any {
	return runsResult(document)["runs"].([]any)[index].(map[string]any)
}

func runsFailure(document map[string]any, code int, kind string) {
	document["exit"] = map[string]any{"code": code, "kind": kind}
	document["reasons"] = []any{map[string]any{"category": kind, "code": "runs_failure", "message": "The runs listing failed.", "retryable": false, "artifact_uri": nil}}
	for _, member := range []string{"project_ref", "project_binding", "runs", "omitted_count", "next_cursor", "revision"} {
		runsResult(document)[member] = nil
	}
}

func TestCommandResultV27RunsVariant(t *testing.T) {
	validator, schemaID := runsSemanticValidator(t)
	validate := func(t *testing.T, document map[string]any) error {
		t.Helper()
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return validator.Validate(context.Background(), schemaID, raw)
	}
	accepted := map[string]func(map[string]any){
		"success": func(map[string]any) {},
		"empty page": func(document map[string]any) {
			runsResult(document)["runs"] = []any{}
			runsResult(document)["next_cursor"] = nil
		},
		"nested root": func(document map[string]any) { runsResult(document)["project_binding"] = nil },
		"outside any repository": func(document map[string]any) {
			runsResult(document)["project_binding"] = nil
			runsResult(document)["project_ref"] = nil
		},
		"cursor page with omissions": func(document map[string]any) {
			document["request"].(map[string]any)["cursor"] = "eyJ2IjoxfQ.0123456789abcdef"
			document["request"].(map[string]any)["limit"] = 100
			runsResult(document)["omitted_count"] = 3
		},
		"failure echoes invalid UTF-8 as replacement": func(document map[string]any) {
			runsFailure(document, 2, "usage")
			document["request"].(map[string]any)["cursor"] = "�￾"
		},
		"failure echoes control bytes": func(document map[string]any) {
			runsFailure(document, 2, "usage")
			document["request"].(map[string]any)["cursor"] = "\x01\x7f\n" + strings.Repeat("a", 5000)
		},
		"empty cursor echo": func(document map[string]any) {
			runsFailure(document, 2, "usage")
			document["request"].(map[string]any)["cursor"] = ""
		},
		"artifact failure":     func(document map[string]any) { runsFailure(document, 7, "artifact") },
		"security failure":     func(document map[string]any) { runsFailure(document, 8, "security") },
		"cancellation failure": func(document map[string]any) { runsFailure(document, 9, "cancellation") },
		"internal failure":     func(document map[string]any) { runsFailure(document, 10, "internal") },
	}
	for name, mutate := range accepted {
		t.Run("accepts/"+name, func(t *testing.T) {
			document := runsDocument(t)
			mutate(document)
			if err := validate(t, document); err != nil {
				t.Fatalf("valid runs document rejected: %v", err)
			}
		})
	}
	const (
		committed  = 0
		diagnostic = 1
		workspace  = 2
		unborn     = 3
		unknown    = 4
	)
	oid := "3333333333333333333333333333333333333333"
	rejected := map[string]func(map[string]any){
		"diagnostic kind marked as publication": func(d map[string]any) { runsRow(d, diagnostic)["diagnostic_only"] = false },
		"publication kind marked as diagnostic": func(d map[string]any) { runsRow(d, committed)["diagnostic_only"] = true },
		"diagnostic with publication status":    func(d map[string]any) { runsRow(d, diagnostic)["publication_status"] = "committed" },
		"diagnostic with coverage status":       func(d map[string]any) { runsRow(d, diagnostic)["coverage_status"] = "complete" },
		"diagnostic with content verdict":       func(d map[string]any) { runsRow(d, diagnostic)["content_verdict"] = "no_findings" },
		"diagnostic with CI decision":           func(d map[string]any) { runsRow(d, diagnostic)["ci_decision"] = "pass" },
		"parent ref without parent id":          func(d map[string]any) { runsRow(d, committed)["parent_run_id"] = nil },
		"parent id without parent ref":          func(d map[string]any) { runsRow(d, committed)["parent_run_ref"] = nil },
		"workspace with resolved head": func(d map[string]any) {
			runsRow(d, workspace)["head_state"] = "resolved"
			runsRow(d, workspace)["head_oid"] = oid
		},
		"not applicable outside workspace": func(d map[string]any) { runsRow(d, workspace)["scope"] = "head" },
		"unborn outside stage":             func(d map[string]any) { runsRow(d, unborn)["scope"] = "head" },
		"unborn with head OID":             func(d map[string]any) { runsRow(d, unborn)["head_oid"] = oid },
		"unborn with base OID":             func(d map[string]any) { runsRow(d, unborn)["base_oid"] = oid },
		"unknown with head OID":            func(d map[string]any) { runsRow(d, unknown)["head_oid"] = oid },
		"unknown with base OID":            func(d map[string]any) { runsRow(d, unknown)["base_oid"] = oid },
		"null scope with resolved head": func(d map[string]any) {
			runsRow(d, diagnostic)["head_state"] = "resolved"
			runsRow(d, diagnostic)["head_oid"] = oid
		},
		"resolved without head OID":           func(d map[string]any) { runsRow(d, committed)["head_oid"] = nil },
		"stage with base OID":                 func(d map[string]any) { runsRow(d, committed)["scope"] = "stage" },
		"head with base OID":                  func(d map[string]any) { runsRow(d, committed)["scope"] = "head" },
		"extra row member":                    func(d map[string]any) { runsRow(d, committed)["context_refs"] = []any{} },
		"missing row member":                  func(d map[string]any) { delete(runsRow(d, committed), "last_seq") },
		"extra result member":                 func(d map[string]any) { runsResult(d)["total"] = 5 },
		"empty next cursor":                   func(d map[string]any) { runsResult(d)["next_cursor"] = "" },
		"empty string for unknown run type":   func(d map[string]any) { runsRow(d, diagnostic)["run_type"] = "" },
		"empty string for unknown started at": func(d map[string]any) { runsRow(d, workspace)["started_at"] = "" },
		"negative count":                      func(d map[string]any) { runsRow(d, committed)["role_path_failed"] = -1 },
		"zero omitted count on failure":       func(d map[string]any) { runsFailure(d, 7, "artifact"); runsResult(d)["omitted_count"] = 0 },
		"empty rows on failure":               func(d map[string]any) { runsFailure(d, 7, "artifact"); runsResult(d)["runs"] = []any{} },
		"revision on failure": func(d map[string]any) {
			runsFailure(d, 2, "usage")
			runsResult(d)["revision"] = "sha256:" + strings.Repeat("c", 64)
		},
		"project ref on failure": func(d map[string]any) {
			runsFailure(d, 8, "security")
			runsResult(d)["project_ref"] = "aq:git:repo:" + strings.Repeat("d", 64)
		},
		"success without omitted count":  func(d map[string]any) { runsResult(d)["omitted_count"] = nil },
		"success without rows":           func(d map[string]any) { runsResult(d)["runs"] = nil },
		"success without revision":       func(d map[string]any) { runsResult(d)["revision"] = nil },
		"request echo with context ref":  func(d map[string]any) { d["request"].(map[string]any)["context_ref"] = "aq:test:ref:x" },
		"request echo with project root": func(d map[string]any) { d["request"].(map[string]any)["project_root"] = "/work/project" },
		"request without cursor member":  func(d map[string]any) { delete(d["request"].(map[string]any), "cursor") },
		"limit zero":                     func(d map[string]any) { d["request"].(map[string]any)["limit"] = 0 },
		"limit above maximum":            func(d map[string]any) { d["request"].(map[string]any)["limit"] = 101 },
		"policy exit":                    func(d map[string]any) { runsFailure(d, 1, "policy") },
		"readiness exit":                 func(d map[string]any) { runsFailure(d, 4, "readiness") },
		"run ref of another run":         func(d map[string]any) { runsRow(d, committed)["run_ref"] = "aq:mulgae:run:x" },
		"short OID":                      func(d map[string]any) { runsRow(d, committed)["head_oid"] = "2222" },
		"malformed project ref":          func(d map[string]any) { runsResult(d)["project_ref"] = "aq:git:repo:ABC" },
		"more than one hundred rows": func(d map[string]any) {
			rows := runsResult(d)["runs"].([]any)
			for len(rows) <= 100 {
				rows = append(rows, rows[0])
			}
			runsResult(d)["runs"] = rows
		},
	}
	for name, mutate := range rejected {
		t.Run("rejects/"+name, func(t *testing.T) {
			document := runsDocument(t)
			mutate(document)
			if err := validate(t, document); err == nil {
				t.Fatal("invalid runs document accepted")
			}
		})
	}
}

// statusSemanticDocuments are one valid v27 status document per oneOf branch
// of $defs/results/status: diagnostic (0), failed (1), unpublished (2), and a
// committed live composite (3), the only branch that carries composite_attempts.
var statusSemanticDocuments = map[string]string{
	"diagnostic":  `{"schema_version":"mulgae-command-result.v27","command":"status","request":{"command":"status","output_format":"json","request_id":"i_019f596a-cf80-7c67-b265-f37053d51ccf","run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf"},"completed_at":"2026-07-14T12:00:00.000Z","exit":{"code":0,"kind":"success"},"reasons":[],"result":{"completed_at":"2026-07-23T06:00:01Z","diagnostic_only":true,"dropped_events":0,"failed_run_recovery":{"accepted_roles":[],"available":false,"manifest_sha256":null,"retry_attempts":[],"run_id":null,"source_kind":null,"unavailable_reason":"source_not_retained"},"final_artifact_uri":null,"kind":"diagnostic_status_read","last_seq":12,"publication_authority":false,"publication_status":null,"recovery_action":"none","role_path_completed":0,"role_path_failed":1,"role_path_total":1,"run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf","run_state":"failed","selected_roles":["testing"],"session_id":"s_019f596a-cfe4-7c9c-b82e-7149158243ba","started_at":"2026-07-23T06:00:00Z","terminal_cause":"provider_spawn_failed","terminal_phase":null,"updated_at":"2026-07-23T06:00:01Z"}}`,
	"failed":      `{"schema_version":"mulgae-command-result.v27","command":"status","request":{"command":"status","output_format":"json","request_id":"i_019f596a-cf80-7c67-b265-f37053d51ccf","run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf"},"completed_at":"2026-07-14T12:00:00.000Z","exit":{"code":10,"kind":"internal"},"reasons":[{"category":"internal","code":"internal_failure","message":"The command could not be completed.","retryable":false,"artifact_uri":null}],"result":{"final_artifact_uri":null,"kind":"status_failed","publication_status":null,"recovery_action":null,"run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf","run_state":null}}`,
	"unpublished": `{"schema_version":"mulgae-command-result.v27","command":"status","request":{"command":"status","output_format":"json","request_id":"i_019f596a-cf80-7c67-b265-f37053d51ccf","run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf"},"completed_at":"2026-07-14T12:00:00.000Z","exit":{"code":0,"kind":"success"},"reasons":[],"result":{"failed_run_recovery":{"accepted_roles":[],"available":false,"manifest_sha256":null,"retry_attempts":[],"run_id":null,"source_kind":null,"unavailable_reason":"publication_in_progress"},"final_artifact_uri":null,"kind":"status_read","publication_status":"staged","recovery_action":"install_staged_final","run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf","run_state":null}}`,
	"committed":   `{"schema_version":"mulgae-command-result.v27","command":"status","request":{"command":"status","output_format":"json","request_id":"i_019f596a-cf80-7c67-b265-f37053d51ccf","run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf"},"completed_at":"2026-07-14T12:00:00.000Z","exit":{"code":0,"kind":"success"},"reasons":[],"result":{"ci_decision":"fail","composite_attempts":[{"attempt_id":"a_019f596a-d0a0-7d11-8a11-3c1f0e2d4b51","availability":"verified","publication_receipt":"sha256:1111111111111111111111111111111111111111111111111111111111111111","reused":true,"review_id":"019f596a-d048-79e7-b2b7-59822f012271","role":"logic","run_id":"r_019f596a-cf80-7c67-b265-f37053d51cc1","session_id":"s_019f596a-cfe4-7c9c-b82e-7149158243b1","source_identity_sha256":"sha256:2121212121212121212121212121212121212121212121212121212121212121"}],"content_verdict":"request_changes","coverage_status":"complete","failed_run_recovery":{"accepted_roles":[],"available":false,"manifest_sha256":null,"retry_attempts":[],"run_id":null,"source_kind":null,"unavailable_reason":"published_review"},"final_artifact_uri":".mulgae/s_019f596a-cfe4-7c9c-b82e-7149158243ba/r_019f596a-cf80-7c67-b265-f37053d51ccf/review_019f596a-d048-79e7-b2b7-59822f012273.json","kind":"status_read","publication_status":"committed","recovery_action":"reconstruct_completed_status","role_report_uris":[],"run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf","run_state":"completed","selected_roles":["logic","security"]}}`,
}

// TestCommandResultV27StatusCompositeAttempts covers the in-place status
// correction recorded in the decision record settlement "Status live-composite
// correction": the committed branch admits composite_attempts at the top level,
// and the other branches still reject it.
func TestCommandResultV27StatusCompositeAttempts(t *testing.T) {
	validator, schemaID := runsSemanticValidator(t)
	decode := func(t *testing.T, name string) map[string]any {
		t.Helper()
		var document map[string]any
		if err := json.Unmarshal([]byte(statusSemanticDocuments[name]), &document); err != nil {
			t.Fatal(err)
		}
		return document
	}
	validate := func(t *testing.T, document map[string]any) error {
		t.Helper()
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return validator.Validate(context.Background(), schemaID, raw)
	}
	for name := range statusSemanticDocuments {
		t.Run("accepts/"+name, func(t *testing.T) {
			if err := validate(t, decode(t, name)); err != nil {
				t.Fatalf("valid status document rejected: %v", err)
			}
		})
	}
	t.Run("accepts/committed without composite attempts", func(t *testing.T) {
		document := decode(t, "committed")
		delete(document["result"].(map[string]any), "composite_attempts")
		if err := validate(t, document); err != nil {
			t.Fatalf("ordinary committed status rejected: %v", err)
		}
	})
	committedAttempts := decode(t, "committed")["result"].(map[string]any)["composite_attempts"]
	for _, name := range []string{"diagnostic", "failed", "unpublished"} {
		t.Run("rejects/composite attempts on "+name, func(t *testing.T) {
			document := decode(t, name)
			document["result"].(map[string]any)["composite_attempts"] = committedAttempts
			if err := validate(t, document); err == nil {
				t.Fatal("composite_attempts accepted outside the committed branch")
			}
		})
	}
	for name, attempts := range map[string]any{"empty": []any{}, "eight": make([]any, 8)} {
		t.Run("rejects/"+name+" composite attempts", func(t *testing.T) {
			document := decode(t, "committed")
			if name == "eight" {
				for i := range attempts.([]any) {
					attempts.([]any)[i] = committedAttempts.([]any)[0]
				}
			}
			document["result"].(map[string]any)["composite_attempts"] = attempts
			if err := validate(t, document); err == nil {
				t.Fatal("out-of-bounds composite_attempts accepted")
			}
		})
	}
}
