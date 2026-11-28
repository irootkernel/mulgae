package mcpentry

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/testsupport/preflightfixture"
)

const mcpResumeFixtureID = "r_019f596a-cfe4-7c9c-b82e-7149158243ba"

func TestResumeReviewMappingFixture(t *testing.T) {
	id := "i_019f596a-cf80-7c67-b265-f37053d51ccf"
	preflightfixture.CheckResumeMappings(t, "--focus ", func(input reviewrun.ResumeRequestInput) (reviewrun.Request, error) {
		wire := map[string]string{"resume_run_id": input.ParentRunID, "expected_project_binding": input.ExpectedProjectBinding.String()}
		if input.Objective != nil {
			wire["objective"] = *input.Objective
		}
		raw, err := json.Marshal(wire)
		if err != nil {
			return reviewrun.Request{}, err
		}
		decoded, err := decodeReviewToolInput(raw, true)
		if err != nil {
			return reviewrun.Request{}, err
		}
		return NewReviewRequest(decoded, preflightfixture.ResumeRoot, id, true)
	})
	objective, brief, mode := "keep exact bytes ", "brief.md", "automatic"
	want, err := reviewrun.NewResumeRequest(reviewrun.ResumeRequestInput{
		ParentRunID: mcpResumeFixtureID, Preflight: true, Objective: &objective,
		ArtistBrief: &brief, ArtistGlobs: []string{"design/**/*.png"}, ArtistMode: &mode,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(`{"resume_run_id":"` + mcpResumeFixtureID + `","objective":"keep exact bytes ","artist_brief_path":"brief.md","artist_design_specs":["design/**/*.png"],"artist_input_mode":"automatic"}`)
	got, err := mapResumeReview(raw, "/project", id, true)
	if err != nil || !reflect.DeepEqual(want, got) {
		t.Fatalf("MCP mapping differs: %v", err)
	}
	for _, field := range []string{"target", "roles", "requirements_path", "objective", "expected_project_binding", "artist_brief_path", "artist_design_specs", "artist_input_mode"} {
		format := fmt.Sprintf(`{"resume_run_id":%q,%q:null}`, mcpResumeFixtureID, field)
		if _, err := mapResumeReview(json.RawMessage(format), "/project", id, true); err == nil {
			t.Fatalf("null field %q accepted", field)
		}
	}
	for _, value := range []string{`{}`, `{"resume_run_id":null}`, `{"resume_run_id":"latest"}`, `{"resume_run_id":"` + mcpResumeFixtureID + `","roles":[]}`} {
		if _, err := mapResumeReview(json.RawMessage(value), "/project", id, true); err == nil {
			t.Fatalf("invalid input accepted: %s", value)
		}
	}
	execute, err := mapResumeReview(raw, "/project", id, false)
	if err != nil || execute.Preflight() {
		t.Fatalf("mapped execution bypassed guard: %v", err)
	}
}

func TestPublicResumeSyntax(t *testing.T) {
	const id = "i_019f596a-cf80-7c67-b265-f37053d51ccf"
	backend := &toolBackendFake{}
	for _, name := range []string{toolPreflight, toolRunReview, toolStartReview} {
		for _, test := range []struct{ args, code string }{
			{`{"resume_run_id":null}`, "invalid_arguments"},
			{`{"resume_run_id":1}`, "invalid_arguments"},
			{`{"resume_run_id":"latest"}`, "configuration_rejected"},
			{`{"resume_run_id":"--latest"}`, "configuration_rejected"},
			{`{"resume_run_id":"` + mcpResumeFixtureID + `","target":null}`, "configuration_rejected"},
			{`{"resume_run_id":"` + mcpResumeFixtureID + `","roles":[]}`, "configuration_rejected"},
			{`{"resume_run_id":"` + mcpResumeFixtureID + `","requirements_path":"requirements.json"}`, "configuration_rejected"},
		} {
			body := fmt.Sprintf(`{"name":%q,"arguments":%s}`, name, test.args)
			replies := serveRequestsWithConfig(t, toolTestConfig(t, backend), latestRequest(1, "tools/call", body))
			assertReviewWireRefusal(t, name, id, test.code, reviewWireResult(t, replies[0]))
		}
	}
	if backend.runReviewCalls+backend.preflightCalls != 0 {
		t.Fatal("rejected resume input reached the backend")
	}
}
