package mcpentry

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/testsupport/preflightfixture"
)

const mcpResumeFixtureID = "r_019f596a-cfe4-7c9c-b82e-7149158243ba"

func TestResumeReviewMappingFixture(t *testing.T) {
	id := "i_019f596a-cf80-7c67-b265-f37053d51ccf"
	preflightfixture.CheckResumeMappings(t, func(input reviewrun.ResumeRequestInput) (reviewrun.Request, error) {
		wire := map[string]string{"resume_run_id": input.ParentRunID}
		if input.Objective != nil {
			wire["objective"] = *input.Objective
		}
		raw, err := json.Marshal(wire)
		if err != nil {
			return reviewrun.Request{}, err
		}
		return mapResumeReview(raw, preflightfixture.ResumeRoot, id, true)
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
	backend := &toolBackendFake{}
	requests := []string{latestRequest(1, "server/discover", `{}`), latestRequest(2, "tools/list", `{}`)}
	for _, name := range []string{toolPreflight, toolRunReview, toolStartReview} {
		for _, invalid := range []string{
			`{"resume_run_id":"latest"}`,
			`{"resume_run_id":"` + mcpResumeFixtureID + `","target":null}`,
			`{"resume_run_id":"` + mcpResumeFixtureID + `","roles":[]}`,
		} {
			body := fmt.Sprintf(`{"name":%q,"arguments":%s}`, name, invalid)
			requests = append(requests, latestRequest(len(requests)+1, "tools/call", body))
		}
	}
	replies := serveRequestsWithConfig(t, toolTestConfig(t, backend), requests...)
	if !strings.Contains(string(replies[1]), "resume_run_id") {
		t.Fatal("public MCP does not list the resume selector")
	}
	for _, reply := range replies[2:] {
		wire := decodeResponse(t, reply)
		if wire["error"] == nil {
			result, _ := wire["result"].(map[string]any)
			if result["isError"] != true {
				t.Fatalf("invalid resume tool input accepted: %s", reply)
			}
		}
		if strings.Contains(string(reply), "invocation_id") {
			t.Fatalf("invalid resume tool input allocated an invocation: %s", reply)
		}
	}
}
