package mcpentry

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/reviewrun"
)

func TestOrdinaryReviewSelectorAndRoles(t *testing.T) {
	const id = "i_019f596a-cf80-7c67-b265-f37053d51ccf"
	core := []string{"logic", "security", "maintainability", "product", "documentation", "testing"}
	all := append(append([]string(nil), core...), "artist")
	for _, test := range []struct {
		target, roles, kind, value string
		wantRoles                  []string
		explicit                   bool
	}{
		{`{"kind":"workspace"}`, "", "workspace", "", core, false},
		{`{"kind":"stage","value":""}`, `,"roles":[]`, "stage", "", core, false},
		{`{"kind":"head"}`, "", "head", "", core, false},
		{`{"kind":"commit","value":"HEAD"}`, `,"roles":["testing","logic"]`, "commit", "HEAD", []string{"logic", "testing"}, true},
		{`{"kind":"diff","value":"HEAD~1..HEAD"}`, "", "diff", "HEAD~1..HEAD", core, false},
		{`{"kind":"diff","value":"main...HEAD"}`, `,"roles":["artist","security","testing","documentation","product","maintainability","logic"]`, "diff", "main...HEAD", all, true},
	} {
		for _, preflight := range []bool{false, true} {
			wire := json.RawMessage(`{"target":` + test.target + test.roles + `}`)
			input, err := decodeReviewToolInput(wire, preflight)
			if err != nil {
				t.Fatalf("admit %s: %v", wire, err)
			}
			request, err := NewReviewRequest(input, "/fixture", id, preflight)
			if err != nil || request.Target().Kind() != test.kind || request.Target().Value() != test.value ||
				!reflect.DeepEqual(request.Roles(), test.wantRoles) || request.RequestedRolesExplicit() != test.explicit {
				t.Fatalf("mapped %s: %+v / %v", wire, request, err)
			}
		}
	}
	for _, tool := range []string{toolRunReview, toolPreflight, toolStartReview} {
		for _, args := range []string{
			`{}`, `{"target":null}`, `{"target":{}}`, `{"target":{"kind":""}}`,
			`{"target":{"kind":"stdin"}}`, `{"target":{"kind":"range","value":"A..B"}}`, `{"target":{"kind":"Workspace"}}`,
			`{"target":{"kind":"workspace","value":"HEAD"}}`, `{"target":{"kind":"stage","value":"HEAD"}}`, `{"target":{"kind":"head","value":"HEAD"}}`,
			`{"target":{"kind":"commit"}}`, `{"target":{"kind":"commit","value":""}}`, `{"target":{"kind":"commit","value":" HEAD"}}`,
			`{"target":{"kind":"diff"}}`, `{"target":{"kind":"diff","value":""}}`, `{"target":{"kind":"diff","value":"HEAD"}}`, `{"target":{"kind":"diff","value":"..HEAD"}}`, `{"target":{"kind":"diff","value":"A..B..C"}}`,
			`{"target":{"kind":"stage"},"requirements_path":"--file.json"}`, `{"target":{"kind":"stage"},"requirements_path":"../file.json"}`,
			`{"target":{"kind":"stage"},"roles":["logic","logic"],"expected_project_binding":"bad"}`,
			`{"target":{"kind":"stage"},"roles":["logic,security"]}`, `{"target":{"kind":"stage"},"roles":["unknown"]}`,
			`{"target":{"kind":"stage"},"roles":[" logic"]}`, `{"target":{"kind":"stage"},"roles":["Logic"]}`, `{"target":{"kind":"stage"},"roles":[""]}`,
			`{"target":{"kind":"stage"},"roles":["logic","security","maintainability","product","documentation","testing","artist","logic"]}`,
		} {
			backend := &toolBackendFake{}
			params := fmt.Sprintf(`{"name":%q,"arguments":%s}`, tool, args)
			responses := serveRequestsWithConfig(t, toolTestConfig(t, backend), latestRequest(1, "tools/call", params))
			assertReviewWireRefusal(t, tool, id, "invalid_arguments", reviewWireResult(t, responses[0]))
			if backend.runReviewCalls+backend.preflightCalls != 0 {
				t.Fatalf("rejected selector or roles reached the backend: %s", args)
			}
		}
	}
}

func TestAdmittedOrdinaryReviewOwnsMappedFields(t *testing.T) {
	const id = "i_019f596a-cf80-7c67-b265-f37053d51ccf"
	binding := "sha256:" + strings.Repeat("a", 64)
	input, err := decodeReviewToolInput(json.RawMessage(`{"target":{"kind":"stage"},"roles":["logic"],"objective":"focus","requirements_path":"requirements.json","expected_project_binding":"`+binding+`"}`), false)
	if err != nil {
		t.Fatal(err)
	}
	input.Target.Kind = "stdin"
	input.Objective = "\n"
	input.Roles[0] = "invalid"
	*input.RequirementsPath = "../requirements.json"
	*input.ExpectedProjectBinding = "bad"
	request, err := NewReviewRequest(input, "/fixture", id, false)
	path, hasRequirements := request.RequirementsPath()
	objective, present := request.Objective()
	if err != nil || request.Target().Kind() != "stage" || objective != "focus" || !present ||
		!reflect.DeepEqual(request.Roles(), []string{"logic"}) || !request.RequestedRolesExplicit() ||
		path != "requirements.json" || !hasRequirements || request.ExpectedProjectBinding() != binding {
		t.Fatalf("mapped request lost admitted fields: %+v / %v", request, err)
	}
}

func TestReviewMappingDirectCompatibility(t *testing.T) {
	const id = "i_019f596a-cf80-7c67-b265-f37053d51ccf"
	for _, test := range []struct {
		name, objective, binding string
		roles                    []string
		reject, guard            bool
	}{
		{"empty", "", "", nil, false, false},
		{"at byte limit", strings.Repeat("x", 4096), "", nil, false, false},
		{"over byte limit", strings.Repeat("x", 4097), "", nil, true, false},
		{"invalid UTF-8", string([]byte{0xff}), "", nil, true, false},
		{"newline before bad binding", "\n", "bad", nil, true, false},
		{"leading flag", "--focus ", "", nil, false, false},
		{"bad binding with a leading-flag objective", "--focus", "bad", nil, true, true},
		{"roles before bad binding", "focus", "bad", []string{"logic", "logic"}, true, false},
		{"empty binding", "focus", "", nil, true, true},
		{"invalid binding", "focus", "bad", nil, true, true},
		{"compound role", "focus", "", []string{"logic,security"}, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := RunReviewInput{Target: ReviewTarget{Kind: "workspace"}, Objective: test.objective, Roles: test.roles}
			if test.binding != "" || test.name == "empty binding" {
				input.ExpectedProjectBinding = &test.binding
			}
			request, err := NewReviewRequest(input, "/fixture", id, false)
			if (err != nil) != test.reject || errors.Is(err, reviewrun.ErrGuardInvalid) != test.guard {
				t.Fatalf("mapping err=%v reject=%t guard=%t", err, test.reject, test.guard)
			}
			if !test.reject {
				objective, present := request.Objective()
				if objective != test.objective || present != (test.objective != "") {
					t.Fatal("objective normalization changed")
				}
			}
		})
	}
	for _, root := range []string{"relative", "/fixture/../other", "/fixture\\other", "/fixture\n"} {
		if _, err := NewReviewRequest(RunReviewInput{Target: ReviewTarget{Kind: "workspace"}}, root, id, false); err == nil {
			t.Fatalf("unsafe root admitted: %q", root)
		}
	}
}
