package mcpentry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/irootkernel/mulgae/internal/app/prompt"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// ErrReviewTargetInvalid marks selector rejection before request-field mapping.
var ErrReviewTargetInvalid = errors.New("MCP review target is invalid")

// NewReviewRequest maps decoded MCP fields without constructing a CLI invocation.
// Public handlers enforce their JSON grammar and 4096-byte objective bound first.
// Mapping preserves supported/public-admitted behavior, plus the former direct
// byte guard and role normalization. It does not recreate every private CLI
// parsing cause for arbitrary malformed direct calls.
func NewReviewRequest(input RunReviewInput, root, requestID string, preflight bool) (reviewrun.Request, error) {
	if input.resume != nil {
		if err := validateReviewIdentity(root, requestID); err != nil {
			return reviewrun.Request{}, err
		}
		if input.resume.Preflight() != preflight {
			return reviewrun.Request{}, errInvalidToolArguments
		}
		return *input.resume, nil
	}
	target, err := ports.NewLiveSourceSelector(domain.LiveSourceScope(input.Target.Kind), input.Target.Value)
	if err != nil {
		return reviewrun.Request{}, ErrReviewTargetInvalid
	}
	if err := validateReviewIdentity(root, requestID); err != nil {
		return reviewrun.Request{}, err
	}
	// The former parser rejected flag-like operands before semantic field checks.
	if strings.HasPrefix(input.Target.Value, "--") {
		return reviewrun.Request{}, fmt.Errorf("MCP review target operand is malformed")
	}
	if err := validateReviewBindingOperand(input.ExpectedProjectBinding); err != nil {
		return reviewrun.Request{}, err
	}
	if err := validateReviewObjective(input.Objective); err != nil {
		return reviewrun.Request{}, err
	}
	roles := make([]string, 0, len(domain.FixedRoleOrder()))
	if len(input.Roles) == 0 {
		for _, role := range domain.CoreRoleOrder() {
			roles = append(roles, string(role))
		}
	} else {
		// Preserve the old mapping's CSV normalization for direct backend callers;
		// the public tool grammar already admits only individual fixed role IDs.
		requested := strings.Split(strings.Join(input.Roles, ","), ",")
		if len(requested) > len(domain.FixedRoleOrder()) {
			return reviewrun.Request{}, fmt.Errorf("MCP review roles are invalid")
		}
		seen := make(map[domain.Role]bool, len(requested))
		for _, value := range requested {
			role := domain.Role(value)
			if !role.Valid() || seen[role] {
				return reviewrun.Request{}, fmt.Errorf("MCP review roles are invalid")
			}
			seen[role] = true
		}
		for _, role := range domain.FixedRoleOrder() {
			if seen[role] {
				roles = append(roles, string(role))
			}
		}
	}
	binding, err := mapReviewBinding(input.ExpectedProjectBinding)
	if err != nil {
		return reviewrun.Request{}, err
	}
	var requirementsPath string
	if input.RequirementsPath != nil {
		requirementsPath = *input.RequirementsPath
		if _, err := ports.NewSafeRelativePath(requirementsPath); err != nil || strings.HasPrefix(requirementsPath, "--") {
			return reviewrun.Request{}, fmt.Errorf("MCP requirements path is invalid")
		}
	}
	return reviewrun.NewRequest(reviewrun.RequestInput{
		RequirementsPath: requirementsPath, HasRequirements: input.RequirementsPath != nil,
		Target: target, Objective: input.Objective, HasObjective: input.Objective != "",
		Roles: roles, RolesExplicit: len(input.Roles) != 0, Preflight: preflight, ExpectedProjectBinding: binding,
	}), nil
}

func validateReviewIdentity(root, requestID string) error {
	if root == "" || len(root) > 4096 || strings.ContainsAny(root, "\x00\r\n\\") || !filepath.IsAbs(root) || filepath.Clean(root) != root || !matches(requestIDPattern, requestID) {
		return fmt.Errorf("MCP review identity is invalid")
	}
	return nil
}

func validateReviewBindingOperand(value *string) error {
	if value != nil && strings.HasPrefix(*value, "--") {
		return fmt.Errorf("MCP review binding operand is malformed")
	}
	return nil
}

func validateReviewObjective(value string) error {
	if value != "" && (len(value) > prompt.MaxObjectiveBytes || strings.ContainsAny(value, "\x00\r\n") || strings.HasPrefix(value, "--")) {
		return fmt.Errorf("MCP review objective is malformed")
	}
	return nil
}

func mapReviewBinding(value *string) (domain.ProjectBinding, error) {
	if value == nil {
		return domain.ProjectBinding{}, nil
	}
	binding, err := domain.ParseProjectBinding(*value)
	if err != nil {
		return domain.ProjectBinding{}, reviewrun.ErrGuardInvalid
	}
	return binding, nil
}

type resumeReviewWire struct {
	Parent       json.RawMessage `json:"resume_run_id"`
	Target       json.RawMessage `json:"target"`
	Roles        json.RawMessage `json:"roles"`
	Requirements json.RawMessage `json:"requirements_path"`
	Objective    json.RawMessage `json:"objective"`
	Binding      json.RawMessage `json:"expected_project_binding"`
	Brief        json.RawMessage `json:"artist_brief_path"`
	Globs        json.RawMessage `json:"artist_design_specs"`
	Mode         json.RawMessage `json:"artist_input_mode"`
}

func mapResumeReview(raw json.RawMessage, root, requestID string, preflight bool) (reviewrun.Request, error) {
	if err := validateReviewIdentity(root, requestID); err != nil {
		return reviewrun.Request{}, err
	}
	return decodeResumeReview(raw, preflight)
}

func decodeResumeReview(raw json.RawMessage, preflight bool) (reviewrun.Request, error) {
	var input resumeReviewWire
	if err := decodeArguments(raw, &input); err != nil {
		return reviewrun.Request{}, err
	}
	var mapped = reviewrun.ResumeRequestInput{Preflight: preflight, TargetSupplied: input.Target != nil, RolesSupplied: input.Roles != nil, RequirementsSupplied: input.Requirements != nil}
	if err := decodeResumeField(input.Parent, &mapped.ParentRunID); err != nil {
		return reviewrun.Request{}, err
	}
	var binding *string
	for _, field := range []struct {
		raw   json.RawMessage
		value any
	}{
		{input.Objective, &mapped.Objective}, {input.Binding, &binding}, {input.Brief, &mapped.ArtistBrief},
		{input.Globs, &mapped.ArtistGlobs}, {input.Mode, &mapped.ArtistMode},
	} {
		if err := decodeResumeField(field.raw, field.value); err != nil {
			return reviewrun.Request{}, err
		}
	}
	if err := validateReviewBindingOperand(binding); err != nil {
		return reviewrun.Request{}, err
	}
	if mapped.Objective != nil {
		if err := validateReviewObjective(*mapped.Objective); err != nil {
			return reviewrun.Request{}, err
		}
	}
	var err error
	mapped.ExpectedProjectBinding, err = mapReviewBinding(binding)
	if err != nil {
		return reviewrun.Request{}, err
	}
	return reviewrun.NewResumeRequest(mapped)
}

func decodeResumeField(raw json.RawMessage, target any) error {
	if raw == nil {
		return nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, target) != nil {
		return errInvalidToolArguments
	}
	return nil
}

func decodeReviewToolInput(raw json.RawMessage, preflight bool) (RunReviewInput, error) {
	var fields map[string]json.RawMessage
	if err := decodeArguments(raw, &fields); err != nil {
		return RunReviewInput{}, err
	}
	_, resume := fields["resume_run_id"]
	if resume {
		request, err := decodeResumeReview(raw, preflight)
		if err != nil {
			return RunReviewInput{}, err
		}
		input := RunReviewInput{resume: &request}
		if binding := request.ExpectedProjectBinding(); binding != "" {
			input.ExpectedProjectBinding = &binding
		}
		return input, nil
	}
	var input RunReviewInput
	if err := decodeArguments(raw, &input); err != nil {
		return RunReviewInput{}, err
	}
	if err := validateRunReviewInput(input); err != nil {
		return RunReviewInput{}, err
	}
	return input, validateReviewGuard(input, preflight)
}

const resumeReviewInputSchema = `{"type":"object","additionalProperties":false,"required":["resume_run_id"],"properties":{"resume_run_id":{"type":"string","pattern":"^r_[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"},"objective":{"type":"string"},"expected_project_binding":{"type":"string"},"artist_brief_path":{"type":"string"},"artist_design_specs":{"type":"array","maxItems":16,"minItems":1,"items":{"type":"string"},"uniqueItems":true},"artist_input_mode":{"enum":["explicit","automatic"]}}}`

func reviewToolInputSchema(ordinary string) json.RawMessage {
	return json.RawMessage(`{"type":"object","oneOf":[` + ordinary + "," + resumeReviewInputSchema + "]}")
}
