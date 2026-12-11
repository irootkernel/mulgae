package mcpentry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// ErrReviewTargetInvalid marks selector rejection before request-field mapping.
var ErrReviewTargetInvalid = errors.New("MCP review target is invalid")

const maxMCPObjectiveBytes = 4096

// NewReviewRequest finishes MCP request mapping at the backend boundary.
// For direct calls it also admits the fields normally checked by the tool handler.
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
	var fields reviewrun.RequestInput
	direct := input.ordinary == nil
	if direct {
		var err error
		fields, err = ordinaryReviewFields(input)
		if err != nil {
			return reviewrun.Request{}, err
		}
	} else {
		fields = *input.ordinary
	}
	if err := validateReviewIdentity(root, requestID); err != nil {
		return reviewrun.Request{}, err
	}
	if strings.HasPrefix(fields.Target.Value(), "--") {
		return reviewrun.Request{}, errors.New("MCP review target operand is malformed")
	}
	// The direct-call compatibility fixture retains this operand rejection.
	if direct && input.ExpectedProjectBinding != nil && strings.HasPrefix(*input.ExpectedProjectBinding, "--") {
		return reviewrun.Request{}, errors.New("MCP review binding operand is malformed")
	}
	if !singleLineReviewObjective(fields.Objective) ||
		direct && (reviewObjectiveExceedsLimit(fields.Objective) || !utf8.ValidString(fields.Objective)) {
		return reviewrun.Request{}, errors.New("MCP review objective is malformed")
	}
	if direct {
		var err error
		fields.Roles, err = mapReviewRoles(input.Roles)
		if err != nil {
			return reviewrun.Request{}, err
		}
		fields.ExpectedProjectBinding, err = mapReviewBinding(input.ExpectedProjectBinding)
		if err != nil {
			return reviewrun.Request{}, err
		}
		fields.RequirementsPath, err = mapReviewRequirementsPath(input.RequirementsPath)
		if err != nil {
			return reviewrun.Request{}, err
		}
	}
	fields.Preflight = preflight
	return reviewrun.NewRequest(fields), nil
}

func ordinaryReviewFields(input RunReviewInput) (reviewrun.RequestInput, error) {
	target, err := ports.NewLiveSourceSelector(domain.LiveSourceScope(input.Target.Kind), input.Target.Value)
	if err != nil {
		return reviewrun.RequestInput{}, ErrReviewTargetInvalid
	}
	return reviewrun.RequestInput{
		Target: target, Objective: input.Objective, HasObjective: input.Objective != "",
		RolesExplicit: len(input.Roles) != 0, HasRequirements: input.RequirementsPath != nil,
	}, nil
}

func mapReviewRequirementsPath(path *string) (string, error) {
	if path == nil {
		return "", nil
	}
	value := *path
	if _, err := ports.NewSafeRelativePath(value); err != nil || strings.HasPrefix(value, "--") {
		return "", errors.New("MCP requirements path is invalid")
	}
	return value, nil
}

func mapReviewRoles(requested []string) ([]string, error) {
	order := domain.FixedRoleOrder()
	automatic := len(requested) == 0
	if automatic {
		order = domain.CoreRoleOrder()
	}
	if len(requested) > len(order) {
		return nil, errors.New("MCP review roles are invalid")
	}
	seen := make(map[domain.Role]bool, len(requested))
	for _, value := range requested {
		role := domain.Role(value)
		if !role.Valid() || seen[role] {
			return nil, errors.New("MCP review roles are invalid")
		}
		seen[role] = true
	}
	names := make([]string, 0, len(order))
	for _, role := range order {
		if automatic || seen[role] {
			names = append(names, string(role))
		}
	}
	return names, nil
}

func reviewObjectiveExceedsLimit(objective string) bool {
	return len(objective) > maxMCPObjectiveBytes
}

func singleLineReviewObjective(objective string) bool {
	return !strings.ContainsAny(objective, "\x00\r\n")
}

func validateReviewIdentity(root, requestID string) error {
	if root == "" || len(root) > 4096 || strings.ContainsAny(root, "\x00\r\n\\") || !filepath.IsAbs(root) || filepath.Clean(root) != root || !matches(requestIDPattern, requestID) {
		return fmt.Errorf("MCP review identity is invalid")
	}
	return nil
}

// ordinaryObjectiveWire lets encoding/json resolve the field name and assignment
// order. Like its string field, null leaves the previous value in place.
type ordinaryObjectiveWire struct {
	value       string
	invalidUTF8 bool
}

func (objective *ordinaryObjectiveWire) UnmarshalJSON(raw []byte) error {
	if bytes.Equal(raw, []byte("null")) {
		return nil
	}
	objective.invalidUTF8 = raw[0] == '"' && !utf8.Valid(raw)
	if objective.invalidUTF8 {
		// A subsequent string assignment can replace this one.
		return nil
	}
	return json.Unmarshal(raw, &objective.value)
}

type resumeReviewWire struct {
	ContextRefs  json.RawMessage `json:"context_refs"`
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
	if !utf8.Valid(input.Objective) {
		return reviewrun.Request{}, errInvalidToolArguments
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
	if mapped.Objective != nil && (reviewObjectiveExceedsLimit(*mapped.Objective) || !singleLineReviewObjective(*mapped.Objective)) {
		return reviewrun.Request{}, errInvalidToolArguments
	}
	var err error
	mapped.ExpectedProjectBinding, err = mapReviewBinding(binding)
	if err != nil {
		return reviewrun.Request{}, err
	}
	refs, err := decodeContextRefs(input.ContextRefs)
	if err != nil {
		return reviewrun.Request{}, err
	}
	if !preflight {
		mapped.ContextRefs = refs
	}
	return reviewrun.NewResumeRequest(mapped)
}

// contextRefsArgumentError is a context_refs admission failure. Its message
// names only the 1-based item and the reason, never the value.
type contextRefsArgumentError struct {
	position int
	reason   domain.ContextRefReason
}

func (err *contextRefsArgumentError) Error() string {
	return fmt.Sprintf("context_refs item %d: %s", err.position, err.reason)
}

func (err *contextRefsArgumentError) Unwrap() error { return errInvalidToolArguments }

// decodeContextRefs admits an optional context_refs argument: absent or []
// is no refs; null or a non-array is invalid; otherwise the count is checked
// first and then every item in order.
func decodeContextRefs(raw json.RawMessage) (domain.ConstrainedContextRefs, error) {
	if raw == nil {
		return domain.ConstrainedContextRefs{}, nil
	}
	var items []json.RawMessage
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &items) != nil || items == nil {
		return domain.ConstrainedContextRefs{}, errInvalidToolArguments
	}
	values := make([]domain.ExplicitContextRef, len(items))
	for index, item := range items {
		// Decoding JSON null into a string is a silent no-op, so an
		// element is a string only when it starts with a quote.
		if item = bytes.TrimSpace(item); len(item) == 0 || item[0] != '"' || json.Unmarshal(item, &values[index].Value) != nil {
			values[index] = domain.ExplicitContextRef{NotString: true}
		}
	}
	refs, err := domain.AdmitExplicitContextRefs(values)
	var refused *domain.ContextRefAdmissionError
	if errors.As(err, &refused) {
		return domain.ConstrainedContextRefs{}, &contextRefsArgumentError{position: refused.Position, reason: refused.Reason}
	}
	if err != nil {
		return domain.ConstrainedContextRefs{}, errInvalidToolArguments
	}
	return refs, nil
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
	var keys map[string]json.RawMessage
	if err := decodeArguments(raw, &keys); err != nil {
		return RunReviewInput{}, err
	}
	_, resume := keys["resume_run_id"]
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
	var wire struct {
		RunReviewInput
		Objective   ordinaryObjectiveWire `json:"objective"`
		ContextRefs json.RawMessage       `json:"context_refs"`
	}
	if err := decodeArguments(raw, &wire); err != nil {
		return RunReviewInput{}, err
	}
	input := wire.RunReviewInput
	input.Objective = wire.Objective.value
	fields, err := ordinaryReviewFields(input)
	if err != nil {
		return RunReviewInput{}, errInvalidToolArguments
	}
	fields.RequirementsPath, err = mapReviewRequirementsPath(input.RequirementsPath)
	if err != nil || wire.Objective.invalidUTF8 || reviewObjectiveExceedsLimit(fields.Objective) {
		return RunReviewInput{}, errInvalidToolArguments
	}
	fields.Roles, err = mapReviewRoles(input.Roles)
	if err != nil {
		return RunReviewInput{}, errInvalidToolArguments
	}
	fields.ExpectedProjectBinding, err = mapReviewBinding(input.ExpectedProjectBinding)
	if err != nil {
		return RunReviewInput{}, err
	}
	refs, err := decodeContextRefs(wire.ContextRefs)
	if err != nil {
		return RunReviewInput{}, err
	}
	if !preflight {
		fields.ContextRefs = refs
	}
	input.ordinary = &fields
	return input, nil
}

var resumeReviewInputSchema = `{"type":"object","additionalProperties":false,"required":["resume_run_id"],"properties":{"resume_run_id":{"type":"string","pattern":"^r_[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"},"objective":` + reviewObjectiveInputSchema + `,"expected_project_binding":{"type":"string"},"artist_brief_path":{"type":"string"},"artist_design_specs":{"type":"array","maxItems":16,"minItems":1,"items":{"type":"string"},"uniqueItems":true},"artist_input_mode":{"enum":["explicit","automatic"]},"context_refs":{"type":"array","maxItems":14,"items":{"type":"string","maxLength":256,"pattern":"^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$"}}}}`

func reviewToolInputSchema(ordinary string) json.RawMessage {
	return json.RawMessage(`{"type":"object","oneOf":[` + ordinary + "," + resumeReviewInputSchema + "]}")
}
