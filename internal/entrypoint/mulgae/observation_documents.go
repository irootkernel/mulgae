package mulgae

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/irootkernel/mulgae/internal/app"
	appquery "github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/runstatus"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// Observation document schemas. Each ID is the document's schema member and the
// domain tag of its computed revisions.
const (
	observationRunsListSchema   = appquery.RunsListRevisionSchema
	observationRunStatusSchema  = "mulgae.run-status/v1"
	observationInspectionSchema = "mulgae.review-inspection/v1"
	observationFindingsSchema   = "mulgae.review-findings/v1"
	observationFindingSchema    = "mulgae.finding-content/v1"
	observationReportSchema     = "mulgae.report-content/v1"
	observationContextSchema    = "mulgae.project-context/v1"
)

// observationReadSchema is one read_schemas entry of version --json.
type observationReadSchema struct {
	Command      string   `json:"command"`
	Schema       string   `json:"schema"`
	Class        string   `json:"class"`
	Target       string   `json:"target"`
	Remote       bool     `json:"remote"`
	LocalEffects []string `json:"local_effects,omitempty"`
}

// observationReads lists the seven observation reads in handshake order. The
// six publication reads take the publication store lock; context takes none.
var observationReads = []struct {
	command app.CommandName
	schema  observationReadSchema
	asset   string
}{
	{app.CommandRuns, observationReadSchema{"runs list", observationRunsListSchema, "read", "project", true, []string{"lock"}}, "runs-list"},
	{app.CommandStatus, observationReadSchema{"status", observationRunStatusSchema, "read", "project", true, []string{"lock"}}, "run-status"},
	{app.CommandInspect, observationReadSchema{"inspect", observationInspectionSchema, "read", "project", true, []string{"lock"}}, "review-inspection"},
	{app.CommandFindings, observationReadSchema{"findings", observationFindingsSchema, "read", "project", true, []string{"lock"}}, "review-findings"},
	{app.CommandReadFinding, observationReadSchema{"read-finding", observationFindingSchema, "read", "project", false, []string{"lock"}}, "finding-content"},
	{app.CommandReadReport, observationReadSchema{"read-report", observationReportSchema, "read", "project", false, []string{"lock"}}, "report-content"},
	{app.CommandContext, observationReadSchema{"context", observationContextSchema, "read", "project", true, nil}, "project-context"},
}

// observationReadSchemas returns a copy of the handshake read_schemas.
func observationReadSchemas() []observationReadSchema {
	schemas := make([]observationReadSchema, 0, len(observationReads))
	for _, read := range observationReads {
		entry := read.schema
		entry.LocalEffects = append([]string(nil), entry.LocalEffects...)
		schemas = append(schemas, entry)
	}
	return schemas
}

// observationSchemaFor returns the document schema and its embedded asset ID.
func observationSchemaFor(command app.CommandName) (string, string, bool) {
	for _, read := range observationReads {
		if read.command == command {
			return read.schema.Schema, "https://mulgae.local/schemas/mulgae-" + read.asset + ".v1.schema.json", true
		}
	}
	return "", "", false
}

// observationFacts are what a handler records for the observation projection:
// the declared members of status and inspect, each runs row's context refs,
// and the publication receipt chosen as status's revision.
type observationFacts struct {
	declared       *observationDeclared
	rowContextRefs [][]domain.ContextRef
	receipt        string
}

// observationOutcome is what renderSuccess or renderFailure recorded for one
// selected observation read: the native envelope is a success, or it is a
// failure with code.
type observationOutcome struct {
	invocation Invocation
	success    bool
	code       string
	facts      observationFacts
}

// observationDeclared holds the members status and inspect add to the native
// result. They equal the runs listing row of the same run.
type observationDeclared struct {
	RunRef       string   `json:"run_ref"`
	ParentRunID  *string  `json:"parent_run_id"`
	ParentRunRef *string  `json:"parent_run_ref"`
	Scope        *string  `json:"scope"`
	BaseOID      *string  `json:"base_oid"`
	HeadOID      *string  `json:"head_oid"`
	HeadState    string   `json:"head_state"`
	ContextRefs  []string `json:"context_refs"`
}

// declaredObservationFacts projects a run's anchors and parent as the runs
// listing projects them. No record readable today holds context refs.
func declaredObservationFacts(runID string, anchors appquery.RunAnchors, parent *domain.RunID) *observationDeclared {
	if anchors.HeadState == "" {
		anchors = appquery.UnknownRunAnchors()
	}
	declared := &observationDeclared{
		RunRef: runstatus.RunRef(runID), Scope: anchors.Scope, BaseOID: anchors.BaseOID, HeadOID: anchors.HeadOID,
		HeadState: anchors.HeadState, ContextRefs: []string{},
	}
	if parent != nil {
		id := parent.String()
		ref := runstatus.RunRef(id)
		declared.ParentRunID, declared.ParentRunRef = &id, &ref
	}
	return declared
}

func contextRefStrings(refs []domain.ContextRef) []string {
	values := make([]string, 0, len(refs))
	for _, ref := range refs {
		values = append(values, ref.String())
	}
	return values
}

type observationDocument struct {
	Schema      string            `json:"schema"`
	ToolVersion string            `json:"tool_version"`
	Source      observationSource `json:"source"`
	Data        json.RawMessage   `json:"data"`
	Page        *observationPage  `json:"page,omitempty"`
}

type observationSource struct {
	Revision string  `json:"revision"`
	Sequence *uint64 `json:"sequence,omitempty"`
}

type observationPage struct {
	NextCursor json.RawMessage `json:"next_cursor"`
}

var errObservationProjection = errors.New("observation document projection failed")

var jsonNull = json.RawMessage("null")

// observationSuccess builds the document of one successful read from its
// validated native envelope: data is the native result, plus reasons, plus
// the declared members. Members are copied as raw JSON, so numbers keep every
// digit. The document is validated against its schema before it is written.
func (application *Application) observationSuccess(ctx context.Context, outcome *observationOutcome, envelope []byte) ([]byte, error) {
	command := outcome.invocation.Command()
	schema, assetURI, ok := observationSchemaFor(command)
	if !ok {
		return nil, errObservationProjection
	}
	var native struct {
		Exit struct {
			Code json.Number `json:"code"`
		} `json:"exit"`
		Reasons json.RawMessage `json:"reasons"`
		Result  json.RawMessage `json:"result"`
	}
	decoder := json.NewDecoder(bytes.NewReader(envelope))
	decoder.UseNumber()
	if err := decoder.Decode(&native); err != nil || native.Exit.Code != "0" || len(native.Reasons) == 0 {
		return nil, errObservationProjection
	}
	data := map[string]json.RawMessage{}
	if err := json.Unmarshal(native.Result, &data); err != nil {
		return nil, errObservationProjection
	}
	data["reasons"] = native.Reasons
	if declared := outcome.facts.declared; declared != nil {
		if err := addDeclaredMembers(data, declared); err != nil {
			return nil, err
		}
	}
	document := observationDocument{Schema: schema, ToolVersion: observationToolVersion(application.toolVersion)}
	kind := rawString(data["kind"])
	var err error
	switch command {
	case app.CommandRuns:
		if err := addRowContextRefs(data, outcome.facts.rowContextRefs); err != nil {
			return nil, err
		}
		document.Source.Revision = rawString(data["revision"])
		document.Page = &observationPage{NextCursor: observationCursor(data["next_cursor"])}
	case app.CommandStatus:
		document.Source.Revision = outcome.facts.receipt
		if document.Source.Revision == "" {
			document.Source.Revision, err = computedObservationRevision(schema, statusRevisionSelectors(outcome.invocation), data)
		}
		document.Source.Sequence = observationSequence(data)
	case app.CommandInspect:
		document.Page = &observationPage{NextCursor: jsonNull}
		if _, paged := data["next_cursor"]; paged {
			data["next_cursor"] = observationCursor(data["next_cursor"])
			document.Page.NextCursor = data["next_cursor"]
		}
		if receipt := rawString(data["publication_receipt"]); kind == "review_inspected" && receipt != "" {
			document.Source.Revision = receipt
		} else {
			document.Source.Revision, err = computedObservationRevision(schema, inspectRevisionSelectors(outcome.invocation), data)
		}
		document.Source.Sequence = observationSequence(data)
	case app.CommandFindings:
		data["next_cursor"] = observationCursor(data["next_cursor"])
		document.Page = &observationPage{NextCursor: data["next_cursor"]}
		document.Source.Revision = rawString(data["publication_receipt"])
	case app.CommandReadFinding, app.CommandReadReport:
		document.Source.Revision = rawString(data["publication_receipt"])
	case app.CommandContext:
		document.Source.Revision, err = computedObservationRevision(schema, struct{}{}, data)
	}
	if err != nil || document.Source.Revision == "" {
		return nil, errObservationProjection
	}
	document.Data, err = encodeObservationJSON(data)
	if err != nil {
		return nil, errObservationProjection
	}
	output, err := encodeObservationJSON(document)
	if err != nil {
		return nil, errObservationProjection
	}
	asset, err := ports.ParseAssetID(assetURI)
	if err != nil {
		return nil, errObservationProjection
	}
	if err := application.validator.Validate(context.WithoutCancel(ctx), asset, output); err != nil {
		return nil, errObservationProjection
	}
	return append(output, '\n'), nil
}

func addDeclaredMembers(data map[string]json.RawMessage, declared *observationDeclared) error {
	encoded, err := json.Marshal(declared)
	if err != nil {
		return errObservationProjection
	}
	members := map[string]json.RawMessage{}
	if err := json.Unmarshal(encoded, &members); err != nil {
		return errObservationProjection
	}
	for name, value := range members {
		if _, present := data[name]; present {
			return errObservationProjection
		}
		data[name] = value
	}
	return nil
}

// addRowContextRefs adds each runs row's context_refs, the only member a row
// gains over its native form.
func addRowContextRefs(data map[string]json.RawMessage, refs [][]domain.ContextRef) error {
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(data["runs"], &rows); err != nil || len(rows) != len(refs) {
		return errObservationProjection
	}
	for index, row := range rows {
		if _, present := row["context_refs"]; present {
			return errObservationProjection
		}
		encoded, err := json.Marshal(contextRefStrings(refs[index]))
		if err != nil {
			return errObservationProjection
		}
		row["context_refs"] = encoded
	}
	encoded, err := encodeObservationJSON(rows)
	if err != nil {
		return errObservationProjection
	}
	data["runs"] = encoded
	return nil
}

// observationCursor maps the native "no further page" forms, absent and the
// empty string, to null.
func observationCursor(value json.RawMessage) json.RawMessage {
	if len(value) == 0 || rawString(value) == "" {
		return jsonNull
	}
	return value
}

// observationSequence is data.last_seq of a diagnostic status whose run has
// not reached a terminal state.
func observationSequence(data map[string]json.RawMessage) *uint64 {
	if rawString(data["kind"]) != "diagnostic_status_read" {
		return nil
	}
	switch domain.RunState(rawString(data["run_state"])) {
	case domain.RunPending, domain.RunRunning:
	default:
		return nil
	}
	var sequence uint64
	if err := json.Unmarshal(data["last_seq"], &sequence); err != nil {
		return nil
	}
	return &sequence
}

// computedObservationRevision hashes data without context refs and revision
// and with next_cursor null, under the document schema and the normalized
// selectors of the request.
func computedObservationRevision(schema string, selectors any, data map[string]json.RawMessage) (string, error) {
	input := make(map[string]json.RawMessage, len(data))
	for name, value := range data {
		if name == "context_refs" || name == "revision" {
			continue
		}
		input[name] = value
	}
	if _, present := input["next_cursor"]; present {
		input["next_cursor"] = jsonNull
	}
	return appquery.ObservationRevision(schema, selectors, input)
}

func statusRevisionSelectors(invocation Invocation) any {
	request, _ := invocation.Status()
	return struct {
		Run string `json:"run"`
	}{request.RunID()}
}

// inspectRevisionSelectors applies the inspection defaults: severity low, a
// page of 100 findings, and no requirements page.
func inspectRevisionSelectors(invocation Invocation) any {
	selectors := struct {
		Run                string  `json:"run"`
		Severity           string  `json:"severity"`
		Limit              int     `json:"limit"`
		Cursor             *string `json:"cursor"`
		RequirementsLimit  int     `json:"requirements_limit"`
		RequirementsCursor *string `json:"requirements_cursor"`
	}{Severity: string(domain.SeverityLow), Limit: appquery.DefaultFindingPageSize}
	if request := invocation.verifiedRead; request != nil {
		selectors.Run = request.RunID
		if request.Page.MinimumSeverity != "" {
			selectors.Severity = string(request.Page.MinimumSeverity)
		}
		if request.Page.Limit != 0 {
			selectors.Limit = request.Page.Limit
		}
		if request.Page.Cursor != "" {
			selectors.Cursor = &request.Page.Cursor
		}
		selectors.RequirementsLimit = request.Page.RequirementsLimit
		if request.Page.RequirementsCursor != "" {
			selectors.RequirementsCursor = &request.Page.RequirementsCursor
		}
	}
	return selectors
}

func rawString(value json.RawMessage) string {
	var text string
	if len(value) == 0 || json.Unmarshal(value, &text) != nil {
		return ""
	}
	return text
}

func encodeObservationJSON(value any) ([]byte, error) {
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(output.Bytes(), []byte("\n")), nil
}
