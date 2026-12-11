package mulgae

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/irootkernel/mulgae/internal/app"
	appquery "github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/runstatus"
	"github.com/irootkernel/mulgae/internal/domain"
)

// RunsRequest is one parsed runs list request. The cursor is kept raw and its
// presence is tracked separately, so --cursor "" reaches the decoder. The
// context ref is a filter only; it never enters the request echo, a cursor, a
// revision, or any output.
type RunsRequest struct {
	limit      int
	cursor     string
	hasCursor  bool
	contextRef domain.ContextRef
}

func (request RunsRequest) Limit() int                    { return request.limit }
func (request RunsRequest) Cursor() (string, bool)        { return request.cursor, request.hasCursor }
func (request RunsRequest) ContextRef() domain.ContextRef { return request.contextRef }

// Runs returns the parsed runs fields when this is a runs invocation.
func (invocation Invocation) Runs() (RunsRequest, bool) {
	if invocation.runs == nil {
		return RunsRequest{}, false
	}
	return *invocation.runs, true
}

func parseRuns(arguments []string, requestID string) (Invocation, error) {
	positionals, options, err := parseOptions(arguments, map[string]bool{
		"--output": true, "--project-root": true, "--limit": true, "--cursor": true, "--context-ref": true,
	})
	if err != nil {
		return Invocation{}, err
	}
	if len(positionals) != 1 || positionals[0] != "list" {
		return Invocation{}, usageError("runs requires the list subcommand")
	}
	projectRoot, explicit, err := optionExplicitProjectRoot(options)
	if err != nil {
		return Invocation{}, err
	}
	outputFormat, observation, err := readOutputFormat(app.CommandRuns, options)
	if err != nil {
		return Invocation{}, err
	}
	request := RunsRequest{limit: runstatus.DefaultListLimit}
	if raw, present := options["--limit"]; present {
		limit, convertErr := strconv.Atoi(raw)
		if convertErr != nil || limit < 1 || limit > runstatus.MaxListLimit || strconv.Itoa(limit) != raw {
			return Invocation{}, usageError("invalid runs page limit")
		}
		request.limit = limit
	}
	request.cursor, request.hasCursor = options["--cursor"]
	if raw, present := options["--context-ref"]; present {
		// The filter is admitted like an explicit review ref: a ref that
		// export redaction would alter is a usage failure.
		ref, refErr := domain.AdmitContextRef(raw)
		if refErr != nil {
			return Invocation{}, usageError("runs context ref is not a valid ref")
		}
		request.contextRef = ref
	}
	var cursor *string
	if request.hasCursor {
		cursor = &request.cursor
	}
	requestJSON, err := marshalRequest(struct {
		RequestID    string       `json:"request_id"`
		Command      string       `json:"command"`
		OutputFormat OutputFormat `json:"output_format"`
		Limit        int          `json:"limit"`
		Cursor       *string      `json:"cursor"`
	}{requestID, string(app.CommandRuns), outputFormat, request.limit, cursor})
	if err != nil {
		return Invocation{}, err
	}
	return Invocation{
		command: app.CommandRuns, availability: AvailabilityFoundation, requestID: requestID,
		outputFormat: outputFormat, requestJSON: requestJSON, hasRequestJSON: true, runs: &request,
		explicitProjectRoot: projectRoot, hasExplicitProjectRoot: explicit, observation: observation,
	}, nil
}

// runsListData is the native result without its revision, plus the envelope
// reasons: the revision's data input.
type runsListData struct {
	ProjectRef     *string             `json:"project_ref"`
	ProjectBinding *string             `json:"project_binding"`
	Runs           []runstatus.ListRow `json:"runs"`
	OmittedCount   int                 `json:"omitted_count"`
	NextCursor     *string             `json:"next_cursor"`
	Reasons        []app.Diagnostic    `json:"reasons"`
}

type runsListResult struct {
	ProjectRef     *string             `json:"project_ref"`
	ProjectBinding *string             `json:"project_binding"`
	Runs           []runstatus.ListRow `json:"runs"`
	OmittedCount   int                 `json:"omitted_count"`
	NextCursor     *string             `json:"next_cursor"`
	Revision       string              `json:"revision"`
}

func (application *Application) handleRuns(ctx context.Context, invocation Invocation, root string) execution {
	request, available := invocation.Runs()
	if !available || application.runsLister == nil {
		return execution{failure: executionFailureFor(invocation.Command(), errors.New("runs listing is unavailable"), domain.FailureInternal)}
	}
	projectRoot, artifactRoot, err := publicationRoots(root)
	if err != nil {
		return execution{failure: executionFailureFor(invocation.Command(), err, domain.FailureConfiguration)}
	}
	cursor, hasCursor := request.Cursor()
	page, err := application.runsLister.List(ctx, runstatus.ListRequest{
		ProjectRoot: projectRoot, ArtifactRoot: artifactRoot, Limit: request.Limit(),
		Cursor: cursor, HasCursor: hasCursor, ContextRef: request.ContextRef(),
	})
	if err != nil {
		return execution{failure: executionFailureFor(invocation.Command(), err, domain.FailureArtifact)}
	}
	var selectorCursor *string
	if hasCursor {
		selectorCursor = &cursor
	}
	revision, err := appquery.ObservationRevision(appquery.RunsListRevisionSchema, struct {
		Limit  int     `json:"limit"`
		Cursor *string `json:"cursor"`
	}{request.Limit(), selectorCursor}, runsListData{
		ProjectRef: page.ProjectRef, ProjectBinding: page.ProjectBinding, Runs: page.Runs,
		OmittedCount: page.OmittedCount, NextCursor: page.NextCursor, Reasons: []app.Diagnostic{},
	})
	if err != nil {
		return execution{failure: executionFailureFor(invocation.Command(), err, domain.FailureInternal)}
	}
	data, err := json.Marshal(runsListResult{
		ProjectRef: page.ProjectRef, ProjectBinding: page.ProjectBinding, Runs: page.Runs,
		OmittedCount: page.OmittedCount, NextCursor: page.NextCursor, Revision: revision,
	})
	if err != nil {
		return execution{failure: executionFailureFor(invocation.Command(), err, domain.FailureInternal)}
	}
	result := execution{data: data, human: runsHumanOutput(page), exit: app.ExitCodeSuccess}
	if invocation.Observation() {
		for _, row := range page.Runs {
			result.observation.rowContextRefs = append(result.observation.rowContextRefs, row.ContextRefs())
		}
	}
	return result
}

// runsHumanOutput names no path, no project binding, and no caller ref.
func runsHumanOutput(page runstatus.ListPage) []byte {
	lines := []string{"project: " + valueOr(page.ProjectRef, "unknown")}
	for _, row := range page.Runs {
		line := strings.Join([]string{
			row.RunID, valueOr(row.RunState, "-"), valueOr(row.PublicationStatus, "diagnostic"),
			valueOr(row.Scope, "-"), valueOr(row.UpdatedAt, "-"),
		}, " ")
		if row.DiagnosticOnly {
			line += " diagnostic-only"
		}
		lines = append(lines, line)
	}
	lines = append(lines, "omitted: "+strconv.Itoa(page.OmittedCount))
	if page.NextCursor != nil {
		lines = append(lines, "next cursor: "+*page.NextCursor)
	}
	return []byte(strings.Join(lines, "\n"))
}

func valueOr(value *string, fallback string) string {
	if value == nil {
		return fallback
	}
	return *value
}

// runsCursorFailure keeps every runs cursor failure one usage envelope. The
// messages quote no value.
func runsCursorFailure(code appquery.ReadContractError) *executionFailure {
	var message string
	switch code {
	case appquery.ErrCursorInvalid:
		message = "The runs cursor is not valid; omit --cursor to start from the first page."
	case appquery.ErrCursorMismatch:
		message = "The runs cursor belongs to another project or version; restart paging without --cursor."
	default:
		return nil
	}
	return &executionFailure{
		class: domain.FailureConfiguration, code: string(code), message: message, humanMessage: "mulgae: " + string(code),
		stage: "query", exit: app.ExitCodeUsage, retryable: false, hasRetryable: true,
	}
}
