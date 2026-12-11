package mulgae

import (
	"bytes"
	"encoding/json"

	"github.com/irootkernel/mulgae/internal/app"
)

// Observation action classes (interface set §2.4).
const (
	observationFixRequest     = "fix_request"
	observationRefresh        = "refresh"
	observationUnavailable    = "unavailable"
	observationOperatorRepair = "operator_repair"
	observationRetry          = "retry"
)

const (
	observationErrorSchema         = "mulgae.error/v1"
	observationInvalidUsageCode    = "invalid_command_usage"
	observationCancelledCode       = "request_cancelled"
	observationInternalFailureCode = "internal_failure"
)

// observationError is one row of the static error table. version --json
// publishes the table, and mulgae.error/v1 carries exactly these codes with
// the row's retryable value.
type observationError struct {
	Code        string `json:"code"`
	ExitCode    int    `json:"exit_code"`
	ActionClass string `json:"action_class"`
	Retryable   bool   `json:"retryable"`
}

// observationErrors lists every code the seven observation reads can emit,
// derived from their failure paths. The exit of each row equals the exit the
// native path emits for that code.
var observationErrors = []observationError{
	{Code: observationInvalidUsageCode, ExitCode: 2, ActionClass: observationFixRequest},
	{Code: "cursor_invalid", ExitCode: 2, ActionClass: observationFixRequest},
	{Code: "cursor_mismatch", ExitCode: 2, ActionClass: observationRefresh},
	{Code: "read_continuation_incomplete", ExitCode: 2, ActionClass: observationFixRequest},
	{Code: "publication_receipt_mismatch", ExitCode: 2, ActionClass: observationRefresh},
	{Code: "content_digest_mismatch", ExitCode: 2, ActionClass: observationRefresh},
	{Code: "project_binding_mismatch", ExitCode: 2, ActionClass: observationRefresh},
	{Code: "configuration_rejected", ExitCode: 2, ActionClass: observationFixRequest},
	{Code: "artifact_unavailable", ExitCode: 7, ActionClass: observationUnavailable},
	{Code: "retired_provider_artifact", ExitCode: 7, ActionClass: observationOperatorRepair},
	{Code: "unsafe_source", ExitCode: 8, ActionClass: observationOperatorRepair},
	{Code: "security_rejected", ExitCode: 8, ActionClass: observationOperatorRepair},
	{Code: observationCancelledCode, ExitCode: 9, ActionClass: observationRetry, Retryable: true},
	{Code: observationInternalFailureCode, ExitCode: 10, ActionClass: observationOperatorRepair},
}

func observationErrorRow(code string) (observationError, bool) {
	for _, row := range observationErrors {
		if row.Code == code {
			return row, true
		}
	}
	return observationError{}, false
}

// observationFallbackHook observes a failure whose code and exit form no
// table row. Production leaves it nil; tests use it to prove closure.
var observationFallbackHook func(command app.CommandName, code string, exit app.ExitCode)

// projectObservationFailure maps a native failure code and the exit the
// native path emitted to its table row. A pair that is not a row is the
// internal_failure row.
func projectObservationFailure(command app.CommandName, code string, exit app.ExitCode) observationError {
	if row, ok := observationErrorRow(code); ok && row.ExitCode == int(exit) {
		return row
	}
	if observationFallbackHook != nil {
		observationFallbackHook(command, code, exit)
	}
	row, _ := observationErrorRow(observationInternalFailureCode)
	return row
}

type observationErrorDocument struct {
	Schema      string                 `json:"schema"`
	ToolVersion string                 `json:"tool_version"`
	Error       observationErrorMember `json:"error"`
}

type observationErrorMember struct {
	Code      string `json:"code"`
	Retryable bool   `json:"retryable"`
}

// observationToolVersion keeps tool_version non-empty for applications built
// without version metadata.
func observationToolVersion(version string) string {
	if version == "" {
		return "(devel)"
	}
	return version
}

// observationErrorBytes renders one error document. It is marshalled from a
// closed struct and never validated at runtime, because the contract catalog
// may be what failed; tests validate every row against mulgae.error/v1. It
// carries no message, path or echoed input.
func observationErrorBytes(toolVersion string, row observationError) []byte {
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	// A closed struct of strings and a bool cannot fail to encode.
	_ = encoder.Encode(observationErrorDocument{
		Schema: observationErrorSchema, ToolVersion: observationToolVersion(toolVersion),
		Error: observationErrorMember{Code: row.Code, Retryable: row.Retryable},
	})
	return output.Bytes()
}

// observationErrorResult is the error document on stdout with the native
// stderr line kept.
func observationErrorResult(toolVersion string, row observationError, stderr []byte) Result {
	return newResult(observationErrorBytes(toolVersion, row), stderr, app.ExitCode(row.ExitCode))
}

// ObservationRejection is the result for --output aquarium-json on a command
// that is not an observation read: invalid_command_usage before any startup
// work.
func ObservationRejection(toolVersion string) Result {
	row, _ := observationErrorRow(observationInvalidUsageCode)
	usage := errorResult(app.ExitCodeUsage, "mulgae: invalid command usage")
	return observationErrorResult(toolVersion, row, usage.stderr)
}

// ObservationStartupFailure returns the error document and exit for a startup
// failure of an observation read: request_cancelled when the process received
// SIGINT or SIGTERM, internal_failure otherwise.
func ObservationStartupFailure(toolVersion string, cancelled bool) ([]byte, int) {
	code := observationInternalFailureCode
	if cancelled {
		code = observationCancelledCode
	}
	row, _ := observationErrorRow(code)
	return observationErrorBytes(toolVersion, row), row.ExitCode
}
