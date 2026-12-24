package prompt

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	// MaxObjectiveBytes is the fixed maximum CLI objective byte length.
	MaxObjectiveBytes = 12000
)

// ObjectiveConflictClass identifies a deterministic objective bound violation.
type ObjectiveConflictClass string

const (
	ObjectiveOversize        ObjectiveConflictClass = "oversize"
	ObjectiveInvalidEncoding ObjectiveConflictClass = "invalid_encoding"
)

func (class ObjectiveConflictClass) Valid() bool {
	return class == ObjectiveOversize || class == ObjectiveInvalidEncoding
}

// Objective is an immutable limited-trust focus instruction.
type Objective struct{ bytes []byte }

func NewObjective(content []byte) Objective { return Objective{bytes: cloneBytes(content)} }

func (objective Objective) Bytes() []byte             { return cloneBytes(objective.bytes) }
func (objective Objective) ByteLength() int           { return len(objective.bytes) }
func (objective Objective) Lint() ObjectiveLintResult { return LintObjective(objective.bytes) }

// ObjectiveDiagnostic identifies one deterministic bound failure.
type ObjectiveDiagnostic struct {
	class   ObjectiveConflictClass
	message string
}

func (diagnostic ObjectiveDiagnostic) Class() ObjectiveConflictClass { return diagnostic.class }
func (diagnostic ObjectiveDiagnostic) Message() string               { return diagnostic.message }

// ObjectiveLintResult reports applicable bound violations in canonical order.
type ObjectiveLintResult struct{ diagnostics []ObjectiveDiagnostic }

func (result ObjectiveLintResult) Accepted() bool { return len(result.diagnostics) == 0 }

func (result ObjectiveLintResult) Diagnostics() []ObjectiveDiagnostic {
	return append([]ObjectiveDiagnostic(nil), result.diagnostics...)
}

func (result ObjectiveLintResult) ConflictClasses() []ObjectiveConflictClass {
	classes := make([]ObjectiveConflictClass, len(result.diagnostics))
	for index, diagnostic := range result.diagnostics {
		classes[index] = diagnostic.class
	}
	return classes
}

func (result ObjectiveLintResult) Err() error {
	if result.Accepted() {
		return nil
	}
	classes := result.ConflictClasses()
	values := make([]string, len(classes))
	for index, class := range classes {
		values[index] = string(class)
	}
	return fmt.Errorf("objective rejected (%s): objective must be single-line valid UTF-8 within byte bounds", strings.Join(values, ", "))
}

// LintObjective enforces the byte cap, UTF-8 validity, and single-line
// control-character bounds without English word-list prose heuristics.
func LintObjective(content []byte) ObjectiveLintResult {
	var diagnostics []ObjectiveDiagnostic
	if len(content) > MaxObjectiveBytes {
		diagnostics = append(diagnostics, ObjectiveDiagnostic{
			class:   ObjectiveOversize,
			message: fmt.Sprintf("shorten the objective to at most %d bytes", MaxObjectiveBytes),
		})
	}
	if !utf8.Valid(content) || bytes.ContainsAny(content, "\x00\r\n") {
		diagnostics = append(diagnostics, ObjectiveDiagnostic{
			class:   ObjectiveInvalidEncoding,
			message: "provide single-line valid UTF-8 objective bytes without NUL, CR, or LF",
		})
	}
	return ObjectiveLintResult{diagnostics: diagnostics}
}
