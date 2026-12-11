package mulgae

import (
	"errors"
	"fmt"

	"github.com/irootkernel/mulgae/internal/domain"
)

// AmbientContextVariable names the ambient caller-context environment
// variable. Process entry reads and unsets it before anything else runs, and
// the review diagnostic names it; nothing else may reference it.
const AmbientContextVariable = "AQUARIUM_CONTEXT"

// AmbientContext is the raw ambient value process entry captured for one
// review invocation. It is not comparable, prints a fixed placeholder for
// every formatting verb, and refuses JSON marshalling, so the raw value
// reaches only the ambient decoder.
type AmbientContext struct {
	_       [0]func()
	raw     *string
	present bool
}

const ambientContextRedacted = "ambient_context(<redacted>)"

var errAmbientContextMarshal = errors.New("ambient context is not serializable")

// NewAmbientContext keeps one captured value. present is false when the
// variable was unset.
func NewAmbientContext(raw string, present bool) AmbientContext {
	if !present {
		return AmbientContext{}
	}
	return AmbientContext{raw: &raw, present: true}
}

func (ambient AmbientContext) input() (string, bool) {
	if !ambient.present || ambient.raw == nil {
		return "", false
	}
	return *ambient.raw, true
}

// Format prints a fixed placeholder for every verb.
func (ambient AmbientContext) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, ambientContextRedacted)
}

// GoString prints the same placeholder for %#v.
func (ambient AmbientContext) GoString() string { return ambientContextRedacted }

// MarshalJSON always fails: the ambient value is never serialized.
func (ambient AmbientContext) MarshalJSON() ([]byte, error) { return nil, errAmbientContextMarshal }

// mergeAmbientContext merges the captured ambient refs after the explicit
// refs and returns the one diagnostic line a fault produces, or "".
func (ambient AmbientContext) mergeAmbientContext(explicit domain.ConstrainedContextRefs) (domain.ConstrainedContextRefs, string) {
	raw, present := ambient.input()
	merged, fault := domain.MergeAmbientContext(explicit, raw, present)
	if fault == nil {
		return merged, ""
	}
	return merged, "mulgae: warning: " + AmbientContextVariable + " " + string(fault.Class) + "; dropped " + fault.DroppedText()
}
