package domain

import (
	"errors"
	"fmt"
)

// ContextRefMaxBytes bounds one correlation ref (interface set §7.1).
const ContextRefMaxBytes = 256

// ContextRefReason names why one context ref was refused. It never carries
// the ref value.
type ContextRefReason string

const (
	ContextRefTooMany          ContextRefReason = "too_many"
	ContextRefNotAString       ContextRefReason = "not_a_string"
	ContextRefTooLong          ContextRefReason = "too_long"
	ContextRefInvalidGrammar   ContextRefReason = "invalid_grammar"
	ContextRefRedactionAltered ContextRefReason = "redaction_altered"
)

// ContextRefError is the typed refusal of one ref. It never repeats the value.
type ContextRefError struct{ Reason ContextRefReason }

func (err *ContextRefError) Error() string { return "context ref rejected: " + string(err.Reason) }

const contextRefRedacted = "aq:<redacted>"

var errContextRefMarshal = errors.New("context ref values are not JSON-serializable; persist RawValues explicitly")

// ContextRef is one caller-supplied correlation ref. It is an attribution hint,
// never authority: Mulgae checks its grammar and length and takes no decision
// from it. A ref is an identifier and never names a secret.
//
// A ref is not comparable and holds its bytes behind a pointer, so ==, map
// keys and reflection printing never expose or compare the value. Equal
// compares values; RawValue is reserved for the persistence and projection
// sites that must write the bytes.
type ContextRef struct {
	_     [0]func()
	value *string
}

// ParseContextRef accepts exactly
// ^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$
// and at most 256 bytes. It reads recorded values; new caller input goes
// through AdmitContextRef. The error never repeats the value.
func ParseContextRef(value string) (ContextRef, error) {
	if len(value) > ContextRefMaxBytes {
		return ContextRef{}, &ContextRefError{Reason: ContextRefTooLong}
	}
	if !validContextRefGrammar(value) {
		return ContextRef{}, &ContextRefError{Reason: ContextRefInvalidGrammar}
	}
	return ContextRef{value: &value}, nil
}

// AdmitContextRef admits one new caller ref: ParseContextRef, then the
// redaction rule. A ref that Mulgae's redaction would alter is refused.
func AdmitContextRef(value string) (ContextRef, error) {
	ref, err := ParseContextRef(value)
	if err != nil {
		return ContextRef{}, err
	}
	if RedactionWouldAlter(value) {
		return ContextRef{}, &ContextRefError{Reason: ContextRefRedactionAltered}
	}
	return ref, nil
}

func validContextRefGrammar(value string) bool {
	if len(value) < 3 || value[:3] != "aq:" {
		return false
	}
	rest := value[3:]
	tool, rest, ok := contextRefSegment(rest, 32, isContextRefLower, isContextRefToolTail)
	if !ok || tool == "" {
		return false
	}
	kind, rest, ok := contextRefSegment(rest, 32, isContextRefLower, isContextRefKindTail)
	if !ok || kind == "" {
		return false
	}
	if len(rest) < 1 || len(rest) > 187 || !isContextRefNativeHead(rest[0]) {
		return false
	}
	for index := 1; index < len(rest); index++ {
		if !isContextRefNativeTail(rest[index]) {
			return false
		}
	}
	return true
}

// Valid reports whether ref was constructed by ParseContextRef.
func (ref ContextRef) Valid() bool { return ref.value != nil }

// Equal reports whether both refs are valid and hold the same bytes.
func (ref ContextRef) Equal(other ContextRef) bool {
	return ref.value != nil && other.value != nil && *ref.value == *other.value
}

// RawValue returns the exact ref bytes. Only the persistence and projection
// sites that write refs call it.
func (ref ContextRef) RawValue() string {
	if ref.value == nil {
		return ""
	}
	return *ref.value
}

// Format prints a fixed placeholder for every verb.
func (ref ContextRef) Format(state fmt.State, _ rune) { _, _ = fmt.Fprint(state, contextRefRedacted) }

// GoString prints the same placeholder as Format.
func (ref ContextRef) GoString() string { return contextRefRedacted }

// MarshalJSON refuses accidental serialization.
func (ref ContextRef) MarshalJSON() ([]byte, error) { return nil, errContextRefMarshal }

// contextRefSegment reads one colon-terminated segment of at most maximum bytes.
func contextRefSegment(value string, maximum int, head, tail func(byte) bool) (string, string, bool) {
	for index := 0; index < len(value); index++ {
		if value[index] == ':' {
			if index == 0 || index > maximum {
				return "", "", false
			}
			return value[:index], value[index+1:], true
		}
		if index == 0 && !head(value[index]) || index > 0 && !tail(value[index]) {
			return "", "", false
		}
	}
	return "", "", false
}

func isContextRefLower(character byte) bool { return character >= 'a' && character <= 'z' }

func isContextRefDigit(character byte) bool { return character >= '0' && character <= '9' }

func isContextRefToolTail(character byte) bool {
	return isContextRefLower(character) || isContextRefDigit(character)
}

func isContextRefKindTail(character byte) bool {
	return isContextRefToolTail(character) || character == '-'
}

func isContextRefNativeHead(character byte) bool {
	return isContextRefToolTail(character) || character >= 'A' && character <= 'Z'
}

func isContextRefNativeTail(character byte) bool {
	return isContextRefNativeHead(character) || character == '.' || character == '_' || character == '-'
}
