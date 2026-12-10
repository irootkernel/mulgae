package domain

import "errors"

// ContextRefMaxBytes bounds one correlation ref (interface set §7.1).
const ContextRefMaxBytes = 256

var errContextRefInvalid = errors.New("context ref does not match the ref grammar")

// ContextRef is one caller-supplied correlation ref. It is an attribution hint,
// never authority: Mulgae checks its grammar and length and takes no decision
// from it. A ref is an identifier and never names a secret.
type ContextRef struct{ value string }

// ParseContextRef accepts exactly
// ^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$
// and at most 256 bytes. The error never repeats the value.
func ParseContextRef(value string) (ContextRef, error) {
	if len(value) > ContextRefMaxBytes || len(value) < 3 || value[:3] != "aq:" {
		return ContextRef{}, errContextRefInvalid
	}
	rest := value[3:]
	tool, rest, ok := contextRefSegment(rest, 32, isContextRefLower, isContextRefToolTail)
	if !ok || tool == "" {
		return ContextRef{}, errContextRefInvalid
	}
	kind, rest, ok := contextRefSegment(rest, 32, isContextRefLower, isContextRefKindTail)
	if !ok || kind == "" {
		return ContextRef{}, errContextRefInvalid
	}
	if len(rest) < 1 || len(rest) > 187 || !isContextRefNativeHead(rest[0]) {
		return ContextRef{}, errContextRefInvalid
	}
	for index := 1; index < len(rest); index++ {
		if !isContextRefNativeTail(rest[index]) {
			return ContextRef{}, errContextRefInvalid
		}
	}
	return ContextRef{value: value}, nil
}

// String returns the exact ref bytes.
func (ref ContextRef) String() string { return ref.value }

// Valid reports whether ref was constructed by ParseContextRef.
func (ref ContextRef) Valid() bool { return ref.value != "" }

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
