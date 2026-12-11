package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	// ContextRefExplicitLimit bounds the explicit refs of one request.
	ContextRefExplicitLimit = 14
	// ContextRefRecordLimit bounds the refs one record holds.
	ContextRefRecordLimit = 16
	// AmbientContextMaxBytes bounds the raw AQUARIUM_CONTEXT value.
	AmbientContextMaxBytes = 4096
)

// ConstrainedContextRefs is an ordered list of at most 16 unique refs. Like
// ContextRef it is not comparable, prints a placeholder and refuses JSON
// marshalling; persistence writes RawValues explicitly.
type ConstrainedContextRefs struct {
	_    [0]func()
	refs []ContextRef
}

// ParseContextRefs reads a recorded list: every value passes
// ParseContextRef, the list holds at most 16 values, and no value repeats.
// The error never repeats a value.
func ParseContextRefs(values []string) (ConstrainedContextRefs, error) {
	if len(values) > ContextRefRecordLimit {
		return ConstrainedContextRefs{}, &ContextRefError{Reason: ContextRefTooMany}
	}
	var list ConstrainedContextRefs
	for _, value := range values {
		ref, err := ParseContextRef(value)
		if err != nil {
			return ConstrainedContextRefs{}, err
		}
		if list.Contains(ref) {
			return ConstrainedContextRefs{}, errors.New("recorded context refs repeat a ref")
		}
		list.refs = append(list.refs, ref)
	}
	return list, nil
}

// Len returns the number of refs.
func (list ConstrainedContextRefs) Len() int { return len(list.refs) }

// At returns the ref at index.
func (list ConstrainedContextRefs) At(index int) ContextRef { return list.refs[index] }

// Contains reports whether one ref equals ref.
func (list ConstrainedContextRefs) Contains(ref ContextRef) bool {
	for _, held := range list.refs {
		if held.Equal(ref) {
			return true
		}
	}
	return false
}

// Equal reports whether both lists hold equal refs in the same order.
func (list ConstrainedContextRefs) Equal(other ConstrainedContextRefs) bool {
	if len(list.refs) != len(other.refs) {
		return false
	}
	for index := range list.refs {
		if !list.refs[index].Equal(other.refs[index]) {
			return false
		}
	}
	return true
}

// RawValues returns the exact ref bytes in order, never nil. Only the
// persistence and projection sites that write refs call it.
func (list ConstrainedContextRefs) RawValues() []string {
	values := make([]string, 0, len(list.refs))
	for _, ref := range list.refs {
		values = append(values, ref.RawValue())
	}
	return values
}

// Format prints a fixed placeholder that names only the count.
func (list ConstrainedContextRefs) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, list.GoString())
}

// GoString prints the same placeholder as Format.
func (list ConstrainedContextRefs) GoString() string {
	return fmt.Sprintf("context_refs(%d)", len(list.refs))
}

// MarshalJSON refuses accidental serialization.
func (list ConstrainedContextRefs) MarshalJSON() ([]byte, error) { return nil, errContextRefMarshal }

// ExplicitContextRef is one explicit input element. NotString marks a
// non-string MCP array element; Value is then ignored.
type ExplicitContextRef struct {
	Value     string
	NotString bool
}

// ContextRefAdmissionError names the 1-based input position of the first
// refused explicit ref and the reason. It never repeats a value.
type ContextRefAdmissionError struct {
	Position int
	Reason   ContextRefReason
}

func (err *ContextRefAdmissionError) Error() string {
	return fmt.Sprintf("context ref at position %d: %s", err.Position, err.Reason)
}

// AdmitExplicitContextRefs admits explicit CLI or MCP refs. The count is
// checked first, so a 15th element reports position 15 too_many whatever
// the earlier elements hold; then each element in input order; then equal
// refs merge, keeping the first.
func AdmitExplicitContextRefs(values []ExplicitContextRef) (ConstrainedContextRefs, error) {
	if len(values) > ContextRefExplicitLimit {
		return ConstrainedContextRefs{}, &ContextRefAdmissionError{Position: ContextRefExplicitLimit + 1, Reason: ContextRefTooMany}
	}
	var list ConstrainedContextRefs
	for index, value := range values {
		if value.NotString {
			return ConstrainedContextRefs{}, &ContextRefAdmissionError{Position: index + 1, Reason: ContextRefNotAString}
		}
		ref, err := AdmitContextRef(value.Value)
		if err != nil {
			var refused *ContextRefError
			if !errors.As(err, &refused) {
				return ConstrainedContextRefs{}, err
			}
			return ConstrainedContextRefs{}, &ContextRefAdmissionError{Position: index + 1, Reason: refused.Reason}
		}
		if !list.Contains(ref) {
			list.refs = append(list.refs, ref)
		}
	}
	return list, nil
}

// AmbientContextFaultClass is the reason class of one ambient diagnostic.
type AmbientContextFaultClass string

const (
	AmbientContextTooLarge       AmbientContextFaultClass = "too_large"
	AmbientContextInvalidUTF8    AmbientContextFaultClass = "invalid_utf8"
	AmbientContextInvalidJSON    AmbientContextFaultClass = "invalid_json"
	AmbientContextInvalidShape   AmbientContextFaultClass = "invalid_shape"
	AmbientContextEntriesDropped AmbientContextFaultClass = "entries_dropped"
)

// AmbientContextFault is the one fault an ambient value can raise. A
// whole-value fault drops every entry; entries_dropped counts the dropped
// entries.
type AmbientContextFault struct {
	Class   AmbientContextFaultClass
	Dropped int
}

// DroppedText is the dropped count, or "all" for a whole-value fault.
func (fault AmbientContextFault) DroppedText() string {
	if fault.Class == AmbientContextEntriesDropped {
		return fmt.Sprint(fault.Dropped)
	}
	return "all"
}

// MergeAmbientContext merges an AQUARIUM_CONTEXT value after the admitted
// explicit refs. An absent value changes nothing. A fault never fails the
// merge: the whole value or the faulty entries are dropped and at most one
// fault is returned.
func MergeAmbientContext(explicit ConstrainedContextRefs, raw string, present bool) (ConstrainedContextRefs, *AmbientContextFault) {
	if !present {
		return explicit, nil
	}
	whole := func(class AmbientContextFaultClass) (ConstrainedContextRefs, *AmbientContextFault) {
		return explicit, &AmbientContextFault{Class: class}
	}
	if len(raw) > AmbientContextMaxBytes {
		return whole(AmbientContextTooLarge)
	}
	if strings.ToValidUTF8(raw, "") != raw {
		return whole(AmbientContextInvalidUTF8)
	}
	data := []byte(raw)
	if !json.Valid(data) || duplicateAmbientMember(data) {
		return whole(AmbientContextInvalidJSON)
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(data, &members) != nil || members == nil {
		return whole(AmbientContextInvalidShape)
	}
	version, hasVersion := members["v"]
	refs, hasRefs := members["refs"]
	if !hasVersion || strings.TrimSpace(string(version)) != "1" || !hasRefs {
		return whole(AmbientContextInvalidShape)
	}
	refs = json.RawMessage(strings.TrimSpace(string(refs)))
	var elements []json.RawMessage
	if len(refs) == 0 || refs[0] != '[' || json.Unmarshal(refs, &elements) != nil {
		return whole(AmbientContextInvalidShape)
	}
	merged := ConstrainedContextRefs{refs: append([]ContextRef(nil), explicit.refs...)}
	dropped := 0
	for _, element := range elements {
		element = json.RawMessage(strings.TrimSpace(string(element)))
		var value string
		if len(element) == 0 || element[0] != '"' || json.Unmarshal(element, &value) != nil {
			dropped++
			continue
		}
		ref, err := AdmitContextRef(value)
		if err != nil {
			dropped++
			continue
		}
		if merged.Contains(ref) {
			continue
		}
		if len(merged.refs) >= ContextRefRecordLimit {
			dropped++
			continue
		}
		merged.refs = append(merged.refs, ref)
	}
	if dropped > 0 {
		return merged, &AmbientContextFault{Class: AmbientContextEntriesDropped, Dropped: dropped}
	}
	return merged, nil
}

// duplicateAmbientMember reports a repeated top-level v or refs member of a
// syntactically valid object. Repeated unknown members are ignored.
func duplicateAmbientMember(data []byte) bool {
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		key, _ := token.(string)
		if key == "v" || key == "refs" {
			if seen[key] {
				return true
			}
			seen[key] = true
		}
		var skipped json.RawMessage
		if err := decoder.Decode(&skipped); err != nil {
			return false
		}
	}
	return false
}
