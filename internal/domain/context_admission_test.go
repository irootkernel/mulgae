package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// contextRefRedactionRows are the reachable redaction families (K rows): each
// example is grammar-valid and Mulgae's export redaction would alter it.
var contextRefRedactionRows = map[string][]string{
	"K1 token":         {"aq:token:x:y", "aq:a:footoken:1"},
	"K2 secret":        {"aq:secret:x:y"},
	"K3 password":      {"aq:a:password:1"},
	"K4 authorization": {"aq:a:authorization:1"},
	"K5 cookie":        {"aq:cookie:x:y"},
	"K6 api key":       {"aq:apikey:x:y", "aq:a:api-key:1"},
	"K7 access key":    {"aq:accesskey:x:y", "aq:a:access-key:1"},
	"K8 x-api-key":     {"aq:a:x-api-key:1"},
	"K9 AKIA":          {"aq:a:b:AKIA0123456789ABCDEF", "aq:akia0123456789abcdef:x:y"},
	"K10 xox":          {"aq:a:xoxb-0123456789:1", "aq:a:b:xoxp-0123456789"},
	"K11 sk-":          {"aq:a:sk-01234567890123456789:1", "aq:a:b:sk-proj-01234567890123456789"},
	"K12 sk_live":      {"aq:a:b:sk_live_01234567890123456789", "aq:a:b:sk_test_01234567890123456789"},
	"K13 gh":           {"aq:a:b:ghp_" + strings.Repeat("a1", 18)},
	"K14 github_pat":   {"aq:a:b:github_pat_01234567890123456789"},
}

// contextRefNativeForms are the interface-set §7.8 native ref forms (N1).
var contextRefNativeForms = []string{
	"aq:dolgorae:session:sess-019f596a-cf80-7c67-b265-f37053d51ccf",
	"aq:dolgorae:root-session:sess-019f596a-cf80-7c67-b265-f37053d51ccf",
	"aq:podway:session:019f596a-cf80-7c67-b265-f37053d51ccf",
	"aq:podway:attempt:019f596a-cf80-7c67-b265-f37053d51ccf",
	"aq:podway:group-execution:019f596a-cf80-7c67-b265-f37053d51ccf",
	"aq:gaori:run:20261129T014755-001",
	"aq:gaori:run:scoped.20261129T014755-001.unit",
	"aq:mulgae:run:r_019f596a-cfe4-7c9c-b82e-7149158243ba",
	"aq:sorage:handoff:019f596a-cf80-7c67-b265-f37053d51ccf",
	"aq:sorage:memo:019f596a-cf80-7c67-b265-f37053d51ccf",
	"aq:sorage:channel:cc51ff66-f392-48d1-8738-072ab701f449",
	"aq:sorage:exchange:019f596a-cf80-7c67-b265-f37053d51ccf",
	"aq:haeryong:document:019f596a-cf80-7c67-b265-f37053d51ccf",
	"aq:haeryong:version:019f596a-cf80-7c67-b265-f37053d51ccf",
	"aq:haeryong:job:019f596a-cf80-7c67-b265-f37053d51ccf",
	"aq:haeryong:draft:019f596a-cf80-7c67-b265-f37053d51ccf",
	"aq:haeryong:question:019f596a-cf80-7c67-b265-f37053d51ccf",
	"aq:haepari:job:019f596a-cf80-7c67-b265-f37053d51ccf",
	"aq:haepari:lock-request:019f596a-cf80-7c67-b265-f37053d51ccf",
	"aq:haepari:resource:mulgae.review.01",
}

func contextRefReason(err error) ContextRefReason {
	var refused *ContextRefError
	if errors.As(err, &refused) {
		return refused.Reason
	}
	return ""
}

func TestParseContextRefReasons(t *testing.T) {
	long := "aq:a:b:" + strings.Repeat("c", ContextRefMaxBytes)
	for value, reason := range map[string]ContextRefReason{long: ContextRefTooLong, "AQ:a:b:c": ContextRefInvalidGrammar, "": ContextRefInvalidGrammar} {
		_, err := ParseContextRef(value)
		if contextRefReason(err) != reason || value != "" && strings.Contains(err.Error(), value) {
			t.Errorf("ParseContextRef reason = %v, want %s", err, reason)
		}
	}
	t.Run("P1", func(t *testing.T) {
		// A stored ref that today's redaction would alter stays readable.
		for _, examples := range contextRefRedactionRows {
			for _, value := range examples {
				if ref, err := ParseContextRef(value); err != nil || ref.RawValue() != value {
					t.Fatalf("stored ref refused: %v", err)
				}
			}
		}
	})
}

func TestAdmitContextRef(t *testing.T) {
	for row, examples := range contextRefRedactionRows {
		for _, value := range examples {
			if !RedactionWouldAlter(value) {
				t.Errorf("%s: %q does not match the redaction pattern", row, value)
			}
			if _, err := ParseContextRef(value); err != nil {
				t.Errorf("%s: %q is not grammar-valid", row, value)
			}
			_, err := AdmitContextRef(value)
			if contextRefReason(err) != ContextRefRedactionAltered || strings.Contains(err.Error(), value) {
				t.Errorf("%s: AdmitContextRef = %v", row, err)
			}
		}
	}
	// The grammar cannot carry the other families: no underscore in tool or
	// kind, no colon or equals sign in native, no whitespace and no slash.
	for _, value := range []string{"aq:a:b:api_key", "aq:a:b:client_secret", "aq:a:b:token", "aq:bearer:x:y"} {
		if _, err := AdmitContextRef(value); err != nil {
			t.Errorf("AdmitContextRef(%q) = %v", value, err)
		}
	}
	t.Run("N1", func(t *testing.T) {
		for _, value := range contextRefNativeForms {
			if ref, err := AdmitContextRef(value); err != nil || ref.RawValue() != value {
				t.Errorf("AdmitContextRef(%q) = %v", value, err)
			}
		}
	})
	if _, err := AdmitContextRef("aq:A:b:c"); contextRefReason(err) != ContextRefInvalidGrammar {
		t.Fatalf("grammar failure = %v", err)
	}
}

// TestContextRefFormattingSafety prints and marshals ref-holding values the
// ways a failure path could, and none of them may expose a ref.
func TestContextRefFormattingSafety(t *testing.T) {
	const secret = "aq:sentinel:ref:formatting-0001"
	ref, err := ParseContextRef(secret)
	if err != nil {
		t.Fatal(err)
	}
	list, err := ParseContextRefs([]string{secret, "aq:sentinel:ref:formatting-0002"})
	if err != nil {
		t.Fatal(err)
	}
	type holder struct {
		Ref     ContextRef
		List    ConstrainedContextRefs
		ref     ContextRef
		list    ConstrainedContextRefs
		Refs    []ContextRef
		private struct{ refs ConstrainedContextRefs }
	}
	value := holder{Ref: ref, List: list, ref: ref, list: list, Refs: []ContextRef{ref}}
	value.private.refs = list
	values := []any{ref, list, []ContextRef{ref}, value, &value, []ConstrainedContextRefs{list}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		for _, held := range values {
			if text := fmt.Sprintf(verb, held); strings.Contains(text, "sentinel") || strings.Contains(text, "73656e74696e656c") {
				t.Fatalf("%s of %T exposes a ref: %s", verb, held, text)
			}
		}
	}
	wrapped := fmt.Errorf("%w: %v", errors.New("failure"), value)
	joined := errors.Join(wrapped, fmt.Errorf("list %v", list))
	if strings.Contains(joined.Error(), "sentinel") {
		t.Fatalf("error text exposes a ref: %s", joined)
	}
	if fmt.Sprint(ref) != "aq:<redacted>" || fmt.Sprint(list) != "context_refs(2)" {
		t.Fatalf("placeholders = %s %s", ref, list)
	}
	for _, held := range []any{ref, list, value, []ContextRef{ref}} {
		if encoded, err := json.Marshal(held); err == nil {
			t.Fatalf("json.Marshal(%T) = %s", held, encoded)
		}
	}
	other, _ := ParseContextRef(secret)
	if !ref.Equal(other) || ref.Equal(ContextRef{}) || (ContextRef{}).Equal(ContextRef{}) || (ContextRef{}).Valid() || !ref.Valid() {
		t.Fatal("ref equality or validity is wrong")
	}
	if !list.Contains(other) || list.Contains(ContextRef{}) || (ConstrainedContextRefs{}).Len() != 0 || (ConstrainedContextRefs{}).RawValues() == nil {
		t.Fatal("list membership is wrong")
	}
	if !reflect.DeepEqual(value.Ref, other) {
		t.Fatal("reflect.DeepEqual no longer compares ref values")
	}
}

func TestParseContextRefs(t *testing.T) {
	values := make([]string, 17)
	for index := range values {
		values[index] = fmt.Sprintf("aq:a:b:%d", index)
	}
	if list, err := ParseContextRefs(values[:16]); err != nil || list.Len() != 16 || !reflect.DeepEqual(list.RawValues(), values[:16]) {
		t.Fatalf("16 refs = %v", err)
	}
	for name, input := range map[string][]string{"seventeen": values, "duplicate": {"aq:a:b:c", "aq:a:b:c"}, "malformed": {"aq:A:b:c"}} {
		if _, err := ParseContextRefs(input); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func explicitRefs(values ...string) []ExplicitContextRef {
	refs := make([]ExplicitContextRef, len(values))
	for index, value := range values {
		refs[index] = ExplicitContextRef{Value: value}
	}
	return refs
}

func numberedRefs(prefix string, count int) []string {
	values := make([]string, count)
	for index := range values {
		values[index] = fmt.Sprintf("%s%d", prefix, index+1)
	}
	return values
}

func TestAdmitExplicitContextRefs(t *testing.T) {
	fourteen := numberedRefs("aq:test:ref:", 14)
	t.Run("E1", func(t *testing.T) {
		list, err := AdmitExplicitContextRefs(explicitRefs(fourteen...))
		if err != nil || !reflect.DeepEqual(list.RawValues(), fourteen) {
			t.Fatalf("14 refs = %v %v", list.RawValues(), err)
		}
	})
	fifteen := explicitRefs(numberedRefs("aq:test:ref:", 15)...)
	twoEqual := explicitRefs(append(numberedRefs("aq:test:ref:", 14), "aq:test:ref:1")...)
	nonString := explicitRefs(numberedRefs("aq:test:ref:", 15)...)
	nonString[2] = ExplicitContextRef{NotString: true}
	for name, input := range map[string][]ExplicitContextRef{"distinct": fifteen, "two equal": twoEqual, "non-string third": nonString} {
		t.Run("E2/"+name, func(t *testing.T) {
			_, err := AdmitExplicitContextRefs(input)
			var refused *ContextRefAdmissionError
			if !errors.As(err, &refused) || *refused != (ContextRefAdmissionError{Position: 15, Reason: ContextRefTooMany}) {
				t.Fatalf("15 refs = %v", err)
			}
		})
	}
	cases := []struct {
		name     string
		input    []ExplicitContextRef
		position int
		reason   ContextRefReason
	}{
		{"malformed", explicitRefs("aq:a:b:c", "AQ:a:b:c"), 2, ContextRefInvalidGrammar},
		{"too long", explicitRefs("aq:a:b:" + strings.Repeat("c", 250)), 1, ContextRefTooLong},
		{"not a string", []ExplicitContextRef{{Value: "aq:a:b:c"}, {NotString: true}}, 2, ContextRefNotAString},
	}
	for row, examples := range contextRefRedactionRows {
		cases = append(cases, struct {
			name     string
			input    []ExplicitContextRef
			position int
			reason   ContextRefReason
		}{row, explicitRefs("aq:a:b:c", examples[0]), 2, ContextRefRedactionAltered})
	}
	for _, test := range cases {
		t.Run("E3/"+test.name, func(t *testing.T) {
			_, err := AdmitExplicitContextRefs(test.input)
			var refused *ContextRefAdmissionError
			if !errors.As(err, &refused) || refused.Position != test.position || refused.Reason != test.reason {
				t.Fatalf("refusal = %v", err)
			}
			for _, input := range test.input {
				if input.Value != "" && strings.Contains(err.Error(), input.Value) {
					t.Fatalf("refusal repeats a value: %s", err)
				}
			}
		})
	}
	t.Run("E7", func(t *testing.T) {
		list, err := AdmitExplicitContextRefs(explicitRefs("aq:a:b:x", "aq:a:b:x"))
		if err != nil || !reflect.DeepEqual(list.RawValues(), []string{"aq:a:b:x"}) {
			t.Fatalf("X, X = %v %v", list.RawValues(), err)
		}
	})
	if list, err := AdmitExplicitContextRefs(nil); err != nil || list.Len() != 0 {
		t.Fatalf("no refs = %v", err)
	}
}

func ambientValue(refs ...string) string {
	encoded, _ := json.Marshal(map[string]any{"v": 1, "refs": refs})
	return string(encoded)
}

func TestMergeAmbientContext(t *testing.T) {
	valid := `{"v":1,"refs":["aq:a:b:c"]}`
	padded := valid + strings.Repeat(" ", AmbientContextMaxBytes-len(valid))
	multibyte := `{"v":1,"refs":["aq:a:b:c"],"x":"é` + strings.Repeat("a", AmbientContextMaxBytes-len(`{"v":1,"refs":["aq:a:b:c"],"x":"`)-3) + `"}`
	seventeen := numberedRefs("aq:a:b:", 17)
	explicitFourteen, err := AdmitExplicitContextRefs(explicitRefs(numberedRefs("aq:x:y:", 14)...))
	if err != nil {
		t.Fatal(err)
	}
	explicitOne, _ := AdmitExplicitContextRefs(explicitRefs("aq:a:b:c"))
	long := "aq:a:b:" + strings.Repeat("c", 250)
	type vector struct {
		explicit ConstrainedContextRefs
		raw      string
		want     []string
		class    AmbientContextFaultClass
		dropped  string
	}
	none := []string{}
	whole := func(raw string, class AmbientContextFaultClass) vector {
		return vector{raw: raw, want: none, class: class, dropped: "all"}
	}
	vectors := map[string]vector{
		"A1":                   {raw: padded, want: []string{"aq:a:b:c"}},
		"A2":                   whole(padded+" ", AmbientContextTooLarge),
		"A3":                   whole(multibyte, AmbientContextTooLarge),
		"A4":                   whole(`{"v":1,"refs":["aq:a:b:`+"\xff"+`"]}`, AmbientContextInvalidUTF8),
		"A5":                   whole(`{"v":1,"refs":[`, AmbientContextInvalidJSON),
		"A5d/v":                whole(`{"v":1,"v":1,"refs":["aq:a:b:c"]}`, AmbientContextInvalidJSON),
		"A5d/refs":             whole(`{"v":1,"refs":["aq:a:b:c"],"refs":[]}`, AmbientContextInvalidJSON),
		"A5d/unknown":          {raw: `{"v":1,"x":1,"x":2,"refs":["aq:a:b:c"]}`, want: []string{"aq:a:b:c"}},
		"A6/array":             whole(`[]`, AmbientContextInvalidShape),
		"A6/string":            whole(`"x"`, AmbientContextInvalidShape),
		"A6/null":              whole(`null`, AmbientContextInvalidShape),
		"A6/number":            whole(`1`, AmbientContextInvalidShape),
		"A7/string":            whole(`{"v":"1","refs":[]}`, AmbientContextInvalidShape),
		"A7/two":               whole(`{"v":2,"refs":[]}`, AmbientContextInvalidShape),
		"A7/fraction":          whole(`{"v":1.5,"refs":[]}`, AmbientContextInvalidShape),
		"A7/decimal":           whole(`{"v":1.0,"refs":[]}`, AmbientContextInvalidShape),
		"A7/exponent":          whole(`{"v":1e0,"refs":[]}`, AmbientContextInvalidShape),
		"A7/true":              whole(`{"v":true,"refs":[]}`, AmbientContextInvalidShape),
		"A7/missing":           whole(`{"refs":[]}`, AmbientContextInvalidShape),
		"A8/missing":           whole(`{"v":1}`, AmbientContextInvalidShape),
		"A8/null":              whole(`{"v":1,"refs":null}`, AmbientContextInvalidShape),
		"A8/string":            whole(`{"v":1,"refs":"aq:a:b:c"}`, AmbientContextInvalidShape),
		"A8/object":            whole(`{"v":1,"refs":{}}`, AmbientContextInvalidShape),
		"A9":                   {raw: `{"v":1,"refs":["aq:a:b:c"],"x":true}`, want: []string{"aq:a:b:c"}},
		"A10":                  {raw: `{"v":1,"refs":[1,null,{"a":1},"aq:a:b:c"]}`, want: []string{"aq:a:b:c"}, class: AmbientContextEntriesDropped, dropped: "3"},
		"A11":                  {raw: ambientValue("aq:A:b:c", long, "aq:a:b:c"), want: []string{"aq:a:b:c"}, class: AmbientContextEntriesDropped, dropped: "2"},
		"A12":                  {raw: ambientValue("aq:a:b:1", "aq:a:b:1"), want: []string{"aq:a:b:1"}},
		"A13":                  {raw: ambientValue(seventeen...), want: seventeen[:16], class: AmbientContextEntriesDropped, dropped: "1"},
		"A14":                  {explicit: explicitFourteen, raw: ambientValue("aq:a:b:1", "aq:a:b:2", "aq:a:b:3"), want: append(explicitFourteen.RawValues(), "aq:a:b:1", "aq:a:b:2"), class: AmbientContextEntriesDropped, dropped: "1"},
		"A15":                  {explicit: explicitOne, raw: ambientValue("aq:a:b:c"), want: []string{"aq:a:b:c"}},
		"A16":                  {explicit: explicitFourteen, raw: `{"v":1,"refs":[1,"aq:A:b:c","aq:a:b:1","aq:a:b:2","aq:a:b:3"]}`, want: append(explicitFourteen.RawValues(), "aq:a:b:1", "aq:a:b:2"), class: AmbientContextEntriesDropped, dropped: "3"},
		"A18":                  whole("", AmbientContextInvalidJSON),
		"whitespace around v":  {raw: `{"v" : 1 ,"refs":["aq:a:b:c"]}`, want: []string{"aq:a:b:c"}},
		"explicit kept on bad": {explicit: explicitOne, raw: `{`, want: []string{"aq:a:b:c"}, class: AmbientContextInvalidJSON, dropped: "all"},
	}
	for row, examples := range contextRefRedactionRows {
		vectors["A17/"+row] = vector{raw: ambientValue(examples[0], "aq:a:b:c"), want: []string{"aq:a:b:c"}, class: AmbientContextEntriesDropped, dropped: "1"}
	}
	for name, test := range vectors {
		t.Run(name, func(t *testing.T) {
			merged, fault := MergeAmbientContext(test.explicit, test.raw, true)
			if !reflect.DeepEqual(merged.RawValues(), test.want) {
				t.Fatalf("merged = %v, want %v", merged.RawValues(), test.want)
			}
			if test.class == "" {
				if fault != nil {
					t.Fatalf("fault = %+v", *fault)
				}
				return
			}
			if fault == nil || fault.Class != test.class || fault.DroppedText() != test.dropped {
				t.Fatalf("fault = %+v, want %s dropped %s", fault, test.class, test.dropped)
			}
		})
	}
	if len(padded) != AmbientContextMaxBytes || len(multibyte) != AmbientContextMaxBytes+1 {
		t.Fatalf("vector sizes %d %d", len(padded), len(multibyte))
	}
	if merged, fault := MergeAmbientContext(explicitOne, "", false); fault != nil || !merged.Equal(explicitOne) {
		t.Fatal("an absent value changed the explicit refs")
	}
}
