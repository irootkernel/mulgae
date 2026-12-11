package domain

import (
	"regexp"
	"strings"
	"testing"
)

func TestParseContextRef(t *testing.T) {
	grammar := regexp.MustCompile(`^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$`)
	maximal := "aq:" + "t" + strings.Repeat("0", 31) + ":" + "k" + strings.Repeat("-", 31) + ":" + "N" + strings.Repeat("_", 186)
	if len(maximal) != ContextRefMaxBytes {
		t.Fatalf("maximal ref has %d bytes", len(maximal))
	}
	cases := map[string]bool{
		"aq:a:b:c": true,
		"aq:git:commit:" + strings.Repeat("a", 40):     true,
		"aq:aquarium:task:E15-T3":                      true,
		"aq:gul:chat-session:A.b_c-1":                  true,
		maximal:                                        true,
		maximal + "x":                                  false,
		"aq:" + "t" + strings.Repeat("0", 32) + ":k:n": false,
		"aq:t:" + "k" + strings.Repeat("a", 32) + ":n": false,
		"aq:t:k:" + "N" + strings.Repeat("a", 187):     false,
		"":            false,
		"aq":          false,
		"aq:":         false,
		"aq::b:c":     false,
		"aq:a::c":     false,
		"aq:a:b:":     false,
		"aq:A:b:c":    false,
		"aq:1a:b:c":   false,
		"aq:a:B:c":    false,
		"aq:a:-b:c":   false,
		"aq:a:b:-c":   false,
		"aq:a:b:.c":   false,
		"aq:a:b:c:d":  false,
		"aq:a:b:c d":  false,
		"aq:a:b:c\n":  false,
		"aq:a:b:\xff": false,
		"AQ:a:b:c":    false,
		"xq:a:b:c":    false,
		"aq:a_b:c:d":  false,
	}
	for value, accepted := range cases {
		ref, err := ParseContextRef(value)
		if accepted != (err == nil) {
			t.Errorf("ParseContextRef(%q) error = %v, want accepted %v", value, err, accepted)
			continue
		}
		if (grammar.MatchString(value) && len(value) <= ContextRefMaxBytes) != accepted {
			t.Errorf("ParseContextRef(%q) disagrees with the interface-set grammar", value)
		}
		if err != nil {
			if strings.Contains(err.Error(), value) && value != "" {
				t.Errorf("error for %q repeats the value", value)
			}
			continue
		}
		if ref.RawValue() != value || !ref.Valid() {
			t.Errorf("ParseContextRef(%q) = %q", value, ref.RawValue())
		}
	}
	if (ContextRef{}).Valid() {
		t.Fatal("zero ref is valid")
	}
}
