package query

import (
	"testing"

	"github.com/irootkernel/mulgae/internal/artifactwire"
)

// TestSupportIndexVersionGate is the read_context part of I-10 class 5. A
// production-written record cannot reach this gate with a changed index
// version: the index is read through its manifest-bound SHA-256, so a changed
// index fails that digest, and rebinding the manifest changes the manifest
// digest that the receipt and journal checks reject before supportIndex runs.
// The gate's decision table is therefore checked directly, over every manifest
// version and every index version, against the expression it replaced.
func TestSupportIndexVersionGate(t *testing.T) {
	indexes := []string{artifactwire.SupportIndexV1, artifactwire.SupportIndexV2, artifactwire.SupportIndexV3,
		artifactwire.SupportIndexV4, artifactwire.SupportIndexV5, artifactwire.SupportIndexV6, "mulgae-run-support-index.v999"}
	type row struct {
		name           string
		live, composed bool
		manifest       string
		accepted       []string
	}
	rows := []row{
		{"captured", false, false, "", []string{artifactwire.SupportIndexV1, artifactwire.SupportIndexV2}},
		{"live v3", true, false, artifactwire.RunManifestV3, []string{artifactwire.SupportIndexV3, artifactwire.SupportIndexV4}},
		{"live v4", true, false, artifactwire.RunManifestV4, []string{artifactwire.SupportIndexV3, artifactwire.SupportIndexV4}},
		{"live v5", true, false, artifactwire.RunManifestV5, []string{artifactwire.SupportIndexV3, artifactwire.SupportIndexV4}},
		{"live v6", true, false, artifactwire.RunManifestV6, []string{artifactwire.SupportIndexV5}},
		{"live v7", true, false, artifactwire.RunManifestV7, []string{artifactwire.SupportIndexV5}},
		{"composite v3", true, true, artifactwire.CompositeRunManifestV3, []string{artifactwire.SupportIndexV6}},
		{"composite v4", true, true, artifactwire.CompositeRunManifestV4, []string{artifactwire.SupportIndexV6}},
		{"composite without live source", false, true, "", nil},
	}
	// replaced is the gate expression before the extraction, with the
	// current-recovery predicate it already used.
	replaced := func(live, composed bool, manifest, index string) bool {
		current := live && artifactwire.CurrentRecoveryManifest(manifest)
		return !(composed && index != artifactwire.SupportIndexV6 ||
			live && !composed && (current && index != artifactwire.SupportIndexV5 ||
				!current && index != artifactwire.SupportIndexV3 && index != artifactwire.SupportIndexV4) ||
			!live && index != artifactwire.SupportIndexV1 && index != artifactwire.SupportIndexV2)
	}
	for _, test := range rows {
		for _, index := range indexes {
			want := false
			for _, accepted := range test.accepted {
				want = want || index == accepted
			}
			got := supportIndexVersionAccepted(test.live, test.composed, test.manifest, index)
			if got != want || got != replaced(test.live, test.composed, test.manifest, index) {
				t.Errorf("%s with %s: accepted %t, want %t", test.name, index, got, want)
			}
		}
	}
}
