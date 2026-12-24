package query

import (
	"testing"

	"github.com/irootkernel/mulgae/internal/artifactwire"
)

func TestSupportIndexVersionGate(t *testing.T) {
	indexes := []string{
		"mulgae-run-support-index.v1",
		"mulgae-run-support-index.v2",
		"mulgae-run-support-index.v3",
		"mulgae-run-support-index.v4",
		artifactwire.SupportIndexV5,
		artifactwire.SupportIndexV6,
		"mulgae-run-support-index.v999",
	}
	type row struct {
		name           string
		live, composed bool
		manifest       string
		accepted       []string
	}
	rows := []row{
		{"captured", false, false, "", nil},
		{"live v5", true, false, "mulgae-run-manifest.v5", nil},
		{"live v6", true, false, "mulgae-run-manifest.v6", nil},
		{"live v7", true, false, artifactwire.RunManifestV7, []string{artifactwire.SupportIndexV5}},
		{"composite v3", true, true, "mulgae-composite-run-manifest.v3", nil},
		{"composite v4", true, true, artifactwire.CompositeRunManifestV4, []string{artifactwire.SupportIndexV6}},
		{"composite without live source", false, true, "", nil},
	}
	for _, test := range rows {
		for _, index := range indexes {
			want := false
			for _, accepted := range test.accepted {
				want = want || index == accepted
			}
			if got := supportIndexVersionAccepted(test.live, test.composed, test.manifest, index); got != want {
				t.Errorf("%s with %s: accepted %t, want %t", test.name, index, got, want)
			}
		}
	}
}
