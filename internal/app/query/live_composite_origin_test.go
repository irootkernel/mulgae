package query

import (
	"testing"

	"github.com/irootkernel/mulgae/internal/artifactwire"
)

func TestLiveCompositeOriginRequiresAcceptedAttempt(t *testing.T) {
	first, accepted := "a_019f596a-d045-7432-9230-a3fb8111ab10", "a_019f596a-d045-7432-9230-a3fb8111ab11"
	roles := []finalRoleDTO{
		{Role: "logic", Outcome: "completed", AttemptID: &accepted},
		{Role: "security", Outcome: "failed", AttemptID: &first},
	}
	for _, tc := range []struct {
		name, role, attempt string
		want                bool
	}{
		{name: "accepted", role: "logic", attempt: accepted, want: true},
		{name: "same-role prior attempt", role: "logic", attempt: first},
		{name: "failed role attempt", role: "security", attempt: first},
		{name: "different-role accepted attempt", role: "security", attempt: accepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin := artifactwire.LiveCompositeRoleOrigin{Role: tc.role, AttemptID: tc.attempt}
			if got := matchesAcceptedOriginAttempt(roles, origin); got != tc.want {
				t.Fatalf("accepted origin = %t, want %t", got, tc.want)
			}
		})
	}
}
