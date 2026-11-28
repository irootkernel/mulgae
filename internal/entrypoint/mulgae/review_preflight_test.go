package mulgae

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/testsupport/preflightfixture"
)

func TestReviewPreflightWireMatchesPinnedV14(t *testing.T) {
	for _, input := range preflightfixture.Cases() {
		t.Run(input.Name, func(t *testing.T) {
			fixture := newFoundationFixture(t)
			fake := &reviewRunFake{preflightResult: input.Build(t)}
			fixture.application.reviewRuns = fake
			scope := "--stage"
			if input.Unbound {
				scope = "--workspace"
			}
			result := fixture.application.Run(t.Context(), []string{"review", scope, "--preflight", "--output", "json"}, testAnchoredRoot(t))
			if result.ExitCode() != 0 || fake.preflightCalls != 1 || fake.calls != 0 {
				t.Fatalf("preflight exit/calls = %d, %d/%d: %s %s", result.ExitCode(), fake.preflightCalls, fake.calls, result.Stdout(), result.Stderr())
			}
			var got struct {
				Version string         `json:"schema_version"`
				Result  map[string]any `json:"result"`
			}
			if err := json.Unmarshal(result.Stdout(), &got); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{"kind": "review_preflight", "preflight": input.Expected(t, false)}
			if got.Version != "mulgae-command-result.v27" || !reflect.DeepEqual(want, got.Result) {
				t.Fatalf("CLI preflight differs from pinned v14: keys=%v fixture=%s", len(got.Result), input.Name)
			}
		})
	}
}

func loadReviewPreflightExample(t *testing.T) reviewrun.PreflightResult {
	t.Helper()
	return (preflightfixture.Case{Requirements: true}).Build(t)
}
