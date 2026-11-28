package mulgae

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/testsupport/preflightfixture"
)

const cliResumeFixtureID = "r_019f596a-cfe4-7c9c-b82e-7149158243ba"

func TestResumeReviewMappingFixture(t *testing.T) {
	preflightfixture.CheckResumeMappings(t, "keep exact bytes ", func(input reviewrun.ResumeRequestInput) (reviewrun.Request, error) {
		args := []string{"--resume-run", input.ParentRunID, "--preflight", "--expected-project-binding", input.ExpectedProjectBinding.String()}
		if input.Objective != nil {
			args = append(args, "--objective", *input.Objective)
		}
		return parseResumeReview(args)
	})
	objective, brief, mode := "keep exact bytes ", "brief.md", "automatic"
	want, err := reviewrun.NewResumeRequest(reviewrun.ResumeRequestInput{
		ParentRunID: cliResumeFixtureID, Preflight: true, Objective: &objective,
		ArtistBrief: &brief, ArtistGlobs: []string{"design/**/*.png"}, ArtistMode: &mode,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseResumeReview([]string{"--resume-run", cliResumeFixtureID, "--preflight", "--objective", objective,
		"--artist-brief", brief, "--artist-design-specs", "design/**/*.png", "--artist-input-mode", mode})
	if err != nil || !reflect.DeepEqual(want, got) {
		t.Fatalf("CLI mapping differs: %v", err)
	}
	for _, args := range [][]string{{}, {"--resume-run"}, {"--resume-run", ""}, {"--resume-run", "latest"}} {
		if _, err := parseResumeReview(args); err == nil {
			t.Fatalf("invalid parent accepted: %v", args)
		}
	}
	for _, flag := range []string{"--objective", "--roles", "--requirements", "--expected-project-binding", "--artist-brief", "--artist-design-specs", "--artist-input-mode"} {
		for _, rest := range [][]string{{flag}, {flag, ""}} {
			if _, err := parseResumeReview(append([]string{"--resume-run", cliResumeFixtureID}, rest...)); err == nil {
				t.Fatalf("missing or empty field accepted: %v", rest)
			}
		}
	}
	for _, override := range [][]string{{"--workspace"}, {"--roles", "logic"}, {"--requirements", "requirements.json"}} {
		if _, err := parseResumeReview(append([]string{"--resume-run", cliResumeFixtureID}, override...)); err == nil {
			t.Fatalf("override accepted: %v", override)
		}
	}
}

func TestPublicResumeSyntax(t *testing.T) {
	const requestID = "i_01234567-89ab-7cde-8f01-23456789abcd"
	for _, options := range [][]string{{}, {"--preflight"}} {
		syntax := append([]string{"review", "--resume-run", cliResumeFixtureID}, options...)
		invocation, err := Parse(syntax, "/project", requestID)
		request, ok := invocation.Review()
		parent, resume := request.ResumeParentRunID()
		if err != nil || !ok || !resume || parent.String() != cliResumeFixtureID || request.Preflight() != (len(options) != 0) {
			t.Fatalf("public grammar did not map %v: %v", syntax, err)
		}
		for _, size := range []int{4097, 12000} {
			objective := strings.Repeat("x", size)
			parsed, err := Parse(append(syntax, "--objective", objective), "/project", requestID)
			mapped, ok := parsed.Review()
			if got, present := mapped.Objective(); err != nil || !ok || !present || got != objective {
				t.Fatalf("%d-byte CLI resume objective was not preserved: %v", size, err)
			}
		}
		for _, refusal := range []struct{ objective, message string }{
			{"--focus", "flag value is missing"},
			{strings.Repeat("x", 12001), "review objective is malformed"},
		} {
			_, err := Parse(append(syntax, "--objective", refusal.objective), "/project", requestID)
			if !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), refusal.message) {
				t.Fatalf("CLI resume usage = %v, want %q", err, refusal.message)
			}
		}
	}
	for _, args := range [][]string{
		{"review", "--resume-run", "latest"},
		{"review", "--workspace", "--resume-run", cliResumeFixtureID},
		{"review", "--resume-run", cliResumeFixtureID, "--session", "s_019f596a-cf80-7c67-b265-f37053d51ccf"},
	} {
		if _, err := Parse(args, "/project", requestID); !errors.Is(err, ErrUsage) {
			t.Fatalf("public grammar admitted %v: %v", args, err)
		}
	}
}
