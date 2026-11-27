package reviewrun

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/config"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type workflowRunFake struct {
	calls   int
	request Request
	result  RunResult
	err     error
}

func (s *workflowRunFake) StartReviewRun(_ context.Context, request Request, _ ports.AnchoredRoot) (RunResult, error) {
	s.calls++
	s.request = request
	return s.result, s.err
}

type workflowPreflightFake struct {
	workflowRunFake
	prepareCalls, preflightCalls int
	prepareErr, preflightErr     error
}

func (s *workflowPreflightFake) PrepareReviewRun(context.Context, ports.AnchoredRoot) (RunService, error) {
	s.prepareCalls++
	return &s.workflowRunFake, s.prepareErr
}

func (s *workflowPreflightFake) PreflightReview(context.Context, Request, ports.AnchoredRoot) (PreflightResult, error) {
	s.preflightCalls++
	return PreflightResult{}, s.preflightErr
}

func workflowFailureMatches(t *testing.T, err error, stage string, class domain.FailureClass, reason string) {
	t.Helper()
	var failure *domain.Failure
	if !errors.As(err, &failure) || failure.Stage() != stage || failure.Class() != class || failure.Reason() != reason {
		t.Fatalf("want stage %s, class %s, reason %q, got %v", stage, class, reason, err)
	}
}

func TestSharedReviewEntrypointAvailabilityGuards(t *testing.T) {
	ctx := t.Context()
	root, _ := ports.NewAnchoredRoot("/project")
	preflight := NewRequest(RequestInput{Preflight: true})
	fake := &workflowPreflightFake{}
	executionOnly := &workflowRunFake{}
	for _, input := range []struct {
		name    string
		service RunService
		root    ports.AnchoredRoot
		request Request
	}{
		{"nil", nil, root, preflight},
		{"typed nil", (*workflowPreflightFake)(nil), root, preflight},
		{"invalid root", fake, ports.AnchoredRoot{}, preflight},
		{"invalid root before missing interface", executionOnly, ports.AnchoredRoot{}, preflight},
		{"wrong mode", executionOnly, root, Request{}},
	} {
		t.Run(input.name, func(t *testing.T) {
			_, err := PreflightReview(ctx, input.service, input.request, input.root)
			workflowFailureMatches(t, err, "review.preflight", domain.FailureInternal, "review preflight application is unavailable")
			if input.name != "wrong mode" {
				_, err := StartReviewRun(ctx, input.service, input.request, input.root)
				workflowFailureMatches(t, err, "review.start", domain.FailureInternal, "review application is unavailable")
			}
		})
	}
	_, err := PreflightReview(ctx, executionOnly, preflight, root)
	workflowFailureMatches(t, err, "review.preflight", domain.FailureProviderUnavailable, "review preflight authority is unavailable")
	if fake.calls+fake.preflightCalls+fake.prepareCalls+executionOnly.calls != 0 {
		t.Fatal("unavailable entrypoint dispatched work")
	}
}

func TestSharedReviewWorkflowPreservesPreparationAndValidationFailures(t *testing.T) {
	root, _ := ports.NewAnchoredRoot("/project")
	ctx := t.Context()
	preflight := NewRequest(RequestInput{Preflight: true})
	raw := errors.New("private detail")
	fake := &workflowPreflightFake{prepareErr: raw, preflightErr: raw}
	_, err := StartReviewRun(ctx, fake, Request{}, root)
	workflowFailureMatches(t, err, "review.start", domain.FailureProviderUnavailable, "review service preparation failed")
	if !errors.Is(err, raw) || fake.prepareCalls != 1 || fake.calls != 0 {
		t.Fatalf("prepare cause or lifecycle changed: %v %+v", err, fake)
	}
	_, err = PreflightReview(ctx, fake, preflight, root)
	workflowFailureMatches(t, err, "review.preflight", domain.FailureConfiguration, "review preflight failed")
	if !errors.Is(err, raw) || fake.prepareCalls != 1 || fake.preflightCalls != 1 {
		t.Fatalf("preflight used execution authority: %v %+v", err, fake)
	}

	fake.preflightErr = nil
	_, err = PreflightReview(ctx, fake, preflight, root)
	workflowFailureMatches(t, err, "review.preflight.validate", domain.FailureInternal, "review preflight projection is invalid")
	if !errors.Is(err, ErrPreflightResultInvariant) {
		t.Fatal("result invariant was lost")
	}

	fake.prepareErr, fake.err = nil, context.Canceled
	_, err = StartReviewRun(ctx, fake, Request{}, root)
	if err != context.Canceled || fake.prepareCalls != 2 || fake.calls != 1 {
		t.Fatalf("execution cancellation was changed: %v %+v", err, fake)
	}
	fake.err = nil
	_, err = StartReviewRun(ctx, fake, Request{}, root)
	workflowFailureMatches(t, err, "review.start", domain.FailureInternal, "review result is invalid")
}

func TestPolicyReviewRunServiceUsesProjectDefaultOrExactExplicitSubset(t *testing.T) {
	enabled := map[domain.Role]bool{domain.RoleLogic: true, domain.RoleSecurity: true, domain.RoleDocumentation: true}
	root, _ := ports.NewAnchoredRoot("/project")
	for _, test := range []struct {
		name        string
		roles, want []string
	}{
		{name: "project default", want: []string{"logic", "security", "documentation"}},
		{name: "explicit optional role", roles: []string{"documentation"}, want: []string{"documentation"}},
		{name: "disabled explicit role", roles: []string{"testing"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := &workflowRunFake{}
			service, err := newPolicyReviewRunService(fake, NewRolePolicy(enabled, nil))
			if err != nil {
				t.Fatal(err)
			}
			_, err = service.StartReviewRun(t.Context(), NewRequest(RequestInput{Roles: test.roles, RolesExplicit: test.roles != nil}), root)
			if test.want == nil {
				if !errors.Is(err, ErrRoleNotEnabled) || fake.calls != 0 {
					t.Fatalf("disabled role reached service: err=%v calls=%d", err, fake.calls)
				}
				return
			}
			if err != nil || fake.calls != 1 || !reflect.DeepEqual(fake.request.Roles(), test.want) ||
				!fake.request.RolesExplicit() || fake.request.RequestedRolesExplicit() != (test.roles != nil) {
				t.Fatalf("policy result err=%v calls=%d roles=%v", err, fake.calls, fake.request.Roles())
			}
		})
	}
}

func TestPolicyReviewRunServiceResolvesArtistOverridesAgainstConfigV1Defaults(t *testing.T) {
	root, _ := ports.NewAnchoredRoot("/project")
	enabled := map[domain.Role]bool{domain.RoleLogic: true, domain.RoleArtist: true}
	configured := &config.ArtistInputsConfig{TaskPath: "ux-ui-info.md", DesignSpecGlobs: []string{"design-specs/**/*.png"}}
	policy := NewRolePolicy(enabled, configured)
	configured.DesignSpecGlobs[0] = "changed.png"
	delete(enabled, domain.RoleArtist)
	fake := &workflowRunFake{}
	service, err := newPolicyReviewRunService(fake, policy)
	if err != nil {
		t.Fatal(err)
	}
	request := NewRequest(RequestInput{Roles: []string{"artist"}, RolesExplicit: true, ArtistBriefPath: "docs/roadmap.md", HasArtistBrief: true})
	if _, err := service.StartReviewRun(t.Context(), request, root); err != nil {
		t.Fatal(err)
	}
	brief, present := fake.request.ArtistBrief()
	if !present || brief != "docs/roadmap.md" || !reflect.DeepEqual(fake.request.ArtistDesignSpecs(), []string{"design-specs/**/*.png"}) || fake.request.ArtistAutomatic() {
		t.Fatalf("resolved artist request = %+v", fake.request)
	}
	if _, err := service.StartReviewRun(t.Context(), Request{}, root); err != nil || !fake.request.ArtistAutomatic() {
		t.Fatalf("automatic artist selection = %+v, %v", fake.request, err)
	}
	missing, err := newPolicyReviewRunService(fake, NewRolePolicy(map[domain.Role]bool{domain.RoleArtist: true}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := missing.StartReviewRun(t.Context(), request, root); !errors.Is(err, ErrArtistInputsRequired) {
		t.Fatalf("missing artist defaults = %v", err)
	}
}

func TestResolvedReviewRunRequestValidation(t *testing.T) {
	binding := contractProjectBinding(t, "/project", 7)
	for _, test := range []struct {
		scope   domain.LiveSourceScope
		operand string
	}{
		{domain.LiveSourceWorkspace, ""}, {domain.LiveSourceStage, ""}, {domain.LiveSourceHead, ""},
		{domain.LiveSourceCommit, "HEAD"}, {domain.LiveSourceDiff, "main...HEAD"},
	} {
		selector, err := ports.NewLiveSourceSelector(test.scope, test.operand)
		if err != nil {
			t.Fatal(err)
		}
		request := NewRequest(RequestInput{Target: selector, ExpectedProjectBinding: binding, Roles: []string{"logic"}})
		if !validReviewRunRequest(request) || request.ExpectedProjectBinding() != binding.String() {
			t.Fatalf("valid resolved request rejected: %+v", request)
		}
		request.hasObjective = true
		request.objective = "bad\nobjective"
		if validReviewRunRequest(request) {
			t.Fatal("invalid resolved objective accepted")
		}
	}
}
