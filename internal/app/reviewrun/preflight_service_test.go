package reviewrun

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type preflightObservedSource struct {
	promptLiveReader
	observations []string
	raw          []byte
	closeErr     error
}

func (s *preflightObservedSource) RevalidateExecution(ctx context.Context) (ports.ProjectBindingObservation, error) {
	s.observations = append(s.observations, "revalidate")
	return s.promptLiveReader.RevalidateExecution(ctx)
}

func (s *preflightObservedSource) ReadRequirementsInput(context.Context, ports.SafeRelativePath) ([]byte, error) {
	s.observations = append(s.observations, "requirements")
	return s.raw, nil
}

func (s *preflightObservedSource) Read(ctx context.Context, side domain.LiveSourceSide, path ports.SafeRelativePath) (ports.LiveSourceFile, error) {
	s.observations = append(s.observations, "artist")
	return s.promptLiveReader.Read(ctx, side, path)
}

func (s *preflightObservedSource) List(ctx context.Context, side domain.LiveSourceSide) ([]ports.SafeRelativePath, error) {
	s.observations = append(s.observations, "list")
	return s.promptLiveReader.List(ctx, side)
}

func (s *preflightObservedSource) Close() error {
	s.observations = append(s.observations, "close")
	return s.closeErr
}

func (s *preflightObservedSource) OpenLiveSource(context.Context, ports.AnchoredRoot, ports.LiveSourceSelector) (ports.LiveSourceReader, error) {
	s.observations = append(s.observations, "open")
	return s, nil
}

func (s *preflightObservedSource) AdmitLive(context.Context, LiveRequest, ports.LiveSourceReader, domain.ProjectBinding) (ExecutionPlan, error) {
	s.observations = append(s.observations, "admit")
	return ExecutionPlan{}, nil
}

func TestConfiguredPreflightPreservesObservationAndInputOrder(t *testing.T) {
	const valid = `{"schema_version":"mulgae-requirements-input.v1","requirements":[{"id":"R","text":"Requirement.","acceptance_criteria":["Criterion."],"owner_role":"logic"}]}`
	cleanup := errors.New("close failure")
	for _, test := range []struct {
		name, raw     string
		artist, guard bool
		closeErr      error
		want          []string
	}{
		{name: "bound requirements", raw: valid, want: []string{"open", "revalidate", "admit", "requirements", "list", "revalidate", "close"}},
		{name: "binding first", guard: true, raw: `{}`, artist: true, want: []string{"open", "revalidate", "revalidate", "close"}},
		{name: "requirements first", raw: `{}`, artist: true, want: []string{"open", "revalidate", "admit", "requirements", "revalidate", "close"}},
		{name: "artist before inventory", raw: valid, artist: true, want: []string{"open", "revalidate", "admit", "requirements", "list", "artist", "revalidate", "close"}},
		{name: "clear result on cleanup failure", raw: valid, closeErr: cleanup, want: []string{"open", "revalidate", "admit", "requirements", "list", "revalidate", "close"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root, _ := ports.NewAnchoredRoot("/project")
			git, _ := ports.NewAnchoredRoot("/project/.git")
			p := ports.ProjectDirectoryIdentity{Device: 1, Inode: 2}
			g := ports.ProjectDirectoryIdentity{Device: 1, Inode: 3}
			binding := ports.ProjectBindingObservation{Root: root, GitDirectory: git, CommonDirectory: git, RootIdentity: p, GitIdentity: g, CommonIdentity: g}
			selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
			path, _ := ports.NewSafeRelativePath("source.go")
			target, _ := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, ports.GitObjectID{}, false, []ports.LiveSourceChange{{Kind: "included", After: path}})
			source := &preflightObservedSource{promptLiveReader: promptLiveReader{target: target, binding: binding}, raw: []byte(test.raw), closeErr: test.closeErr}
			policy := DefaultPlannerPolicy()
			logic, _ := NewRoleProviderAssignment(domain.RoleLogic, FamilyZCode)
			policy.Assignments = []RoleProviderAssignment{logic}
			input := RequestInput{Target: selector, Roles: []string{"logic"}, RolesExplicit: true, Preflight: true, RequirementsPath: "requirements.json", HasRequirements: true}
			enabled := map[domain.Role]bool{domain.RoleLogic: true}
			if test.artist {
				brief, _ := ports.NewSafeRelativePath("artist.md")
				source.files = []ports.SafeRelativePath{brief}
				artist, _ := NewRoleProviderAssignment(domain.RoleArtist, FamilyZCode)
				policy.Assignments = append(policy.Assignments, artist)
				input.Roles = append(input.Roles, "artist")
				input.ArtistBriefPath, input.HasArtistBrief = "artist.md", true
				input.ArtistDesignGlobs = []string{"visual.png"}
				enabled[domain.RoleArtist] = true
			}
			if test.guard {
				input.ExpectedProjectBinding = contractProjectBinding(t, "/different", 91)
			}
			timeouts := map[Family]time.Duration{FamilyZCode: 30 * time.Minute, FamilyGrok: 30 * time.Minute}
			service := NewConfiguredPreflightService(source, source, NewRolePolicy(enabled, nil), policy, timeouts, "sha256:"+strings.Repeat("a", 64))
			result, err := service.PreflightReview(t.Context(), NewRequest(input), root)
			if !reflect.DeepEqual(source.observations, test.want) {
				t.Fatalf("observations %v, want %v, error %v", source.observations, test.want, err)
			}
			switch {
			case test.guard:
				if !errors.Is(err, ErrProjectBindingMismatch) {
					t.Fatalf("binding error %v", err)
				}
			case test.raw != valid:
				if err == nil {
					t.Fatal("invalid requirements succeeded")
				}
			case test.artist:
				workflowFailureMatches(t, err, "review.composition", domain.FailureConfiguration, "artist inputs are unavailable")
			case test.closeErr != nil:
				if !errors.Is(err, cleanup) || result.Source().Valid() {
					t.Fatalf("cleanup failure exposed a result: %v", err)
				}
			default:
				if err != nil || result.CandidateCount() != 1 || result.ReadCount() != 1 {
					t.Fatalf("preflight result %v, %v", result, err)
				}
				summary, available := result.Requirements()
				if !available || !summary.ExecutionAvailable() || len(summary.Items()) != 1 {
					t.Fatal("missing requirements summary")
				}
				for _, mutation := range []struct {
					name  string
					apply func(*PreflightResult)
				}{
					{"provider family", func(candidate *PreflightResult) { candidate.routes[0].Family = FamilyGrok }},
					{"configured timeout", func(candidate *PreflightResult) { candidate.routes[0].Timeout++ }},
					{"budget receipt", func(candidate *PreflightResult) { candidate.budget = review.RunBudgetReceipt{} }},
					{"source identity", func(candidate *PreflightResult) { candidate.source = evidence.LiveSourceIdentity{} }},
					{"configuration digest", func(candidate *PreflightResult) { candidate.configurationSHA256 = "" }},
					{"read side", func(candidate *PreflightResult) { candidate.reads[0].Side = domain.LiveSourceIndex }},
					{"duplicate path", func(candidate *PreflightResult) { candidate.reads = append(candidate.reads, candidate.reads[0]) }},
					{"summary capability", func(candidate *PreflightResult) { candidate.requirements.executionAvailable = false }},
				} {
					t.Run(mutation.name, func(t *testing.T) {
						candidate := result
						candidate.routes = result.Routes()
						candidate.reads = result.ReadPlan()
						requirements, _ := result.Requirements()
						candidate.requirements = &requirements
						mutation.apply(&candidate)
						if !errors.Is(candidate.Validate(), ErrPreflightResultInvariant) {
							t.Fatal("invalid preflight result admitted")
						}
					})
				}
			}
		})
	}
}

func TestPreflightSummaryInvalidMetadataStaysRaw(t *testing.T) {
	item, err := domain.NewRequirement("R", "Requirement.", []string{"Criterion."}, domain.RoleLogic)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := ports.NewAnchoredRoot("/project")
	for _, input := range []struct {
		digest       string
		requirements []domain.Requirement
	}{
		{"bad digest", []domain.Requirement{item}},
		{"sha256:" + strings.Repeat("a", 64), []domain.Requirement{item, item}},
	} {
		_, cause := NewRequirementsPreflightSummary(input.digest, input.requirements, false, true)
		fake := &workflowPreflightFake{preflightErr: cause}
		_, err := PreflightReview(t.Context(), fake, NewRequest(RequestInput{Preflight: true}), root)
		workflowFailureMatches(t, err, "review.preflight", domain.FailureConfiguration, "review preflight failed")
		if cause == nil || !errors.Is(err, cause) || errors.Is(err, ErrPreflightResultInvariant) {
			t.Fatalf("summary failure changed class: %v / %v", cause, err)
		}
	}
}

func TestPreflightResultValidatesConfiguredRoutesAndCeilings(t *testing.T) {
	const digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, tc := range []struct {
		name                 string
		family               Family
		timeout, ceiling     time.Duration
		noChange, wantReject bool
	}{
		{"minimum route timeout", FamilyZCode, time.Minute, 60 * time.Minute, false, false},
		{"eligible route below minimum", FamilyZCode, 30 * time.Second, 60 * time.Minute, false, true},
		{"minimum no-change ceiling", FamilyZCode, time.Minute, time.Minute, true, false},
		{"no-change ceiling below minimum", FamilyZCode, 30 * time.Second, 30 * time.Second, true, true},
		{"retired AGY route", "agy", time.Minute, 60 * time.Minute, false, true},
		{"retired Codex route", "codex", time.Minute, 60 * time.Minute, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ceilings, err := review.NewHarnessCeilings(tc.ceiling, 10*time.Hour, 10*time.Hour, 2, 2)
			if err != nil {
				t.Fatal(err)
			}
			plan, budget := preflightValidationBudget(t, string(tc.family)+"-logic", tc.timeout, ceilings)
			result, err := NewPreflightResult(preflightValidationTarget(t, tc.noChange), domain.ProjectBinding{}, digest, nil, plan, budget, nil)
			if !result.Source().Valid() || result.NoChange() != tc.noChange {
				t.Fatalf("fixture did not reach result validation: %v", err)
			}
			if tc.wantReject && !errors.Is(err, ErrPreflightResultInvariant) || !tc.wantReject && err != nil {
				t.Fatalf("configured route %s at %s with ceiling %s: %v", tc.family, tc.timeout, tc.ceiling, err)
			}
		})
	}
}

func TestNewPreflightResultRejectsBudgetWithDifferentRoleDeadline(t *testing.T) {
	const digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	ceilings := review.DefaultHarnessCeilings()
	plan, budget := preflightValidationBudget(t, "zcode-logic", 30*time.Minute, ceilings)
	_, differentBudget := preflightValidationBudget(t, "zcode-logic", 31*time.Minute, ceilings)
	if budget.RolePathDeadlines()[0].Deadline() == differentBudget.RolePathDeadlines()[0].Deadline() {
		t.Fatal("fixture budgets have the same role deadline")
	}
	target := preflightValidationTarget(t, false)
	if _, err := NewPreflightResult(target, domain.ProjectBinding{}, digest, nil, plan, budget, nil); err != nil {
		t.Fatalf("matching receipt rejected: %v", err)
	}
	if result, err := NewPreflightResult(target, domain.ProjectBinding{}, digest, nil, plan, differentBudget, nil); !errors.Is(err, ErrPreflightResultInvariant) || result.Source().Valid() {
		t.Fatalf("expected role deadline disagreement to be rejected: %v", err)
	}
}

func preflightValidationBudget(t *testing.T, instance string, timeout time.Duration, ceilings review.HarnessCeilings) (ExecutionPlan, review.RunBudgetReceipt) {
	t.Helper()
	route, err := ports.NewProviderRoute(instance)
	if err != nil {
		t.Fatal(err)
	}
	assignment, err := review.NewScheduledAssignment(domain.RoleLogic, true, route)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := review.NewInvocationLimits(timeout)
	if err != nil {
		t.Fatal(err)
	}
	primary, err := review.NewRouteBudget(route, limits)
	if err != nil {
		t.Fatal(err)
	}
	role, err := review.NewRoleBudget(domain.RoleLogic, primary)
	if err != nil {
		t.Fatal(err)
	}
	plan := ExecutionPlan{
		Assignments: []review.Assignment{assignment}, Budgets: []review.RoleBudget{role},
		MaxWorkers: 1, Threshold: domain.SeverityHigh, Ceilings: ceilings,
	}
	budget, err := validatePlan(plan, []domain.Role{domain.RoleLogic})
	if err != nil || !budget.Eligible() {
		t.Fatalf("fixture budget must be eligible: %v", err)
	}
	return plan, budget
}

func preflightValidationTarget(t *testing.T, noChange bool) ports.LiveSourceTarget {
	t.Helper()
	selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	path, _ := ports.NewSafeRelativePath("source.go")
	var changes []ports.LiveSourceChange
	if !noChange {
		changes = []ports.LiveSourceChange{{Kind: "included", After: path}}
	}
	target, err := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, ports.GitObjectID{}, false, changes)
	if err != nil {
		t.Fatal(err)
	}
	return target
}
