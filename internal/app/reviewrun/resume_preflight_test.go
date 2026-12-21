package reviewrun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	appconfig "github.com/irootkernel/mulgae/internal/app/config"
	"github.com/irootkernel/mulgae/internal/app/prompt"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const resumeTestRunID = "r_019f596a-cfe4-7c9c-b82e-7149158243ba"

type resumeFixtureSource struct {
	promptLiveReader
	observation   ports.RecoverySourceObservation
	openCalls     int
	openError     error
	observeError  error
	beforeObserve func()
	bodies        map[string]ports.LiveSourceFile
}

func (source *resumeFixtureSource) OpenRecoveryProject(context.Context, ports.AnchoredRoot) (ports.RecoveryProjectLease, error) {
	return source, nil
}

func (source *resumeFixtureSource) Observation() ports.ProjectBindingObservation {
	return source.binding
}

func (source *resumeFixtureSource) OpenRecoverySource(context.Context, ports.RecoverySourceObservation) (ports.RecoverySourceReader, error) {
	source.openCalls++
	return source, source.openError
}

func (source *resumeFixtureSource) ObserveRecoverySource(context.Context) (ports.RecoverySourceObservation, error) {
	if source.beforeObserve != nil {
		source.beforeObserve()
	}
	return source.observation, source.observeError
}

func (source *resumeFixtureSource) OpenLiveSource(context.Context, ports.AnchoredRoot, ports.LiveSourceSelector) (ports.LiveSourceReader, error) {
	return source, nil
}

func (source *resumeFixtureSource) Read(_ context.Context, _ domain.LiveSourceSide, path ports.SafeRelativePath) (ports.LiveSourceFile, error) {
	source.reads++
	value, ok := source.bodies[path.String()]
	if !ok {
		return ports.LiveSourceFile{}, errors.New("unexpected fixture input")
	}
	return value, nil
}

type resumeFixtureParent struct{ value ResumeParent }

func (fixture resumeFixtureParent) ReadResumeParent(context.Context, ports.AnchoredRoot, domain.RunID) (ResumeParent, error) {
	return fixture.value, nil
}

type resumeFixturePolicy struct{ value ResumePolicyInput }

func (fixture resumeFixturePolicy) LoadResumePolicy(context.Context, ports.AnchoredRoot) (ResumePolicyInput, error) {
	return fixture.value, nil
}

type resumeFixtureGuide string

func (fixture resumeFixtureGuide) ObserveReviewerGuide(context.Context) ([]byte, error) {
	return []byte(fixture), nil
}

func (fixture resumeFixturePolicy) AdmitLive(_ context.Context, request LiveRequest, _ ports.LiveSourceReader, _ domain.ProjectBinding) (ExecutionPlan, error) {
	plan, _, err := PreflightConfiguredPlan(fixture.value.Planner, fixture.value.Timeouts, request.Selection.Roles())
	return plan, err
}

func makeResumeFixture(t *testing.T, pending domain.Role) (*resumeFixtureSource, ResumeParentInput, ResumePolicyInput) {
	t.Helper()
	root, _ := ports.NewAnchoredRoot("/project")
	git, _ := ports.NewAnchoredRoot("/project/.git")
	observation := ports.ProjectBindingObservation{Root: root, GitDirectory: git, CommonDirectory: git,
		RootIdentity: ports.ProjectDirectoryIdentity{Device: 1, Inode: 2}, GitIdentity: ports.ProjectDirectoryIdentity{Device: 1, Inode: 3},
		CommonIdentity: ports.ProjectDirectoryIdentity{Device: 1, Inode: 3}}
	workspace := ports.NewWorkspaceRecoveryObservation(true, 0)
	selector := workspace.Selector()
	path, _ := ports.NewSafeRelativePath("source.go")
	target, _ := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, ports.GitObjectID{}, false, []ports.LiveSourceChange{{Kind: "included", After: path}})
	source := &resumeFixtureSource{promptLiveReader: promptLiveReader{target: target, binding: observation}, observation: workspace}
	binding, err := AdmitLiveProjectBinding(observation, selector, domain.ProjectBinding{})
	if err != nil {
		t.Fatal(err)
	}
	planner := DefaultPlannerPolicy()
	logic, _ := NewRoleProviderAssignment(domain.RoleLogic, FamilyGrok)
	right, _ := NewRoleProviderAssignment(pending, FamilyZCode)
	planner.Assignments = []RoleProviderAssignment{logic, right}
	timeouts := defaultProductionProviderTimeouts()
	plan, _, err := PreflightConfiguredPlan(planner, timeouts, []domain.Role{domain.RoleLogic, pending})
	if err != nil {
		t.Fatal(err)
	}
	catalog := builtin.NewCatalog()
	templates, err := LoadDefaultTemplateSet(t.Context(), catalog)
	if err != nil {
		t.Fatal(err)
	}
	common, err := LoadLiveReviewCommon(t.Context(), catalog)
	if err != nil {
		t.Fatal(err)
	}
	guide := resumeFixtureGuide("guide")
	descriptor, err := buildResumePolicy(plan, resumePolicyMaterials{templates: templates, common: common, guide: []byte(guide)}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	session, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	run, _ := domain.ParseRunID(resumeTestRunID)
	receipt, _ := domain.ParsePublicationReceipt(coreapp.RecoveryDigest([]byte("committed")))
	input := ResumeParentInput{SessionID: session, RunID: run, Binding: binding, Receipt: receipt, Source: workspace,
		Policy: descriptor, Accepted: []domain.Role{domain.RoleLogic}, Pending: []domain.Role{pending}}
	policy := ResumePolicyInput{Sources: source, Planner: planner, Timeouts: timeouts, Guide: guide, Templates: templates, Common: common,
		Roles: NewRolePolicy(map[domain.Role]bool{domain.RoleLogic: true, pending: true}, &appconfig.ArtistInputsConfig{TaskPath: "brief.md", DesignSpecGlobs: []string{"design.png"}})}
	policy.Admission = resumeFixturePolicy{policy}
	return source, input, policy
}

func TestResumePreflightAdmission(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*resumeFixtureSource, *ResumeParentInput, *ResumeRequestInput)
		want   string
		open   int
	}{
		{name: "exact parent", open: 1},
		{name: "Git-free", want: "resume_parent_unsupported", change: func(_ *resumeFixtureSource, p *ResumeParentInput, _ *ResumeRequestInput) {
			p.Source, p.Binding, p.Receipt = ports.NewWorkspaceRecoveryObservation(false, 0), domain.ProjectBinding{}, domain.PublicationReceipt{}
		}},
		{name: "wrong project wins over missing object", want: "project binding unavailable or changed", change: func(s *resumeFixtureSource, parent *ResumeParentInput, _ *ResumeRequestInput) {
			selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceCommit, "HEAD")
			head, _ := ports.ParseGitObjectID(strings.Repeat("a", 40))
			target, _ := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, head, true, nil)
			parent.Source, _ = ports.NewGitRecoveryObservation(target, ports.GitObjectID{})
			s.binding.RootIdentity.Inode = 99
			s.openError = errors.New("missing object")
		}},
		{name: "complete", want: "resume_no_pending_roles", change: func(_ *resumeFixtureSource, p *ResumeParentInput, _ *ResumeRequestInput) { p.Pending = nil }},
		{name: "caller binding guard mismatch", want: "project_binding_mismatch", change: func(_ *resumeFixtureSource, _ *ResumeParentInput, in *ResumeRequestInput) {
			in.ExpectedProjectBinding, _ = domain.ParseProjectBinding("sha256:" + strings.Repeat("c", 64))
		}},
		{name: "changed count", want: "resume_source_changed", open: 1, change: func(s *resumeFixtureSource, _ *ResumeParentInput, _ *ResumeRequestInput) {
			s.observation = ports.NewWorkspaceRecoveryObservation(true, 1)
		}},
		{name: "missing objective", want: "resume_objective_mismatch", open: 1, change: func(_ *resumeFixtureSource, p *ResumeParentInput, _ *ResumeRequestInput) {
			digest := coreapp.RecoveryDigest([]byte("objective"))
			p.Inputs.ObjectiveSHA256 = &digest
		}},
		{name: "objective when absent", want: "resume_objective_mismatch", open: 1, change: func(_ *resumeFixtureSource, _ *ResumeParentInput, in *ResumeRequestInput) {
			value := "objective"
			in.Objective = &value
		}},
		{name: "different objective bytes", want: "resume_objective_mismatch", open: 1, change: func(_ *resumeFixtureSource, p *ResumeParentInput, in *ResumeRequestInput) {
			digest, objective := coreapp.RecoveryDigest([]byte("objective ")), "objective"
			p.Inputs.ObjectiveSHA256, in.Objective = &digest, &objective
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, parent, policy := makeResumeFixture(t, domain.RoleSecurity)
			input := ResumeRequestInput{ParentRunID: resumeTestRunID, Preflight: true}
			if tc.change != nil {
				tc.change(source, &parent, &input)
			}
			verified, err := NewResumeParent(parent)
			if err != nil {
				t.Fatal(err)
			}
			request, err := NewResumeRequest(input)
			if err != nil {
				t.Fatal(err)
			}
			service := ResumeAdmissionService{Parents: resumeFixtureParent{verified}, Projects: source, Policy: resumeFixturePolicy{policy}}
			result, err := service.PreflightResume(t.Context(), request, source.Root())
			if tc.want == "" && (err != nil || !strings.Contains(result.Comparison, "Equal counts") || len(result.Routes) != 1) {
				t.Fatalf("admission = %#v / %v", result, err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("admission = %v, want %s", err, tc.want)
			}
			if source.openCalls != tc.open {
				t.Fatalf("opened recorded source %d times, want %d", source.openCalls, tc.open)
			}
		})
	}
	t.Run("unavailable recorded commit tree or blob", func(t *testing.T) {
		for _, entry := range []struct {
			object string
			code   ports.LiveSourceErrorCode
			class  domain.FailureClass
		}{
			{"commit", ports.LiveSourceRevision, domain.FailureConfiguration},
			{"tree", ports.LiveSourceUnavailable, domain.FailureArtifact},
			{"blob", ports.LiveSourceUnavailable, domain.FailureArtifact},
		} {
			t.Run(entry.object, func(t *testing.T) {
				source, parent, policy := makeResumeFixture(t, domain.RoleSecurity)
				selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceHead, "")
				head, _ := ports.ParseGitObjectID(strings.Repeat("a", 40))
				target, _ := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, head, false, nil)
				parent.Source, _ = ports.NewGitRecoveryObservation(target, ports.GitObjectID{})
				missing := ports.NewLiveSourceError(entry.code, fmt.Errorf("missing recorded %s", entry.object))
				if entry.object == "blob" {
					source.observeError = missing
				} else {
					source.openError = missing
				}
				request, _ := NewResumeRequest(ResumeRequestInput{ParentRunID: resumeTestRunID, Preflight: true})
				verified, err := NewResumeParent(parent)
				if err != nil {
					t.Fatal(err)
				}
				service := ResumeAdmissionService{Parents: resumeFixtureParent{verified}, Projects: source, Policy: resumeFixturePolicy{policy}}
				result, err := service.PreflightResume(t.Context(), request, source.Root())
				var failure *domain.Failure
				if !errors.Is(err, missing) || !errors.As(err, &failure) || failure.Class() != entry.class || result.ParentReceipt.Valid() || source.reads != 0 {
					t.Fatalf("recorded object failure was not preserved: %#v / %v", result, err)
				}
			})
		}
	})
	t.Run("requirements reuse and original roster", func(t *testing.T) {
		for _, test := range []struct {
			name, owner string
			tamper      bool
		}{{"retained owner", "logic", false}, {"foreign owner", "testing", false}, {"changed bytes", "logic", true}} {
			t.Run(test.name, func(t *testing.T) {
				source, parent, policy := makeResumeFixture(t, domain.RoleSecurity)
				parent.Requirements = fmt.Appendf(nil, `{"schema_version":"mulgae-requirements-input.v1","requirements":[{"id":"REQ-1","text":"Use verified input.","acceptance_criteria":["Preserve exact bytes."],"owner_role":%q}]}`, test.owner)
				digest := coreapp.RecoveryDigest(parent.Requirements)
				parent.Inputs.Requirements = &artifactwire.RecoveryRequirements{Path: validation.RequirementsInputPath, SHA256: digest}
				if test.tamper {
					parent.Requirements = append(parent.Requirements, ' ')
				}
				if test.owner == "logic" && !test.tamper {
					policy.Requirements, _ = prompt.NewTrustedLayer("fixture:requirements", "1", []byte("requirements framing"))
					plan, _, err := PreflightConfiguredPlan(policy.Planner, policy.Timeouts, []domain.Role{domain.RoleLogic, domain.RoleSecurity})
					if err != nil {
						t.Fatal(err)
					}
					admitted, err := validation.DecodeRequirementsInput(parent.Requirements, []domain.Role{domain.RoleLogic, domain.RoleSecurity})
					if err != nil {
						t.Fatal(err)
					}
					parent.Policy, err = buildResumePolicy(plan, resumePolicyMaterials{templates: policy.Templates, common: policy.Common, guide: []byte("guide"), requirements: policy.Requirements}, false, admitted.Requirements())
					if err != nil {
						t.Fatal(err)
					}
				}
				verified, err := NewResumeParent(parent)
				if err != nil {
					t.Fatal(err)
				}
				request, _ := NewResumeRequest(ResumeRequestInput{ParentRunID: resumeTestRunID, Preflight: true})
				service := ResumeAdmissionService{Parents: resumeFixtureParent{verified}, Projects: source, Policy: resumeFixturePolicy{policy}}
				preview, err := service.PreflightResume(t.Context(), request, source.Root())
				if test.owner == "logic" && !test.tamper {
					if err != nil || preview.RequirementsCount != 1 || preview.RequirementsSHA256 != digest || source.reads != 0 {
						t.Fatalf("preflight did not reuse verified requirements: %#v / %v", preview, err)
					}
				} else {
					var failure *domain.Failure
					if !errors.As(err, &failure) || failure.Class() != domain.FailureArtifact || !strings.Contains(err.Error(), "resume_requirements_invalid") {
						t.Fatalf("untrusted requirements were admitted: %v", err)
					}
				}
			})
		}
	})
}

func TestResumePolicyCompatibility(t *testing.T) {
	_, parent, policy := makeResumeFixture(t, domain.RoleSecurity)
	policy.Timeouts[FamilyZCode] = time.Minute
	policy.Planner.MaxWorkers = 2
	pendingPlan, budget, err := PreflightConfiguredPlan(policy.Planner, policy.Timeouts, parent.Pending)
	if err != nil || len(budget.RoleBudgets()) != 1 || pendingPlan.Budgets[0].Primary().Limits().Timeout() != time.Minute {
		t.Fatalf("pending budget = %v / %v", budget, err)
	}
	plan, err := buildConfiguredPlan(policy.Planner, policy.Timeouts, []domain.Role{domain.RoleLogic, domain.RoleSecurity})
	if err != nil {
		t.Fatal(err)
	}
	materials := resumePolicyMaterials{templates: policy.Templates, common: policy.Common, guide: []byte("guide")}
	current, err := buildResumePolicy(plan, materials, false, nil)
	if err != nil || !compatibleRecoveryPolicy(parent.Policy, current, parent.Pending) {
		t.Fatalf("operational settings caused policy drift: %v", err)
	}
	for _, edit := range []func(){
		func() { current.Roster[1].Model = recoveryRequested("chosen") },
		func() { current.Roster[1].Effort = recoveryRequested("high") },
		func() { current.Roster[1].Route = current.Roster[0].Route },
		func() { current.Roster[1].Required = !current.Roster[1].Required },
		func() { current.CI.Threshold = "low" },
		func() { current.CI.DegradedReviewFails = !current.CI.DegradedReviewFails },
		func() { current.ReviewerGuide.SHA256 = coreapp.RecoveryDigest([]byte("changed")) },
		func() { current.Extraction.Enabled = !current.Extraction.Enabled },
		func() { current.ProjectContextSHA256 = coreapp.RecoveryDigest([]byte("changed context")) },
		func() { current.Templates[0].Layers[0].SHA256 = coreapp.RecoveryDigest([]byte("template drift")) },
	} {
		original, err := buildResumePolicy(plan, materials, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		current = original
		edit()
		if compatibleRecoveryPolicy(parent.Policy, current, parent.Pending) {
			t.Fatal("bound policy drift admitted")
		}
	}
	current, err = buildResumePolicy(plan, materials, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	parent.Policy.Roster[1].Model = recoveryRequested("formerly explicit")
	if compatibleRecoveryPolicy(parent.Policy, current, parent.Pending) {
		t.Fatal("explicit-to-inherited transition admitted")
	}
}

func TestResumeArtistComparisons(t *testing.T) {
	for _, automatic := range []bool{false, true} {
		source, parent, policy := makeResumeFixture(t, domain.RoleArtist)
		brief, _ := ports.NewSafeRelativePath("brief.md")
		design, _ := ports.NewSafeRelativePath("design.png")
		target, _ := ports.NewLiveSourceTarget(parent.Source.Selector(), ports.GitObjectID{}, ports.GitObjectID{}, false,
			[]ports.LiveSourceChange{{Kind: "included", After: brief}, {Kind: "included", After: design}})
		source.target, source.files = target, []ports.SafeRelativePath{brief, design}
		setBodies := func(red uint8, text string) {
			t.Helper()
			canvas := image.NewRGBA(image.Rect(0, 0, 1, 1))
			canvas.SetRGBA(0, 0, color.RGBA{R: red, A: 255})
			var data bytes.Buffer
			if err := png.Encode(&data, canvas); err != nil {
				t.Fatal(err)
			}
			file, _ := ports.NewLiveSourceFile(design, data.Bytes(), "image/png")
			briefFile, _ := ports.NewLiveSourceFile(brief, []byte(text), "text/plain")
			source.bodies = map[string]ports.LiveSourceFile{"brief.md": briefFile, "design.png": file}
		}
		setBodies(0, "first")
		constructor := ports.NewArtistReviewInputs
		if automatic {
			constructor = ports.NewAutomaticArtistReviewInputs
		}
		inputs, _ := constructor("brief.md", []string{"design.png"})
		artist, err := prepareLiveArtistContext(t.Context(), source, inputs)
		if err != nil {
			t.Fatal(err)
		}
		parent.Inputs.Artist, err = artistRecoveryInputs(inputs, artist)
		if err != nil {
			t.Fatal(err)
		}
		setBodies(255, "second")
		observed, err := admitResumeArtist(t.Context(), ResumeRequestInput{}, parent, policy.Roles, source)
		if err != nil || reflect.DeepEqual(observed.identity.BriefSHA256, parent.Inputs.Artist.BriefSHA256) {
			t.Fatalf("changed workspace brief rejected: %v", err)
		}
		if automatic && (observed.identity.VisualCount != 0 || observed.identity.VisualsSHA256 != parent.Inputs.Artist.VisualsSHA256) ||
			!automatic && (observed.identity.VisualCount != 1 || observed.identity.VisualsSHA256 == parent.Inputs.Artist.VisualsSHA256) {
			t.Fatalf("wrong visual comparison in automatic=%t mode", automatic)
		}
	}
	for _, scope := range []domain.LiveSourceScope{domain.LiveSourceStage, domain.LiveSourceHead} {
		t.Run(string(scope)+" identity drift", func(t *testing.T) {
			source, parent, policy := makeResumeFixture(t, domain.RoleArtist)
			selector, _ := ports.NewLiveSourceSelector(scope, "")
			commit, _ := ports.ParseGitObjectID(strings.Repeat("c", 40))
			brief, _ := ports.NewSafeRelativePath("brief.md")
			changes := []ports.LiveSourceChange{{Kind: "added", After: brief}}
			var err error
			if scope == domain.LiveSourceStage {
				source.target, err = ports.NewLiveSourceTarget(selector, commit, ports.GitObjectID{}, false, changes)
				parent.Source, _ = ports.NewStageRecoveryObservation(commit, coreapp.RecoveryDigest([]byte("index")))
			} else {
				changes[0].Kind = "included"
				source.target, err = ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, commit, false, changes)
				parent.Source, _ = ports.NewGitRecoveryObservation(source.target, ports.GitObjectID{})
			}
			if err != nil {
				t.Fatal(err)
			}
			source.observation, source.files = parent.Source, []ports.SafeRelativePath{brief}
			inputs, _ := ports.NewArtistReviewInputs("brief.md", []string{"design.png"})
			prior := []byte("verified brief")
			parent.Inputs.Artist, err = artistRecoveryInputs(inputs, liveArtistContext{briefSHA256: coreapp.RecoveryDigest(prior)})
			if err != nil {
				t.Fatal(err)
			}
			file, _ := ports.NewLiveSourceFile(brief, []byte("different brief"), "text/plain")
			source.bodies = map[string]ports.LiveSourceFile{brief.String(): file}
			verified, err := NewResumeParent(parent)
			if err != nil {
				t.Fatal(err)
			}
			request, _ := NewResumeRequest(ResumeRequestInput{ParentRunID: resumeTestRunID, Preflight: true})
			service := ResumeAdmissionService{Parents: resumeFixtureParent{verified}, Projects: source, Policy: resumeFixturePolicy{policy}}
			_, err = service.PreflightResume(t.Context(), request, source.Root())
			if err == nil || !strings.Contains(err.Error(), "resume_artist_inputs_changed") {
				t.Fatalf("immutable artist drift admitted: %v", err)
			}
		})
	}
}

func TestResumeTemplatePolicyMatchesExecutionFraming(t *testing.T) {
	source, parent, policy := makeResumeFixture(t, domain.RoleArtist)
	neutral, _ := ports.NewAnchoredRoot("/neutral")
	credential, _ := ports.NewAnchoredRoot("/credentials")
	home := promptLiveHome{root: neutral}
	execution, err := ports.NewLiveReviewExecution(t.Context(), source, home, []ports.AnchoredRoot{credential})
	if err != nil {
		t.Fatal(err)
	}
	policy.Guide = resumeFixtureGuide(home.Guide())
	policy.Planner.Extraction = true
	policy.Admission = resumeFixturePolicy{policy}
	plan, _, err := PreflightConfiguredPlan(policy.Planner, policy.Timeouts, []domain.Role{domain.RoleLogic, domain.RoleArtist})
	if err != nil {
		t.Fatal(err)
	}
	materials := resumePolicyMaterials{templates: policy.Templates, common: policy.Common, guide: home.Guide()}
	parent.Policy, err = buildResumePolicy(plan, materials, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	objective := prompt.NewObjective([]byte("Review with this objective"))
	repair, err := validation.NewExactEvidenceRepairPlan([]byte("{}"), []string{"/findings/0/evidence/0/current/quote"})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range parent.Policy.Templates {
		if row.Role != string(domain.RoleArtist) {
			continue
		}
		var actual prompt.TrustedTemplate
		switch domain.InvocationPurpose(row.Purpose) {
		case domain.InvocationExtract:
			actual, err = policy.Templates.ComposeLiveRootReviewExtraction(t.Context(), policy.Common, execution, domain.RoleArtist, &objective)
			if err == nil {
				actual, err = policy.Templates.ComposeRootReviewExtraction(actual)
			}
		case domain.InvocationRepair:
			actual, err = policy.Templates.ComposeLiveRootReview(t.Context(), policy.Common, execution, domain.RoleArtist, &objective)
			if err == nil {
				actual, err = policy.Templates.ComposeRootReviewRepair(actual, *repair)
			}
		default:
			actual, err = policy.Templates.ComposeLiveRootReview(t.Context(), policy.Common, execution, domain.RoleArtist, &objective)
		}
		if err != nil {
			t.Fatal(err)
		}
		actual, err = review.ComposeLiveArtistInputs(actual)
		if err != nil {
			t.Fatal(err)
		}
		layers := actual.TrustedLayerManifest()
		if row.TemplateID != actual.ID() || row.TemplateVersion != actual.Version() || len(row.Layers) != len(layers) {
			t.Fatalf("%s has different template identity or layer count", row.Purpose)
		}
		for i, layer := range layers {
			if row.Layers[i].ID != layer.ID() || row.Layers[i].Version != layer.Version() {
				t.Fatalf("%s layer %d differs: %s/%s", row.Purpose, i, layer.ID(), layer.Version())
			}
		}
	}
	artist, err := ports.NewAutomaticArtistReviewInputs("brief.md", []string{"design.png"})
	if err != nil {
		t.Fatal(err)
	}
	parent.Inputs.Artist, err = artistRecoveryInputs(artist, liveArtistContext{})
	if err != nil {
		t.Fatal(err)
	}
	text := string(objective.Bytes())
	digest := coreapp.RecoveryDigest(objective.Bytes())
	parent.Inputs.ObjectiveSHA256 = &digest
	request, err := NewResumeRequest(ResumeRequestInput{ParentRunID: resumeTestRunID, Preflight: true, Objective: &text})
	if err != nil {
		t.Fatal(err)
	}
	preflight := func(t *testing.T, parent ResumeParentInput) error {
		t.Helper()
		verified, err := NewResumeParent(parent)
		if err != nil {
			t.Fatal(err)
		}
		service := ResumeAdmissionService{Parents: resumeFixtureParent{verified}, Projects: source, Policy: resumeFixturePolicy{policy}}
		_, err = service.PreflightResume(t.Context(), request, source.Root())
		return err
	}
	if err := preflight(t, parent); err != nil {
		t.Fatalf("unchanged renderer policy refused: %v", err)
	}
	guide, err := review.LiveSharedGuideLayer(home.Guide())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, layerID, before, after string
		purpose                      domain.InvocationPurpose
	}{
		{"read-plan JSON key", "review:live-read-plan", `"reads":[{`, `"source_reads":[{`, domain.InvocationInitial},
		{"repair allowed path prefix", "review:repair-plan", "allowed_path:/findings/0/evidence/0/current/quote", "path_allowed:/findings/0/evidence/0/current/quote", domain.InvocationRepair},
	} {
		t.Run(tc.name, func(t *testing.T) {
			template, err := policy.Templates.ComposeLivePolicyTemplate(policy.Common, guide, domain.RoleArtist, tc.purpose, true)
			if err != nil {
				t.Fatal(err)
			}
			rendered := template.Bytes()
			var body []byte
			offset := 0
			for _, layer := range template.TrustedLayerManifest() {
				end := offset + layer.ByteLength()
				if layer.ID() == tc.layerID {
					body = rendered[offset:end]
					break
				}
				offset = end + 2
			}
			if bytes.Count(body, []byte(tc.before)) != 1 {
				t.Fatalf("representative layer lacks %q: %s", tc.before, body)
			}
			oldParent := parent
			oldParent.Policy.Templates = slices.Clone(parent.Policy.Templates)
			rowIndex := slices.IndexFunc(oldParent.Policy.Templates, func(row artifactwire.RecoveryTemplate) bool {
				return row.Role == string(domain.RoleArtist) && row.Purpose == string(tc.purpose)
			})
			if rowIndex < 0 {
				t.Fatalf("missing policy template for %s", tc.purpose)
			}
			row := &oldParent.Policy.Templates[rowIndex]
			row.Layers = slices.Clone(row.Layers)
			original := coreapp.RecoveryDigest(body)
			layerIndex := slices.IndexFunc(row.Layers, func(layer artifactwire.RecoveryLayer) bool {
				return layer.ID == tc.layerID && layer.SHA256 == original
			})
			if layerIndex < 0 {
				t.Fatalf("policy did not bind the rendered %s layer", tc.layerID)
			}
			row.Layers[layerIndex].SHA256 = coreapp.RecoveryDigest(bytes.Replace(body, []byte(tc.before), []byte(tc.after), 1))
			err = preflight(t, oldParent)
			var failure *domain.Failure
			if !errors.As(err, &failure) || failure.Reason() != "resume_policy_changed" {
				t.Fatalf("changed execution framing admitted: %v", err)
			}
		})
	}
}

func TestResumeQueueReadmissionRejectsChangedImmutableArtistInput(t *testing.T) {
	for _, scope := range []domain.LiveSourceScope{domain.LiveSourceStage, domain.LiveSourceHead} {
		for _, changed := range []string{"brief.md", "design.png"} {
			t.Run(string(scope)+"/"+changed, func(t *testing.T) {
				source, parent, policy := makeResumeFixture(t, domain.RoleArtist)
				selector, _ := ports.NewLiveSourceSelector(scope, "")
				commit, _ := ports.ParseGitObjectID(strings.Repeat("c", 40))
				brief, _ := ports.NewSafeRelativePath("brief.md")
				design, _ := ports.NewSafeRelativePath("design.png")
				base, head, kind := ports.GitObjectID{}, commit, "included"
				if scope == domain.LiveSourceStage {
					base, head, kind = commit, ports.GitObjectID{}, "added"
				}
				target, err := ports.NewLiveSourceTarget(selector, base, head, false, []ports.LiveSourceChange{{Kind: kind, After: brief}, {Kind: kind, After: design}})
				if err != nil {
					t.Fatal(err)
				}
				source.target, source.files = target, []ports.SafeRelativePath{brief, design}
				if scope == domain.LiveSourceStage {
					parent.Source, err = ports.NewStageRecoveryObservation(commit, coreapp.RecoveryDigest([]byte("same index")))
				} else {
					parent.Source, err = ports.NewGitRecoveryObservation(target, ports.GitObjectID{})
				}
				if err != nil {
					t.Fatal(err)
				}
				source.observation = parent.Source
				binary := func(red uint8) ports.LiveSourceFile {
					t.Helper()
					canvas := image.NewRGBA(image.Rect(0, 0, 1, 1))
					canvas.SetRGBA(0, 0, color.RGBA{R: red, A: 255})
					var data bytes.Buffer
					if err := png.Encode(&data, canvas); err != nil {
						t.Fatal(err)
					}
					file, err := ports.NewLiveSourceFile(design, data.Bytes(), "image/png")
					if err != nil {
						t.Fatal(err)
					}
					return file
				}
				original, _ := ports.NewLiveSourceFile(brief, []byte("admitted brief"), "text/plain")
				source.bodies = map[string]ports.LiveSourceFile{brief.String(): original, design.String(): binary(0)}
				inputs, _ := ports.NewArtistReviewInputs("brief.md", []string{"design.png"})
				artist, err := prepareLiveArtistContext(t.Context(), source, inputs)
				if err != nil {
					t.Fatal(err)
				}
				parent.Inputs.Artist, err = artistRecoveryInputs(inputs, artist)
				if err != nil {
					t.Fatal(err)
				}
				request, err := NewResumeRequest(ResumeRequestInput{ParentRunID: resumeTestRunID})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := admitResumeOnSource(t.Context(), request, parent, policy, source); err != nil {
					t.Fatalf("initial admission: %v", err)
				}
				// Preserve the comparison observation while the caller waits
				// for fresh coordination. Change only the named artist input.
				if changed == brief.String() {
					source.bodies[changed], _ = ports.NewLiveSourceFile(brief, []byte("changed brief"), "text/plain")
				} else {
					source.bodies[changed] = binary(255)
				}
				if _, err := admitResumeOnSource(t.Context(), request, parent, policy, source); err == nil || !strings.Contains(err.Error(), "resume_artist_inputs_changed") {
					t.Fatalf("post-queue admission accepted changed %s: %v", changed, err)
				}
			})
		}
	}
}

func TestResumeExecutionDispatchesThroughDeferredService(t *testing.T) {
	request, err := NewResumeRequest(ResumeRequestInput{ParentRunID: resumeTestRunID})
	if err != nil {
		t.Fatal(err)
	}
	root, _ := ports.NewAnchoredRoot("/project")
	prepared := false
	fixture := errors.New("fixture preparation failure")
	service := NewDeferredRunService(func(context.Context, ports.AnchoredRoot) (RunService, error) {
		prepared = true
		return nil, fixture
	})
	if _, err := StartReviewRun(t.Context(), service, request, root); !errors.Is(err, fixture) || !prepared {
		t.Fatalf("resume did not reach the deferred execution boundary: %v", err)
	}
}

func TestRecoveryParentObservationOrdering(t *testing.T) {
	source, parent, policy := makeResumeFixture(t, domain.RoleSecurity)
	request, _ := NewResumeRequest(ResumeRequestInput{ParentRunID: resumeTestRunID, Preflight: true})
	if _, err := admitResumeOnSource(t.Context(), request, parent, policy, source); err != nil {
		t.Fatal(err)
	}
	source.observation = ports.NewWorkspaceRecoveryObservation(true, 2)
	if _, err := admitResumeOnSource(t.Context(), request, parent, policy, source); err == nil || !strings.Contains(err.Error(), "resume_source_changed") {
		t.Fatalf("post-wait count drift accepted: %v", err)
	}
	coordinator, _, transport := newOwnerTestCoordinator(t)
	transport.queued = true
	waiting, grant := make(chan struct{}), make(chan struct{})
	var sequence []string
	transport.wait = func(ctx context.Context, _ string) (ports.ReviewLockReply, error) {
		close(waiting)
		select {
		case <-ctx.Done():
			return ports.ReviewLockReply{}, ctx.Err()
		case <-grant:
		}
		source.observation = ports.NewWorkspaceRecoveryObservation(true, 7)
		transport.mu.Lock()
		defer transport.mu.Unlock()
		transport.grant()
		sequence = append(sequence, "grant")
		return transport.reply(ports.ReviewLockReceiptOperationClaim), nil
	}
	source.beforeObserve = func() { sequence = append(sequence, fmt.Sprintf("count:%d", source.observation.WorkspaceCount())) }
	stop := errors.New("qualification boundary reached")
	authority := recoveryOrderingAuthority(func() error {
		sequence = append(sequence, "qualification")
		return newQualifiedRunConstructionError(stop, ports.NewEmptyProviderRunTerminalReceipt())
	})
	neutral, _ := ports.NewAnchoredRoot("/neutral")
	credential, _ := ports.NewAnchoredRoot("/credentials")
	plan, _, err := PreflightConfiguredPlan(policy.Planner, policy.Timeouts, []domain.Role{domain.RoleLogic, domain.RoleSecurity})
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	service, err := NewLiveService(LiveDependencies{RecoverySettings: map[Family]ProviderRecoverySettings{}, Coordination: coordinator,
		Sources: source, ReviewerHome: promptLiveHome{root: neutral}, CredentialRoots: []ports.AnchoredRoot{credential},
		Admission: serviceLiveAdmission{plan}, Clock: serviceClock{}, IDs: &serviceIDs{}, Build: BuildIdentity{Product: "mulgae", Version: "1.0.0", Module: "github.com/irootkernel/mulgae", VCSRevision: "abc123"}, Authority: authority,
		Validator: &validation.ReviewValidator{}, Publication: &serviceLivePublisher{t: t}, Templates: policy.Templates, Common: policy.Common,
		Diagnostics: &serviceDiagnosticFactory{calls: &calls}, Detector: &packetDetectorFake{}})
	if err != nil {
		t.Fatal(err)
	}
	selection, _ := NewRunSelection([]domain.Role{domain.RoleLogic, domain.RoleSecurity}, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		_, err := service.Execute(ctx, LiveRequest{ProjectRoot: source.Root(), ArtifactRoot: source.Root(), Target: parent.Source.Selector(), Selection: selection})
		finished <- err
	}()
	select {
	case <-waiting:
		close(grant)
	case err := <-finished:
		t.Fatalf("run exited before coordination: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case err := <-finished:
		if !errors.Is(err, stop) || !reflect.DeepEqual(sequence, []string{"grant", "count:7", "qualification"}) {
			t.Fatalf("ordinary live observation order = %v: %v", sequence, err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

type recoveryOrderingAuthority func() error

func (authority recoveryOrderingAuthority) NewQualifiedLiveRun(context.Context, ports.LiveReviewExecution, RunSelection) (RunAuthority, error) {
	return nil, authority()
}

func TestResumePreflightRejectsPromptLayerDigestDrift(t *testing.T) {
	source, parent, policy := makeResumeFixture(t, domain.RoleSecurity)
	catalog := builtin.NewCatalog()
	requirementsLayer, err := LoadRequirementsPrompt(t.Context(), catalog)
	if err != nil {
		t.Fatal(err)
	}
	policy.Requirements = requirementsLayer
	parent.Requirements = []byte(`{"schema_version":"mulgae-requirements-input.v1","requirements":[{"id":"REQ-1","text":"Verify security policy.","acceptance_criteria":["Reject tampered prompt digests."],"owner_role":"security"}]}`)
	reqDigest := coreapp.RecoveryDigest(parent.Requirements)
	parent.Inputs.Requirements = &artifactwire.RecoveryRequirements{Path: validation.RequirementsInputPath, SHA256: reqDigest}
	roster := []domain.Role{domain.RoleLogic, domain.RoleSecurity}
	admitted, err := validation.DecodeRequirementsInput(parent.Requirements, roster)
	if err != nil {
		t.Fatal(err)
	}
	plan, _, err := PreflightConfiguredPlan(policy.Planner, policy.Timeouts, roster)
	if err != nil {
		t.Fatal(err)
	}
	parent.Policy, err = buildResumePolicy(plan, resumePolicyMaterials{
		templates:    policy.Templates,
		common:       policy.Common,
		requirements: policy.Requirements,
		guide:        []byte("guide"),
	}, false, admitted.Requirements())
	if err != nil {
		t.Fatal(err)
	}
	request, err := NewResumeRequest(ResumeRequestInput{ParentRunID: resumeTestRunID, Preflight: true})
	if err != nil {
		t.Fatal(err)
	}
	preflight := func(t *testing.T, input ResumeParentInput) error {
		t.Helper()
		verified, err := NewResumeParent(input)
		if err != nil {
			t.Fatal(err)
		}
		service := ResumeAdmissionService{Parents: resumeFixtureParent{verified}, Projects: source, Policy: resumeFixturePolicy{policy}}
		_, err = service.PreflightResume(t.Context(), request, source.Root())
		return err
	}
	if err := preflight(t, parent); err != nil {
		t.Fatalf("matching prompt layers were rejected: %v", err)
	}
	for _, layerID := range []string{
		"builtin:review/live-common",
		"builtin:output/provider-review-wire",
		"builtin:roles/security",
		"builtin:roles/logic",
		"builtin:review/requirements",
	} {
		t.Run(layerID, func(t *testing.T) {
			stale := parent
			stale.Policy.Templates = make([]artifactwire.RecoveryTemplate, len(parent.Policy.Templates))
			matched := 0
			staleDigest := coreapp.RecoveryDigest([]byte("pre-change:" + layerID))
			for i, row := range parent.Policy.Templates {
				row.Layers = slices.Clone(row.Layers)
				for j := range row.Layers {
					if row.Layers[j].ID == layerID {
						row.Layers[j].SHA256 = staleDigest
						matched++
					}
				}
				stale.Policy.Templates[i] = row
			}
			if matched == 0 {
				t.Fatalf("policy did not bind layer %q", layerID)
			}
			err := preflight(t, stale)
			var failure *domain.Failure
			if !errors.As(err, &failure) || failure.Reason() != "resume_policy_changed" {
				t.Fatalf("stale %q digest admitted: %v", layerID, err)
			}
		})
	}
}
