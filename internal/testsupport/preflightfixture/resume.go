package preflightfixture

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const ResumeRunID = "r_019f596a-cfe4-7c9c-b82e-7149158243ba"
const ResumeRoot = "/project"

// CheckResumeMappings runs the same verified parent and requests through both
// private grammar fixtures and the application preflight boundary.
func CheckResumeMappings(t *testing.T, objective string, mapRequest func(input reviewrun.ResumeRequestInput) (reviewrun.Request, error)) {
	t.Helper()
	if objective == "" {
		t.Fatal("objective fixture must have a byte to replace")
	}
	root, _ := ports.NewAnchoredRoot(ResumeRoot)
	git, _ := ports.NewAnchoredRoot(ResumeRoot + "/.git")
	gitIdentity := ports.ProjectDirectoryIdentity{Device: 1, Inode: 2}
	observation := ports.ProjectBindingObservation{Root: root, GitDirectory: git, CommonDirectory: git,
		RootIdentity: ports.ProjectDirectoryIdentity{Device: 1, Inode: 1}, GitIdentity: gitIdentity, CommonIdentity: gitIdentity}
	admission, source, parent := resumeAdmission(t, observation, nil, false)
	_, _, objectiveParent := resumeAdmission(t, observation, &objective, false)
	prepared := 0
	service := reviewrun.NewDeferredRunServiceWithPreflight(func(context.Context, ports.AnchoredRoot) (reviewrun.RunService, error) {
		prepared++
		return nil, errors.New("unexpected provider preparation")
	}, func(context.Context, ports.AnchoredRoot) (reviewrun.PreflightService, error) {
		return nil, errors.New("unexpected ordinary preflight composition")
	}, admission)
	preflight, ok := service.(interface {
		PreflightResume(context.Context, reviewrun.Request, ports.AnchoredRoot) (reviewrun.ResumePreflightResult, error)
	})
	if !ok {
		t.Fatal("deferred service has no provider-free preflight")
	}
	for _, tc := range []struct {
		name, refusal string
		objective     *string
		gitFree       bool
		withObjective bool
	}{
		{name: "verified parent"},
		{name: "unexpected objective", objective: new("different bytes"), refusal: "resume_objective_mismatch"},
		{name: "Git-free parent", gitFree: true, refusal: "resume_parent_unsupported"},
		{name: "exact objective", objective: &objective, withObjective: true},
		{name: "different objective byte", objective: new(objective[:len(objective)-1] + "!"), withObjective: true, refusal: "resume_objective_mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request, err := mapRequest(reviewrun.ResumeRequestInput{ParentRunID: ResumeRunID, Preflight: true, Objective: tc.objective, ExpectedProjectBinding: parent.Binding})
			if err != nil {
				t.Fatal(err)
			}
			verified := parent
			if tc.withObjective {
				verified = objectiveParent
			}
			if tc.gitFree {
				verified.Source = ports.NewWorkspaceRecoveryObservation(false, 0)
				verified.Binding, verified.Receipt = domain.ProjectBinding{}, domain.PublicationReceipt{}
			}
			reader := admission.Parents.(*resumeParent)
			reader.value, err = reviewrun.NewResumeParent(verified)
			if err != nil {
				t.Fatal(err)
			}
			preview, err := preflight.PreflightResume(t.Context(), request, source.Root())
			if tc.refusal != "" {
				var failure *domain.Failure
				if !errors.As(err, &failure) || failure.Class() != domain.FailureConfiguration || failure.Reason() != tc.refusal ||
					!reflect.DeepEqual(preview, reviewrun.ResumePreflightResult{}) {
					t.Fatalf("preflight refusal = %#v / %v, want %s", preview, err, tc.refusal)
				}
			} else if err != nil || preview.ParentReceipt != verified.Receipt || preview.ParentRunID != verified.RunID ||
				preview.ProjectBinding != verified.Binding || preview.Observation != verified.Source ||
				!reflect.DeepEqual(preview.Accepted, verified.Accepted) || !reflect.DeepEqual(preview.Pending, verified.Pending) ||
				!strings.Contains(preview.Comparison, "Equal counts can describe different paths or bytes") || len(preview.Routes) != 1 ||
				preview.Routes[0].Role != domain.RoleSecurity || preview.Routes[0].ProviderInstance != "zcode-security" ||
				preview.Routes[0].Timeout != time.Minute || len(preview.Budget.RoleBudgets()) != 1 {
				t.Fatalf("preflight preview = %#v / %v", preview, err)
			}
			if prepared != 0 {
				t.Fatalf("mapped preflight prepared providers %d times", prepared)
			}
		})
	}
}

// ResumeWithRequirements supplies preflight with a parent whose requirements
// bytes were verified against its ordinary publication support index.
func ResumeWithRequirements(t *testing.T, observation ports.ProjectBindingObservation) (reviewrun.ResumeAdmissionService, []byte) {
	t.Helper()
	admission, _, input := resumeAdmission(t, observation, nil, true)
	parent, err := reviewrun.NewResumeParent(input)
	if err != nil {
		t.Fatal(err)
	}
	admission.Parents = &resumeParent{value: parent}
	return admission, input.Requirements
}

type resumeParent struct{ value reviewrun.ResumeParent }

func (parent *resumeParent) ReadResumeParent(context.Context, ports.AnchoredRoot, domain.RunID) (reviewrun.ResumeParent, error) {
	return parent.value, nil
}

type resumeSource struct {
	ports.RecoverySourceReader
	binding  ports.ProjectBindingObservation
	snapshot ports.RecoverySourceObservation
}

func (source resumeSource) Root() ports.AnchoredRoot                     { return source.binding.Root }
func (source resumeSource) Observation() ports.ProjectBindingObservation { return source.binding }
func (source resumeSource) Close() error                                 { return nil }
func (source resumeSource) RevalidateExecution(context.Context) (ports.ProjectBindingObservation, error) {
	return source.binding, nil
}
func (source resumeSource) ObserveRecoverySource(context.Context) (ports.RecoverySourceObservation, error) {
	return source.snapshot, nil
}
func (source resumeSource) OpenRecoveryProject(context.Context, ports.AnchoredRoot) (ports.RecoveryProjectLease, error) {
	return source, nil
}
func (source resumeSource) OpenRecoverySource(context.Context, ports.RecoverySourceObservation) (ports.RecoverySourceReader, error) {
	return source, nil
}

type resumeGuide string

func (guide resumeGuide) ObserveReviewerGuide(context.Context) ([]byte, error) {
	return []byte(guide), nil
}

type resumePolicy struct{ input reviewrun.ResumePolicyInput }

func (policy resumePolicy) LoadResumePolicy(context.Context, ports.AnchoredRoot) (reviewrun.ResumePolicyInput, error) {
	return policy.input, nil
}
func (policy resumePolicy) AdmitLive(_ context.Context, request reviewrun.LiveRequest, _ ports.LiveSourceReader, _ domain.ProjectBinding) (reviewrun.ExecutionPlan, error) {
	plan, _, err := reviewrun.PreflightConfiguredPlan(policy.input.Planner, policy.input.Timeouts, request.Selection.Roles())
	return plan, err
}

func resumeAdmission(t *testing.T, observation ports.ProjectBindingObservation, objective *string, withRequirements bool) (reviewrun.ResumeAdmissionService, resumeSource, reviewrun.ResumeParentInput) {
	t.Helper()
	source := resumeSource{binding: observation,
		snapshot: ports.NewWorkspaceRecoveryObservation(true, 1)}
	binding, err := reviewrun.AdmitLiveProjectBinding(source.binding, source.snapshot.Selector(), domain.ProjectBinding{})
	if err != nil {
		t.Fatal(err)
	}
	catalog := builtin.NewCatalog()
	read := func(name string) []byte {
		t.Helper()
		id, err := ports.ParseAssetID("example:" + name + ".valid.json")
		if err != nil {
			t.Fatal(err)
		}
		_, data, err := catalog.Read(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	doc, err := app.DecodeSelectiveRecovery(read("selective-recovery.v1"))
	if err != nil {
		t.Fatal(err)
	}
	bindingText := binding.String()
	doc.ProjectBinding = &bindingText
	if objective != nil {
		doc.Inputs.ObjectiveSHA256 = new(app.RecoveryDigest([]byte(*objective)))
	}
	roles := []domain.Role{domain.RoleLogic, domain.RoleSecurity}
	planner := reviewrun.DefaultPlannerPolicy()
	planner.Extraction = doc.Policy.Extraction.Enabled
	for _, entry := range doc.Policy.Roster {
		assignment, err := reviewrun.NewRoleProviderAssignment(domain.Role(entry.Role), reviewrun.Family(entry.Route.Family))
		if err != nil {
			t.Fatal(err)
		}
		planner.Assignments = append(planner.Assignments, assignment)
		if entry.Required {
			planner.RequiredRoles = append(planner.RequiredRoles, domain.Role(entry.Role))
		}
	}
	ci := doc.Policy.CI
	planner.Policy = &domain.CIPolicy{RequestChangesFails: ci.RequestChangesFails, DegradedReviewFails: ci.DegradedReviewFails, IncompleteReviewFails: ci.IncompleteReviewFails}
	templates, err := reviewrun.LoadDefaultTemplateSet(t.Context(), catalog)
	if err != nil {
		t.Fatal(err)
	}
	common, err := reviewrun.LoadLiveReviewCommon(t.Context(), catalog)
	if err != nil {
		t.Fatal(err)
	}
	requirementsPrompt, err := reviewrun.LoadRequirementsPrompt(t.Context(), catalog)
	if err != nil {
		t.Fatal(err)
	}
	var requirements []byte
	if withRequirements {
		requirements = read("requirements-input.v1")
		doc.Inputs.Requirements = &artifactwire.RecoveryRequirements{Path: validation.RequirementsInputPath, SHA256: app.RecoveryDigest(requirements)}
	}
	guide := resumeGuide("shared fixture guide")
	layer, err := review.LiveSharedGuideLayer([]byte(guide))
	if err != nil {
		t.Fatal(err)
	}
	doc.Policy.ReviewerGuide = artifactwire.RecoveryLayer{ID: layer.ID(), Version: layer.Version(), SHA256: "sha256:" + layer.SHA256()}
	doc.Policy.ProjectContextSHA256 = app.RecoveryDigest(nil)
	for i, row := range doc.Policy.Templates {
		template, err := templates.ComposeLivePolicyTemplate(common, layer, domain.Role(row.Role), domain.InvocationPurpose(row.Purpose), objective != nil)
		if err == nil && withRequirements && row.Role == string(domain.RoleLogic) {
			template, err = templates.ComposeRequirementsReview(template, requirementsPrompt)
		}
		if err != nil {
			t.Fatal(err)
		}
		row.TemplateID, row.TemplateVersion, row.Layers = template.ID(), template.Version(), nil
		for _, step := range template.TrustedLayerManifest() {
			row.Layers = append(row.Layers, artifactwire.RecoveryLayer{ID: step.ID(), Version: step.Version(), SHA256: "sha256:" + step.SHA256()})
		}
		doc.Policy.Templates[i] = row
	}
	marshal := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	prefix := artifactwire.RunPath(doc.SessionID, doc.RunID, "")
	support := marshal(doc)
	recoveryPointer := artifactwire.ArtifactIdentity{Path: artifactwire.SelectiveRecoveryPath, SHA256: app.RecoveryDigest(support)}
	var final, manifest map[string]any
	if err := json.Unmarshal(read("review-artifact.v6"), &final); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(read("run-manifest.v6"), &manifest); err != nil {
		t.Fatal(err)
	}
	final["recovery_support"], manifest["recovery_support"] = recoveryPointer, recoveryPointer
	terminal := "mulgae-source-terminal/v1\x00" + doc.SessionID + "\x00" + doc.RunID + "\x00" + bindingText + "\x00" + doc.SourceIdentitySHA256
	production := final["provenance"].(map[string]any)["live_production"].(map[string]any)
	production["source_terminal_receipt"] = "source-terminal:v1:" + app.RecoveryDigest([]byte(terminal))
	production["objective_present"] = objective != nil
	production["objective_sha256"] = doc.Inputs.ObjectiveSHA256
	attemptID := doc.Execution.Invocations[0].AttemptID
	attempt := marshal(artifactwire.AttemptStatus{SchemaVersion: "mulgae-attempt-status.v1", AttemptID: attemptID,
		Invocations: []artifactwire.AttemptInvocationStatus{{Sequence: 1, Purpose: "initial", State: "succeeded", Artifacts: []artifactwire.AttemptStatusArtifact{}}}})
	members := map[string][]byte{prefix + artifactwire.SelectiveRecoveryPath: support, prefix + artifactwire.AttemptPath(attemptID, "status.json"): attempt}
	var index artifactwire.SupportIndex
	if err := json.Unmarshal(read("run-support-index.v5"), &index); err != nil {
		t.Fatal(err)
	}
	if withRequirements {
		const contentPath = "requirements/items/000.json"
		content := marshal(validation.RequirementContent{
			SchemaVersion: validation.RequirementContentVersion, RequirementID: "RCI-001",
			Rationale: "The review did not include an assessment for this requirement.",
			Evidence:  []validation.RequirementContentEvidence{}, Limitations: []string{},
		})
		metadata := marshal(map[string]any{
			"schema_version": validation.RequirementsSupportVersion, "input_path": validation.RequirementsInputPath,
			"input_sha256": doc.Inputs.Requirements.SHA256, "input_byte_length": len(requirements),
			"availability": "evaluated", "selected_count": 1, "evaluated_count": 0,
			"items": []map[string]any{{
				"requirement_id": "RCI-001", "owner_role": "logic", "verdict": "unverified", "origin": "mulgae_derived", "reason": "answer_omitted",
				"content_path": contentPath, "content_sha256": app.RecoveryDigest(content), "content_byte_length": len(content),
			}},
		})
		binding := artifactwire.ArtifactIdentity{Path: validation.RequirementsSupportPath, SHA256: app.RecoveryDigest(metadata)}
		final["requirements_support"], manifest["requirements_support"] = binding, binding
		for _, entry := range []struct {
			path string
			body []byte
		}{
			{validation.RequirementsInputPath, requirements}, {contentPath, content}, {binding.Path, metadata},
		} {
			path := prefix + entry.path
			members[path] = entry.body
			index.Artifacts = append(index.Artifacts, artifactwire.ArtifactIdentity{Path: path, SHA256: app.RecoveryDigest(entry.body)})
		}
	}
	for i, member := range index.Artifacts {
		if data, ok := members[member.Path]; ok {
			index.Artifacts[i].SHA256 = app.RecoveryDigest(data)
		}
	}
	indexBytes := marshal(index)
	manifest["composite_identity"].(map[string]any)["support_index"] = artifactwire.ArtifactIdentity{Path: prefix + artifactwire.SupportIndexPath, SHA256: app.RecoveryDigest(indexBytes)}
	validator, err := jsonschema.New(t.Context(), catalog)
	if err != nil {
		t.Fatal(err)
	}
	session, _ := domain.ParseSessionID(doc.SessionID)
	runID, _ := domain.ParseRunID(ResumeRunID)
	run, err := ports.NewPublicationRun(source.Root(), session, runID)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := app.ValidateOrdinaryRecovery(t.Context(), validator, run, marshal(final), marshal(manifest), indexBytes,
		func(name string) ([]byte, error) { return members[name], nil })
	if err != nil {
		t.Fatalf("verify mapped preflight parent: %v", err)
	}
	receipt, _ := domain.ParsePublicationReceipt(app.RecoveryDigest(marshal(manifest)))
	parent := reviewrun.ResumeParentInput{SessionID: session, RunID: runID, Receipt: receipt, Binding: binding, Source: source.snapshot,
		Policy: verified.Policy, Inputs: verified.Inputs, Accepted: roles[:1], Pending: roles[1:]}
	if verified.Inputs.Requirements != nil {
		parent.Requirements = members[prefix+verified.Inputs.Requirements.Path]
	}
	policy := resumePolicy{reviewrun.ResumePolicyInput{Sources: source, Planner: planner, Templates: templates, Common: common, Guide: guide,
		Timeouts: map[reviewrun.Family]time.Duration{reviewrun.FamilyZCode: time.Minute, reviewrun.FamilyGrok: time.Minute},
		Roles:    reviewrun.NewRolePolicy(map[domain.Role]bool{domain.RoleLogic: true, domain.RoleSecurity: true}, nil), Requirements: requirementsPrompt}}
	policy.input.Admission = policy
	return reviewrun.ResumeAdmissionService{Parents: &resumeParent{}, Projects: source, Policy: policy}, source, parent
}
