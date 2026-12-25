//go:build darwin && arm64

package reviewrun

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/publication"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type identityIDs struct {
	mu    sync.Mutex
	block string
	next  int
}

func (ids *identityIDs) issue() string {
	ids.mu.Lock()
	defer ids.mu.Unlock()
	ids.next++
	return fmt.Sprintf("019f5a09-%s-7%03x-8%03x-%012x", ids.block, ids.next, ids.next, ids.next)
}
func (ids *identityIDs) NewSessionID(time.Time) (domain.SessionID, error) {
	return domain.ParseSessionID("s_" + ids.issue())
}
func (ids *identityIDs) NewRunID(time.Time) (domain.RunID, error) {
	return domain.ParseRunID("r_" + ids.issue())
}
func (ids *identityIDs) NewAttemptID(time.Time) (domain.AttemptID, error) {
	return domain.ParseAttemptID("a_" + ids.issue())
}
func (ids *identityIDs) NewReviewID(time.Time) (domain.ReviewID, error) {
	return domain.ParseReviewID(ids.issue())
}
func (ids *identityIDs) NewRoleTaskID(time.Time) (string, error) { return "rt_" + ids.issue(), nil }
func (ids *identityIDs) NewSourceInvocationID(time.Time) (string, error) {
	return "i_" + ids.issue(), nil
}
func (ids *identityIDs) NewExecutionInvocationID(time.Time) (string, error) {
	return ids.issue(), nil
}
func (ids *identityIDs) NewRequestID(time.Time) (string, error) { return "i_" + ids.issue(), nil }

type identityProvider struct {
	inner   ports.ObservedReviewProvider
	mu      sync.Mutex
	packets []string
}

func (provider *identityProvider) Observe(ctx context.Context, invocation ports.ProviderInvocation) (ports.ProviderExecutionObservation, error) {
	provider.mu.Lock()
	provider.packets = append(provider.packets, fmt.Sprintf("%s %s\n%s", invocation.Role(), invocation.CompleteStdinSHA256(), invocation.Packet().Bytes()))
	provider.mu.Unlock()
	return provider.inner.Observe(ctx, invocation)
}

type identityLiveSource struct{ *integratedLiveSource }

func (source identityLiveSource) ObserveRecoverySource(ctx context.Context) (ports.RecoverySourceObservation, error) {
	return source.LiveSourceReader.(ports.RecoverySourceReader).ObserveRecoverySource(ctx)
}

type identityLiveOpener struct{ source identityLiveSource }

func (opener identityLiveOpener) OpenLiveSource(context.Context, ports.AnchoredRoot, ports.LiveSourceSelector) (ports.LiveSourceReader, error) {
	return opener.source, nil
}

type identityParents struct {
	store  *filesystem.PublicationStore
	schema *jsonschema.Validator
}

func (parents identityParents) ReadResumeParent(ctx context.Context, artifactRoot ports.AnchoredRoot, id domain.RunID) (parent ResumeParent, err error) {
	err = parents.store.WithResumePreflightStore(ctx, artifactRoot, func(view filesystem.ResumePreflightStore) error {
		queries, err := query.NewService(view, parents.schema, ports.PublicationStructuredMemberMaxBytes)
		if err != nil {
			return err
		}
		material, err := queries.ReadResumeParent(ctx, artifactRoot, id)
		if err != nil {
			return err
		}
		document := material.Document
		session, err := domain.ParseSessionID(document.SessionID)
		if err != nil {
			return err
		}
		var binding domain.ProjectBinding
		if document.ProjectBinding != nil {
			if binding, err = domain.ParseProjectBinding(*document.ProjectBinding); err != nil {
				return err
			}
		}
		source, err := coreapp.DecodeRecoverySource(document.Source)
		if err != nil {
			return err
		}
		reviewID, _ := domain.ParseReviewID(material.Inspection.ReviewID)
		parent, err = NewResumeParent(ResumeParentInput{SessionID: session, RunID: id, ReviewID: reviewID, Receipt: material.Receipt,
			Binding: binding, Source: source, Policy: document.Policy, Inputs: document.Inputs, Accepted: material.Accepted,
			Pending: material.Pending, Requirements: material.Requirements})
		return err
	})
	return parent, err
}

func (parents identityParents) PinResumeExecution(ctx context.Context, child ports.PublicationRun, parent ResumeParent) (ResumeExecutionPin, *coreapp.LiveCompositeParentMaterial, error) {
	identity, binding := parent.Identity()
	id, err := domain.ParseRunID(identity.RunID)
	if err != nil {
		return nil, nil, err
	}
	var material *coreapp.LiveCompositeParentMaterial
	pin, err := parents.store.PinResume(ctx, child, identity, binding, func(tx context.Context, _ filesystem.ResumePreflightStore) error {
		verified, err := parents.readProtectedMaterial(tx, child.Root(), id)
		if err != nil {
			return err
		}
		if verified.Parent != identity || verified.Recovery.ProjectBinding == nil || *verified.Recovery.ProjectBinding != binding.String() {
			return errors.New("resume parent changed under the store transaction")
		}
		material = verified
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return pin, material, nil
}

func (parents identityParents) readProtectedMaterial(ctx context.Context, root ports.AnchoredRoot, id domain.RunID) (material *coreapp.LiveCompositeParentMaterial, err error) {
	err = parents.store.WithResumePreflightStore(ctx, root, func(view filesystem.ResumePreflightStore) error {
		queries, err := query.NewService(view, parents.schema, ports.PublicationStructuredMemberMaxBytes)
		if err != nil {
			return err
		}
		verified, err := queries.ReadResumeParentMaterial(ctx, root, id)
		if err != nil {
			return err
		}
		if verified.Material == nil || len(verified.Accepted) == 0 || len(verified.Pending) == 0 {
			return errors.New("resume parent is missing verified partial material")
		}
		material = verified.Material
		return nil
	})
	return material, err
}

type ContextRefsIdentityRun struct {
	SessionID domain.SessionID
	RunID     domain.RunID

	Files map[string][]byte

	Packets []string

	LockPayloads [][]byte
}

type ContextRefsIdentityHarness struct {
	t                           *testing.T
	project, artifacts          ports.AnchoredRoot
	neutral, credential         ports.AnchoredRoot
	selector, staged            ports.LiveSourceSelector
	policy                      ResumePolicyInput
	schema                      *jsonschema.Validator
	parentBlocks, resumeBlocks  [2]string
	ordinaryRoles, pendingRoles []domain.Role
}

func NewContextRefsIdentityHarness(t *testing.T) *ContextRefsIdentityHarness {
	t.Helper()
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		command := exec.Command("git", append([]string{"-C", path, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		if raw, err := command.CombinedOutput(); err != nil {
			t.Fatalf("fixture Git: %v: %s", err, raw)
		}
	}
	git("init", "-q")
	if err := os.WriteFile(filepath.Join(path, ".gitignore"), []byte(".mulgae/\nexports/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for index, body := range []string{"baseline\n", "observed\n"} {
		if err := os.WriteFile(filepath.Join(path, "source.go"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		git("add", ".")
		git("commit", "-qm", fmt.Sprintf("Commit %d", index))
	}
	harness := &ContextRefsIdentityHarness{t: t, parentBlocks: [2]string{"5eec", "5ee0"}, resumeBlocks: [2]string{"5eed", "5ee1"},
		ordinaryRoles: []domain.Role{domain.RoleLogic, domain.RoleSecurity}, pendingRoles: []domain.Role{domain.RoleSecurity}}
	harness.project, _ = ports.NewAnchoredRoot(path)
	harness.artifacts, _ = ports.NewAnchoredRoot(filepath.Join(path, ".mulgae"))
	harness.selector, _ = ports.NewLiveSourceSelector(domain.LiveSourceHead, "")
	harness.staged, _ = ports.NewLiveSourceSelector(domain.LiveSourceStage, "")
	harness.neutral, _ = ports.NewAnchoredRoot(t.TempDir())
	harness.credential, _ = ports.NewAnchoredRoot(t.TempDir())
	catalog, schema := mustSharedReviewRunTestAssets(t)
	harness.schema = schema
	common, err := LoadLiveReviewCommon(t.Context(), catalog)
	if err != nil {
		t.Fatal(err)
	}
	planner := DefaultPlannerPolicy()
	logic, _ := NewRoleProviderAssignment(domain.RoleLogic, FamilyGrok)
	security, _ := NewRoleProviderAssignment(domain.RoleSecurity, FamilyZCode)
	planner.Assignments = []RoleProviderAssignment{logic, security}
	opener, err := gittarget.NewLiveSourceAdapter(gittarget.ExecRunner{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	harness.policy = ResumePolicyInput{Sources: opener, Planner: planner, Timeouts: defaultProductionProviderTimeouts(),
		Settings: map[Family]ProviderRecoverySettings{}, Templates: mustServiceTemplates(t), Common: common,
		Roles: NewRolePolicy(map[domain.Role]bool{domain.RoleLogic: true, domain.RoleSecurity: true}, nil),
		Guide: resumeFixtureGuide(promptLiveHome{}.Guide())}
	harness.policy.Admission = resumeFixturePolicy{harness.policy}
	harness.Reset()
	return harness
}

func (harness *ContextRefsIdentityHarness) ProjectRoot() ports.AnchoredRoot { return harness.project }

func (harness *ContextRefsIdentityHarness) ArtifactRoot() ports.AnchoredRoot {
	return harness.artifacts
}

func (harness *ContextRefsIdentityHarness) Schema() *jsonschema.Validator { return harness.schema }

func (harness *ContextRefsIdentityHarness) Reset() {
	harness.t.Helper()
	if err := os.RemoveAll(harness.artifacts.String()); err != nil {
		harness.t.Fatal(err)
	}
	if err := os.Mkdir(harness.artifacts.String(), 0o700); err != nil {
		harness.t.Fatal(err)
	}
}

func (harness *ContextRefsIdentityHarness) Ordinary(refs domain.ConstrainedContextRefs) ContextRefsIdentityRun {
	harness.t.Helper()
	return harness.execute(refs, nil, harness.selector)
}

func (harness *ContextRefsIdentityHarness) NoChange(refs domain.ConstrainedContextRefs) ContextRefsIdentityRun {
	harness.t.Helper()
	return harness.execute(refs, nil, harness.staged)
}

func (harness *ContextRefsIdentityHarness) Resume(parent domain.RunID, refs domain.ConstrainedContextRefs) ContextRefsIdentityRun {
	harness.t.Helper()
	return harness.execute(refs, &parent, harness.selector)
}

func (harness *ContextRefsIdentityHarness) Preflight(parent domain.RunID) ResumePreflightResult {
	t := harness.t
	t.Helper()
	store, _ := harness.stores(harness.parentBlocks[1])
	request, err := NewResumeRequest(ResumeRequestInput{ParentRunID: parent.String(), Preflight: true})
	if err != nil {
		t.Fatal(err)
	}
	service := ResumeAdmissionService{Parents: identityParents{store: store, schema: harness.schema}, Projects: harness.policy.Sources, Policy: resumeFixturePolicy{harness.policy}}
	result, err := service.PreflightResume(t.Context(), request, harness.project)
	if err != nil {
		t.Fatalf("resume preflight: %v", err)
	}
	return result
}

func (harness *ContextRefsIdentityHarness) stores(block string) (*filesystem.PublicationStore, *publication.Service) {
	t := harness.t
	t.Helper()
	store, err := filesystem.NewPublicationStore(harness.schema, serviceClock{}, &identityIDs{block: block}, filesystem.NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	store.SetResumeParentVerifier(identityParents{store: store, schema: harness.schema}.readProtectedMaterial)
	service, err := publication.NewService(store, harness.schema, serviceClock{}, ports.PublicationStructuredMemberMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	return store, service
}

func (harness *ContextRefsIdentityHarness) execute(refs domain.ConstrainedContextRefs, parent *domain.RunID, selector ports.LiveSourceSelector) ContextRefsIdentityRun {
	t := harness.t
	t.Helper()

	ctx := t.Context()
	blocks, roles, mode := harness.parentBlocks, harness.ordinaryRoles, "operational-partial-role"
	if parent != nil {
		blocks, roles, mode = harness.resumeBlocks, harness.pendingRoles, ""
	}

	transport := &ownerTestTransport{}
	coordinator, err := NewReviewCoordinator(filesystem.NewCoordinationIntentStore(), transport, ownerTestClock{}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	var payloads [][]byte
	transport.acquire = func(ctx context.Context, raw []byte) (ports.ReviewLockReply, error) {
		payloads = append(payloads, append([]byte(nil), raw...))
		transport.mu.Lock()
		transport.acquire = nil
		transport.mu.Unlock()
		return transport.Acquire(ctx, raw, domain.ConstrainedContextRefs{})
	}
	plan, _, err := PreflightConfiguredPlan(harness.policy.Planner, harness.policy.Timeouts, roles)
	if err != nil {
		t.Fatal(err)
	}
	terminal := serviceQualifiedTerminal(t)
	for index := range terminal.providers {
		terminal.providers[index].identity.ExecutableSHA256 = "sha256:" + strings.Repeat("b", 64)
		terminal.providers[index].identity.LauncherSHA256 = "sha256:" + strings.Repeat("c", 64)
		terminal.providers[index].qualificationReceiptIDs = []string{"qualification:v1:" + strings.Repeat("d", 64)}
		terminal.providers[index].packetTransportReceiptIDs = []string{"transport:v1:" + strings.Repeat("e", 64)}
	}
	reader, err := harness.policy.Sources.(*gittarget.LiveSourceAdapter).OpenLiveSource(ctx, harness.project, selector)
	if err != nil {
		t.Fatal(err)
	}
	source := &integratedLiveSource{LiveSourceReader: reader}
	defer source.Close()
	store, service := harness.stores(blocks[1])
	build := BuildIdentity{Product: "mulgae", Version: "1.0.0", Module: "github.com/irootkernel/mulgae", VCSRevision: strings.Repeat("a", 40)}
	provider := &identityProvider{inner: &integratedLiveProvider{t: t, root: harness.project, neutral: harness.neutral, side: domain.LiveSourceAfter, mode: mode}}
	authority := &integratedLiveAuthority{provider: provider, plan: plan, build: build, terminal: terminal}
	wire, _ := ports.ParseAssetID(validation.ProviderReviewSchemaID)
	validator, err := validation.NewReviewValidator(harness.schema, wire)
	if err != nil {
		t.Fatal(err)
	}
	diagnostics, err := filesystem.NewDiagnosticStoreFactory(filesystem.NewSecureWriter(), serviceClock{})
	if err != nil {
		t.Fatal(err)
	}
	parents := identityParents{store: store, schema: harness.schema}
	live, err := NewLiveService(LiveDependencies{
		Coordination: coordinator, Sources: identityLiveOpener{identityLiveSource{source}}, ReviewerHome: promptLiveHome{root: harness.neutral},
		CredentialRoots: []ports.AnchoredRoot{harness.credential}, Admission: harness.policy.Admission, Clock: serviceClock{},
		IDs: &identityIDs{block: blocks[0]}, Build: build, Authority: &integratedLiveFactory{authority: authority},
		Validator: validator, Publication: &integratedLivePublisher{t: t, source: source, authority: authority, service: service},
		Templates: harness.policy.Templates, Common: harness.policy.Common, Diagnostics: diagnostics,
		Detector: filesystem.NewContentDetector(), RecoverySettings: harness.policy.Settings,
		Resume: &ResumeExecutionDependencies{
			Admission: ResumeAdmissionService{Parents: parents, Projects: harness.policy.Sources, Policy: resumeFixturePolicy{harness.policy}},
			Pins:      parents, Publisher: service,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var result Result
	if parent == nil {
		selection, _ := NewRunSelection(roles, nil)
		result, err = live.Execute(ctx, LiveRequest{ProjectRoot: harness.project, ArtifactRoot: harness.artifacts, Target: selector, Selection: selection, ContextRefs: refs})
	} else {
		request, requestErr := NewResumeRequest(ResumeRequestInput{ParentRunID: parent.String(), ContextRefs: refs})
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		result, err = live.ExecuteResume(ctx, request, harness.project)
	}
	if err != nil {
		t.Fatalf("identity run: %s", identityErrorChain(err))
	}
	run := ContextRefsIdentityRun{SessionID: result.SessionID(), RunID: result.RunID(), Files: map[string][]byte{}, LockPayloads: payloads}
	if err := filepath.Walk(harness.artifacts.String(), func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		name, _ := filepath.Rel(harness.artifacts.String(), path)
		run.Files[filepath.ToSlash(name)] = raw
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	provider.mu.Lock()
	run.Packets = append([]string(nil), provider.packets...)
	provider.mu.Unlock()
	sort.Strings(run.Packets)
	return run
}

func identityErrorChain(err error) string {
	chain := []string{}
	var walk func(error)
	walk = func(cause error) {
		for cause != nil {
			chain = append(chain, fmt.Sprintf("%T: %v", cause, cause))
			if joined, ok := cause.(interface{ Unwrap() []error }); ok {
				for _, inner := range joined.Unwrap() {
					walk(inner)
				}
				return
			}
			cause = errors.Unwrap(cause)
		}
	}
	walk(err)
	return strings.Join(chain, " <- ")
}
