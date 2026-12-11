//go:build darwin && arm64

package filesystem

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	adapterruntime "github.com/irootkernel/mulgae/internal/adapters/runtime"
	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/publication"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type liveCompositeStoreFixture struct {
	parent, child ports.PublicationRun
	material      *coreapp.LiveCompositeParentMaterial
	bundle        publication.PublicationBundle
	candidate     publication.LiveCompositeCandidate
	binding       domain.ProjectBinding
	oldPNG        []byte
	newPNG        []byte
	store         *PublicationStore
	publisher     *publication.Service
	schema        *jsonschema.Validator
	pending       publication.PreparedLiveCandidate
	execution     artifactwire.RecoveryExecution
	// parentCandidate is the published partial parent: manifest v6 with
	// selective recovery support, as the legacy builder writes it.
	parentCandidate publication.PreparedLiveCandidate
}

func newLiveCompositeStoreFixture(t *testing.T) liveCompositeStoreFixture {
	t.Helper()
	return newLiveCompositeStoreFixtureWithRefs(t, domain.ConstrainedContextRefs{})
}

// newLiveCompositeStoreFixtureWithRefs prepares the child composite with the
// caller refs the resume request recorded.
func newLiveCompositeStoreFixtureWithRefs(t *testing.T, refs domain.ConstrainedContextRefs) liveCompositeStoreFixture {
	t.Helper()
	return newLiveCompositeStoreFixtureVersion(t, &refs)
}

// newLegacyLiveCompositeStoreFixture prepares the child as releases before
// context refs did: composite run manifest v3 through the legacy builder.
func newLegacyLiveCompositeStoreFixture(t *testing.T) liveCompositeStoreFixture {
	t.Helper()
	return newLiveCompositeStoreFixtureVersion(t, nil)
}

// liveCompositeFixtureVersions names the composite manifest versions the
// fail-open gate tests run over: the legacy v3 record and the current v4.
var liveCompositeFixtureVersions = []struct {
	name    string
	fixture func(*testing.T) liveCompositeStoreFixture
}{{"v3", newLegacyLiveCompositeStoreFixture}, {"v4", newLiveCompositeStoreFixture}}

func newLiveCompositeStoreFixtureVersion(t *testing.T, refs *domain.ConstrainedContextRefs) liveCompositeStoreFixture {
	t.Helper()
	ctx := t.Context()
	schema, err := jsonschema.New(ctx, builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	project := mustRoot(t, privateTempRoot(t))
	storePath := filepath.Join(project.String(), ".mulgae")
	if err := os.Mkdir(storePath, 0700); err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, storePath)
	command := exec.CommandContext(ctx, "git", "init", "-q", project.String())
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("initialize live source: %v (%s)", err, output)
	}
	makePNG := func(size int) []byte {
		t.Helper()
		var data bytes.Buffer
		if err := png.Encode(&data, image.NewRGBA(image.Rect(0, 0, size, size))); err != nil {
			t.Fatal(err)
		}
		return data.Bytes()
	}
	oldPNG, newPNG := makePNG(2), makePNG(3)
	if err := os.WriteFile(filepath.Join(project.String(), "source.go"), []byte("observed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ids := adapterruntime.NewUUIDv7Generator()
	clock := publicationStoreTestClock{}
	store, err := NewPublicationStore(schema, clock, ids, NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	configureLiveCompositeTestVerifier(store, schema)
	publisher, err := publication.NewService(store, schema, clock, publicationMaximumReadBytes)
	if err != nil {
		t.Fatal(err)
	}
	policyAsset, _ := ports.ParseAssetID("example:selective-recovery.v1.valid.json")
	_, raw, err := builtin.NewCatalog().Read(ctx, policyAsset)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := coreapp.DecodeSelectiveRecovery(raw)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := domain.ParseProjectBinding(*doc.ProjectBinding)
	if err != nil {
		t.Fatal(err)
	}
	roles := make([]review.Assignment, 0, len(doc.Policy.Roster))
	for _, role := range doc.Policy.Roster {
		route, err := ports.NewProviderRoute(role.Route.Instance)
		if err != nil {
			t.Fatal(err)
		}
		assignment, err := review.NewScheduledAssignment(domain.Role(role.Role), role.Required, route)
		if err != nil {
			t.Fatal(err)
		}
		roles = append(roles, assignment)
	}
	block, err := domain.NewQualificationBlock(domain.RoleSecurity, "zcode-security", "zcode", domain.FailureAuthentication, "login_required")
	if err != nil {
		t.Fatal(err)
	}
	parentCandidate, parentExecution, count, sourceSHA := liveCompositeFixtureCandidate(t, project, schema, ids, binding, roles, 0, []domain.QualificationBlock{block}, oldPNG)
	doc.SessionID, doc.RunID, doc.SourceIdentitySHA256 = parentCandidate.SessionID().String(), parentCandidate.RunID().String(), sourceSHA
	doc.Source = artifactwire.RecoverySource{Basis: artifactwire.WorkspaceCount, Scope: string(domain.LiveSourceWorkspace), Count: &count}
	doc.Execution = parentExecution
	parentCandidate, err = publication.WithSelectiveRecovery(parentCandidate, &doc)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := ports.NewPublicationRun(root, parentCandidate.SessionID(), parentCandidate.RunID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := publisher.PublishLiveNext(ctx, root, parentCandidate); err != nil {
		t.Fatalf("publish partial parent: %v", err)
	}
	material, err := store.resumeParentVerifier(ctx, root, parent.RunID())
	if err != nil {
		t.Fatalf("inspect partial parent: %v", err)
	}
	pending, execution, _, _ := liveCompositeFixtureCandidate(t, project, schema, ids, binding, roles, 1, nil, newPNG)
	candidate, err := publication.PrepareLiveComposite(pending, *material, execution, nil, validation.RequirementResults{}, refs)
	if err != nil {
		t.Fatal(err)
	}
	child, err := ports.NewPublicationRun(root, candidate.SessionID(), candidate.RunID())
	if err != nil {
		t.Fatal(err)
	}
	reviewID, err := ids.NewReviewID(clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := candidate.Build(ctx, schema, reviewID, clock.Now(), 2)
	if err != nil {
		t.Fatalf("build composite publication: %v", err)
	}
	return liveCompositeStoreFixture{parent: parent, child: child, material: material, bundle: bundle, candidate: candidate, binding: binding,
		oldPNG: oldPNG, newPNG: newPNG, store: store, publisher: publisher, schema: schema, pending: pending, execution: execution,
		parentCandidate: parentCandidate}
}

func configureLiveCompositeTestVerifier(store *PublicationStore, schema *jsonschema.Validator) {
	store.SetResumeParentVerifier(func(ctx context.Context, root ports.AnchoredRoot, id domain.RunID) (material *coreapp.LiveCompositeParentMaterial, err error) {
		err = store.WithResumePreflightStore(ctx, root, func(view ResumePreflightStore) error {
			service, err := query.NewService(view, schema, publicationMaximumReadBytes)
			if err != nil {
				return err
			}
			parent, err := service.ReadResumeParentMaterial(ctx, root, id)
			material = parent.Material
			return err
		})
		return material, err
	})
}

func liveCompositeFixtureCandidate(t *testing.T, project ports.AnchoredRoot, schema *jsonschema.Validator,
	ids *adapterruntime.UUIDv7Generator, binding domain.ProjectBinding, roles []review.Assignment, index int,
	blocks []domain.QualificationBlock, png []byte) (publication.PreparedLiveCandidate, artifactwire.RecoveryExecution, uint64, string) {
	t.Helper()
	ctx := t.Context()
	if err := os.WriteFile(filepath.Join(project.String(), "figure.png"), png, 0600); err != nil {
		t.Fatal(err)
	}
	opener, err := gittarget.NewLiveSourceAdapter(gittarget.ExecRunner{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	source, err := opener.OpenLiveSource(ctx, project, selector)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	identity, err := evidence.NewLiveSourceIdentity(source.Target())
	if err != nil {
		t.Fatal(err)
	}
	target, err := identity.RunTarget()
	if err != nil {
		t.Fatal(err)
	}
	role := []domain.Role{domain.RoleLogic, domain.RoleSecurity}[index]
	instance := []string{"grok-logic", "zcode-security"}[index]
	route, _ := ports.NewProviderRoute(instance)
	limits, _ := review.NewInvocationLimits(time.Second)
	routeBudget, _ := review.NewRouteBudget(route, limits)
	roleBudget, _ := review.NewRoleBudget(role, routeBudget)
	budget, err := review.PreflightRunBudgetWithCapacity([]review.RoleBudget{roleBudget}, review.DefaultHarnessCeilings(), 1)
	if err != nil {
		t.Fatal(err)
	}
	runtime := compositeFixtureReview{source: source, schema: schema}
	coordinator, err := review.NewCoordinator(publicationStoreTestClock{}, ids, runtime, 1, budget)
	if err != nil {
		t.Fatal(err)
	}
	result, err := coordinator.Execute(ctx, target, roles[index:index+1], domain.SeverityHigh, nil)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := evidence.NewLiveVerifier(source)
	if err != nil {
		t.Fatal(err)
	}
	path, _ := ports.NewSafeRelativePath("figure.png")
	image, err := verifier.VerifyBinary(ctx, evidence.SideWorktree, path, publicationSHA256(png))
	if err != nil {
		t.Fatal(err)
	}
	configured := roles[index : index+1]
	if len(blocks) != 0 {
		configured = roles
	}
	session, run := result.SessionID().String(), result.RunID().String()
	terminal := fmt.Sprintf("mulgae-source-terminal/v1\x00%s\x00%s\x00%s\x00%s", session, run, binding.String(), identity.SHA256())
	provider := publication.ProductionProviderProvenance{
		Family: []string{"grok", "zcode"}[index], Instance: instance, Version: "1.0.30",
		Executable: "/private/bin/provider", Launcher: "/private/bin/provider",
		ExecutableSHA256: cleanupTestHash("provider"), LauncherSHA256: cleanupTestHash("provider"),
		ProfileGeneration: "generation-1", AdapterProfile: []string{"grok-default", "zcode-default"}[index],
		QualificationReceiptIDs:   []string{cleanupTestHash("qualification")},
		PacketTransportReceiptIDs: []string{cleanupTestHash("transport")}, NamespaceTerminalReceipt: cleanupTestHash("termination"),
	}
	candidate, err := publication.PrepareLiveCandidate(publication.LiveCandidateInput{
		ConfiguredAssignments: configured, QualificationBlocks: blocks,
		Result: result, Target: source.Target(), SeverityThreshold: domain.SeverityHigh,
		BinaryEvidence: []evidence.LiveBinaryReceipt{image},
		Provenance: publication.LiveProductionProvenance{
			BuildProduct: "mulgae", BuildVersion: "1.0.0", BuildCommit: "0123456789abcdef",
			SourceIdentitySHA256: identity.SHA256(), SourceTerminalReceipt: "source-terminal:v1:" + publicationSHA256([]byte(terminal)),
			Providers: []publication.ProductionProviderProvenance{provider},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	attempt := result.RoleSummaries()[0].Attempts()[0]
	execution := artifactwire.RecoveryExecution{MaxWorkers: 1, MaxActiveLanes: 1, RunDeadlineNS: int64(time.Second),
		Roles: []artifactwire.RecoveryExecutionRole{{Role: string(role), ProviderInstance: instance, TimeoutNS: int64(time.Second)}},
		Invocations: []artifactwire.RecoveryInvocation{{Role: string(role), AttemptID: attempt.ID().String(), Sequence: 1, Purpose: "initial",
			Model: artifactwire.RecoveryObservedSetting{State: "unavailable"}, Effort: artifactwire.RecoveryObservedSetting{State: "unavailable"}}},
	}
	return candidate, execution, uint64(len(source.Target().Changes())), identity.SHA256()
}

type compositeFixtureReview struct {
	source ports.LiveSourceReader
	schema *jsonschema.Validator
}

func (fixture compositeFixtureReview) Invoke(ctx context.Context, job review.InvocationJob) review.AttemptOutcome {
	must := func(err error) {
		if err != nil {
			panic(err) // The fixture controls all sources and provider packets.
		}
	}
	identity, err := evidence.NewLiveSourceIdentity(fixture.source.Target())
	must(err)
	schemaID, _ := ports.ParseAssetID(validation.ProviderReviewSchemaID)
	validator, err := validation.NewReviewValidator(fixture.schema, schemaID)
	must(err)
	severity := "low"
	if job.Role() == domain.RoleSecurity {
		severity = "high"
	}
	raw := []byte(fmt.Sprintf(`{"schema_version":"mulgae-provider-review-output.v1","summary":"A live observation.","completeness":"complete","limitations":[],"findings":[{"severity":%q,"title":"Observed defect","description":"The original source contains the cited statement.","evidence":[{"current":{"path":"source.go","side":"worktree","line_start":1,"line_end":1,"quote":"observed\n"}}],"recommendation":"Correct the statement.","confidence":"high"}]}`, severity))
	validated, _, err := validator.Validate(ctx, raw, validation.ReviewValidationScope{LiveSource: identity, Role: job.Role(), ProviderInstance: job.Route().ProviderInstance()})
	must(err)
	verifier, err := evidence.NewLiveVerifier(fixture.source)
	must(err)
	groups, err := review.VerifyValidatedEvidence(ctx, verifier, validated.EvidenceClaims())
	must(err)
	output, err := review.NewEvidenceValidatedRoleOutput(job.Role(), job.Route().ProviderInstance(), job.Target(), validated.Findings(), validated.Completeness(), validated.Limitations(), groups)
	must(err)
	outcome, err := review.NewAttemptOutcome(job, &output, nil)
	must(err)
	return outcome
}

func (fixture liveCompositeStoreFixture) prepare(t *testing.T) (*ResumePin, ports.PreparedComposite, publicationStoreTestFixture) {
	t.Helper()
	pin, test := fixture.prepareInputs(t)
	prepared, err := fixture.store.PrepareComposite(t.Context(), test.prepare)
	if err != nil {
		t.Fatal(err)
	}
	return pin, prepared, test
}

func (fixture liveCompositeStoreFixture) prepareInputs(t *testing.T) (*ResumePin, publicationStoreTestFixture) {
	t.Helper()
	run, store, bundle := fixture.child, fixture.store, fixture.bundle
	pin := fixture.preparePin(t)
	var err error
	test := publicationStoreTestFixture{
		root: run.Root().String(), run: run, store: store, writer: store.writer.(*SecureWriter),
		final: bundle.Final(), stagedPath: bundle.StagedFinal().Path(),
	}
	persistPublicationCandidate(t, test)
	for _, member := range bundle.SupportArtifacts() {
		writePrivatePublicationTestFile(t, test.writer, run.Root(), member.Path(), member.Bytes())
	}
	test.composite, err = ports.NewCommitCompositeRequest(run, bundle.Final().Identity(), bundle.Manifest(), bundle.LineageEdge(), bundle.Epoch())
	if err != nil {
		t.Fatal(err)
	}
	test.prepare, err = ports.NewPrepareCompositeRequest(test.composite)
	if err != nil {
		t.Fatal(err)
	}
	return pin, test
}

func (fixture liveCompositeStoreFixture) preparePin(t *testing.T) *ResumePin {
	t.Helper()
	run, store := fixture.child, fixture.store
	pin, err := store.PinResume(t.Context(), run, fixture.material.Parent, fixture.binding, func(context.Context, ResumePreflightStore) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pin.Close() })
	if err := pin.MarkDispatched(t.Context()); err != nil {
		t.Fatal(err)
	}
	intent := cleanupCoordinationRecord(t, ports.ReviewLocalDrainVerified)
	payload, err := ports.NewReviewLockRequestPayload(run.SessionID(), run.RunID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	intent.SessionID, intent.RunID, intent.Payload = run.SessionID(), run.RunID(), payload
	intent.ObservedRequest.RequestKey, intent.ObservedRequest.Holder = payload.RequestKey, payload.Holder
	raw, err := encodeCoordinationIntentWire(intent)
	if err != nil {
		t.Fatal(err)
	}
	intentPath := mustRelativePath(t, "diagnostics/"+run.SessionID().String()+"/"+run.RunID().String()+"/"+artifactwire.HaepariLockIntentFilename)
	writePrivatePublicationTestFile(t, store.writer.(*SecureWriter), run.Root(), intentPath, raw)
	if err := pin.MarkDrained(t.Context()); err != nil {
		t.Fatal(err)
	}
	return pin
}
