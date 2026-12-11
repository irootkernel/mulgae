//go:build darwin && arm64

package filesystem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/publication"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func ordinaryRecoveryStoreFixture(t *testing.T) publicationStoreTestFixture {
	t.Helper()
	fixture := newPublicationStoreFixture(t)
	validator, err := jsonschema.New(t.Context(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	fixture.store.validator = validator
	bindOrdinaryRecoveryFixture(t, &fixture, "")
	return fixture
}

func canonicalV6StoreFixture(t *testing.T) publicationStoreTestFixture {
	t.Helper()
	return canonicalOrdinaryStoreFixture(t, nil)
}

// canonicalOrdinaryStoreFixture builds the production no-change candidate:
// manifest v6 through the legacy builder when refs is nil, and manifest v7
// recording refs otherwise.
func canonicalOrdinaryStoreFixture(t *testing.T, refs *domain.ConstrainedContextRefs) publicationStoreTestFixture {
	t.Helper()
	fixture := newPublicationStoreFixture(t)
	validator, err := jsonschema.New(t.Context(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	fixture.store.validator = validator
	selector, err := ports.NewLiveSourceSelector(domain.LiveSourceStage, "")
	if err != nil {
		t.Fatal(err)
	}
	target, err := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, ports.GitObjectID{}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := evidence.NewLiveSourceIdentity(target)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := publication.PrepareLiveNoChangeCandidate(fixture.run.SessionID(), fixture.run.RunID(), target, []domain.Role{domain.RoleLogic}, domain.SeverityHigh, publication.LiveProductionProvenance{
		BuildProduct: "mulgae", BuildVersion: "test", BuildCommit: "0123456789abcdef", SourceIdentitySHA256: identity.SHA256(),
		SourceTerminalReceipt: "source-terminal:v1:" + coreapp.RecoveryDigest([]byte("fixture terminal")),
	})
	if err != nil {
		t.Fatal(err)
	}
	candidate, err = publication.WithSelectiveRecovery(candidate, nil)
	if err != nil {
		t.Fatal(err)
	}
	if refs != nil {
		if candidate, err = publication.WithContextRefs(candidate, *refs); err != nil {
			t.Fatal(err)
		}
	}
	bundle, err := candidate.Build(t.Context(), validator, fixture.final.Identity().ReviewID(), publicationStoreTestClock{}.Now(), fixture.composite.Epoch().Value())
	if err != nil {
		t.Fatal(err)
	}
	fixture.final = bundle.Final()
	fixture.composite, err = ports.NewCommitCompositeRequest(fixture.run, fixture.final.Identity(), bundle.Manifest(), bundle.LineageEdge(), bundle.Epoch())
	if err != nil {
		t.Fatal(err)
	}
	fixture.prepare, err = ports.NewPrepareCompositeRequest(fixture.composite)
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range bundle.SupportArtifacts() {
		writePrivatePublicationTestFile(t, fixture.writer, fixture.run.Root(), member.Path(), member.Bytes())
	}
	return fixture
}

func bindOrdinaryRecoveryFixture(t *testing.T, fixture *publicationStoreTestFixture, mutation string) {
	t.Helper()
	read := func(name string) map[string]any {
		t.Helper()
		id, err := ports.ParseAssetID("example:" + name + ".valid.json")
		if err != nil {
			t.Fatal(err)
		}
		_, raw, err := builtin.NewCatalog().Read(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		var object map[string]any
		if err := json.Unmarshal(raw, &object); err != nil {
			t.Fatal(err)
		}
		return object
	}
	final, manifest, recovery := read("review-artifact.v6"), read("run-manifest.v6"), read("selective-recovery.v1")
	execution := recovery["execution"].(map[string]any)
	invocations := execution["invocations"].([]any)
	first := invocations[0].(map[string]any)
	attemptID := first["attempt_id"].(string)
	switch mutation {
	case "policy":
		recovery["policy"].(map[string]any)["ci"].(map[string]any)["request_changes_at_or_above"] = "low"
	case "purpose":
		first["purpose"] = "retry"
	case "duplicate-invocation":
		retry := maps.Clone(first)
		retry["purpose"] = "retry"
		execution["invocations"] = []any{retry, first}
	case "missing-invocation":
		execution["invocations"] = []any{}
	}
	runPrefix := artifactwire.RunPath(fixture.run.SessionID().String(), fixture.run.RunID().String(), "")
	indexed := []artifactwire.ArtifactIdentity{}
	writeMember := func(name string, raw []byte, include bool) {
		t.Helper()
		path := mustRelativePath(t, runPrefix+name)
		writePrivatePublicationTestFile(t, fixture.writer, fixture.run.Root(), path, raw)
		if include {
			indexed = append(indexed, artifactwire.ArtifactIdentity{Path: path.String(), SHA256: coreapp.RecoveryDigest(raw)})
		}
	}
	if strings.HasPrefix(mutation, "requirements-") {
		input := cleanupJSON(t, read("requirements-input.v1"))
		metadata := read("requirements-support.v1")
		metadata["input_sha256"], metadata["input_byte_length"], metadata["availability"] = coreapp.RecoveryDigest(input), len(input), "evaluated"
		metadata["items"].([]any)[0].(map[string]any)["reason"] = "answer_omitted"
		if mutation == "requirements-mismatch" {
			metadata["input_sha256"] = coreapp.RecoveryDigest([]byte("different input"))
		}
		support := cleanupJSON(t, metadata)
		final["requirements_support"] = artifactwire.ArtifactIdentity{Path: validation.RequirementsSupportPath, SHA256: coreapp.RecoveryDigest(support)}
		manifest["requirements_support"] = final["requirements_support"]
		recovery["inputs"].(map[string]any)["requirements"] = artifactwire.ArtifactIdentity{Path: validation.RequirementsInputPath, SHA256: coreapp.RecoveryDigest(input)}
		writeMember(validation.RequirementsInputPath, input, true)
		writeMember(validation.RequirementsSupportPath, support, mutation != "requirements-unindexed")
	}
	recoveryBytes := cleanupJSON(t, recovery)
	recoveryDigest := coreapp.RecoveryDigest(recoveryBytes)
	ref := map[string]any{"path": artifactwire.SelectiveRecoveryPath, "sha256": recoveryDigest}
	final["recovery_support"], manifest["recovery_support"] = ref, ref
	indexVersion := artifactwire.SupportIndexV5
	if mutation == "legacy" {
		final["schema_version"], manifest["schema_version"], indexVersion = artifactwire.ReviewArtifactV5, artifactwire.RunManifestV5, artifactwire.SupportIndexV4
		delete(final, "recovery_support")
		delete(manifest, "recovery_support")
		delete(final["provenance"].(map[string]any), "recovery_source_comparison")
	}
	terminal := fmt.Sprintf("mulgae-source-terminal/v1\x00%s\x00%s\x00%s\x00%s", recovery["session_id"], recovery["run_id"], recovery["project_binding"], recovery["source_identity_sha256"])
	final["provenance"].(map[string]any)["live_production"].(map[string]any)["source_terminal_receipt"] = "source-terminal:v1:" + coreapp.RecoveryDigest([]byte(terminal))
	edge, epoch := fixture.composite.LineageEdge(), fixture.composite.Epoch()
	for _, value := range []map[string]any{final, manifest} {
		lineage := value["immutable_lineage"].(map[string]any)
		lineage["lineage_edge_path"], lineage["lineage_edge_sha256"] = edge.Path().String(), edge.SHA256()
	}
	finalBytes := cleanupJSON(t, final)
	finalID, err := ports.NewFinalReviewIdentity(fixture.final.Identity().ReviewID(), fixture.final.Identity().Path(), publicationSHA256(finalBytes))
	if err != nil {
		t.Fatal(err)
	}
	fixture.final, err = ports.NewFinalReviewArtifact(finalID, finalBytes)
	if err != nil {
		t.Fatal(err)
	}
	manifest["final_review"].(map[string]any)["sha256"] = finalID.SHA256()
	journal := manifest["recovery_journal"].(map[string]any)
	journal["expected_final"].(map[string]any)["sha256"] = finalID.SHA256()
	journal["expected_staged"].(map[string]any)["sha256"] = finalID.SHA256()
	journal["validated_candidate_sha256"] = finalID.SHA256()
	identity := manifest["composite_identity"].(map[string]any)
	identity["lineage_edge"] = map[string]any{"path": edge.Path().String(), "sha256": edge.SHA256()}
	identity["epoch"] = map[string]any{"path": epoch.Record().Path().String()}
	indexPath := mustRelativePath(t, runPrefix+artifactwire.SupportIndexPath)
	writeMember(artifactwire.SelectiveRecoveryPath, recoveryBytes, true)
	writeMember(artifactwire.AttemptPath(attemptID, "status.json"), cleanupJSON(t, artifactwire.AttemptStatus{
		SchemaVersion: "mulgae-attempt-status.v1", AttemptID: attemptID,
		Invocations: []artifactwire.AttemptInvocationStatus{{Sequence: 1, Purpose: "initial", State: "succeeded", Artifacts: []artifactwire.AttemptStatusArtifact{}}},
	}), true)
	index := cleanupJSON(t, artifactwire.SupportIndex{SchemaVersion: indexVersion, Artifacts: indexed})
	identity["support_index"].(map[string]any)["sha256"] = publicationSHA256(index)
	manifestBytes := cleanupJSON(t, manifest)
	manifestPath := fixture.composite.Manifest().Path()
	manifestMember, err := ports.NewImmutablePublicationArtifact(manifestPath, publicationSHA256(manifestBytes), manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	epochBytes := cleanupJSON(t, artifactwire.PublicationEpoch{SchemaVersion: artifactwire.PublicationEpochV1, StoreEpoch: epoch.Value(),
		Manifest:    artifactwire.ArtifactIdentity{Path: manifestPath.String(), SHA256: manifestMember.SHA256()},
		LineageEdge: artifactwire.ArtifactIdentity{Path: edge.Path().String(), SHA256: edge.SHA256()},
		FinalReview: artifactwire.ArtifactIdentity{Path: finalID.Path().String(), SHA256: finalID.SHA256()}})
	epochRecord, err := ports.NewImmutablePublicationArtifact(epoch.Record().Path(), publicationSHA256(epochBytes), epochBytes)
	if err != nil {
		t.Fatal(err)
	}
	epoch, err = ports.NewPublicationEpoch(epoch.Value(), epochRecord)
	if err != nil {
		t.Fatal(err)
	}
	fixture.composite, err = ports.NewCommitCompositeRequest(fixture.run, finalID, manifestMember, edge, epoch)
	if err != nil {
		t.Fatal(err)
	}
	fixture.prepare, err = ports.NewPrepareCompositeRequest(fixture.composite)
	if err != nil {
		t.Fatal(err)
	}
	writePrivatePublicationTestFile(t, fixture.writer, fixture.run.Root(), indexPath, index)
}

func restartOrdinaryFixture(t *testing.T, fixture publicationStoreTestFixture) (*PublicationStore, *publication.Service) {
	t.Helper()
	clock := publicationStoreTestClock{}
	store, err := NewPublicationStore(fixture.store.validator, clock, publicationStoreTestIDs{}, NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	service, err := publication.NewService(store, fixture.store.validator, clock, publicationMaximumReadBytes)
	if err != nil {
		t.Fatal(err)
	}
	return store, service
}

func writeOrdinaryFixtureJournal(t *testing.T, fixture publicationStoreTestFixture, state domain.PersistedJournalState) {
	t.Helper()
	final := fixture.final.Identity()
	epoch := fixture.composite.Epoch()
	var manifest struct {
		Exit int `json:"exit_code"`
	}
	if err := json.Unmarshal(fixture.composite.Manifest().Bytes(), &manifest); err != nil {
		t.Fatal(err)
	}
	restart := artifactwire.RestartState{
		SessionID: fixture.run.SessionID().String(), RunID: fixture.run.RunID().String(), PersistedJournalState: string(state),
		ExpectedStaged:           artifactwire.ArtifactIdentity{Path: fixture.stagedPath.String(), SHA256: final.SHA256()},
		ExpectedFinal:            artifactwire.ArtifactIdentity{Path: final.Path().String(), SHA256: final.SHA256()},
		ValidatedCandidateSHA256: final.SHA256(), StoreEpoch: epoch.Value(), NormalExit: manifest.Exit,
		ManifestPath: fixture.composite.Manifest().Path().String(), LineageEdgePath: fixture.composite.LineageEdge().Path().String(),
		EpochPath: epoch.Record().Path().String(),
	}
	raw := cleanupJSON(t, artifactwire.PublicationJournal{SchemaVersion: artifactwire.PublicationJournalV1, RestartState: restart})
	writePrivatePublicationTestFile(t, fixture.writer, fixture.run.Root(), publicationJournalPath(fixture.run), raw)
}

func prepareOrdinaryFixture(t *testing.T, fixture publicationStoreTestFixture) ports.PreparedComposite {
	t.Helper()
	persistPublicationCandidate(t, fixture)
	prepared, err := fixture.store.PrepareComposite(t.Context(), fixture.prepare)
	if err != nil {
		t.Fatal(err)
	}
	installPublicationFinal(t, fixture)
	writeOrdinaryFixtureJournal(t, fixture, domain.JournalFinalFileInstalled)
	return prepared
}

func installUndurableOrdinaryEpoch(t *testing.T, fixture publicationStoreTestFixture, prepared ports.PreparedComposite) {
	t.Helper()
	syncs := 0
	fixture.store.operations.fsync = func(int) error {
		syncs++
		if syncs >= 4 {
			return errors.New("injected epoch sync failure")
		}
		return nil
	}
	result, err := fixture.store.CommitPreparedComposite(t.Context(), prepared)
	if err == nil || result.Phase() != ports.CompositeEpochInstalledUndurable {
		t.Fatalf("expected visible but undurable epoch: %v / %v", result.Phase(), err)
	}
}

func TestJournalAdoptionWithMissingTerminalStatus(t *testing.T) {
	fixture := canonicalV6StoreFixture(t)
	prepared := prepareOrdinaryFixture(t, fixture)
	installUndurableOrdinaryEpoch(t, fixture, prepared)
	store, _ := restartOrdinaryFixture(t, fixture)
	request, err := ports.NewObserveRunRequest(fixture.run, publicationMaximumReadBytes)
	if err != nil {
		t.Fatal(err)
	}
	files, reasons := store.readPublicationJournal(request)
	if len(reasons) != 0 || files.facts == nil || files.status != nil {
		t.Fatalf("expected a journal and no terminal status: %v", reasons)
	}
	err = store.withLockContext(t.Context(), fixture.run.Root(), func(tx context.Context) error {
		observation, snapshot, err := store.observeWithJournal(tx, request, files, false)
		if err != nil {
			return err
		}
		material, ok := observation.RecoveryMaterial()
		status, statusObserved := material.Status()
		if snapshot == nil || !ok || !statusObserved || status.Present() || status.Path() != publicationStatusPath(fixture.run) {
			t.Fatal("adoption did not preserve absence of terminal status for recovery")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationResumePreflightReadOnlyStore(t *testing.T) {
	fixture := canonicalV6StoreFixture(t)
	prepared := prepareOrdinaryFixture(t, fixture)
	installUndurableOrdinaryEpoch(t, fixture, prepared)
	store, service := restartOrdinaryFixture(t, fixture)
	observe, _ := ports.NewObserveRunRequest(fixture.run, publicationMaximumReadBytes)
	syncCalls := 0
	store.operations.fsync = func(int) error {
		syncCalls++
		return errors.New("read path attempted fsync")
	}
	check := func(expect bool) {
		t.Helper()
		err := store.WithResumePreflightStore(t.Context(), fixture.run.Root(), func(view ResumePreflightStore) error {
			selectRun, _ := ports.NewResolvePublicationRunRequest(fixture.run.Root(), fixture.run.RunID(), publicationMaximumReadBytes)
			if run, err := view.ResolveRun(t.Context(), selectRun); err != nil || run != fixture.run {
				t.Fatalf("resolve exact parent: %v", err)
			}
			observation, err := view.ObserveRun(context.Background(), observe)
			if err != nil {
				return err
			}
			if observation.ClassifierInput().Observation() != domain.DurableObservationP2Committed {
				return errors.New("missing P2")
			}
			snapshot, _ := ports.NewReadCommittedSnapshotRequest(fixture.run, publicationMaximumReadBytes)
			_, err = view.ReadCommittedSnapshot(t.Context(), snapshot)
			return err
		})
		if (err == nil) != expect || syncCalls != 0 {
			t.Fatalf("preflight committed=%t want=%t syncs=%d: %v", err == nil, expect, syncCalls, err)
		}
	}
	check(false)
	store.operations.fsync = nil
	if result, err := service.Recover(t.Context(), fixture.run); err != nil || result.Decision().Authority() != domain.PublicationAuthorityP2 {
		t.Fatalf("restart failed to recover intact publication: %v", err)
	}
	store.operations.fsync = func(int) error { syncCalls++; return errors.New("unexpected sync") }
	check(true)
	lock := filepath.Join(fixture.root, publicationLockDirectory, publicationLockFile)
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	check(true)
	if _, err := os.Lstat(lock); !os.IsNotExist(err) {
		t.Fatalf("preflight created lock: %v", err)
	}
	if err := os.Remove(filepath.Dir(lock)); err != nil {
		t.Fatal(err)
	}
	check(true)
	if _, err := os.Lstat(filepath.Dir(lock)); !os.IsNotExist(err) {
		t.Fatalf("preflight created lock directory: %v", err)
	}
}

func TestExactPublicationInspectionDistinguishesAbsentFromIncomplete(t *testing.T) {
	fixture := newPublicationStoreFixture(t)
	observe, err := ports.NewObserveRunRequest(fixture.run, publicationMaximumReadBytes)
	if err != nil {
		t.Fatal(err)
	}
	observe = observe.ForExactInspection()
	if _, err := fixture.store.ObserveRun(t.Context(), observe); !errors.Is(err, ports.ErrExactPublicationRunAbsent) {
		t.Fatalf("absent exact run: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(fixture.root, fixture.run.SessionID().String(), fixture.run.RunID().String()), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.ObserveRun(t.Context(), observe); err == nil || errors.Is(err, ports.ErrExactPublicationRunAbsent) {
		t.Fatalf("present run with no manifest: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fixture.root, publicationLockDirectory)); !os.IsNotExist(err) {
		t.Fatalf("exact inspect created store lock directory: %v", err)
	}
}

func TestOrdinaryRecoverySupportReadLimits(t *testing.T) {
	fixture := newPublicationStoreFixture(t)
	for _, entry := range []struct {
		path string
		want int64
	}{
		{validation.RequirementsInputPath, math.MaxInt64 - 1}, {artifactwire.SupportIndexPath, math.MaxInt64 - 1},
		{validation.RequirementsSupportPath, publicationMaximumReadBytes}, {artifactwire.SelectiveRecoveryPath, publicationMaximumReadBytes},
	} {
		name := artifactwire.RunPath(fixture.run.SessionID().String(), fixture.run.RunID().String(), entry.path)
		kind, err := ports.ClassifyRunSupportArtifactPath(fixture.run.SessionID(), fixture.run.RunID(), mustRelativePath(t, name))
		if err != nil || ordinarySupportReadLimit(kind) != entry.want {
			t.Fatalf("%s read limit = %d, classification error: %v", name, ordinarySupportReadLimit(kind), err)
		}
	}
}

// TestIntegrationCleanupDoesNotAdoptUndurableV6 runs over manifest v6 and
// v7: cleanup inspection without a durability proof never adopts either.
func TestIntegrationCleanupDoesNotAdoptUndurableV6(t *testing.T) {
	refs, err := domain.ParseContextRefs([]string{"aq:test:ref:1"})
	if err != nil {
		t.Fatal(err)
	}
	for name, fixture := range map[string]func(*testing.T) publicationStoreTestFixture{
		"v6": canonicalV6StoreFixture,
		"v7": func(t *testing.T) publicationStoreTestFixture { return canonicalOrdinaryStoreFixture(t, &refs) },
	} {
		t.Run(name, func(t *testing.T) { testCleanupDoesNotAdoptUndurable(t, fixture(t)) })
	}
}

func testCleanupDoesNotAdoptUndurable(t *testing.T, fixture publicationStoreTestFixture) {
	prepared := prepareOrdinaryFixture(t, fixture)
	installUndurableOrdinaryEpoch(t, fixture, prepared)
	store, service := restartOrdinaryFixture(t, fixture)
	syncCalls := 0
	store.operations.fsync = func(int) error { syncCalls++; return errors.New("dry run attempted to sync") }
	cleanup, err := NewCleanupStore(fixture.run.Root(), store, publicationStoreTestClock{})
	if err != nil {
		t.Fatal(err)
	}
	observe := func(committed bool) {
		t.Helper()
		snapshot, err := cleanup.Observe(t.Context())
		if err != nil || len(snapshot.Runs) != 1 || snapshot.Runs[0].Committed != committed || snapshot.Runs[0].Corrupt == committed || syncCalls != 0 {
			t.Fatalf("cleanup observed %#v, syncs %d: %v", snapshot.Runs, syncCalls, err)
		}
	}
	observe(false)
	store.operations.fsync = nil
	if result, err := service.Recover(t.Context(), fixture.run); err != nil || result.Decision().Authority() != domain.PublicationAuthorityP2 {
		t.Fatalf("locked recovery failed: %v", err)
	}
	store.operations.fsync = func(int) error { syncCalls++; return errors.New("dry run attempted to sync") }
	observe(true)
}

func TestIntegrationSelectiveRecoveryPublication(t *testing.T) {
	fixture := ordinaryRecoveryStoreFixture(t)
	prepared := prepareOrdinaryFixture(t, fixture)
	result, err := fixture.store.CommitPreparedComposite(t.Context(), prepared)
	if err != nil || result.Phase() != ports.CompositeCommittedDurable {
		t.Fatalf("v6 locked commit failed: %v", err)
	}
}

func TestIntegrationSelectiveRecoveryPreP2Restart(t *testing.T) {
	for _, mode := range []string{
		"intact", "prepared-missing", "prepared-purpose", "prepared-missing-invocation", "prepared-duplicate-invocation",
		"prepared-requirements-unindexed", "prepared-requirements-mismatch",
		"visible-missing", "visible-policy", "visible-legacy", "visible-duplicate-invocation",
	} {
		t.Run(mode, func(t *testing.T) {
			fixture := ordinaryRecoveryStoreFixture(t)
			if mode == "intact" {
				fixture = canonicalV6StoreFixture(t)
			}
			location, mutation, _ := strings.Cut(mode, "-")
			prepared := prepareOrdinaryFixture(t, fixture)
			if location == "visible" || mode == "intact" {
				installUndurableOrdinaryEpoch(t, fixture, prepared)
			}
			recoveryPath := artifactwire.RunPath(fixture.run.SessionID().String(), fixture.run.RunID().String(), artifactwire.SelectiveRecoveryPath)
			if mutation != "" && mutation != "missing" {
				bindOrdinaryRecoveryFixture(t, &fixture, mutation)
				manifestPath, epochPath := fixture.composite.Manifest().Path(), fixture.composite.Epoch().Record().Path()
				if location == "prepared" {
					manifestPath, epochPath = fixture.prepare.StagedManifestPath(), fixture.prepare.StagedEpochPath()
					candidatePath, err := ports.ValidatedCandidatePath(fixture.run)
					if err != nil {
						t.Fatal(err)
					}
					writePrivatePublicationTestFile(t, fixture.writer, fixture.run.Root(), candidatePath, fixture.final.Bytes())
					writeOrdinaryFixtureJournal(t, fixture, domain.JournalFinalFileInstalled)
				}
				for _, member := range []struct {
					path  ports.SafeRelativePath
					bytes []byte
				}{
					{fixture.final.Identity().Path(), fixture.final.Bytes()}, {manifestPath, fixture.composite.Manifest().Bytes()},
					{epochPath, fixture.composite.Epoch().Record().Bytes()},
				} {
					writePrivatePublicationTestFile(t, fixture.writer, fixture.run.Root(), member.path, member.bytes)
				}
			} else if mutation == "missing" {
				if err := os.Remove(filepath.Join(fixture.root, recoveryPath)); err != nil {
					t.Fatal(err)
				}
			}
			store, service := restartOrdinaryFixture(t, fixture)
			if mode == "intact" {
				result, err := service.Recover(t.Context(), fixture.run)
				if err != nil || result.Decision().Authority() != domain.PublicationAuthorityP2 {
					t.Fatalf("intact restart did not recover to P2: %v", err)
				}
				return
			}
			adoptionSyncCalls := 0
			store.operations.fsync = func(int) error { adoptionSyncCalls++; return nil }
			expected := map[string]string{
				"missing": "ordinary recovery support is missing or changed", "policy": "ordinary recovery policy differs",
				"purpose": "invocation differs from attempt status", "missing-invocation": "invocation differs from attempt status",
				"duplicate-invocation":   "duplicate ordinary recovery invocation sequence",
				"requirements-unindexed": "requirements support is not bound to the index", "requirements-mismatch": "input or selected-set mismatch",
				"legacy": "legacy record declares ordinary recovery support",
			}[mutation]
			version := artifactwire.ReviewArtifactV6
			if mutation == "legacy" {
				version = artifactwire.ReviewArtifactV5
			}
			if err := store.validateLiveRecovery(t.Context(), fixture.run, version, fixture.composite.Manifest().Bytes(), fixture.final.Bytes()); err == nil || !strings.Contains(err.Error(), expected) {
				t.Fatalf("fixture reached wrong validation failure, want %q: %v", expected, err)
			}
			if mutation == "legacy" {
				cleanup, err := NewCleanupStore(fixture.run.Root(), store, publicationStoreTestClock{})
				if err != nil {
					t.Fatal(err)
				}
				observation, err := cleanup.Observe(t.Context())
				if err != nil || len(observation.Runs) != 1 || !observation.Runs[0].Corrupt || observation.Runs[0].Committed {
					t.Fatalf("legacy cleanup accepted indexed recovery support: %#v / %v", observation.Runs, err)
				}
			}
			result, err := service.Recover(t.Context(), fixture.run)
			var failure *domain.Failure
			if !errors.As(err, &failure) || failure.Class() != domain.FailureArtifact || result.Decision().Authority() == domain.PublicationAuthorityP2 {
				t.Fatalf("restart promoted invalid support: %v / %v", result.Decision().Authority(), err)
			}
			if location == "prepared" {
				if _, err := os.Lstat(filepath.Join(fixture.root, fixture.composite.Epoch().Record().Path().String())); !os.IsNotExist(err) {
					t.Fatalf("invalid support installed epoch: %v", err)
				}
			}
			if adoptionSyncCalls != 0 {
				t.Fatalf("invalid support was adopted: %d syncs", adoptionSyncCalls)
			}
		})
	}
}
