//go:build darwin && arm64

package filesystem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/app/clean"
	"github.com/irootkernel/mulgae/internal/app/publication"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestOrdinaryV5VersionPairsAtStoreAndCleanBoundaries(t *testing.T) {
	ctx := t.Context()
	catalog := builtin.NewCatalog()
	validator, err := jsonschema.New(ctx, catalog)
	if err != nil {
		t.Fatal(err)
	}
	readExample := func(t *testing.T, name, version string) map[string]any {
		t.Helper()
		id, err := ports.ParseAssetID("example:" + name + "." + version + ".valid.json")
		if err != nil {
			t.Fatal(err)
		}
		_, raw, err := catalog.Read(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		var object map[string]any
		if err := json.Unmarshal(raw, &object); err != nil {
			t.Fatal(err)
		}
		return object
	}
	for _, pair := range []struct {
		name, final, manifest string
		partial               bool
		corrupt               string
	}{
		{"v4/v4", "v4", "v4", false, ""}, {"v5/v5", "v5", "v5", false, ""},
		{"v4/v5", "v4", "v5", false, ""}, {"v5/v4", "v5", "v4", false, ""},
		{"v5/v5 matched roster", "v5", "v5", true, ""},
		{"v5/v5 inconsistent block", "v5", "v5", true, "qualification_blocks"},
		{"v5/v5 blocked role omitted from selection", "v5", "v5", true, "selected_roles"},
		{"v5/v5 required role mismatch", "v5", "v5", true, "required_roles"},
	} {
		t.Run(pair.name, func(t *testing.T) {
			fixture := newPublicationStoreFixture(t)
			fixture.store.validator = validator
			exampleVersion := "v4"
			if pair.partial {
				exampleVersion = "v5"
			}
			final := readExample(t, "review-artifact", exampleVersion)
			manifest := readExample(t, "run-manifest", exampleVersion)
			final["schema_version"], manifest["schema_version"] = "mulgae-review-artifact."+pair.final, "mulgae-run-manifest."+pair.manifest
			switch pair.corrupt {
			case "qualification_blocks":
				block := manifest["qualification_blocks"].([]any)[0].(map[string]any)
				block["reason_code"] = "provider_permission_denied"
			case "selected_roles":
				manifest["selected_roles"] = []string{"logic"}
			case "required_roles":
				manifest["required_roles"] = []string{"logic", "security"}
			default:
				if pair.manifest == "v5" && !pair.partial {
					manifest["qualification_blocks"] = []any{}
				}
			}
			identity := fixture.composite
			edge, epochPath := identity.LineageEdge(), identity.Epoch().Record().Path()
			for _, value := range []map[string]any{final, manifest} {
				lineage := value["immutable_lineage"].(map[string]any)
				lineage["lineage_edge_path"], lineage["lineage_edge_sha256"] = edge.Path().String(), edge.SHA256()
			}
			finalBytes := cleanupJSON(t, final)
			finalRef, err := ports.NewFinalReviewIdentity(fixture.final.Identity().ReviewID(), fixture.final.Identity().Path(), publicationSHA256(finalBytes))
			if err != nil {
				t.Fatal(err)
			}
			manifest["final_review"].(map[string]any)["sha256"] = finalRef.SHA256()
			journal := manifest["recovery_journal"].(map[string]any)
			journal["expected_final"].(map[string]any)["sha256"] = finalRef.SHA256()
			journal["expected_staged"].(map[string]any)["sha256"] = finalRef.SHA256()
			members := manifest["composite_identity"].(map[string]any)
			members["manifest"] = map[string]any{"path": identity.Manifest().Path().String()}
			members["lineage_edge"] = map[string]any{"path": edge.Path().String(), "sha256": edge.SHA256()}
			members["epoch"] = map[string]any{"path": epochPath.String()}
			indexReference := members["support_index"].(map[string]any)
			indexBytes := []byte(`{"schema_version":"mulgae-run-support-index.v4","artifacts":[]}`)
			indexReference["sha256"] = publicationSHA256(indexBytes)
			indexPath := mustRelativePath(t, indexReference["path"].(string))
			writePrivatePublicationTestFile(t, fixture.writer, fixture.run.Root(), indexPath, indexBytes)
			manifestBytes := cleanupJSON(t, manifest)
			manifestRecord, err := ports.NewImmutablePublicationArtifact(identity.Manifest().Path(), publicationSHA256(manifestBytes), manifestBytes)
			if err != nil {
				t.Fatal(err)
			}
			epochBytes := []byte(fmt.Sprintf(`{"schema_version":"mulgae-publication-epoch.v1","store_epoch":7,"manifest":{"path":%q,"sha256":%q},"lineage_edge":{"path":%q,"sha256":%q},"final_review":{"path":%q,"sha256":%q}}`,
				manifestRecord.Path().String(), manifestRecord.SHA256(), edge.Path().String(), edge.SHA256(), finalRef.Path().String(), finalRef.SHA256()))
			epochRecord, err := ports.NewImmutablePublicationArtifact(epochPath, publicationSHA256(epochBytes), epochBytes)
			if err != nil {
				t.Fatal(err)
			}
			epoch, err := ports.NewPublicationEpoch(7, epochRecord)
			if err != nil {
				t.Fatal(err)
			}
			request, err := ports.NewCommitCompositeRequest(fixture.run, finalRef, manifestRecord, edge, epoch)
			if err != nil {
				t.Fatal(err)
			}
			if err := fixture.store.validateFinal(ctx, finalBytes); err != nil {
				t.Fatalf("individually valid final: %v", err)
			}
			mixed := pair.final != pair.manifest
			err = fixture.store.validateCompositePayload(ctx, request, finalBytes)
			switch {
			case mixed:
				if err == nil || !strings.Contains(err.Error(), "schema versions do not match") {
					t.Fatalf("store commit version gate: %v", err)
				}
			case pair.corrupt != "":
				want := "manifest role binding"
				if pair.corrupt == "qualification_blocks" {
					want = "qualification block inventory"
				}
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("store commit rejected the wrong inconsistency: %v", err)
				}
			default:
				if err != nil {
					t.Fatalf("store commit rejected matching publication: %v", err)
				}
			}
			if mixed {
				preparation, err := ports.NewPrepareCompositeRequest(request)
				if err != nil {
					t.Fatal(err)
				}
				fixture.final, err = ports.NewFinalReviewArtifact(finalRef, finalBytes)
				if err != nil {
					t.Fatal(err)
				}
				fixture.composite = request
				for path, raw := range map[ports.SafeRelativePath][]byte{
					finalRef.Path(): finalBytes, preparation.StagedManifestPath(): manifestBytes,
					preparation.StagedLineageEdgePath(): edge.Bytes(), preparation.StagedEpochPath(): epochBytes,
				} {
					writePrivatePublicationTestFile(t, fixture.writer, fixture.run.Root(), path, raw)
				}
				fixture.writeJournal(t, domain.JournalFinalFileInstalled)
				service, err := publication.NewService(fixture.store, validator, publicationStoreTestClock{}, 8<<20)
				if err != nil {
					t.Fatal(err)
				}
				result, recoverErr := service.Recover(ctx, fixture.run)
				if recoverErr == nil && result.Decision().Authority() == domain.PublicationAuthorityP2 {
					t.Fatalf("reconciliation admitted mixed pair %v", pair)
				}
				if _, err := os.Stat(filepath.Join(fixture.root, manifestRecord.Path().String())); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("reconciliation installed a mixed manifest: %v", err)
				}
				journalPath := filepath.Join(fixture.root, publicationJournalPath(fixture.run).String())
				if err := os.Remove(journalPath); err != nil {
					t.Fatal(err)
				}
			}
			files := map[ports.SafeRelativePath][]byte{
				finalRef.Path(): finalBytes, manifestRecord.Path(): manifestBytes, edge.Path(): edge.Bytes(),
				epochPath: epochBytes,
			}
			for path, raw := range files {
				if mixed && path == finalRef.Path() {
					continue
				}
				writePrivatePublicationTestFile(t, fixture.writer, fixture.run.Root(), path, raw)
			}
			clock := cleanupTestClock{now: time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)}
			cleanup, err := NewCleanupStore(fixture.run.Root(), fixture.store, clock)
			if err != nil {
				t.Fatal(err)
			}
			cleaner, err := clean.NewService(clock, validator, cleanup)
			if err != nil {
				t.Fatal(err)
			}
			preview, err := cleaner.Run(ctx, clean.Request{All: true, DryRun: true})
			if err != nil || (preview.AffectedRunCount == 0) != (mixed || pair.corrupt != "") {
				t.Fatalf("clean preview mixed=%t count=%d: %v", mixed, preview.AffectedRunCount, err)
			}
		})
	}
}

func TestPublicationLockCancellationRequiresObservedContention(t *testing.T) {
	for _, contended := range []bool{false, true} {
		t.Run(fmt.Sprintf("contended=%t", contended), func(t *testing.T) {
			fixture := newPublicationStoreFixture(t)
			root := fixture.run.Root()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			checks := 0
			waited := false
			waitCtx := publicationLockTestContext{Context: ctx}
			if contended {
				holder, err := fixture.store.acquireLock(t.Context(), root)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := holder.Release(); err != nil {
						t.Error(err)
					}
				})
				waitCtx.beforeWait = func() { waited = true; cancel() }
			} else {
				waitCtx.beforeCheck = func() {
					checks++
					if checks == 2 {
						// The transaction precheck passed. The store owns
						// verified descriptors and is about to try flock.
						cancel()
					}
				}
			}
			err := fixture.store.WithNextPublicationEpoch(waitCtx, root, func(context.Context, uint64) error {
				t.Error("cancelled waiter entered publication")
				return nil
			})
			var classified *publicationStoreClassifiedError
			if contended {
				if !waited || !errors.Is(err, context.Canceled) || !errors.As(err, &classified) ||
					classified.PublicationFailureClass() != domain.FailureArtifact {
					t.Fatalf("cancelled contended lock = %v", err)
				}
			} else if checks != 2 || err != context.Canceled {
				t.Fatalf("uncontended cancellation = %v, context checks = %d", err, checks)
			}
		})
	}
}

type publicationLockTestContext struct {
	context.Context
	beforeCheck func()
	beforeWait  func()
}

func (ctx publicationLockTestContext) Err() error {
	if ctx.beforeCheck != nil {
		ctx.beforeCheck()
	}
	return ctx.Context.Err()
}

func (ctx publicationLockTestContext) Done() <-chan struct{} {
	if ctx.beforeWait != nil {
		ctx.beforeWait()
	}
	return ctx.Context.Done()
}
