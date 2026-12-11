//go:build darwin && arm64

package publication

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type contextRefManifest struct {
	SchemaVersion string    `json:"schema_version"`
	ContextRefs   *[]string `json:"context_refs"`
}

func contextRefsFixture(t *testing.T, values ...string) domain.ConstrainedContextRefs {
	t.Helper()
	refs, err := domain.ParseContextRefs(values)
	if err != nil {
		t.Fatal(err)
	}
	return refs
}

func withRecoveryAndRefs(t *testing.T, candidate PreparedLiveCandidate, refs *domain.ConstrainedContextRefs) PreparedLiveCandidate {
	t.Helper()
	candidate, err := WithSelectiveRecovery(candidate, nil)
	if err != nil {
		t.Fatal(err)
	}
	if refs != nil {
		if candidate, err = WithContextRefs(candidate, *refs); err != nil {
			t.Fatal(err)
		}
	}
	return candidate
}

// TestContextRefsOrdinaryManifest is U-7 for the ordinary writer: v7 with
// the recorded list ([] included) once WithContextRefs ran, v6 otherwise,
// attachment-order failures, and candidate digests bound to the list.
func TestContextRefsOrdinaryManifest(t *testing.T) {
	ctx := t.Context()
	two := contextRefsFixture(t, "aq:test:ref:2", "aq:test:ref:1")
	reversed := contextRefsFixture(t, "aq:test:ref:1", "aq:test:ref:2")
	empty := domain.ConstrainedContextRefs{}
	build := func(candidate PreparedLiveCandidate) contextRefManifest {
		t.Helper()
		bundle, err := candidate.Build(ctx, retainedSchema(t), publicationIssuedReviewID(t), publicationTestTime(), 1)
		if err != nil {
			t.Fatal(err)
		}
		var manifest contextRefManifest
		if err := json.Unmarshal(bundle.Manifest().Bytes(), &manifest); err != nil {
			t.Fatal(err)
		}
		var final struct {
			SchemaVersion string `json:"schema_version"`
		}
		if err := json.Unmarshal(bundle.Final().Bytes(), &final); err != nil || final.SchemaVersion != artifactwire.ReviewArtifactV6 {
			t.Fatalf("final review version = %q, %v", final.SchemaVersion, err)
		}
		return manifest
	}
	for name, tc := range map[string]struct {
		refs *domain.ConstrainedContextRefs
		want contextRefManifest
	}{
		"without refs": {nil, contextRefManifest{artifactwire.RunManifestV6, nil}},
		"empty":        {&empty, contextRefManifest{artifactwire.RunManifestV7, &[]string{}}},
		"two":          {&two, contextRefManifest{artifactwire.RunManifestV7, &[]string{"aq:test:ref:2", "aq:test:ref:1"}}},
	} {
		if got := build(withRecoveryAndRefs(t, retainedLiveNoChange(t), tc.refs)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s manifest = %+v", name, got)
		}
	}
	if _, err := WithContextRefs(retainedLiveNoChange(t), two); err == nil {
		t.Fatal("WithContextRefs accepted a candidate before WithSelectiveRecovery")
	}
	if _, err := WithContextRefs(withRecoveryAndRefs(t, retainedLiveNoChange(t), &two), two); err == nil {
		t.Fatal("WithContextRefs applied twice")
	}
	if _, err := WithSelectiveRecovery(withRecoveryAndRefs(t, retainedLiveNoChange(t), &two), nil); err == nil {
		t.Fatal("WithSelectiveRecovery accepted a candidate after WithContextRefs")
	}
	seventeen := make([]string, 17)
	for index := range seventeen {
		seventeen[index] = "aq:test:ref:" + string(rune('a'+index))
	}
	for _, values := range [][]string{seventeen, {"aq:test:ref:1", "aq:test:ref:1"}} {
		if _, err := domain.ParseContextRefs(values); err == nil {
			t.Fatalf("%d refs or a duplicate reached a candidate", len(values))
		}
	}
	digest := func(refs *domain.ConstrainedContextRefs) string {
		return withRecoveryAndRefs(t, retainedLiveNoChange(t), refs).ValidatedCandidateSHA256()
	}
	v6, none, first, second, again := digest(nil), digest(&empty), digest(&two), digest(&reversed), digest(&two)
	if v6 == "" || v6 == none || none == first || first == second || first != again {
		t.Fatalf("candidate digests are not bound to the ref list: v6 %s [] %s two %s reversed %s", v6, none, first, second)
	}
}

// TestIntegrationContextRefsOrdinaryWriterGuard is the ordinary part of
// U-7b: a no-change candidate prepared as the live service prepares it is
// committed as v7, directly and after an interrupted first publish, and
// recovery keeps the stored v7 bytes.
func TestIntegrationContextRefsOrdinaryWriterGuard(t *testing.T) {
	ctx := context.Background()
	schema := mustSharedPublicationTestValidator(t)
	empty := domain.ConstrainedContextRefs{}
	two := contextRefsFixture(t, "aq:test:ref:2", "aq:test:ref:1")
	for name, refs := range map[string]domain.ConstrainedContextRefs{"empty": empty, "two": two} {
		for _, interrupted := range []bool{false, true} {
			candidate := withRecoveryAndRefs(t, livePublicationNoChange(t), &refs)
			root, err := ports.NewAnchoredRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			clock := publicationServiceClock{now: publicationTestTime()}
			store, err := filesystem.NewPublicationStore(schema, clock, compositeTestIDs{publicationTestReviewID(t)}, filesystem.NewSecureWriter())
			if err != nil {
				t.Fatal(err)
			}
			if interrupted {
				first, _ := NewService(&compositeInterruptedStore{PublicationStore: store, after: 0}, schema, clock, 8<<20)
				if _, err := first.PublishLiveNext(ctx, root, candidate); err == nil {
					t.Fatalf("%s: the interrupted publish completed", name)
				}
			}
			service, _ := NewService(store, schema, clock, 8<<20)
			if _, err := service.PublishLiveNext(ctx, root, candidate); err != nil {
				t.Fatalf("%s interrupted=%t: %v", name, interrupted, err)
			}
			path := filepath.Join(root.String(), filepath.FromSlash(artifactwire.RunPath(candidate.SessionID().String(), candidate.RunID().String(), artifactwire.ManifestPath)))
			stored, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var manifest contextRefManifest
			if err := json.Unmarshal(stored, &manifest); err != nil || manifest.SchemaVersion != artifactwire.RunManifestV7 || manifest.ContextRefs == nil ||
				!reflect.DeepEqual(*manifest.ContextRefs, refs.RawValues()) {
				t.Fatalf("%s interrupted=%t: stored manifest %+v, %v", name, interrupted, manifest, err)
			}
			run, _ := ports.NewPublicationRun(root, candidate.SessionID(), candidate.RunID())
			if _, err := service.Recover(ctx, run); err != nil {
				t.Fatalf("%s: recover: %v", name, err)
			}
			if recovered, err := os.ReadFile(path); err != nil || string(recovered) != string(stored) {
				t.Fatalf("%s: recovery changed the stored manifest", name)
			}
		}
	}
}

// TestContextRefsOrdinaryRecoveryGate is the ValidateOrdinaryRecovery part of
// I-10 classes 4 and 5, over the paired v6 and v7 examples. A stored record
// with a tampered recovery binding or a changed index version does not reach
// this gate in production: every member is bound by digest to the manifest,
// whose digest the receipt and journal checks verify first. The gate is
// therefore given coherent inputs: each mutation rebinds the digests the gate
// itself checks, so only the decision under test can reject it.
func TestContextRefsOrdinaryRecoveryGate(t *testing.T) {
	catalog := builtin.NewCatalog()
	read := func(name string) []byte {
		t.Helper()
		id, err := ports.ParseAssetID("example:" + name + ".valid.json")
		if err != nil {
			t.Fatal(err)
		}
		_, raw, err := catalog.Read(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	object := func(raw []byte) map[string]any {
		t.Helper()
		var value map[string]any
		if err := json.Unmarshal(raw, &value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	support := read("selective-recovery.v1")
	doc, err := coreapp.DecodeSelectiveRecovery(support)
	if err != nil {
		t.Fatal(err)
	}
	session, _ := domain.ParseSessionID(doc.SessionID)
	runID, _ := domain.ParseRunID(doc.RunID)
	root, _ := ports.NewAnchoredRoot("/project")
	run, err := ports.NewPublicationRun(root, session, runID)
	if err != nil {
		t.Fatal(err)
	}
	attemptID := doc.Execution.Invocations[0].AttemptID
	status := encode(artifactwire.AttemptStatus{SchemaVersion: "mulgae-attempt-status.v1", AttemptID: attemptID,
		Invocations: []artifactwire.AttemptInvocationStatus{{Sequence: 1, Purpose: "initial", State: "succeeded", Artifacts: []artifactwire.AttemptStatusArtifact{}}}})
	validator := retainedSchema(t)
	for _, manifestName := range []string{"run-manifest.v6", "run-manifest.v7"} {
		for _, test := range []struct {
			name   string
			mutate func(final, manifest, index map[string]any, recovery *[]byte)
			want   string
		}{
			{"intact", nil, ""},
			{"class 4 pointer digest", func(final, manifest, _ map[string]any, _ *[]byte) {
				pointer := map[string]any{"path": artifactwire.SelectiveRecoveryPath, "sha256": "sha256:" + strings.Repeat("0", 64)}
				final["recovery_support"], manifest["recovery_support"] = pointer, pointer
			}, "invalid ordinary recovery support pointer"},
			{"class 4 final and manifest bindings differ", func(_, manifest, _ map[string]any, _ *[]byte) {
				manifest["recovery_support"] = map[string]any{"path": artifactwire.SelectiveRecoveryPath, "sha256": "sha256:" + strings.Repeat("0", 64)}
			}, "invalid ordinary recovery descriptors"},
			{"class 4 support bytes", func(_, _, _ map[string]any, recovery *[]byte) {
				*recovery = append([]byte(" "), *recovery...)
			}, "ordinary recovery support is missing or changed"},
			{"class 5 index v4", func(_, _, index map[string]any, _ *[]byte) {
				index["schema_version"] = artifactwire.SupportIndexV4
			}, "invalid ordinary recovery descriptors"},
			{"class 5 index v6", func(_, _, index map[string]any, _ *[]byte) {
				index["schema_version"] = artifactwire.SupportIndexV6
			}, "invalid ordinary recovery descriptors"},
		} {
			t.Run(manifestName+"/"+test.name, func(t *testing.T) {
				final, manifest, index := object(read("review-artifact.v6")), object(read(manifestName)), object(read("run-support-index.v5"))
				recovery := append([]byte(nil), support...)
				if test.mutate != nil {
					test.mutate(final, manifest, index, &recovery)
				}
				indexBytes := encode(index)
				manifest["composite_identity"].(map[string]any)["support_index"].(map[string]any)["sha256"] = coreapp.RecoveryDigest(indexBytes)
				readMember := func(path string) ([]byte, error) {
					if path == artifactwire.RunPath(doc.SessionID, doc.RunID, artifactwire.AttemptPath(attemptID, "status.json")) {
						return status, nil
					}
					return recovery, nil
				}
				bound, err := coreapp.ValidateOrdinaryRecovery(t.Context(), validator, run, encode(final), encode(manifest), indexBytes, readMember)
				if test.want == "" {
					if err != nil || bound == nil {
						t.Fatalf("intact %s rejected: %v", manifestName, err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("want %q, got %v", test.want, err)
				}
			})
		}
	}
}
