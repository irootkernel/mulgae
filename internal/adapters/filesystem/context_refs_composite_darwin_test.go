//go:build darwin && arm64

package filesystem

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/publication"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
)

// TestIntegrationContextRefsCompositeWriter is U-7 for the composite writer
// and the composite part of U-7b: the resume composite records its own refs
// (or []) in composite v4 on both the direct publish and the interrupted
// path that recovery adopts, and its digest changes only with the refs.
func TestIntegrationContextRefsCompositeWriter(t *testing.T) {
	two, err := domain.ParseContextRefs([]string{"aq:test:resume:2", "aq:test:resume:1"})
	if err != nil {
		t.Fatal(err)
	}
	for name, refs := range map[string]domain.ConstrainedContextRefs{"empty": {}, "two": two} {
		for _, adopted := range []bool{false, true} {
			fixture := newLiveCompositeStoreFixtureWithRefs(t, refs)
			var manifest struct {
				SchemaVersion string    `json:"schema_version"`
				ContextRefs   *[]string `json:"context_refs"`
			}
			if err := json.Unmarshal(fixture.bundle.Manifest().Bytes(), &manifest); err != nil || manifest.SchemaVersion != artifactwire.CompositeRunManifestV4 ||
				manifest.ContextRefs == nil || !reflect.DeepEqual(*manifest.ContextRefs, refs.RawValues()) {
				t.Fatalf("%s built manifest = %+v, %v", name, manifest, err)
			}
			ctx, run := t.Context(), fixture.child
			if adopted {
				pin, _, prepared := fixture.prepare(t)
				installCompositeFixtureEpoch(t, fixture, prepared)
				if err := pin.Close(); err != nil {
					t.Fatal(err)
				}
				_, restartedPublisher, _ := fixture.restart(t)
				if _, err := restartedPublisher.Recover(ctx, run); err != nil {
					t.Fatalf("%s: adopt interrupted composite: %v", name, err)
				}
			} else {
				pin := fixture.preparePin(t)
				if _, err := fixture.publisher.PublishLiveCompositeObserved(ctx, run.Root(), fixture.candidate, nil); err != nil {
					t.Fatalf("%s: publish composite: %v", name, err)
				}
				if err := pin.Settle(ctx); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(run.Root().String(), filepath.FromSlash(artifactwire.RunPath(run.SessionID().String(), run.RunID().String(), artifactwire.ManifestPath)))
			stored, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			committed := manifest
			committed.ContextRefs = nil
			if err := json.Unmarshal(stored, &committed); err != nil || committed.SchemaVersion != artifactwire.CompositeRunManifestV4 ||
				committed.ContextRefs == nil || !reflect.DeepEqual(*committed.ContextRefs, refs.RawValues()) {
				t.Fatalf("%s adopted=%t: committed manifest = %+v, %v", name, adopted, committed, err)
			}
		}
	}
	fixture := newLiveCompositeStoreFixture(t)
	prepare := func(refs domain.ConstrainedContextRefs) string {
		t.Helper()
		candidate, err := publication.PrepareLiveComposite(fixture.pending, *fixture.material, fixture.execution, nil, validation.RequirementResults{}, &refs)
		if err != nil {
			t.Fatal(err)
		}
		return candidate.ValidatedCandidateSHA256()
	}
	reversed, _ := domain.ParseContextRefs([]string{"aq:test:resume:1", "aq:test:resume:2"})
	none, again, first, second := prepare(domain.ConstrainedContextRefs{}), prepare(domain.ConstrainedContextRefs{}), prepare(two), prepare(reversed)
	if none != fixture.candidate.ValidatedCandidateSHA256() || none != again || none == first || first == second || first != prepare(two) {
		t.Fatalf("composite digest is not bound to the ref list: [] %s two %s reversed %s", none, first, second)
	}
}
