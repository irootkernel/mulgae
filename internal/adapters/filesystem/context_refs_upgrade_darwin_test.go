//go:build darwin && arm64

package filesystem

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// writeLegacyCompanionStatus writes the runtime run status v4 a release
// before context refs left for an interrupted run: the writer's document
// without the six admission members.
func writeLegacyCompanionStatus(t *testing.T, root string, run ports.PublicationRun, state domain.RunState) []byte {
	t.Helper()
	runPath := writeCleanupDiagnosticFixture(t, root, run.SessionID().String(), run.RunID().String(), state, cleanupP2CompletedAt, "")
	path := filepath.Join(runPath, "status.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{"context_refs", "parent_run_id", "scope", "base_oid", "head_oid", "head_state"} {
		delete(document, member)
	}
	document["schema_version"] = ports.RuntimeDiagnosticRunStatusSchemaV4
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	return encoded
}

// assertLegacyCompanionStatus checks that a run status v4 companion survived
// adoption byte-for-byte and that both status readers still decode it as
// recording no admission.
func assertLegacyCompanionStatus(t *testing.T, root string, run ports.PublicationRun, want []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "diagnostics", run.SessionID().String(), run.RunID().String(), "status.json"))
	if err != nil || !bytes.Equal(raw, want) {
		t.Fatalf("adoption changed the v4 companion status: %v", err)
	}
	decoded, err := decodeDiagnosticRunStatus(raw, run.SessionID(), run.RunID())
	if err != nil || !decoded.Admission().Equal(ports.UnknownRunAdmission()) {
		t.Fatalf("v4 companion status is unreadable after adoption: %v", err)
	}
	if _, err := decodeCleanupDiagnosticStatus(raw, run.SessionID(), run.RunID()); err != nil {
		t.Fatalf("cleanup cannot read the v4 companion status: %v", err)
	}
}

// TestIntegrationContextRefsPreUpgradeOrdinaryAdoption is the ordinary part
// of I-3. An ordinary publication that a release before context refs left
// interrupted (manifest v6 visible but not durable, runtime run status v4) is
// adopted and committed after the upgrade with its stored bytes, and its v4
// status stays unchanged and readable. A v7 record of this release is adopted
// the same way and keeps the refs it recorded first.
func TestIntegrationContextRefsPreUpgradeOrdinaryAdoption(t *testing.T) {
	refs, err := domain.ParseContextRefs([]string{"aq:test:ref:2", "aq:test:ref:1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		fixture func(*testing.T) publicationStoreTestFixture
		version string
		refs    []string
	}{
		{"v6 with v4 status", canonicalV6StoreFixture, artifactwire.RunManifestV6, nil},
		{"v7 with refs", func(t *testing.T) publicationStoreTestFixture { return canonicalOrdinaryStoreFixture(t, &refs) }, artifactwire.RunManifestV7, refs.RawValues()},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()
			fixture := test.fixture(t)
			prepared := prepareOrdinaryFixture(t, fixture)
			installUndurableOrdinaryEpoch(t, fixture, prepared)
			var legacyStatus []byte
			if test.refs == nil {
				legacyStatus = writeLegacyCompanionStatus(t, fixture.root, fixture.run, domain.RunRunning)
			}
			store, service := restartOrdinaryFixture(t, fixture)
			result, err := service.Recover(ctx, fixture.run)
			if err != nil || result.Decision().Authority() != domain.PublicationAuthorityP2 {
				t.Fatalf("pre-upgrade record was not adopted: %v", err)
			}
			read, err := ports.NewReadCommittedSnapshotRequest(fixture.run, publicationMaximumReadBytes)
			if err != nil {
				t.Fatal(err)
			}
			snapshot, err := store.ReadCommittedSnapshot(ctx, read.ForExactInspection())
			if err != nil || !bytes.Equal(snapshot.Manifest().Bytes(), fixture.composite.Manifest().Bytes()) {
				t.Fatalf("adoption changed the stored manifest: %v", err)
			}
			var manifest struct {
				SchemaVersion string    `json:"schema_version"`
				ContextRefs   *[]string `json:"context_refs"`
			}
			if err := json.Unmarshal(snapshot.Manifest().Bytes(), &manifest); err != nil || manifest.SchemaVersion != test.version ||
				(test.refs == nil) != (manifest.ContextRefs == nil) || test.refs != nil && !bytes.Equal(mustJSON(t, *manifest.ContextRefs), mustJSON(t, test.refs)) {
				t.Fatalf("committed manifest = %+v, %v", manifest, err)
			}
			if legacyStatus != nil {
				assertLegacyCompanionStatus(t, fixture.root, fixture.run, legacyStatus)
			}
		})
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
