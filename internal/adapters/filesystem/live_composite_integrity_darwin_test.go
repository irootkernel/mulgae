//go:build darwin && arm64

package filesystem

import (
	"encoding/json"
	"strings"
	"testing"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestIntegrationLiveCompositeRejectsRehashedSupport(t *testing.T) {
	fixture := newLiveCompositeStoreFixture(t)
	readBundle := func(relative string) []byte {
		t.Helper()
		path := artifactwire.RunPath(fixture.child.SessionID().String(), fixture.child.RunID().String(), relative)
		for _, member := range fixture.bundle.SupportArtifacts() {
			if member.Path().String() == path {
				return member.Bytes()
			}
		}
		t.Fatalf("fixture omitted %s", relative)
		return nil
	}
	for _, name := range []string{"cross-role-finding", "cross-attempt-origin", "retained-outcome"} {
		t.Run(name, func(t *testing.T) {
			run := fixture.child
			prefix := artifactwire.RunPath(run.SessionID().String(), run.RunID().String(), "")
			final := liveCompositeObject(t, fixture.bundle.Final().Bytes())
			manifest := liveCompositeObject(t, fixture.bundle.Manifest().Bytes())
			recovery := liveCompositeObject(t, readBundle(artifactwire.SelectiveRecoveryPath))
			index := liveCompositeObject(t, readBundle(artifactwire.SupportIndexPath))
			support := make(map[string][]byte)
			for _, member := range fixture.bundle.SupportArtifacts() {
				support[member.Path().String()] = member.Bytes()
			}
			bind := func(relative string, data []byte) {
				t.Helper()
				path := prefix + relative
				if _, exists := support[path]; !exists {
					t.Fatalf("cannot rebind missing support %s", path)
				}
				support[path] = data
				for _, ref := range index["artifacts"].([]any) {
					row := ref.(map[string]any)
					if row["path"] == path {
						row["sha256"] = publicationSHA256(data)
						return
					}
				}
				t.Fatalf("missing index entry for %s", path)
			}
			want := ""
			parent := *fixture.material
			switch name {
			case "cross-role-finding":
				findings := final["findings"].([]any)
				local, retained := findings[0].(map[string]any), findings[1].(map[string]any)
				local["role"], local["provider_instance"] = retained["role"], retained["provider_instance"]
				local["evidence"].([]any)[0].(map[string]any)["source"] = retained["evidence"].([]any)[0].(map[string]any)["source"]
				bind("excerpts/"+artifactwire.FindingName("F001"), cleanupJSON(t, local))
				want = "invalid normalized composite finding"
			case "cross-attempt-origin":
				composition := final["live_composition"].(map[string]any)
				origins := composition["origins"].([]any)
				retained, local := origins[0].(map[string]any), origins[1].(map[string]any)
				retained["attempt_id"], retained["execution_receipt"] = local["attempt_id"], local["execution_receipt"]
				final["role_outcomes"].([]any)[0].(map[string]any)["attempt_id"] = local["attempt_id"]
				manifest["role_reports"].([]any)[0].(map[string]any)["attempt_id"] = local["attempt_id"]
				manifest["live_composition"], recovery["live_composition"] = composition, composition
				recoveryBytes := cleanupJSON(t, recovery)
				bind(artifactwire.SelectiveRecoveryPath, recoveryBytes)
				ref := final["recovery_support"].(map[string]any)
				ref["sha256"] = publicationSHA256(recoveryBytes)
				manifest["recovery_support"] = ref
				want = "rebound a retained role origin"
			case "retained-outcome":
				original := liveCompositeObject(t, parent.Final)
				original["role_outcomes"].([]any)[0].(map[string]any)["outcome"] = "degraded"
				parent.Final = cleanupJSON(t, original)
				want = "changed retained role outcome"
			}
			indexBytes := cleanupJSON(t, index)
			manifest["composite_identity"].(map[string]any)["support_index"].(map[string]any)["sha256"] = publicationSHA256(indexBytes)
			finalBytes, manifestBytes := cleanupJSON(t, final), cleanupJSON(t, manifest)
			read := func(path string) ([]byte, error) { return support[path], nil }
			var err error
			if name == "cross-role-finding" {
				var original struct {
					Findings []json.RawMessage `json:"findings"`
				}
				if err := json.Unmarshal(fixture.bundle.Final().Bytes(), &original); err != nil {
					t.Fatal(err)
				}
				original.Findings[0] = cleanupJSON(t, final["findings"].([]any)[0])
				finalBytes = rewriteLiveCompositeMember(t, fixture.bundle.Final().Bytes(), "findings", original.Findings)
				_, err = coreapp.ValidateLiveCompositeSupport(t.Context(), fixture.schema, run, finalBytes, manifestBytes, indexBytes, read)
			} else {
				err = coreapp.CompareLiveCompositeCopies(&parent, finalBytes, manifestBytes, func(path string) ([]byte, error) {
					return read(prefix + path)
				})
			}
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("expected %q for internally rehashed support; got %v", want, err)
			}
		})
	}
}

func TestIntegrationLiveCompositeRejectsRehashedLineageParent(t *testing.T) {
	fixture := newLiveCompositeStoreFixture(t)
	fixture.prepare(t)
	bundle, run := fixture.bundle, fixture.child
	edge := liveCompositeObject(t, bundle.LineageEdge().Bytes())
	edge["parent_run_id"] = "r_019f596a-cfe4-7c9c-b82e-7149158243de"
	edgeBytes := cleanupJSON(t, edge)
	edgeDigest := publicationSHA256(edgeBytes)

	final := liveCompositeObject(t, bundle.Final().Bytes())
	final["immutable_lineage"].(map[string]any)["lineage_edge_sha256"] = edgeDigest
	finalBytes := rewriteLiveCompositeMember(t, bundle.Final().Bytes(), "immutable_lineage", final["immutable_lineage"])
	finalDigest := publicationSHA256(finalBytes)

	manifest := liveCompositeObject(t, bundle.Manifest().Bytes())
	manifest["immutable_lineage"] = final["immutable_lineage"]
	manifest["composite_identity"].(map[string]any)["lineage_edge"].(map[string]any)["sha256"] = edgeDigest
	for _, key := range []string{"expected_staged", "expected_final"} {
		manifest["recovery_journal"].(map[string]any)[key].(map[string]any)["sha256"] = finalDigest
	}
	manifest["final_review"].(map[string]any)["sha256"] = finalDigest
	manifestBytes := cleanupJSON(t, manifest)
	manifestDigest := publicationSHA256(manifestBytes)

	epoch := liveCompositeObject(t, bundle.Epoch().Record().Bytes())
	epoch["manifest"].(map[string]any)["sha256"] = manifestDigest
	epoch["lineage_edge"].(map[string]any)["sha256"] = edgeDigest
	epoch["final_review"].(map[string]any)["sha256"] = finalDigest
	epochBytes := cleanupJSON(t, epoch)

	original := bundle.Final().Identity()
	identity, err := ports.NewFinalReviewIdentity(original.ReviewID(), original.Path(), finalDigest)
	if err != nil {
		t.Fatal(err)
	}
	record := func(path ports.SafeRelativePath, body []byte) ports.ImmutablePublicationArtifact {
		t.Helper()
		artifact, err := ports.NewImmutablePublicationArtifact(path, publicationSHA256(body), body)
		if err != nil {
			t.Fatal(err)
		}
		return artifact
	}
	rehashedEpoch, err := ports.NewPublicationEpoch(bundle.Epoch().Value(), record(bundle.Epoch().Record().Path(), epochBytes))
	if err != nil {
		t.Fatal(err)
	}
	req, err := ports.NewCommitCompositeRequest(run, identity, record(bundle.Manifest().Path(), manifestBytes), record(bundle.LineageEdge().Path(), edgeBytes), rehashedEpoch)
	if err != nil {
		t.Fatal(err)
	}
	assertRejected := func(path string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "lineage edge differs from its immediate parent") {
			t.Fatalf("%s did not verify the exact parent: %v", path, err)
		}
	}
	assertRejected("writer", fixture.store.validateCompositePayload(t.Context(), req, finalBytes))

	manifestFacts, err := parsePublicationManifestFacts(manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	file := func(data []byte) publicationFile {
		return publicationFile{bytes: data, sha256: publicationSHA256(data)}
	}
	_, err = fixture.store.validateCommittedSnapshot(
		t.Context(),
		run,
		identity.ReviewID(),
		identity.Path(),
		manifestFacts,
		domain.OperationalExitCode(manifestFacts.exitCode),
		file(finalBytes),
		file(manifestBytes),
		req.LineageEdge(),
		req.Epoch(),
	)
	assertRejected("reader", err)
}

func liveCompositeObject(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var output map[string]any
	if err := json.Unmarshal(raw, &output); err != nil {
		t.Fatal(err)
	}
	return output
}

func rewriteLiveCompositeMember(t *testing.T, raw []byte, name string, value any) []byte {
	t.Helper()
	var document map[string]json.RawMessage
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	document[name] = cleanupJSON(t, value)
	return cleanupJSON(t, document)
}
