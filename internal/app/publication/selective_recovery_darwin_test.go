//go:build darwin && arm64

package publication

import (
	"encoding/json"
	"testing"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestSelectiveRecoveryBundle(t *testing.T) {
	t.Run("v6 no-change golden fields", func(t *testing.T) {
		candidate, err := WithSelectiveRecovery(retainedLiveNoChange(t), nil)
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := candidate.Build(t.Context(), retainedSchema(t), publicationIssuedReviewID(t), publicationTestTime(), 1)
		if err != nil {
			t.Fatal(err)
		}
		for index, raw := range [][]byte{bundle.Final().Bytes(), bundle.Manifest().Bytes()} {
			var member struct {
				SchemaVersion string          `json:"schema_version"`
				Recovery      json.RawMessage `json:"recovery_support"`
			}
			expected := []string{artifactwire.ReviewArtifactV6, artifactwire.RunManifestV6}[index]
			if err := json.Unmarshal(raw, &member); err != nil || member.SchemaVersion != expected || string(member.Recovery) != "null" {
				t.Fatalf("wrong v6 no-change fields: %#v / %v", member, err)
			}
		}
		for _, member := range bundle.SupportArtifacts() {
			session, run := candidate.SessionID(), candidate.RunID()
			switch member.Path().String() {
			case artifactwire.RunPath(session.String(), run.String(), artifactwire.SupportIndexPath):
				var index artifactwire.SupportIndex
				if err := json.Unmarshal(member.Bytes(), &index); err != nil || index.SchemaVersion != artifactwire.SupportIndexV5 {
					t.Fatalf("wrong support version: %v", err)
				}
			case artifactwire.RunPath(session.String(), run.String(), artifactwire.SelectiveRecoveryPath):
				t.Fatal("no-change candidate retained execution metadata")
			}
		}
	})
	t.Run("paired ordinary metadata and immutable bindings", func(t *testing.T) {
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
		final, manifest, index, support := read("review-artifact.v6"), read("run-manifest.v6"), read("run-support-index.v5"), read("selective-recovery.v1")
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
		status, err := json.Marshal(artifactwire.AttemptStatus{SchemaVersion: "mulgae-attempt-status.v1", AttemptID: attemptID,
			Invocations: []artifactwire.AttemptInvocationStatus{{Sequence: 1, Purpose: "initial", State: "succeeded", Artifacts: []artifactwire.AttemptStatusArtifact{}}}})
		if err != nil {
			t.Fatal(err)
		}
		readMember := func(path string) ([]byte, error) {
			if path == artifactwire.RunPath(doc.SessionID, doc.RunID, artifactwire.AttemptPath(attemptID, "status.json")) {
				return status, nil
			}
			return support, nil
		}
		validator := retainedSchema(t)
		bound, err := coreapp.ValidateOrdinaryRecovery(t.Context(), validator, run, final, manifest, index, readMember)
		if err != nil || bound.Source.Count == nil || *bound.Source.Count != 1 {
			t.Fatalf("valid support example rejected: %v", err)
		}
		if _, err := coreapp.ValidateOrdinaryRecovery(t.Context(), validator, run, final, manifest, index, func(string) ([]byte, error) { return []byte("{}"), nil }); err == nil {
			t.Fatal("replaced support accepted")
		}
	})
}
