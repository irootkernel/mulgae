package publication

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func livePublicationEmptyTarget(t *testing.T) ports.LiveSourceTarget {
	t.Helper()
	selector, err := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	if err != nil {
		t.Fatal(err)
	}
	target, err := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, ports.GitObjectID{}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func livePublicationNoChange(t *testing.T) PreparedLiveCandidate {
	t.Helper()
	base := retainedLiveCandidate(t, false)
	target := livePublicationEmptyTarget(t)
	identity, err := evidence.NewLiveSourceIdentity(target)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := PrepareLiveNoChangeCandidate(base.SessionID(), base.RunID(), target, []domain.Role{domain.RoleLogic, domain.RoleSecurity}, domain.SeverityHigh, LiveProductionProvenance{
		BuildProduct: "mulgae", BuildVersion: "test", BuildCommit: "0123456789abcdef", SourceIdentitySHA256: identity.SHA256(), SourceTerminalReceipt: "source-terminal:v1:sha256:" + strings.Repeat("b", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	return candidate
}

func TestLiveNoChangeBuildUsesSourceMetadataWithoutCapturedContent(t *testing.T) {
	candidate := livePublicationNoChange(t)
	validator := &publicationTestValidator{}
	bundle, err := candidate.Build(context.Background(), validator, publicationTestReviewID(t), publicationTestTime(), 1)
	if err != nil {
		t.Fatal(err)
	}
	var final finalReviewWire
	var manifest runManifestWire
	if err := unmarshalCanonicalPublicationRecord(bundle.Final().Bytes(), &final, "final"); err != nil {
		t.Fatal(err)
	}
	if err := unmarshalCanonicalPublicationRecord(bundle.Manifest().Bytes(), &manifest, "manifest"); err != nil {
		t.Fatal(err)
	}
	if final.SchemaVersion != "mulgae-review-artifact.v6" || manifest.SchemaVersion != "mulgae-run-manifest.v7" || manifest.QualificationBlocks == nil || len(*manifest.QualificationBlocks) != 0 || final.Target.ContentSHA256 != "" || manifest.Target.ContentSHA256 != "" || final.Target.LiveSource == nil || !final.Target.LiveSource.NoChange {
		t.Fatal("live no-change publication claimed captured contents")
	}
	if final.Provenance.Production != nil || final.Provenance.LiveProduction == nil || len(final.Provenance.LiveProduction.Providers) != 0 || len(manifest.Attempts) != 0 || len(manifest.RoleReports) != 0 || len(final.Findings) != 0 {
		t.Fatal("no-change publication contained capture or provider work")
	}
	for _, data := range [][]byte{bundle.Final().Bytes(), bundle.Manifest().Bytes()} {
		var declaration map[string]json.RawMessage
		if json.Unmarshal(data, &declaration) != nil || string(declaration["requirements_support"]) != "null" {
			t.Fatal("new objective-only publication did not explicitly declare not requested")
		}
		if bytes.Contains(data, []byte("content_sha256")) || bytes.Contains(data, []byte("snapshot_manifest_sha256")) || bytes.Contains(data, []byte("workspace_terminal_receipt")) {
			t.Fatal("live result contained an immutable-source claim")
		}
	}
	if len(validator.ids) != 2 || validator.ids[0].String() != strings.Replace(finalReviewSchemaAsset, ".v1.", ".v5.", 1) || validator.ids[1].String() != strings.Replace(runManifestSchemaAsset, ".v1.", ".v5.", 1) {
		t.Fatal("live format validated against a historical schema")
	}
	if len(bundle.Excerpts()) != 2 {
		t.Fatal("empty selection retained source contents or prompts")
	}
	var index runSupportIndexWire
	if err := json.Unmarshal(bundle.Excerpts()[1].Bytes(), &index); err != nil {
		t.Fatal(err)
	}
	if index.SchemaVersion != "mulgae-run-support-index.v5" || len(index.Artifacts) != 1 {
		t.Fatal("live support index claimed capture support")
	}
	if final.Target.LiveSource.Consistency != "caller_maintained" || final.Target.LiveSource.ReplayAvailability != "unsupported" {
		t.Fatal("mutable consistency or replay claims were lost")
	}
}

func TestLiveCandidateRejectsCapturedMaterialAndBindsSourceClosure(t *testing.T) {
	first := livePublicationNoChange(t)
	second := livePublicationNoChange(t)
	if first.ValidatedCandidateSHA256() == "" || first.ValidatedCandidateSHA256() != second.ValidatedCandidateSHA256() {
		t.Fatal("live candidate identity is not deterministic")
	}
	second.candidate.target.live.provenance.SourceTerminalReceipt = "source-terminal:v1:sha256:" + strings.Repeat("c", 64)
	if !second.Valid() || first.ValidatedCandidateSHA256() == second.ValidatedCandidateSHA256() {
		t.Fatal("source terminal closure did not bind candidate identity")
	}
	second.candidate.capturedArchive = []byte("retired capture")
	if second.Valid() {
		t.Fatal("captured archive entered a live candidate")
	}
	if _, err := second.Build(context.Background(), &publicationTestValidator{}, publicationTestReviewID(t), publicationTestTime(), 1); err == nil {
		t.Fatal("invalid live candidate reached publication")
	}
}

func TestPublicationRejectsMixedCapturedAndLiveTargetAuthority(t *testing.T) {
	for _, field := range []string{"source identity", "production provenance", "missing live source"} {
		t.Run(field, func(t *testing.T) {
			bundle, err := livePublicationNoChange(t).Build(context.Background(), &publicationTestValidator{}, publicationTestReviewID(t), publicationTestTime(), 1)
			if err != nil {
				t.Fatal(err)
			}
			var final finalReviewWire
			var manifest runManifestWire
			if err := json.Unmarshal(bundle.Final().Bytes(), &final); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(bundle.Manifest().Bytes(), &manifest); err != nil {
				t.Fatal(err)
			}
			if err := validatePublicationTargetFormats(final, manifest); err != nil {
				t.Fatalf("valid publication fixture: %v", err)
			}
			switch field {
			case "source identity":
				manifest.Target.ContentSHA256 = "sha256:" + strings.Repeat("a", 64)
			case "production provenance":
				final.Provenance.Production = &productionProvenanceWire{}
			case "missing live source":
				final.Target.LiveSource = nil
			}
			if err := validatePublicationTargetFormats(final, manifest); err == nil {
				t.Fatal("mixed or absent target authority accepted")
			}
		})
	}
}
