//go:build darwin && arm64

package filesystem

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/export"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
)

func TestIntegrationLiveCompositeBinaryObservationsAndCanonicalFindings(t *testing.T) {
	fixture := newLiveCompositeStoreFixture(t)
	pin, _, _ := fixture.prepare(t)
	fixture.writeJournal(t, domain.JournalContentValidated)
	ctx, run := t.Context(), fixture.child
	result, err := fixture.publisher.Recover(ctx, run)
	if err != nil || result.Decision().Authority() != domain.PublicationAuthorityP2 {
		t.Fatalf("commit child: %v", err)
	}
	if err := pin.Settle(ctx); err != nil {
		t.Fatal(err)
	}
	service, err := query.NewService(fixture.store, fixture.schema, publicationMaximumReadBytes)
	if err != nil {
		t.Fatal(err)
	}
	committed, err := service.ReadCommitted(ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := service.LiveCompositeReceipt(ctx, run, committed.FinalSHA256())
	if err != nil {
		t.Fatal(err)
	}
	findings := committed.Findings()
	origins := committed.LiveFindingOrigins()
	if len(findings) != 2 || findings[0].ID() != "F001" || findings[0].Role() != domain.RoleSecurity ||
		findings[1].ID() != "F002" || findings[1].Role() != domain.RoleLogic ||
		origins["F002"].FindingBindings[0].OriginFindingID != "F001" {
		t.Fatalf("findings did not normalize in severity order: %v", findings)
	}
	live, ok := committed.LiveSource()
	if !ok || len(live.BinaryEvidence) != 2 {
		t.Fatalf("missing coexisting raster observations: %+v", live.BinaryEvidence)
	}
	if _, err := service.ReadSourceImage(ctx, run, fixture.binding, live.Identity.SHA256(), "worktree", "figure.png", query.ContentContinuation{}); !errors.Is(err, query.ErrCursorMismatch) {
		t.Fatalf("ambiguous path returned an image: %v", err)
	}
	imageBytes := map[string][]byte{publicationSHA256(fixture.oldPNG): fixture.oldPNG, publicationSHA256(fixture.newPNG): fixture.newPNG}
	for _, image := range live.BinaryEvidence {
		chunk, err := service.ReadSourceImage(ctx, run, fixture.binding, live.Identity.SHA256(), image.Side, image.Path,
			query.ContentContinuation{PublicationReceipt: receipt.String(), ContentSHA256: image.SHA256})
		if err != nil {
			t.Fatal(err)
		}
		content, err := base64.StdEncoding.DecodeString(chunk.Content)
		if err != nil || !bytes.Equal(content, imageBytes[image.SHA256]) {
			t.Fatalf("receipt-bound path returned the wrong observation: %v", err)
		}
	}
	assertCompositeCLIExport(t, fixture, committed, receipt, imageBytes)

	for _, relative := range []string{
		"excerpts/" + artifactwire.FindingName("F002"),
		"excerpts/" + artifactwire.EvidenceExcerptName("F002", 1),
		artifactwire.LiveOriginReceiptPath("logic"),
	} {
		assertDamagedCompositeCopyFails(t, fixture, service, artifactwire.RunPath(run.SessionID().String(), run.RunID().String(), relative))
	}
	for _, image := range live.BinaryEvidence {
		assertDamagedCompositeCopyFails(t, fixture, service, image.ArtifactPath)
	}
}

func assertCompositeCLIExport(t *testing.T, fixture liveCompositeStoreFixture, review query.CommittedReview, receipt domain.PublicationReceipt, images map[string][]byte) {
	t.Helper()
	binary := os.Getenv("MULGAE_E2E_BINARY")
	if binary == "" {
		binary = filepath.Join(t.TempDir(), "mulgae")
		build := exec.CommandContext(t.Context(), "./dev", "go", "build", "-o", binary, ".")
		build.Dir = "../../.."
		if output, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build mulgae export CLI: %v (%s)", err, output)
		}
	}
	project := filepath.Dir(fixture.child.Root().String())
	command := exec.CommandContext(t.Context(), binary, "export", "--run", review.RunID().String(), "--output-path", "redacted.zip", "--output", "json")
	command.Dir = project
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("mulgae export: %v (%s)", err, output)
	}
	bundle, err := os.ReadFile(filepath.Join(project, "redacted.zip"))
	if err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := os.ReadFile(filepath.Join(project, "redacted.manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(bundle), int64(len(bundle)))
	if err != nil {
		t.Fatal(err)
	}
	member := func(path string) []byte {
		t.Helper()
		file, err := archive.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(file)
		if err := errors.Join(readErr, file.Close()); err != nil {
			t.Fatal(err)
		}
		return body
	}
	decode := func(raw []byte, into any) {
		t.Helper()
		if err := json.Unmarshal(raw, into); err != nil {
			t.Fatal(err)
		}
	}
	var manifest export.ExportManifest
	decode(manifestBytes, &manifest)
	if manifest.SchemaVersion != "mulgae-export-manifest.v2" || manifest.ImmutableSource.RunID != review.RunID().String() ||
		manifest.ImmutableSource.ReviewArtifactRef.SHA256 != review.FinalSHA256() ||
		manifest.Bundle.SHA256 != publicationSHA256(bundle) || manifest.Bundle.MemberCount != len(archive.File) {
		t.Fatalf("export manifest does not bind the verified composite: %+v", manifest)
	}
	boundMembers := make(map[string]string, len(manifest.Members))
	for _, item := range manifest.Members {
		boundMembers[item.Path] = item.SHA256
	}
	var findings []export.Finding
	var evidence []export.Evidence
	decode(member("findings.json"), &findings)
	decode(member("evidence.json"), &evidence)
	if len(findings) != 2 || len(evidence) != 2 {
		t.Fatalf("export lost finding origins: %d findings, %d evidence", len(findings), len(evidence))
	}
	origins := review.LiveFindingOrigins()
	for i, row := range findings {
		origin := origins[row.ID]
		wantReceipt := receipt.String()
		if origin.PublicationReceipt != nil {
			wantReceipt = *origin.PublicationReceipt
		}
		proof := evidence[i]
		if row.ID != review.Findings()[i].ID() || row.Origin == nil || row.Origin.PublicationReceipt != wantReceipt ||
			proof.FindingID != row.ID || proof.SourceRunID != origin.RunID || proof.SourceSessionID != origin.SessionID ||
			proof.SourceReviewID != origin.ReviewID || proof.SourceIdentitySHA256 != origin.SourceIdentitySHA256 ||
			proof.SourceFindingID != origin.FindingBindings[0].OriginFindingID || proof.SourcePublicationReceipt != wantReceipt {
			t.Fatalf("export changed finding %s provenance: %+v %+v", row.ID, row.Origin, proof)
		}
	}
	if evidence[0].SourcePublicationReceipt == evidence[1].SourcePublicationReceipt ||
		evidence[0].SourceIdentitySHA256 != evidence[1].SourceIdentitySHA256 {
		t.Fatal("export lost distinct origin receipts for the shared selection")
	}
	var source struct {
		BinaryEvidence []export.BinaryEvidence `json:"binary_evidence"`
	}
	decode(member("live-source.json"), &source)
	if len(source.BinaryEvidence) != 2 || source.BinaryEvidence[0].ObservationSHA256 == source.BinaryEvidence[1].ObservationSHA256 ||
		source.BinaryEvidence[0].Side != source.BinaryEvidence[1].Side || source.BinaryEvidence[0].Path != source.BinaryEvidence[1].Path {
		t.Fatalf("export lost the two source observations: %+v", source.BinaryEvidence)
	}
	for digest, want := range images {
		name := "evidence/images/sha256-" + strings.TrimPrefix(digest, "sha256:") + ".png"
		if data := member(name); !bytes.Equal(data, want) || boundMembers[name] != digest {
			t.Fatalf("ZIP lost or rebound %s", name)
		}
	}
}

func assertDamagedCompositeCopyFails(t *testing.T, fixture liveCompositeStoreFixture, service *query.Service, relative string) {
	t.Helper()
	path := filepath.Join(fixture.child.Root().String(), relative)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(bytes.Clone(original), 0), 0600); err != nil {
		t.Fatal(err)
	}
	_, rejected := service.ReadCommitted(t.Context(), fixture.child)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if rejected == nil {
		t.Fatalf("verified read accepted damaged support %s", relative)
	}
}
