package export

import (
	"bytes"
	"errors"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestLiveCompositeMixedOriginExport(t *testing.T) {
	raster := []byte{137, 80, 78, 71, 13, 10, 26, 10, 0}
	source := liveExportProjection(t, raster, "image/png", "figure.png")
	source.Review.SchemaVersion = artifactwire.CompositeReviewArtifactV3
	source.Run.SchemaVersion = artifactwire.CompositeRunManifestV3
	source.SchemaVersions = []string{source.Review.SchemaVersion, source.Run.SchemaVersion}
	source.CurrentIdentity = CurrentIdentity{SourceIdentitySHA256: source.LiveSource.Identity.SHA256()}
	origin := FindingOrigin{
		SessionID: "s_018f0d1a-0000-7000-8000-000000000011", RunID: "r_018f0d1a-0000-7000-8000-000000000012",
		ReviewID: "018f0d1a-0000-7000-8000-000000000013", FindingID: "F8",
		SourceSHA256: source.CurrentIdentity.SourceIdentitySHA256, PublicationReceipt: testHash("a"),
	}
	source.Findings[0].Origin = &origin
	current := source.Findings[0]
	current.ID, current.Role = "F9", "security"
	current.Origin = &FindingOrigin{
		SessionID: source.SessionID, RunID: source.RunID, ReviewID: source.ReviewID, FindingID: current.ID,
		SourceSHA256: source.CurrentIdentity.SourceIdentitySHA256, PublicationReceipt: testHash("b"),
	}
	source.Findings = append(source.Findings, current)
	item := &source.Evidence[0]
	second := *item
	item.SourceSessionID, item.SourceRunID, item.SourceReviewID = origin.SessionID, origin.RunID, origin.ReviewID
	item.SourceFindingID, item.SourcePublicationReceipt = origin.FindingID, origin.PublicationReceipt
	second.FindingID, second.SourceFindingID, second.SourcePublicationReceipt = current.ID, current.ID, current.Origin.PublicationReceipt
	source.SourceIdentity = SourceIdentity{
		SessionID: origin.SessionID, RunID: origin.RunID, ReviewID: origin.ReviewID, FindingID: origin.FindingID,
		SourceIdentitySHA256: origin.SourceSHA256, SourceExcerptSHA256: item.SourceExcerptSHA256,
	}
	source.Evidence = append(source.Evidence, second)
	source.BinaryEvidence[0].ObservationSHA256 = testHash("c")
	source.LiveSource.BinaryEvidence[0].ObservationSHA256 = testHash("c")
	firstImage := source.BinaryEvidence[0]
	newData := append(bytes.Clone(firstImage.Bytes), 42)
	path, err := ports.NewSafeRelativePath(firstImage.Path)
	if err != nil {
		t.Fatal(err)
	}
	copy, err := ports.NewLiveSourceFile(path, newData, "image/png")
	if err != nil {
		t.Fatal(err)
	}
	newImage := BinaryEvidence{Side: firstImage.Side, Path: firstImage.Path, SHA256: copy.SHA256(), MediaType: firstImage.MediaType, Bytes: copy.Bytes(), ObservationSHA256: testHash("d")}
	source.LiveSource.BinaryEvidence = append(source.LiveSource.BinaryEvidence, evidence.LiveBinaryObservation{
		Side: newImage.Side, Path: newImage.Path, SHA256: newImage.SHA256, MediaType: newImage.MediaType, ByteLength: len(newImage.Bytes), ObservationSHA256: newImage.ObservationSHA256,
	})
	source.BinaryEvidence = append(source.BinaryEvidence, newImage)
	bundle, manifest, err := BuildRedactedBundle(source, validOptions())
	if err != nil {
		t.Fatal(err)
	}
	if manifest.SourceIdentity != source.SourceIdentity || manifest.CurrentIdentity != source.CurrentIdentity {
		t.Fatalf("manifest identity changed: %+v", manifest)
	}
	var exported []Evidence
	decodeBundleMember(t, bundle, "evidence.json", &exported)
	receipts := map[string]string{}
	for _, item := range exported {
		receipts[item.FindingID] = item.SourcePublicationReceipt
	}
	if len(receipts) != 2 || receipts[source.Findings[0].ID] != origin.PublicationReceipt || receipts[current.ID] != current.Origin.PublicationReceipt {
		t.Fatalf("reused and new origins were merged: %#v", receipts)
	}
	want := map[string]bool{imageMemberPath(firstImage): false, imageMemberPath(newImage): false}
	for _, member := range bundle.Members {
		if _, found := want[member.Path]; found {
			want[member.Path] = true
		}
	}
	for path, found := range want {
		if !found {
			t.Fatalf("missing image member %s", path)
		}
	}
	source.Evidence[0].SourcePublicationReceipt = current.Origin.PublicationReceipt
	if _, _, err := BuildRedactedBundle(source, validOptions()); !errors.Is(err, ErrMalformedProjection) {
		t.Fatalf("rebound receipt returned %v", err)
	}
}
