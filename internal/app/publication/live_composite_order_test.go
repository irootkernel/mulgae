package publication

import (
	"testing"

	"github.com/irootkernel/mulgae/internal/domain"
)

func TestLiveCompositeFindingIDsUseCanonicalClaimLocation(t *testing.T) {
	firstClaim := preparedEvidence{path: "a.go", lineStart: 20, lineEnd: 21, currentExcerptSHA256: "z"}
	samePathLater := preparedEvidence{path: "a.go", lineStart: 33, lineEnd: 34, currentExcerptSHA256: "a"}
	otherPath := preparedEvidence{path: "a.go", lineStart: 28, lineEnd: 29, currentExcerptSHA256: "a"}
	values := make([]domain.Finding, 0, 2)
	input := make([]compositeFinding, 0, 2)
	add := func(title string, primary, digestFirst preparedEvidence) {
		t.Helper()
		value, err := domain.NewFinding(domain.FindingInput{
			Severity: domain.SeverityHigh, Path: primary.path, LineStart: primary.lineStart,
			Role: domain.RoleLogic, ProviderInstance: "zcode-logic", Title: title, Description: "description",
			Recommendation: "recommendation", Confidence: domain.ConfidenceHigh, Lifecycle: domain.FindingOpen,
			EvidenceState: domain.EvidenceUnverified, NormalizedRuleCategory: title, NormalizedEvidenceRegion: primary.path,
		})
		if err != nil {
			t.Fatal(err)
		}
		values = append(values, value)
		items := []preparedEvidence{primary, digestFirst}
		if err := canonicalizePreparedEvidence(items); err != nil || items[0].path != digestFirst.path || items[0].lineStart != digestFirst.lineStart {
			t.Fatalf("fixture is not digest-first: %v (%v)", items, err)
		}
		finding := finalFindingWire{Title: title, Severity: string(value.Severity()), Fingerprint: value.Fingerprint()}
		for _, item := range items {
			finding.Evidence = append(finding.Evidence, findingEvidenceWire{Current: currentEvidenceWire{
				Path: item.path, LineStart: item.lineStart, LineEnd: item.lineEnd, CurrentExcerptSHA256: item.currentExcerptSHA256,
			}})
		}
		input = append(input, compositeFinding{finding: finding})
	}
	add("later location", preparedEvidence{path: "a.go", lineStart: 25, lineEnd: 26, currentExcerptSHA256: "z"}, otherPath)
	add("earlier location", firstClaim, samePathLater)
	want, err := domain.OrderAndAssignFindings(values)
	if err != nil {
		t.Fatal(err)
	}
	orderCompositeFindings(input)
	for i, row := range input {
		if row.compositeID != want[i].ID() || row.finding.Title != want[i].Title() {
			t.Fatalf("composite %s (%s), ordinary %s (%s)", row.compositeID, row.finding.Title, want[i].ID(), want[i].Title())
		}
	}
}
