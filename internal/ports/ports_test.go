package ports

import (
	"testing"

	"github.com/irootkernel/mulgae/internal/domain"
)

func TestSafeRelativePathAndGitObjectIDValidation(t *testing.T) {
	if _, err := NewSafeRelativePath("../escape"); err == nil {
		t.Fatal("accepted parent traversal")
	}
	path, err := NewSafeRelativePath("reports/logic.md")
	if err != nil || !path.Valid() || path.String() != "reports/logic.md" {
		t.Fatalf("NewSafeRelativePath() = %q, %v", path, err)
	}
	oid, err := ParseGitObjectID("1111111111111111111111111111111111111111")
	if err != nil || !oid.Valid() {
		t.Fatalf("ParseGitObjectID() = %q, %v", oid, err)
	}
}

func TestPublicationObservationInvariants(t *testing.T) {
	obs, err := NewPublicationObservation(domain.JournalCollecting, domain.DurableObservationP0None, nil, nil, 1)
	if err != nil || !obs.Valid() || obs.StoreEpoch() != 1 {
		t.Fatalf("NewPublicationObservation() = %#v, %v", obs, err)
	}
	if _, ok := obs.CommittedSnapshot(); ok {
		t.Fatal("non-P2 observation exposed committed snapshot")
	}
}
