package query

import (
	"strings"
	"testing"
)

func TestSelectiveRecoveryVerifiedParent(t *testing.T) {
	service, store, run, _ := inspectionFixture(t, 1)
	store.resolved = run
	if _, err := service.ReadCommitted(t.Context(), run); err != nil {
		t.Fatalf("legacy record lost ordinary read support: %v", err)
	}
	if _, err := service.ReadResumeParent(t.Context(), run.Root(), run.RunID()); err == nil || !strings.Contains(err.Error(), "resume_parent_unsupported") {
		t.Fatalf("legacy record became a resume parent: %v", err)
	}
}
