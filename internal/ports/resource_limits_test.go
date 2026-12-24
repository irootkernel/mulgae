package ports

import "testing"

func TestOperationalResourceLimitsAreCompatible(t *testing.T) {
	t.Parallel()

	if err := ValidateResourceLimits(); err != nil {
		t.Fatal(err)
	}
}

func TestWorkspaceAdmissionAcceptsLargeValidSourceFacts(t *testing.T) {
	if err := ValidateWorkspaceAdmission("capture-policy", "current", 10001, 64<<20+1); err != nil {
		t.Fatalf("large source facts rejected: %v", err)
	}
}
