package mulgae

import (
	"encoding/json"
	"testing"
)

func TestRequirementsPreflightAcceptsOptionalInputAlongsideObjective(t *testing.T) {
	invocation, err := Parse([]string{"review", "--stage", "--preflight", "--requirements", "requirements.json", "--objective", "Preserve behavior."}, testProjectRoot, testRequestID)
	if err != nil {
		t.Fatalf("requirements preflight rejected: %v", err)
	}
	raw, _ := invocation.RequestJSON()
	var request map[string]any
	if err := json.Unmarshal(raw, &request); err != nil {
		t.Fatal(err)
	}
	if request["requirements_path"] != "requirements.json" || request["objective"] != "Preserve behavior." {
		t.Fatalf("optional input changed objective or path: %s", raw)
	}
}
