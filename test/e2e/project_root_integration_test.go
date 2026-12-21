//go:build darwin && arm64

package e2e

import (
	"bytes"
	"regexp"
	"testing"
)

// explicitRootMask hides only the per-invocation request identity and
// completion time; neither is computed from the project root.
var explicitRootMask = regexp.MustCompile(`"(request_id|completed_at)":"[^"]*"`)

func explicitRootReadArguments(run, finding, format string) [][]string {
	return [][]string{
		{"status", "--run", run, "--output", format},
		{"inspect", "--run", run, "--output", format},
		{"findings", "--run", run, "--severity", "low", "--output", format},
		{"read-finding", "--run", run, "--finding", finding, "--output", format},
		{"read-report", "--run", run, "--role", "logic", "--output", format},
		{"context", "--output", format},
	}
}

func explicitRootSameResult(t *testing.T, label string, want, got binaryResult) {
	t.Helper()
	if got.exitCode != want.exitCode || !bytes.Equal(got.stderr, want.stderr) ||
		!bytes.Equal(explicitRootMask.ReplaceAll(got.stdout, []byte(`"$1":""`)), explicitRootMask.ReplaceAll(want.stdout, []byte(`"$1":""`))) {
		t.Fatalf("%s differs:\n got exit %d stdout %s stderr %q\nwant exit %d stdout %s stderr %q",
			label, got.exitCode, got.stdout, got.stderr, want.exitCode, want.stdout, want.stderr)
	}
}
