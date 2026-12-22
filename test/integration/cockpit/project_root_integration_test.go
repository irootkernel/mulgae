//go:build darwin && arm64

package cockpit

import (
	"bytes"
	"regexp"
	"testing"

	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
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

func explicitRootSameResult(t *testing.T, label string, want, got binaryfixture.BinaryResult) {
	t.Helper()
	if got.ExitCode != want.ExitCode || !bytes.Equal(got.Stderr, want.Stderr) ||
		!bytes.Equal(explicitRootMask.ReplaceAll(got.Stdout, []byte(`"$1":""`)), explicitRootMask.ReplaceAll(want.Stdout, []byte(`"$1":""`))) {
		t.Fatalf("%s differs:\n got exit %d stdout %s stderr %q\nwant exit %d stdout %s stderr %q",
			label, got.ExitCode, got.Stdout, got.Stderr, want.ExitCode, want.Stdout, want.Stderr)
	}
}
