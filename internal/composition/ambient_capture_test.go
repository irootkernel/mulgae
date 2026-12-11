//go:build darwin && arm64

package composition

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/entrypoint/mulgae"
)

// TestCaptureAmbientContext is U-14: the seam unsets the variable at entry
// for every command, and only review keeps the captured value.
func TestCaptureAmbientContext(t *testing.T) {
	const value = `{"v":1,"refs":["aq:test:capture:1"]}`
	for _, argv := range [][]string{
		{"mulgae", "review", "--workspace"},
		{"mulgae", "mcp"},
		{"mulgae", "status", "--run", "r_019f596a-cfe4-7c9c-b82e-7149158243ba"},
		{"mulgae", "version"},
		{"mulgae", "__mulgae_herdr_watchdog_v1"},
		{"mulgae", "__mulgae_cleanexec_v1"},
		{"mulgae"},
	} {
		t.Setenv("AQUARIUM_CONTEXT", value)
		ambient := captureAmbientContext(argv)
		if _, present := os.LookupEnv("AQUARIUM_CONTEXT"); present {
			t.Fatalf("%v left the variable set", argv)
		}
		if review := len(argv) > 1 && argv[1] == "review"; captured(ambient) != review {
			t.Fatalf("%v captured = %t", argv, !review)
		}
	}
	t.Setenv("AQUARIUM_CONTEXT", "")
	if !captured(captureAmbientContext([]string{"mulgae", "review"})) {
		t.Fatal("an empty but present value was not captured")
	}
	os.Unsetenv("AQUARIUM_CONTEXT")
	if captured(captureAmbientContext([]string{"mulgae", "review"})) {
		t.Fatal("an unset variable was captured")
	}
}

// captured reads the unexported presence flag; the type deliberately offers
// no comparison or accessor outside its package.
func captured(ambient mulgae.AmbientContext) bool {
	return reflect.ValueOf(ambient).FieldByName("present").Bool()
}

// TestRunUnsetsAmbientContext drives composition.Run: after entry the
// variable is gone for review, mcp, status, version and both hidden modes,
// and review --output aquarium-json is rejected with no ambient line.
func TestRunUnsetsAmbientContext(t *testing.T) {
	directory := t.TempDir()
	t.Chdir(directory)
	for _, tc := range []struct {
		argv []string
		exit int
	}{
		{[]string{"mulgae", "review", "--workspace", "--output", "aquarium-json"}, 2},
		{[]string{"mulgae", "version"}, 0},
		{[]string{"mulgae", "status", "--run", "r_019f596a-cfe4-7c9c-b82e-7149158243ba", "--output", "json"}, -1},
		{[]string{"mulgae", "mcp"}, -1},
		{[]string{"mulgae", "__mulgae_herdr_watchdog_v1"}, 10},
		{[]string{"mulgae", "__mulgae_cleanexec_v1"}, 10},
	} {
		t.Setenv("AQUARIUM_CONTEXT", `{"v":1,`)
		var stdout, stderr bytes.Buffer
		exit := Run(tc.argv, strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "v0.0.0-test"})
		if tc.exit >= 0 && exit != tc.exit {
			t.Fatalf("%v exit %d, want %d: %s", tc.argv, exit, tc.exit, stderr.String())
		}
		if _, present := os.LookupEnv("AQUARIUM_CONTEXT"); present {
			t.Fatalf("%v left the variable set", tc.argv)
		}
		if strings.Contains(stdout.String()+stderr.String(), "AQUARIUM_CONTEXT") {
			t.Fatalf("%v wrote an ambient line: %s %s", tc.argv, stdout.String(), stderr.String())
		}
	}
}
