package composition

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func observationErrorDocument(code string, retryable bool) string {
	value := "false"
	if retryable {
		value = "true"
	}
	return `{"schema":"mulgae.error/v1","tool_version":"test","error":{"code":"` + code + `","retryable":` + value + "}}\n"
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("stdout closed") }

// TestObservationStartupFailure covers the startup helper: native keeps its
// line and exit 10; observation adds one document, request_cancelled under a
// signal and internal_failure otherwise; an unwritable stdout keeps exit 10.
func TestObservationStartupFailure(t *testing.T) {
	t.Parallel()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	const line = "mulgae: contract validator is unavailable\n"
	for _, test := range []struct {
		name        string
		ctx         context.Context
		observation bool
		stdout      string
		exit        int
	}{
		{"native", context.Background(), false, "", 10},
		{"native under a signal", cancelled, false, "", 10},
		{"observation", context.Background(), true, observationErrorDocument("internal_failure", false), 10},
		{"observation under a signal", cancelled, true, observationErrorDocument("request_cancelled", true), 9},
	} {
		var stdout, stderr bytes.Buffer
		exit := observationStartupFailure(test.ctx, &stdout, &stderr, test.observation, "test", line)
		if exit != test.exit || stdout.String() != test.stdout || stderr.String() != line {
			t.Fatalf("%s: exit %d stdout %q stderr %q", test.name, exit, stdout.String(), stderr.String())
		}
	}
	var stderr bytes.Buffer
	if exit := observationStartupFailure(cancelled, failingWriter{}, &stderr, true, "test", line); exit != 10 || stderr.String() != line {
		t.Fatalf("unwritable stdout: exit %d stderr %q", exit, stderr.String())
	}
}

// TestObservationStartupFromUnavailableDirectory runs the real entry point
// from a deleted working directory. Reads, including both runs orders, reach
// startup and fail with the internal_failure document; mcp and every other
// non-read are rejected before startup; native output is unchanged.
func TestObservationStartupFromUnavailableDirectory(t *testing.T) {
	t.Parallel()
	directory := filepath.Join(t.TempDir(), "gone")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(directory); err != nil {
		t.Fatal(err)
	}
	seams := runtimeSeams{ctx: t.Context(), workingDir: directory, ambientSet: true}
	const unavailable = "mulgae: current directory is unavailable\n"
	usage := observationErrorDocument("invalid_command_usage", false)
	internal := observationErrorDocument("internal_failure", false)
	for _, test := range []struct {
		arguments      []string
		stdout, stderr string
		exit           int
	}{
		{[]string{"status", "--run", "r_019f596a-cf80-7c67-b265-f37053d51ccf", "--output", "json"}, "", unavailable, 10},
		{[]string{"status", "--run", "r_019f596a-cf80-7c67-b265-f37053d51ccf", "--output", "aquarium-json"}, internal, unavailable, 10},
		{[]string{"runs", "--limit", "5", "list", "--output", "aquarium-json"}, internal, unavailable, 10},
		{[]string{"runs", "--output", "aquarium-json", "list"}, internal, unavailable, 10},
		{[]string{"runs", "--output", "aquarium-json"}, internal, unavailable, 10},
		{[]string{"mcp", "--output", "aquarium-json"}, usage, "mulgae: invalid command usage\n", 2},
		{[]string{"version", "--output", "aquarium-json"}, usage, "mulgae: invalid command usage\n", 2},
		{[]string{"--output", "aquarium-json"}, usage, "mulgae: invalid command usage\n", 2},
	} {
		var stdout, stderr bytes.Buffer
		exit := runWithSeams(append([]string{"mulgae"}, test.arguments...), strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "test"}, seams)
		if exit != test.exit || stdout.String() != test.stdout || !strings.HasPrefix(stderr.String(), test.stderr) {
			t.Fatalf("%q: exit %d stdout %q stderr %q", test.arguments, exit, stdout.String(), stderr.String())
		}
	}
}

// TestObservationScanSkipsHiddenModes gives the hidden launch and watchdog
// modes argv that contains the mode; they keep their own handling.
func TestObservationScanSkipsHiddenModes(t *testing.T) {
	t.Parallel()
	seams := runtimeSeams{ctx: t.Context(), ambientSet: true}
	for _, argv := range [][]string{
		{"mulgae", "__mulgae_cleanexec_v1", "--output", "aquarium-json"},
		{"mulgae", "__mulgae_paneexec_v1", "--output", "aquarium-json"},
	} {
		var stdout, stderr bytes.Buffer
		exit := runWithSeams(argv, strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "test"}, seams)
		if exit != 10 || stdout.Len() != 0 || stderr.String() != "mulgae: provider launch boundary failed\n" {
			t.Fatalf("hidden launch %q: exit=%d, stdout=%q, stderr=%q", argv, exit, stdout.String(), stderr.String())
		}
	}
	var stdout, stderr bytes.Buffer
	if exit := runWithSeams([]string{"mulgae", "__mulgae_herdr_watchdog_v1", "--output", "aquarium-json"}, strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "test"}, seams); exit != 10 || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("watchdog: exit=%d, stdout=%q, stderr=%q", exit, stdout.String(), stderr.String())
	}
}
