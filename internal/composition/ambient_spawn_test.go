//go:build darwin && arm64

package composition

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/environment"
)

// TestAmbientContextAbsentFromInheritingSpawn runs the production process
// entry with AQUARIUM_CONTEXT set and then starts a child through the one
// adapter path that inherits the parent environment (the legacy executable
// version probe). The child reports version 2.0.0 when it can see the variable
// and 1.0.0 when it cannot, so the probe result shows what the child received.
func TestAmbientContextAbsentFromInheritingSpawn(t *testing.T) {
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(directory, "probe")
	script := "#!/bin/sh\nif [ -n \"${AQUARIUM_CONTEXT+set}\" ]; then echo 2.0.0; else echo 1.0.0; fi\n"
	if err := os.WriteFile(probe, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AQUARIUM_CONTEXT", `{"v":1,"refs":["aq:test:sentinel:spawn"]}`)
	var stdout, stderr bytes.Buffer
	if exit := Run([]string{"mulgae", "version"}, strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "v0.0.0-test"}); exit != 0 {
		t.Fatalf("version exit %d: %s", exit, stderr.String())
	}
	observation, err := environment.NewInspector().ObserveExecutable(context.Background(), probe)
	if err != nil || !observation.Found() {
		t.Fatalf("observe probe: %v found=%t", err, observation.Found())
	}
	if observation.Version() != "1.0.0" {
		t.Fatalf("inheriting child received AQUARIUM_CONTEXT after process entry: version %q", observation.Version())
	}
}
