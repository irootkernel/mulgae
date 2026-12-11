//go:build darwin && arm64 && haepari_evidence

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestObservedReviewEvidence runs the observed-review scenario against a real
// isolated Haepari controller and the binary under test, at the observer
// cadence: status every 10 seconds and runs list every 30 seconds. Every
// process gets an explicit environment; nothing inherits the caller's Haepari
// state, and nothing reads the user's Haepari home.
func TestObservedReviewEvidence(t *testing.T) {
	haepari := os.Getenv("MULGAE_EVIDENCE_HAEPARI")
	if !filepath.IsAbs(haepari) || filepath.Clean(haepari) != haepari {
		t.Fatal("MULGAE_EVIDENCE_HAEPARI must name the private Haepari copy by absolute clean path")
	}
	raw, err := os.ReadFile(haepari)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != evidenceHaepariSHA256 {
		t.Fatalf("haepari SHA-256 = %s, want %s", got, evidenceHaepariSHA256)
	}
	t.Logf("[evidence] haepari sha256 %s", evidenceHaepariSHA256)
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	raw, err = os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	sum = sha256.Sum256(raw)
	t.Logf("[evidence] mulgae binary %s sha256 %s", binary, hex.EncodeToString(sum[:]))
	if metadata, err := exec.Command("go", "version", "-m", binary).Output(); err == nil {
		t.Logf("[evidence] go version -m:\n%s", metadata)
	} else {
		t.Logf("[evidence] go version -m unavailable: %v", err)
	}

	home, err := os.MkdirTemp("/tmp", "mulgae-live-haepari.")
	if err != nil {
		t.Fatal(err)
	}
	home, err = filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := os.Stat(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		current, err := os.Stat(home)
		if err != nil || !os.SameFile(current, identity) {
			t.Error("controller root changed; cleanup refused")
			return
		}
		if err := os.RemoveAll(home); err != nil {
			t.Error(err)
			return
		}
		t.Logf("[evidence] controller home removed")
	})
	environment := []string{
		"PATH=" + filepath.Dir(haepari) + ":/usr/bin:/bin",
		"HAEPARI_HOME=" + home,
		"HOME=" + canonicalTestTempDir(t),
		"TMPDIR=" + canonicalTestTempDir(t),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	// Registered before the controller, so the controller's own cleanup
	// stops it with SIGTERM before the context ends.
	t.Cleanup(cancel)
	haepariCommand := func(arguments ...string) *exec.Cmd {
		command := exec.CommandContext(ctx, haepari, arguments...)
		command.Env = environment
		return command
	}
	which := exec.CommandContext(ctx, "/bin/sh", "-c", "command -v haepari")
	which.Env = environment
	if output, err := which.Output(); err != nil || strings.TrimSpace(string(output)) != haepari {
		t.Fatalf("command -v haepari = %q (%v), want the private copy", output, err)
	}
	vmStartController(t, ctx, haepari, home, environment)
	t.Logf("[evidence] controller socket %s", filepath.Join(home, "control.sock"))
	resource := filepath.Join(home, "review-resource.json")
	if err := os.WriteFile(resource, []byte(`{"schema":"haepari.resource/v1","id":"mulgae-review","kind":"lock","capacity":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := haepariCommand("resource", "register", "--file", resource, "--json").CombinedOutput(); err != nil {
		t.Fatalf("haepari resource register: %v %s", err, output)
	} else {
		t.Logf("[evidence] haepari resource register: %s", bytes.TrimSpace(output))
	}

	const statusFloor, runsFloor = 10 * time.Second, 30 * time.Second
	native := integrationNativeHome(t, binary)
	observedReviewScenario(t, observedReviewSetup{
		binary: binary,
		source: source,
		environment: func(providers string) []string {
			return isolatedMulgaeEnvWithController(t, native, providers, home)
		},
		lockStates: func(context.Context) ([]string, []byte) {
			output, err := haepariCommand("locks", "list", "--lock", "mulgae-review", "--json").Output()
			if err != nil {
				return nil, output
			}
			states := []string{}
			for _, state := range evidenceHolders(output) {
				states = append(states, state)
			}
			return states, output
		},
		onHeld: func(document []byte) {
			var locks struct {
				Data struct {
					Requests []struct {
						State           string `json:"state"`
						MaxHoldSeconds  int64  `json:"max_hold_seconds"`
						LivenessSeconds int64  `json:"liveness_seconds"`
					} `json:"requests"`
				} `json:"data"`
			}
			if err := json.Unmarshal(document, &locks); err != nil {
				t.Fatalf("locks list: %v", err)
			}
			for _, request := range locks.Data.Requests {
				if request.State != "granted" {
					continue
				}
				t.Logf("[evidence] holder grant: max_hold_seconds %d, liveness_seconds %d", request.MaxHoldSeconds, request.LivenessSeconds)
				if time.Duration(request.MaxHoldSeconds)*time.Second <= 2*runsFloor {
					t.Fatalf("max hold %d s does not span the cadence floors", request.MaxHoldSeconds)
				}
				return
			}
			t.Fatalf("no granted request: %s", document)
		},
		statusFloor: statusFloor,
		runsFloor:   runsFloor,
	})
}
