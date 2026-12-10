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

// evidenceHaepariSHA256 pins the isolated Haepari v0.1.1 build (cc50d76a3fd1).
const evidenceHaepariSHA256 = "68bfb770540a51721d4890501a0caeae8a4b3f219a40cb68f6e097c497e7bd3d"

// TestHaepariQueueEvidence records what runs list shows for a review queued
// on a real isolated Haepari controller (EPIC-021 TASK-112 §5.2). Every
// process gets an explicit environment; nothing inherits the caller's
// Haepari state, and nothing reads the user's Haepari home.
func TestHaepariQueueEvidence(t *testing.T) {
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
		}
	})
	environment := []string{
		"PATH=" + filepath.Dir(haepari) + ":/usr/bin:/bin",
		"HAEPARI_HOME=" + home,
		"HOME=" + canonicalTestTempDir(t),
		"TMPDIR=" + canonicalTestTempDir(t),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	record := func(label string, command *exec.Cmd) []byte {
		t.Helper()
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		err := command.Run()
		exit := 0
		if err != nil {
			exit = -1
			if exitError, ok := err.(*exec.ExitError); ok {
				exit = exitError.ExitCode()
			}
		}
		t.Logf("[evidence] %s: exit %d\nstdout: %s\nstderr: %s", label, exit, stdout.Bytes(), stderr.Bytes())
		if exit != 0 {
			t.Fatalf("%s failed", label)
		}
		return stdout.Bytes()
	}
	which := exec.CommandContext(ctx, "/bin/sh", "-c", "command -v haepari")
	which.Env = environment
	if got := strings.TrimSpace(string(record("command -v haepari", which))); got != haepari {
		t.Fatalf("command -v haepari = %q, want the private copy", got)
	}
	vmStartController(t, ctx, haepari, home, environment)
	t.Logf("[evidence] controller socket %s", filepath.Join(home, "control.sock"))
	resource := filepath.Join(home, "review-resource.json")
	if err := os.WriteFile(resource, []byte(`{"schema":"haepari.resource/v1","id":"mulgae-review","kind":"lock","capacity":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	haepariCommand := func(arguments ...string) *exec.Cmd {
		command := exec.CommandContext(ctx, haepari, arguments...)
		command.Env = environment
		return command
	}
	record("haepari resource register", haepariCommand("resource", "register", "--file", resource, "--json"))

	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	native := integrationNativeHome(t, binary)
	providers := canonicalTestTempDir(t)
	barrier := canonicalTestTempDir(t)
	bundle, node, launcher := fakeZCodeAppPaths(providers)
	buildFakeZCodeWithReport(t, source, node, launcher, filepath.Join(canonicalTestTempDir(t), "provider.jsonl"), "success", barrier, fakeZCodeReportTemplate)
	reviewEnvironment := isolatedMulgaeEnvWithController(t, native, providers, home)
	project := canonicalTestTempDir(t)
	initializeReviewGitRepository(t, project)
	commitReviewTarget(t, project)
	initializeOfflineProvidersForRoles(t, binary, project, reviewEnvironment, "zcode", "logic", bundle)

	clearProviderBarrier(t, barrier)
	first := startMulgaeBinaryWithEnv(t, ctx, binary, project, reviewEnvironment, "review", "--head", "--roles", "logic", "--output", "json")
	waitForBarrier(t, barrier)
	second := startMulgaeBinaryWithEnv(t, ctx, binary, project, reviewEnvironment, "review", "--head", "--roles", "logic", "--output", "json")
	listLocks := func(label string) []byte {
		return record(label, haepariCommand("locks", "list", "--lock", "mulgae-review", "--json"))
	}
	deadline := time.Now().Add(10 * time.Second)
	var locks []byte
	for {
		command := haepariCommand("locks", "list", "--lock", "mulgae-review", "--json")
		output, err := command.Output()
		if err == nil && bytes.Contains(output, []byte(`"queued"`)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("review B never queued: %s", output)
		}
		time.Sleep(50 * time.Millisecond)
	}
	locks = listLocks("haepari locks list (A holds, B queued)")
	listRuns := func(label string) []byte {
		command := exec.CommandContext(ctx, binary, "runs", "list", "--project-root", project, "--output", "json")
		command.Dir, command.Env = canonicalTestTempDir(t), runsPathOnly
		return record(label, command)
	}
	runs := listRuns("mulgae runs list (A holds, B queued)")
	holders := evidenceHolders(locks)
	var rows struct {
		Result struct {
			Runs []map[string]any `json:"runs"`
		} `json:"result"`
	}
	if err := json.Unmarshal(runs, &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows.Result.Runs {
		holder := "mulgae:" + row["session_id"].(string) + ":" + row["run_id"].(string)
		t.Logf("[evidence] row %s kind=%v run_state=%v role_path_total=%v role_path_completed=%v role_path_failed=%v last_seq=%v haepari_state=%q",
			row["run_id"], row["kind"], row["run_state"], row["role_path_total"], row["role_path_completed"], row["role_path_failed"], row["last_seq"], holders[holder])
	}
	releaseProviderBarrier(t, barrier)
	firstResult, secondResult := waitMulgaeBinary(t, first), waitMulgaeBinary(t, second)
	t.Logf("[evidence] review A exit %d, review B exit %d", firstResult.exitCode, secondResult.exitCode)
	listLocks("haepari locks list (after A and B)")
	listRuns("mulgae runs list (after A and B)")
}

// evidenceHolders maps each holder in a locks list document to its state.
func evidenceHolders(document []byte) map[string]string {
	holders := map[string]string{}
	var walk func(any)
	walk = func(value any) {
		switch typed := value.(type) {
		case map[string]any:
			if holder, ok := typed["holder"].(string); ok {
				state, _ := typed["state"].(string)
				holders[holder] = state
			}
			for _, nested := range typed {
				walk(nested)
			}
		case []any:
			for _, nested := range typed {
				walk(nested)
			}
		}
	}
	var decoded any
	if json.Unmarshal(document, &decoded) == nil {
		walk(decoded)
	}
	return holders
}
