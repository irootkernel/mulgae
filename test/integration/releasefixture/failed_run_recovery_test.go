//go:build darwin && arm64

package releasefixture

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
)

func TestIntegrationIsolatedReleaseFixtureCancelsLiveReviewWithoutReplay(t *testing.T) {
	source := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	project := binaryfixture.CanonicalTestTempDir(t)
	binaryfixture.InitializeReviewGitRepository(t, project)
	providers := binaryfixture.CanonicalTestTempDir(t)
	log := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "provider.jsonl")
	bundle, node, launcher := binaryfixture.FakeZCodeAppPaths(providers)
	binaryfixture.BuildFakeZCode(t, source, node, launcher, log, "wait_review")
	environment := binaryfixture.IsolatedMulgaeEnvWith(t, binaryfixture.IntegrationNativeHome(t, binary), providers)
	binaryfixture.InitializeOfflineProvidersForRoles(t, binary, project, environment, "zcode", "logic", bundle)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	running := binaryfixture.StartMulgaeBinaryWithEnv(t, ctx, binary, project, environment, "review", "--workspace", "--roles", "logic", "--output", "json")
	started := false
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(log); err == nil && bytes.Contains(data, []byte("Mulgae ROOT REVIEW ROLE GUIDE")) {
			started = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !started {
		cancel()
		result := binaryfixture.WaitMulgaeBinary(t, running)
		t.Fatalf("provider did not start: %+v", result)
	}
	if err := running.Command.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	result := binaryfixture.WaitMulgaeBinary(t, running)
	var envelope binaryfixture.CommandEnvelope
	if err := json.Unmarshal(result.Stdout, &envelope); err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 9 || envelope.Result.RunID == nil || envelope.Result.ReviewArtifactURI != nil {
		t.Fatalf("cancelled review gained publication: %+v %s", result, result.Stdout)
	}
	status := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, environment, "status", "--run", *envelope.Result.RunID, "--output", "json")
	var observed struct {
		Result struct {
			RunState          string  `json:"run_state"`
			PublicationStatus *string `json:"publication_status"`
			DiagnosticOnly    bool    `json:"diagnostic_only"`
			Recovery          struct {
				Available bool `json:"available"`
			} `json:"failed_run_recovery"`
		}
	}
	if err := json.Unmarshal(status.Stdout, &observed); err != nil {
		t.Fatal(err)
	}
	if status.ExitCode != 0 || observed.Result.RunState != "cancelled" || observed.Result.PublicationStatus != nil || !observed.Result.DiagnosticOnly || observed.Result.Recovery.Available {
		t.Fatalf("cancelled live status gained replay authority: %s", status.Stdout)
	}
	replay := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, environment, "rerun", "--run", *envelope.Result.RunID, "--output", "json")
	if replay.ExitCode != 2 || len(replay.Stdout) != 0 {
		t.Fatal("retired replay admitted cancelled live run")
	}
}
