//go:build darwin && arm64

package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
)

func TestIntegrationSelectiveRecoveryTerminalAndCoordination(t *testing.T) {
	root := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	project, originalEnv, _ := binaryfixture.NewZCodeLoginFixture(t, root, binary, "exec-login-blocked", "logic,security", binaryfixture.FakeZCodeReportTemplate)
	parent := binaryfixture.LoginFixtureCLI(t, binary, project, originalEnv, 4, "review", "--workspace", "--roles", "logic,security")["result"].(map[string]any)
	parentID := parent["run_id"].(string)
	local, err := os.ReadFile(filepath.Join(project, ".mulgae", "local.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	shared, err := os.ReadFile(filepath.Join(project, ".mulgae", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	config, err := adapterconfig.DecodeSplit(shared, local)
	if err != nil {
		t.Fatal(err)
	}
	bundle, node, launcher := binaryfixture.FakeZCodeAppPaths(filepath.Dir(config.Providers.ZCode.AppBundle))
	start := func(t *testing.T, client *binaryfixture.CoordinationMCP) string {
		t.Helper()
		result, err := client.Tool("start_review", map[string]any{"resume_run_id": parentID})
		if err != nil || result["outcome"] != "success" {
			t.Fatalf("start: %#v %v", result, err)
		}
		return result["data"].(map[string]any)["invocation_id"].(string)
	}
	cancel := func(t *testing.T, client *binaryfixture.CoordinationMCP, invocation string) string {
		t.Helper()
		result, err := client.Tool("cancel_review", map[string]any{"invocation_id": invocation})
		if err != nil || result["outcome"] != "success" {
			t.Fatalf("cancel: %#v %v", result, err)
		}
		result, err = client.Tool("await_review", map[string]any{"invocation_id": invocation})
		if err != nil || result["outcome"] != "error" || result["data"] != nil {
			t.Fatalf("await: %#v %v", result, err)
		}
		failure := result["error"].(map[string]any)
		run, ok := failure["run_id"].(string)
		if !ok || run == parentID || failure["run_manifest_uri"] != nil {
			t.Fatalf("lost allocated identity: %#v", result)
		}
		status, err := client.Tool("get_run", map[string]any{"run_id": run})
		if err != nil || status["outcome"] != "success" || status["data"].(map[string]any)["run_state"] != "cancelled" || status["data"].(map[string]any)["publication_authority"] != false {
			t.Fatalf("cancelled resume did not settle as diagnostic: %#v %v", status, err)
		}
		return run
	}
	assertPin := func(t *testing.T, run string, expected bool) {
		t.Helper()
		dir := filepath.Join(project, ".mulgae", "store", "resume-pins")
		matches, err := filepath.Glob(filepath.Join(dir, "*", run, "state.json"))
		if err != nil || (len(matches) != 0) != expected {
			t.Fatalf("pin for %s: want active=%v, found %v, err=%v", run, expected, matches, err)
		}
	}
	t.Run("qualification-unavailable", func(t *testing.T) {
		controller := haeparifixture.New(t)
		env := binaryfixture.WithHaepariHome(originalEnv, controller.Home)
		binaryfixture.BuildFakeZCodeWithReport(t, root, node, launcher, filepath.Join(binaryfixture.CanonicalTestTempDir(t), "provider.jsonl"), "offline-unavailable", "", binaryfixture.FakeZCodeReportTemplate)
		wire := binaryfixture.LoginFixtureCLI(t, binary, project, env, 4, "review", "--resume-run", parentID)
		all, _ := json.Marshal(wire)
		result := wire["result"].(map[string]any)
		if result["run_manifest_uri"] != nil || result["run_id"] == nil || !bytes.Contains(all, []byte("provider_unavailable")) ||
			bytes.Contains(all, []byte("provider_login_required")) {
			t.Fatalf("qualification-only zero acceptance: %s", all)
		}
		assertPin(t, result["run_id"].(string), false)
	})
	t.Run("queued-cancellation", func(t *testing.T) {
		controller := haeparifixture.New(t)
		unblock := controller.PauseNextRelease()
		defer unblock()
		env := binaryfixture.WithHaepariHome(originalEnv, controller.Home)
		log := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "provider.jsonl")
		binaryfixture.BuildFakeZCode(t, root, node, launcher, log, "success")
		other := binaryfixture.CanonicalTestTempDir(t)
		binaryfixture.InitializeReviewGitRepository(t, other)
		binaryfixture.InitializeOfflineProvidersForRoles(t, binary, other, env, "zcode", "logic", bundle)
		ctx, finish := context.WithTimeout(context.Background(), time.Minute)
		t.Cleanup(finish)
		first := binaryfixture.StartMulgaeBinaryWithEnv(t, ctx, binary, other, env, "review", "--workspace", "--roles", "logic", "--output", "json")
		if err := controller.WaitFor(ctx, "release_pending:"); err != nil {
			t.Fatal(err)
		}
		client := binaryfixture.StartCoordinationMCP(t, ctx, binary, project, env)
		invocation := start(t, client)
		if err := controller.WaitFor(ctx, "wait:request-2"); err != nil {
			t.Fatal(err)
		}
		binaryfixture.LoginFixtureCLI(t, binary, project, env, 0, "clean", "--all")
		verified := binaryfixture.LoginFixtureCLI(t, binary, project, env, 0, "inspect", "--run", parentID)
		if verified["result"].(map[string]any)["run_id"] != parentID {
			t.Fatalf("cleanup raced past the queued resume: %#v", verified)
		}
		run := cancel(t, client, invocation)
		assertPin(t, run, false)
		for _, event := range controller.Events() {
			if event == "granted:request-2" {
				t.Fatal("cancelled resume received the first run's grant")
			}
		}
		if calls := binaryfixture.FakeZCodeReviewObservations(t, log); len(calls) != 1 {
			t.Fatalf("queued cancellation reached provider: %d", len(calls))
		}
		unblock()
		binaryfixture.AssertSuccessfulConcurrentReview(t, other, binaryfixture.WaitMulgaeBinary(t, first))
	})
	t.Run("inflight-cancellation", func(t *testing.T) {
		controller := haeparifixture.New(t)
		env := binaryfixture.WithHaepariHome(originalEnv, controller.Home)
		log := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "provider.jsonl")
		binaryfixture.BuildFakeZCode(t, root, node, launcher, log, "wait_review")
		ctx, finish := context.WithTimeout(context.Background(), time.Minute)
		t.Cleanup(finish)
		client := binaryfixture.StartCoordinationMCP(t, ctx, binary, project, env)
		invocation := start(t, client)
		for {
			raw, _ := os.ReadFile(log)
			if strings.Contains(string(raw), "Mulgae ROOT REVIEW ROLE GUIDE/") {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("pending review did not start")
			case <-time.After(20 * time.Millisecond):
			}
		}
		run := cancel(t, client, invocation)
		assertPin(t, run, false)
		if calls := binaryfixture.FakeZCodeReviewObservations(t, log); len(calls) != 1 {
			t.Fatalf("inflight cancellation started %d review calls", len(calls))
		}
	})

	t.Run("cli-inflight-cancellation", func(t *testing.T) {
		controller := haeparifixture.New(t)
		env := binaryfixture.WithHaepariHome(originalEnv, controller.Home)
		log := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "provider.jsonl")
		binaryfixture.BuildFakeZCode(t, root, node, launcher, log, "wait_review")
		ctx, finish := context.WithTimeout(context.Background(), time.Minute)
		t.Cleanup(finish)
		running := binaryfixture.StartMulgaeBinaryWithEnv(t, ctx, binary, project, env, "review", "--resume-run", parentID, "--output", "json")
		for {
			raw, _ := os.ReadFile(log)
			if strings.Contains(string(raw), "Mulgae ROOT REVIEW ROLE GUIDE/") {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("pending CLI review did not start")
			case <-time.After(20 * time.Millisecond):
			}
		}
		if err := running.Command.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
		result := binaryfixture.WaitMulgaeBinary(t, running)
		var wire map[string]any
		if result.ExitCode != 9 || json.Unmarshal(result.Stdout, &wire) != nil {
			t.Fatalf("resume did not return typed cancellation: exit=%d stdout=%s stderr=%s", result.ExitCode, result.Stdout, result.Stderr)
		}
		diagnostic := wire["result"].(map[string]any)
		run := diagnostic["run_id"].(string)
		if run == parentID || diagnostic["run_manifest_uri"] != nil || diagnostic["review_artifact_uri"] != nil {
			t.Fatalf("CLI lost cancellation diagnostic identity: %#v", wire)
		}
		status := binaryfixture.LoginFixtureCLI(t, binary, project, env, 0, "status", "--run", run)["result"].(map[string]any)
		if status["kind"] != "diagnostic_status_read" || status["run_state"] != "cancelled" || status["publication_authority"] != false {
			t.Fatalf("CLI cancelled status: %#v", status)
		}
		assertPin(t, run, false)
	})

	t.Run("parent-changed-after-provider-dispatch", func(t *testing.T) {
		controller := haeparifixture.New(t)
		env := binaryfixture.WithHaepariHome(originalEnv, controller.Home)
		log := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "provider.jsonl")
		barrier := binaryfixture.CanonicalTestTempDir(t)
		binaryfixture.BuildFakeZCodeWithBarrier(t, root, node, launcher, log, barrier)
		ctx, finish := context.WithTimeout(context.Background(), time.Minute)
		t.Cleanup(finish)
		client := binaryfixture.StartCoordinationMCP(t, ctx, binary, project, env)
		invocation := start(t, client)
		for {
			markers, err := filepath.Glob(filepath.Join(barrier, "*.ready"))
			if err != nil {
				t.Fatal(err)
			}
			if len(markers) == 1 {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("pending review did not hit the execution barrier")
			case <-time.After(20 * time.Millisecond):
			}
		}
		path := filepath.Join(project, ".mulgae", parent["session_id"].(string), parentID, "role-reports", "logic.md")
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { binaryfixture.MustWriteTestFile(t, path, original) })
		binaryfixture.MustWriteTestFile(t, path, []byte("Changed report before publication."))
		binaryfixture.MustWriteTestFile(t, filepath.Join(barrier, "peer.ready"), []byte("ready"))
		result, err := client.Tool("await_review", map[string]any{"invocation_id": invocation})
		if err != nil || result["outcome"] != "error" || result["data"] != nil {
			t.Fatalf("parent substitution produced a result: %#v %v", result, err)
		}
		failure := result["error"].(map[string]any)
		child := failure["run_id"].(string)
		if failure["code"] != "artifact_unavailable" || child == parentID || failure["run_manifest_uri"] != nil {
			t.Fatalf("parent substitution lost protected error or diagnostic identity: %#v", failure)
		}
		manifest := filepath.Join(project, ".mulgae", failure["session_id"].(string), child, "manifest.json")
		if _, err := os.Stat(manifest); !os.IsNotExist(err) {
			t.Fatalf("artifact failure left a committed manifest: %v", err)
		}
		if calls := binaryfixture.FakeZCodeReviewObservations(t, log); len(calls) != 1 {
			t.Fatalf("expected one accepted pending call, invoked %d", len(calls))
		}
	})
}

func TestIntegrationSelectiveRecoveryZeroAcceptedProviderFailures(t *testing.T) {
	t.Parallel()
	root := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	project, originalEnv, _ := binaryfixture.NewZCodeLoginFixture(t, root, binary, "resume-mixed-parent", "logic,security,testing", binaryfixture.FakeZCodeReportTemplate)
	parent := binaryfixture.LoginFixtureCLI(t, binary, project, originalEnv, 4, "review", "--workspace", "--roles", "logic,security,testing")["result"].(map[string]any)
	parentID := parent["run_id"].(string)
	config := binaryfixture.ReadE2EConfig(t, project)
	_, node, launcher := binaryfixture.FakeZCodeAppPaths(filepath.Dir(config.Providers.ZCode.AppBundle))
	for _, mode := range []string{"resume-execution-unavailable", "resume-mixed-unavailable"} {
		t.Run(mode, func(t *testing.T) {
			controller := haeparifixture.New(t)
			env := binaryfixture.WithHaepariHome(originalEnv, controller.Home)
			log := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "provider.jsonl")
			binaryfixture.BuildFakeZCode(t, root, node, launcher, log, mode)
			wire := binaryfixture.LoginFixtureCLI(t, binary, project, env, 4, "review", "--resume-run", parentID)
			wantLogin := mode == "resume-mixed-unavailable"
			result := wire["result"].(map[string]any)
			if result["run_manifest_uri"] != nil || result["review_artifact_uri"] != nil || result["run_id"] == nil ||
				binaryfixture.HasFixtureReason(wire, "provider_login_required") != wantLogin {
				t.Fatalf("zero acceptance lost diagnostic exit-4 shape: %#v", wire)
			}
			run := result["run_id"].(string)
			statusWire := binaryfixture.LoginFixtureCLI(t, binary, project, env, 0, "status", "--run", run)
			if binaryfixture.HasFixtureReason(statusWire, "login_required") != wantLogin ||
				!binaryfixture.HasFixtureReason(statusWire, "provider_unavailable") && !binaryfixture.HasFixtureReason(statusWire, "provider_turn_failed") {
				t.Fatalf("CLI status omitted terminal role reasons: %#v", statusWire)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			t.Cleanup(cancel)
			client := binaryfixture.StartCoordinationMCP(t, ctx, binary, project, env)
			diagnostic, err := client.Tool("get_run", map[string]any{"run_id": run})
			if err != nil || diagnostic["outcome"] != "success" {
				t.Fatalf("MCP get_run omitted terminal diagnostic: %#v %v", diagnostic, err)
			}
			status := diagnostic["data"].(map[string]any)
			roleFailures, _ := status["role_failures"].([]any)
			if len(roleFailures) != 2 || status["publication_authority"] != false {
				t.Fatalf("diagnostic omitted terminal execution facts: %#v", status)
			}
			seenLogin, seenUnavailable := false, false
			for _, raw := range roleFailures {
				failure := raw.(map[string]any)
				if failure["stage"] != "execution" || failure["attempt_count"].(float64) == 0 {
					t.Fatalf("execution-only fixture gained a qualification block: %#v", failure)
				}
				seenLogin = seenLogin || failure["reason_code"] == "login_required"
				seenUnavailable = seenUnavailable || failure["reason_code"] == "provider_unavailable" || failure["reason_code"] == "provider_turn_failed"
			}
			if seenLogin != wantLogin || !seenUnavailable || len(binaryfixture.FakeZCodeReviewObservations(t, log)) < 2 {
				t.Fatalf("missing mixed or execution-only provider facts: %#v", status)
			}
			if _, err := os.Stat(filepath.Join(project, ".mulgae", result["session_id"].(string), run, "attempts")); !os.IsNotExist(err) {
				t.Fatalf("diagnostic resume left committed attempts: %v", err)
			}
		})
	}

	t.Run("protected-failure-with-login-and-acceptance", func(t *testing.T) {
		controller := haeparifixture.New(t)
		env := binaryfixture.WithHaepariHome(originalEnv, controller.Home)
		log := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "provider.jsonl")
		barrier := binaryfixture.CanonicalTestTempDir(t)
		binaryfixture.BuildFakeZCodeWithReport(t, root, node, launcher, log, "resume-mixed-accepted", barrier, binaryfixture.FakeZCodeReportTemplate)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		t.Cleanup(cancel)
		client := binaryfixture.StartCoordinationMCP(t, ctx, binary, project, env)
		invocation, err := client.Tool("start_review", map[string]any{"resume_run_id": parentID})
		if err != nil || invocation["outcome"] != "success" {
			t.Fatalf("start mixed resume: %#v %v", invocation, err)
		}
		waitForResumeBarrier(t, ctx, barrier)
		path := filepath.Join(project, ".mulgae", parent["session_id"].(string), parentID, "role-reports", "logic.md")
		binaryfixture.MustWriteTestFile(t, path, []byte("Changed report before publication."))
		binaryfixture.MustWriteTestFile(t, filepath.Join(barrier, "peer.ready"), []byte("ready"))
		id := invocation["data"].(map[string]any)["invocation_id"]
		failure, err := client.Tool("await_review", map[string]any{"invocation_id": id})
		assertProtectedResumeMCP(t, failure, err)
	})
}

func TestIntegrationSelectiveRecoveryOwnerReplacementOutranksLogin(t *testing.T) {
	t.Parallel()
	root := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	for _, transport := range []string{"cli", "mcp"} {
		t.Run(transport, func(t *testing.T) {
			project, env, _ := binaryfixture.NewZCodeLoginFixture(t, root, binary, "exec-login-blocked", "logic,security", binaryfixture.FakeZCodeReportTemplate)
			parent := binaryfixture.LoginFixtureCLI(t, binary, project, env, 4, "review", "--workspace", "--roles", "logic,security")["result"].(map[string]any)
			config := binaryfixture.ReadE2EConfig(t, project)
			_, node, launcher := binaryfixture.FakeZCodeAppPaths(filepath.Dir(config.Providers.ZCode.AppBundle))
			barrier := binaryfixture.CanonicalTestTempDir(t)
			binaryfixture.BuildFakeZCodeWithReport(t, root, node, launcher, filepath.Join(binaryfixture.CanonicalTestTempDir(t), "provider.jsonl"),
				"resume-login-barrier", barrier, binaryfixture.FakeZCodeReportTemplate)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			t.Cleanup(cancel)
			var running *binaryfixture.RunningBinary
			var client *binaryfixture.CoordinationMCP
			var invocationID any
			if transport == "cli" {
				running = binaryfixture.StartMulgaeBinaryWithEnv(t, ctx, binary, project, env, "review", "--resume-run", parent["run_id"].(string), "--output", "json")
			} else {
				client = binaryfixture.StartCoordinationMCP(t, ctx, binary, project, env)
				invocation, err := client.Tool("start_review", map[string]any{"resume_run_id": parent["run_id"]})
				if err != nil || invocation["outcome"] != "success" {
					t.Fatalf("start resume: %#v %v", invocation, err)
				}
				invocationID = invocation["data"].(map[string]any)["invocation_id"]
			}
			waitForResumeBarrier(t, ctx, barrier)
			locks, err := filepath.Glob(filepath.Join(project, ".mulgae", "store", "resume-pins", "*", "*", "owner.lock"))
			if err != nil || len(locks) != 1 {
				t.Fatalf("expected one active pin lock: %v (%v)", locks, err)
			}
			if err := os.Rename(locks[0], locks[0]+".old"); err != nil {
				t.Fatal(err)
			}
			binaryfixture.MustWriteTestFile(t, locks[0], nil)
			binaryfixture.MustWriteTestFile(t, filepath.Join(barrier, "peer.ready"), []byte("ready"))
			if transport == "cli" {
				result := binaryfixture.WaitMulgaeBinary(t, running)
				var wire map[string]any
				if result.ExitCode != 7 || json.Unmarshal(result.Stdout, &wire) != nil ||
					binaryfixture.HasFixtureReason(wire, "provider_login_required") || !binaryfixture.HasFixtureReason(wire, "artifact_unavailable") {
					t.Fatalf("CLI login outranked the unverified owner: exit=%d %s / %s", result.ExitCode, result.Stdout, result.Stderr)
				}
			} else {
				result, err := client.Tool("await_review", map[string]any{"invocation_id": invocationID})
				assertProtectedResumeMCP(t, result, err)
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(locks[0]), "state.json")); err != nil {
				t.Fatalf("unverified owner discarded protection: %v", err)
			}
		})
	}
}

func waitForResumeBarrier(t *testing.T, ctx context.Context, barrier string) {
	t.Helper()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		markers, err := filepath.Glob(filepath.Join(barrier, "*.ready"))
		if err != nil {
			t.Fatal(err)
		}
		if len(markers) == 1 {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("pending review did not reach its execution barrier")
		case <-ticker.C:
		}
	}
}

func assertProtectedResumeMCP(t *testing.T, result map[string]any, err error) {
	t.Helper()
	if err != nil || result["outcome"] != "error" || result["data"] != nil {
		t.Fatalf("protected failure produced a result: %#v %v", result, err)
	}
	failure := result["error"].(map[string]any)
	if failure["code"] != "artifact_unavailable" || failure["run_id"] == nil || failure["run_manifest_uri"] != nil {
		t.Fatalf("protected failure lost its precedence or diagnostic identity: %#v", failure)
	}
}
