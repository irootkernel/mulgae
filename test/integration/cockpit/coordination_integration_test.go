//go:build darwin && arm64

package cockpit

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
)

func TestIntegrationSharedHaepariInstallationSerializesCLIAndMCP(t *testing.T) {
	t.Parallel()
	root := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	providers := binaryfixture.CanonicalTestTempDir(t)
	bundle, node, launcher := binaryfixture.FakeZCodeAppPaths(providers)
	binaryfixture.BuildFakeZCode(t, root, node, launcher, filepath.Join(binaryfixture.CanonicalTestTempDir(t), "provider.jsonl"), "success")
	native := binaryfixture.IntegrationNativeHome(t, binary)
	for _, route := range []string{"cli", "foreground", "async", "cancel"} {
		t.Run(route, func(t *testing.T) {
			controller := haeparifixture.New(t)
			unblock := controller.PauseNextRelease()
			defer unblock()
			environment := binaryfixture.WithHaepariHome(binaryfixture.IsolatedMulgaeEnvWith(t, native, providers), controller.Home)
			firstProject, secondProject := binaryfixture.CanonicalTestTempDir(t), binaryfixture.CanonicalTestTempDir(t)
			for _, project := range []string{firstProject, secondProject} {
				binaryfixture.InitializeReviewGitRepository(t, project)
				binaryfixture.RunTestCommand(t, project, "git", "add", "review.go")
				binaryfixture.RunTestCommand(t, project, "git", "-c", "user.name=Mulgae E2E", "-c", "user.email=mulgae-e2e@example.invalid", "commit", "-m", "review target")
				binaryfixture.InitializeOfflineProvidersForRoles(t, binary, project, environment, "zcode", "logic,security", bundle)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			t.Cleanup(cancel)
			first := binaryfixture.StartMulgaeBinaryWithEnv(t, ctx, binary, firstProject, environment, "review", "--head", "--roles", "logic,security", "--output", "json")
			if err := controller.WaitFor(ctx, "release_pending:"); err != nil {
				t.Fatal(err)
			}
			var second *binaryfixture.RunningBinary
			var client *binaryfixture.CoordinationMCP
			var invocation string
			completed := make(chan struct {
				result map[string]any
				err    error
			}, 1)
			arguments := map[string]any{"target": map[string]any{"kind": "head"}, "roles": []string{"logic"}}
			if route == "cli" {
				second = binaryfixture.StartMulgaeBinaryWithEnv(t, ctx, binary, secondProject, environment, "review", "--head", "--roles", "logic", "--output", "json")
			} else {
				client = binaryfixture.StartCoordinationMCP(t, ctx, binary, secondProject, environment)
				if route == "foreground" {
					go func() {
						result, err := client.Tool("run_review", arguments)
						completed <- struct {
							result map[string]any
							err    error
						}{result, err}
					}()
				} else {
					started, err := client.Tool("start_review", arguments)
					if err != nil {
						t.Fatal(err)
					}
					data, ok := started["data"].(map[string]any)
					if !ok {
						t.Fatalf("start envelope: %+v", started)
					}
					invocation, _ = data["invocation_id"].(string)
					if invocation == "" {
						t.Fatalf("missing invocation: %+v", started)
					}
				}
			}
			if err := controller.WaitFor(ctx, "queued:request-2"); err != nil {
				t.Fatal(err)
			}
			if err := controller.WaitFor(ctx, "wait:request-2"); err != nil {
				t.Fatal(err)
			}
			for _, event := range controller.Events() {
				if event == "granted:request-2" {
					t.Fatal("second review bypassed shared grant")
				}
			}
			if route == "cancel" {
				if _, err := client.Tool("cancel_review", map[string]any{"invocation_id": invocation}); err != nil {
					t.Fatal(err)
				}
				if err := controller.WaitFor(ctx, "cancel:request-2"); err != nil {
					t.Fatal(err)
				}
				result, err := client.Tool("await_review", map[string]any{"invocation_id": invocation})
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := json.Marshal(result)
				if result["outcome"] != "error" || !bytes.Contains(raw, []byte("haepari_cancelled")) {
					t.Fatalf("queued cancellation lost typed reason: %s", raw)
				}
			}
			unblock()
			binaryfixture.AssertSuccessfulConcurrentReview(t, firstProject, binaryfixture.WaitMulgaeBinary(t, first))
			switch route {
			case "cli":
				binaryfixture.AssertSuccessfulConcurrentReview(t, secondProject, binaryfixture.WaitMulgaeBinary(t, second))
			case "foreground":
				result := <-completed
				if result.err != nil || result.result["outcome"] != "success" {
					t.Fatalf("foreground completion: %+v / %v", result.result, result.err)
				}
			case "async":
				result, err := client.Tool("await_review", map[string]any{"invocation_id": invocation})
				if err != nil || result["outcome"] != "success" {
					t.Fatalf("async completion: %+v / %v", result, err)
				}
			}
			events := controller.Events()
			released, granted := -1, -1
			for index, event := range events {
				if strings.HasPrefix(event, "release:grant-1") {
					released = index
				}
				if event == "granted:request-2" {
					granted = index
				}
			}
			if route == "cancel" {
				if granted != -1 {
					t.Fatalf("cancelled request later granted: %v", events)
				}
			} else if released < 0 || granted <= released {
				t.Fatalf("grant preceded verified first disposition: %v", events)
			}
		})
	}
}

func TestIntegrationCoordinationProviderFreeAndInheritedGrant(t *testing.T) {
	t.Parallel()
	root := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	project := binaryfixture.CanonicalTestTempDir(t)
	binaryfixture.InitializeReviewGitRepository(t, project)
	binaryfixture.RunTestCommand(t, project, "git", "add", "review.go")
	binaryfixture.RunTestCommand(t, project, "git", "-c", "user.name=Mulgae E2E", "-c", "user.email=mulgae-e2e@example.invalid", "commit", "-m", "review target")
	providers := binaryfixture.CanonicalTestTempDir(t)
	bundle, node, launcher := binaryfixture.FakeZCodeAppPaths(providers)
	log := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "provider.jsonl")
	binaryfixture.MustWriteTestFile(t, log, nil)
	binaryfixture.BuildFakeZCode(t, root, node, launcher, log, "success")
	environment := binaryfixture.IsolatedMulgaeEnvWith(t, binaryfixture.IntegrationNativeHome(t, binary), providers)
	binaryfixture.InitializeOfflineProvidersForRoles(t, binary, project, environment, "zcode", "logic", bundle)
	controllerFree := append(binaryfixture.WithHaepariHome(environment, "/missing-coordination-fixture"), "HAEPARI_LOCK_GRANT=")
	for _, arguments := range [][]string{
		{"review", "--stage", "--roles", "logic", "--output", "json"},
		{"review", "--head", "--roles", "logic", "--preflight", "--output", "json"},
	} {
		result := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, controllerFree, arguments...)
		if result.ExitCode != 0 {
			t.Fatalf("provider-free request contacted inherited coordination: %s / %s", result.Stdout, result.Stderr)
		}
	}
	for _, value := range []string{"", " ", `{"installation_id":"fixture-installation","lock_id":"mulgae-review","grant_id":"grant-1","generation":1}`} {
		env := append(binaryfixture.WithHaepariHome(environment, "/missing-coordination-fixture"), "HAEPARI_LOCK_GRANT="+value)
		result := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, env, "review", "--head", "--roles", "logic", "--output", "json")
		if result.ExitCode != 2 || !bytes.Contains(result.Stdout, []byte("haepari_readiness_failed")) || bytes.Contains(result.Stdout, []byte("missing-coordination-fixture")) {
			t.Fatalf("inherited grant did not fail closed with bounded projection: %d / %s / %s", result.ExitCode, result.Stdout, result.Stderr)
		}
	}
	if observations := binaryfixture.FakeZCodeReviewObservations(t, log); len(observations) != 0 {
		t.Fatalf("provider-free or refused requests invoked provider: %+v", observations)
	}

	// Active parent grant on isolated controller: borrowed child CLI, foreground MCP,
	// and async MCP reviews succeed read-only without mutating the parent grant, and
	// child artifacts can be cleaned while the parent remains live.
	controller := haeparifixture.New(t)
	unblockParent := controller.PauseNextRelease()
	defer unblockParent()
	parentEnv := binaryfixture.WithHaepariHome(environment, controller.Home)
	parentProject := binaryfixture.CanonicalTestTempDir(t)
	binaryfixture.InitializeReviewGitRepository(t, parentProject)
	binaryfixture.RunTestCommand(t, parentProject, "git", "add", "review.go")
	binaryfixture.RunTestCommand(t, parentProject, "git", "-c", "user.name=Mulgae E2E", "-c", "user.email=mulgae-e2e@example.invalid", "commit", "-m", "review target")
	binaryfixture.InitializeOfflineProvidersForRoles(t, binary, parentProject, parentEnv, "zcode", "logic", bundle)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	parentProc := binaryfixture.StartMulgaeBinaryWithEnv(t, ctx, binary, parentProject, parentEnv, "review", "--head", "--roles", "logic", "--output", "json")
	if err := controller.WaitFor(ctx, "release_pending:grant-1"); err != nil {
		t.Fatal(err)
	}
	rawGrant := controller.ActiveGrantJSON()
	if rawGrant == "" {
		t.Fatal("expected active parent grant JSON from controller")
	}
	borrowedEnv := append(binaryfixture.WithHaepariHome(environment, controller.Home), "HAEPARI_LOCK_GRANT="+rawGrant)

	// 1. Borrowed CLI child review + independent child clean while parent is still holding grant-1.
	cliChildRes := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, borrowedEnv, "review", "--head", "--roles", "logic", "--output", "json")
	binaryfixture.AssertSuccessfulConcurrentReview(t, project, cliChildRes)
	cleanRes := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, borrowedEnv, "clean", "--all", "--output", "json")
	if cleanRes.ExitCode != 0 {
		t.Fatalf("expected borrowed child clean to succeed while parent grant remains live: %d / %s / %s", cleanRes.ExitCode, cleanRes.Stdout, cleanRes.Stderr)
	}

	// 2. Borrowed foreground and async MCP child reviews under the same active parent grant.
	mcpClient := binaryfixture.StartCoordinationMCP(t, ctx, binary, project, borrowedEnv)
	arguments := map[string]any{"target": map[string]any{"kind": "head"}, "roles": []string{"logic"}}
	fgResult, err := mcpClient.Tool("run_review", arguments)
	if err != nil || fgResult["outcome"] != "success" {
		t.Fatalf("borrowed foreground MCP review failed: %+v / %v", fgResult, err)
	}
	started, err := mcpClient.Tool("start_review", arguments)
	if err != nil {
		t.Fatal(err)
	}
	data, ok := started["data"].(map[string]any)
	if !ok {
		t.Fatalf("borrowed start_review envelope: %+v", started)
	}
	invocation, _ := data["invocation_id"].(string)
	if invocation == "" {
		t.Fatalf("missing invocation_id: %+v", started)
	}
	asyncResult, err := mcpClient.Tool("await_review", map[string]any{"invocation_id": invocation})
	if err != nil || asyncResult["outcome"] != "success" {
		t.Fatalf("borrowed async MCP review failed: %+v / %v", asyncResult, err)
	}

	// Verify zero child lock mutations occurred while parent held grant-1.
	listEvents := 0
	for _, event := range controller.Events() {
		if event == "list" {
			listEvents++
		}
		if event == "queued:request-2" || event == "granted:request-2" || strings.HasPrefix(event, "cancel:") {
			t.Fatalf("borrowed child review mutated controller lock state: %v", controller.Events())
		}
	}
	if listEvents < 3 {
		t.Fatalf("expected read-only locks.list calls from borrowed CLI/MCP children, got %d (%v)", listEvents, controller.Events())
	}

	unblockParent()
	binaryfixture.AssertSuccessfulConcurrentReview(t, parentProject, binaryfixture.WaitMulgaeBinary(t, parentProc))
}
