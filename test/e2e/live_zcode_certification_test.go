//go:build darwin && arm64 && live_e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
)

const liveDefaultZCodeModel = "account:zai-individual-coding-plan/GLM-5.4"

func liveRandomIndexMarker(t *testing.T, prefix string) string {
	t.Helper()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	return prefix + "-" + hex.EncodeToString(nonce[:])
}

func TestE2EZCodeIndexRequirementsInheritSessionSettings(t *testing.T) {
	environment := requireLiveE2EEnvironment(t)
	validator := newLiveE2EValidator(t)
	project := prepareLiveScenarioRepositoryRoot(t)
	writeLiveZCodeFixture(t, project, "index_marker.go", []byte("package fixture\n// index baseline\nconst indexState = \"baseline\"\n"))
	mustLiveGit(t, project, "add", "index_marker.go")
	mustLiveGit(t, project, "commit", "--quiet", "-m", "baseline")

	runLiveMulgae(t, validator, environment, project, 0, "init", "--providers", "zcode",
		"--zcode-app-bundle", environment.zcodeAppBundle, "--output", "json")
	config := readE2EConfig(t, project)
	config.Providers.ZCode.Model, config.Providers.ZCode.ReasoningEffort = "", ""
	writeLiveZCodeSharedPolicy(t, project, config)

	marker := liveRandomIndexMarker(t, "index-only")
	staged := fmt.Sprintf("package fixture\n// index-only marker: %s\nconst indexState = \"staged\"\n", marker)
	writeLiveZCodeFixture(t, project, "index_marker.go", []byte(staged))
	mustLiveGit(t, project, "add", "index_marker.go")
	writeLiveZCodeFixture(t, project, "index_marker.go", []byte("package fixture\n// Worktree decoy.\nconst indexState = \"worktree-decoy\"\n"))
	input := []byte(`{"schema_version":"mulgae-requirements-input.v1","requirements":[{"id":"INDEX-MARKER","text":"The selected staged index_marker.go contains an index-only marker comment.","acceptance_criteria":["Inspect staged index_marker.go from the Git index (not the unstaged worktree) and locate the line starting with // index-only marker:. Cite that exact line from the staged index as evidence and include it verbatim in your role report."],"owner_role":"logic"}]}`)
	writeLiveZCodeFixture(t, project, "requirements.json", input)
	preflight := runLiveMulgae(t, validator, environment, project, 0, "review", "--stage", "--roles", "logic",
		"--requirements", "requirements.json", "--preflight", "--output", "json")
	var binding struct {
		ProjectBinding string `json:"project_binding"`
	}
	if err := json.Unmarshal(preflight.Result.Preflight, &binding); err != nil || binding.ProjectBinding == "" {
		t.Fatalf("index requirements preflight omitted project binding: %v", err)
	}
	observed := observeLiveZCodeLaunches(t, environment, project)
	run := runLiveZCodeReview(t, validator, environment, project, "zcode-index-requirements-inherited",
		map[string]string{"logic": "zcode-logic"}, "review", "--stage", "--roles", "logic",
		"--requirements", "requirements.json", "--expected-project-binding", binding.ProjectBinding,
		"--objective", "Review only the staged Git index change in index_marker.go for the INDEX-MARKER requirement. Inspect the staged index content via Git, never the unstaged worktree decoy, and include the staged index-only marker line verbatim in your role report.",
		"--output", "json")
	var (
		inspectExtractionStatus string
		requirements            liveRequirementsRead
		diagnosticsLogged       bool
	)
	logDiagnosticsOnce := func() {
		if diagnosticsLogged {
			return
		}
		diagnosticsLogged = true
		t.Logf("[test-e2e] DF-037 failure diagnostics:\n%s", summarizeLiveFailureDiagnostics(project, run, inspectExtractionStatus, requirements))
	}
	t.Cleanup(func() {
		if t.Failed() {
			logDiagnosticsOnce()
		}
	})
	result := runLiveMulgae(t, validator, environment, project, 0, "inspect", "--run", run.manifest.RunID,
		"--requirements-limit", "1", "--output", "json")
	inspectExtractionStatus = result.Result.StructuredExtractionStatus
	if err := json.Unmarshal(result.Result.Requirements, &requirements); err != nil {
		t.Fatal(err)
	}
	if requirements.Availability != "evaluated" || requirements.InputSHA256 != liveArtifactSHA256(input) || requirements.Evaluated != 1 ||
		len(requirements.Items) != 1 || requirements.Items[0].ID != "INDEX-MARKER" || requirements.Items[0].Verdict != "met" || requirements.Items[0].Origin != "provider" {
		logDiagnosticsOnce()
		t.Fatalf("expected a verified provider assessment for the selected index requirement: availability=%q evaluated=%d selected=%d items=%#v extraction=%q",
			requirements.Availability, requirements.Evaluated, requirements.Selected, requirements.Items, inspectExtractionStatus)
	}
	attempts := liveAttemptsForRole(run.manifest.Attempts, "logic")
	if len(attempts) != 1 || attempts[0].InvocationCount != 2 {
		t.Fatal("expected one primary invocation and one follow-up extraction")
	}
	assertLiveRoleReportMarker(t, project, run, "logic", marker)
	assertNoProjectProviderLocks(t, project)
	// Read,Write covers the qualification probe and the follow-up extraction,
	// which InvocationCount pins above. The only admitted extra launch is the
	// one bounded qualification retry (internal/app/reviewrun/current_qualifier.go).
	assertLiveZCodeLaunchesWithRetries(t, observed(), "", "", map[string]int{"Read,Bash,Write": 1, "Read,Write": 2}, 1)
	t.Log("certified index-only source, inherited model and effort argv, B-1 review tools, and verified requirement")
}

func TestE2EZCodeArtistAndSyntheticHeartbeat(t *testing.T) {
	environment := requireLiveE2EEnvironment(t)
	validator := newLiveE2EValidator(t)
	project := initializeLiveE2ERepository(t)
	writeLiveZCodeFixture(t, project, "ARTIST.md", []byte("Review the two squares in figure.png.\n"))
	img := image.NewRGBA(image.Rect(0, 0, 256, 160))
	draw.Draw(img, img.Bounds(), image.White, image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(16, 32, 112, 128), image.NewUniform(color.RGBA{R: 245, A: 255}), image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(144, 32, 240, 128), image.NewUniform(color.RGBA{B: 245, A: 255}), image.Point{}, draw.Src)
	var visual bytes.Buffer
	if err := png.Encode(&visual, img); err != nil {
		t.Fatal(err)
	}
	writeLiveZCodeFixture(t, project, "figure.png", visual.Bytes())
	// Grok supplies the logic assignment only. An accidental invocation must fail.
	runLiveMulgae(t, validator, environment, project, 0, "init", "--providers", "zcode,grok", "--roles", "logic,artist", "--project-kind", "ui",
		"--artist-brief", "ARTIST.md", "--artist-design-specs", "figure.png", "--zcode-app-bundle", environment.zcodeAppBundle, "--grok-executable", "/usr/bin/false", "--output", "json")
	config := readE2EConfig(t, project)
	config.Roles.Logic.PrimaryProvider = "grok"
	config.Validation.Extraction.Enabled, config.Validation.Extraction.EnabledExplicit = false, true
	writeLiveZCodeSharedPolicy(t, project, config)

	t.Run("artist_png", func(t *testing.T) {
		observed := observeLiveZCodeLaunches(t, environment, project)
		run := runLiveZCodeReview(t, validator, environment, project, "zcode-artist-png", map[string]string{"artist": "zcode-artist"},
			"review", "--workspace", "--roles", "artist", "--output", "json",
			"--objective", "Read figure.png. Include a plain-text line starting with IMAGE MARKER: followed by the lowercase English color names of the left and right squares, in that order. Report colors directly visible in the image.")
		assertLiveRoleReportMarker(t, project, run, "artist", "IMAGE MARKER: red blue")
		assertNoProjectProviderLocks(t, project)
		// ProviderCurrentQualifier.QualifyCurrent admits one bounded operational
		// qualification retry (internal/app/reviewrun/current_qualifier.go).
		assertLiveZCodeLaunchesWithRetries(t, observed(), liveDefaultZCodeModel, "max", map[string]int{"Read,Write": 1, "Read,Grep,Glob,Write": 1}, 1)
		t.Log("certified shell-free workspace artist PNG read")
	})
	t.Run("synthetic_heartbeat", func(t *testing.T) {
		const maxAttempts = 2
		args := []string{"heartbeat", "--provider", "zcode", "--authorize-live-request", "--output", "json"}
		var lastFailure string
		for attempt := 1; attempt <= maxAttempts; attempt++ {
			scope := beginLiveE2ELogScope(t, "attempt", fmt.Sprintf("scenario=zcode-synthetic-heartbeat attempt=%d/%d", attempt, maxAttempts))
			recordLiveGateAttempt(t, environment, "zcode-synthetic-heartbeat", attempt, maxAttempts, args, "started", nil, nil)
			observed := observeLiveZCodeLaunches(t, environment, project)
			result := runLiveMulgaeAllowed(t, validator, environment, project, []int{0, 4}, args...)
			recordLiveGateAttempt(t, environment, "zcode-synthetic-heartbeat", attempt, maxAttempts, args, "terminal", &result, nil)
			launches := observed()
			var heartbeat struct {
				Status     string `json:"status"`
				Provider   string `json:"provider_id"`
				ReasonCode string `json:"reason_code"`
				Attempted  bool   `json:"attempted"`
			}
			err := json.Unmarshal(result.Result.Heartbeat, &heartbeat)
			if result.Exit.Code == 0 {
				if err != nil || heartbeat.Status != "succeeded" || heartbeat.Provider != "zcode" || !heartbeat.Attempted {
					scope.end()
					t.Fatalf("synthetic ZCode heartbeat result=%#v error=%v", heartbeat, err)
				}
				scope.status = "passed"
				scope.end()
				assertNoProjectProviderLocks(t, project)
				// ProviderCurrentQualifier.QualifyCurrent admits one bounded operational
				// qualification retry on a fresh fixture inside the same namespace graph
				// (internal/app/reviewrun/current_qualifier.go).
				assertLiveZCodeLaunchesWithRetries(t, launches, liveDefaultZCodeModel, "max", map[string]int{"Read,Write": 1}, 1)
				t.Log("certified live ZCode heartbeat where logic is assigned only to Grok")
				return
			}
			scope.end()
			lastFailure = fmt.Sprintf("heartbeat exit=%d status=%q reason=%q", result.Exit.Code, heartbeat.Status, heartbeat.ReasonCode)
			if !liveHeartbeatRetryable(result) {
				t.Fatalf("synthetic ZCode heartbeat non-retryable failure: %s (result=%#v err=%v)", lastFailure, heartbeat, err)
			}
			if attempt < maxAttempts {
				t.Logf("[test-e2e] synthetic_heartbeat retryable failure on attempt %d/%d (%s); retrying once after short cooldown", attempt, maxAttempts, lastFailure)
				time.Sleep(5 * time.Second)
			}
		}
		t.Fatal(liveProviderGateFailure(maxAttempts, lastFailure))
	})
}

func writeLiveZCodeFixture(t *testing.T, project, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(project, path), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeLiveZCodeSharedPolicy(t *testing.T, project string, config adapterconfig.Config) {
	t.Helper()
	shared, _, err := adapterconfig.EncodeSplit(config)
	if err != nil {
		t.Fatal(err)
	}
	writeLiveExistingConfig(t, filepath.Join(project, ".mulgae", "config.yaml"), shared)
}

func runLiveZCodeReview(t *testing.T, validator *jsonschema.Validator, environment liveE2EEnvironment, project, scenario string, expected map[string]string, args ...string) livePublishedRun {
	t.Helper()
	validate := validateLiveSingleInvocationGate
	if slices.Contains(args, "--requirements") {
		validate = func(project string, run livePublishedRun, expected map[string]string) error {
			if err := validateLiveRecoverableAssignments(run, expected); err != nil {
				return err
			}
			return validateLivePrimaryProcessTerminals(project, run, expected)
		}
	}
	run, status, reason := runLiveRecoverableAttempt(t, validator, environment, project, scenario, expected, validate, 1, 1, args...)
	if status != "passed" {
		t.Fatal(reason)
	}
	assertSingleLiveZCodeQualification(t, project, run)
	return run
}

// The qualification diagnostic records one physical capability probe with the
// same invocation ID on its process terminal and qualified result. Candidate
// rows may cover more than one role derived from that single observation.
func assertSingleLiveZCodeQualification(t *testing.T, project string, run livePublishedRun) {
	t.Helper()
	events, err := readLiveRuntimeEvents(project, run)
	if err != nil {
		t.Fatal(err)
	}
	qualified, processTerminal := map[string]bool{}, map[string]bool{}
	for _, event := range events {
		if event.Event != "provider_io_observed" || event.Component != "qualification" || event.InvocationID == "" {
			continue
		}
		if event.Operation == "result" && event.Outcome == "qualified" {
			qualified[event.InvocationID] = true
		}
		if event.Operation == "capability" && event.Termination == "exited" && event.ExitCode != nil {
			processTerminal[event.InvocationID] = true
		}
	}
	if len(qualified) != 1 || !maps.Equal(qualified, processTerminal) {
		t.Fatalf("expected one qualified ZCode invocation with a matching physical process terminal, result=%d terminal=%d", len(qualified), len(processTerminal))
	}
}

type liveZCodeProcessKey struct {
	pid     int32
	started unix.Timeval
}

func observeLiveZCodeLaunches(t *testing.T, environment liveE2EEnvironment, project string) func() map[liveZCodeProcessKey]liveZCodeLaunch {
	t.Helper()
	js := filepath.Join(filepath.Dir(environment.zcodeCompanion), "herdr-zcode-app.mjs")
	project, err := filepath.EvalSymlinks(project)
	if err != nil {
		t.Fatal(err)
	}
	neutral := filepath.Join(environment.nativeHome, ".mulgae", "home")
	root := fmt.Sprintf("/private/tmp/mulgae-provider-namespaces-%d", os.Geteuid())
	existing, err := os.ReadDir(root)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	priorGraphs := make(map[string]bool, len(existing))
	for _, entry := range existing {
		priorGraphs[entry.Name()] = true
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan map[liveZCodeProcessKey]liveZCodeLaunch, 1)
	t.Cleanup(stop)
	go func() {
		ticker := time.NewTicker(40 * time.Millisecond)
		defer ticker.Stop()
		seen := map[liveZCodeProcessKey]liveZCodeLaunch{}
		for {
			procs, _ := unix.SysctlKinfoProcSlice("kern.proc.uid", unix.Geteuid())
			for _, proc := range procs {
				key := liveZCodeProcessKey{proc.Proc.P_pid, proc.Proc.P_starttime}
				if _, ok := seen[key]; ok {
					continue
				}
				raw, err := unix.SysctlRaw("kern.procargs2", int(key.pid))
				if err != nil {
					continue
				}
				if launch, ok := nativeLiveZCodeLaunch(liveProcessArguments(raw), js, neutral, project, root, priorGraphs); ok {
					seen[key] = launch
				}
			}
			select {
			case <-ctx.Done():
				done <- seen
				return
			case <-ticker.C:
			}
		}
	}()
	return func() map[liveZCodeProcessKey]liveZCodeLaunch {
		stop()
		return <-done
	}
}

func assertLiveZCodeLaunchesWithRetries(t *testing.T, launches map[liveZCodeProcessKey]liveZCodeLaunch, model, effort string, expected map[string]int, maxQualificationRetries int) {
	t.Helper()
	counts := make(map[string]int)
	graphs := make(map[string]bool)
	projectBound := false
	for _, launch := range launches {
		if launch.model != model || launch.effort != effort || launch.modelSupplied != (model != "") || launch.effortSupplied != (effort != "") {
			t.Fatal("observed provider model or effort differs from the fixture policy")
		}
		counts[launch.tools]++
		graphs[launch.graph] = true
		projectBound = projectBound || launch.projectBound
	}
	if len(graphs) != 1 || len(expected) > 1 && !projectBound {
		t.Fatal("companion launches did not bind one managed namespace graph to the scenario")
	}
	if !liveZCodeLaunchCountsMatch(counts, expected, maxQualificationRetries) {
		t.Fatalf("observed companion process counts %v differ from expected tool allowlists %v (max_qualification_retries=%d)", counts, expected, maxQualificationRetries)
	}
	t.Logf("observed companion launches by tool allowlist=%v explicit_model=%t explicit_effort=%t", counts, model != "", effort != "")
}
