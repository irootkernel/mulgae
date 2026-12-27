//go:build darwin && arm64

package providercli

import (
	"bytes"
	"context"
	"crypto/sha256"

	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	gittargetadapter "github.com/irootkernel/mulgae/internal/adapters/gittarget"
	herdradapter "github.com/irootkernel/mulgae/internal/adapters/herdr"
	processadapter "github.com/irootkernel/mulgae/internal/adapters/process"
	runtimeadapter "github.com/irootkernel/mulgae/internal/adapters/runtime"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestGrokTerminalFlagsMinimalRequirementsAndDisposableHomes(t *testing.T) {
	fx := newTerminalTestFixture(t)
	profile := grokTerminalProfile{}
	def, err := NewRuntimeDefinition(FamilyGrok, "grok_flags", "2.0.25", "/private/bin/grok", "", "grok_flags", []string{"/private/bin/grok"}, nil, fx.neutralCWD.String(), 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	def.grokModel = "grok-4.7"
	def.grokReasoningEffort = "high"
	def.grokSettingsIdentity = grokSettingsIdentity(def.grokModel, def.grokReasoningEffort)

	inv := terminalProfileInvocation{
		Definition:    def,
		Purpose:       terminalPurposeReview,
		LiveScope:     domain.LiveSourceWorkspace,
		HasLiveScope:  true,
		NamespaceRoot: fx.namespaceRoot,
		ScratchDir:    filepath.Join(fx.namespaceRoot, "scratch"),
		HomeDir:       filepath.Join(fx.namespaceRoot, "home"),
		PromptPath:    filepath.Join(fx.namespaceRoot, "scratch", "input", "inv-1", "prompt.md"),
		OutputPath:    filepath.Join(fx.namespaceRoot, "scratch", "output", "inv-1", "role-report.md"),
		NeutralCWD:    fx.neutralCWD,
		NativeHome:    fx.nativeHome,
		SourceRoot:    fx.sourceRoot,
	}

	env, err := profile.PrepareDisposableHomes(inv)
	if err != nil {
		t.Fatal(err)
	}
	envMap := credentialSourceEnvironment(env)
	wantGrokHome := filepath.Join(fx.namespaceRoot, "home", ".grok")
	if envMap["GROK_HOME"] != wantGrokHome {
		t.Fatalf("GROK_HOME = %q, want %q", envMap["GROK_HOME"], wantGrokHome)
	}
	if _, present := envMap["GROK_AGENT_HOST_BACKEND"]; present {
		t.Fatalf("GROK_AGENT_HOST_BACKEND should not be set, got %q", envMap["GROK_AGENT_HOST_BACKEND"])
	}
	if _, present := envMap["GROK_AGENT_HOST_SOCKET"]; present {
		t.Fatalf("GROK_AGENT_HOST_SOCKET should be omitted when unset, got %q", envMap["GROK_AGENT_HOST_SOCKET"])
	}
	if _, present := envMap["GROK_AGENT_HOST_RUNTIME_DIR"]; present {
		t.Fatalf("GROK_AGENT_HOST_RUNTIME_DIR should be omitted when unset, got %q", envMap["GROK_AGENT_HOST_RUNTIME_DIR"])
	}
	invWithHost := inv
	invWithHost.GrokAgentHostSocket = "/private/tmp/mulgae-grok-501/0123456789abcdef/s-12345678.sock"
	invWithHost.GrokAgentHostRuntimeDir = "/private/tmp/mulgae-grok-rt-501/0123456789abcdef/rt"
	envWithHost, err := profile.PrepareDisposableHomes(invWithHost)
	if err != nil {
		t.Fatal(err)
	}
	envWithHostMap := credentialSourceEnvironment(envWithHost)
	if envWithHostMap["GROK_AGENT_HOST_SOCKET"] != invWithHost.GrokAgentHostSocket {
		t.Fatalf("GROK_AGENT_HOST_SOCKET = %q, want %q", envWithHostMap["GROK_AGENT_HOST_SOCKET"], invWithHost.GrokAgentHostSocket)
	}
	if envWithHostMap["GROK_AGENT_HOST_RUNTIME_DIR"] != invWithHost.GrokAgentHostRuntimeDir {
		t.Fatalf("GROK_AGENT_HOST_RUNTIME_DIR = %q, want %q", envWithHostMap["GROK_AGENT_HOST_RUNTIME_DIR"], invWithHost.GrokAgentHostRuntimeDir)
	}
	reqPath := filepath.Join(wantGrokHome, "requirements.toml")
	reqBytes, err := os.ReadFile(reqPath)
	if err != nil {
		t.Fatalf("read disposable requirements.toml: %v", err)
	}
	if string(reqBytes) != grokMinimalDisposableRequirementsTOML {
		t.Fatalf("disposable requirements.toml drifted")
	}
	if strings.Contains(string(reqBytes), "repo_status_in_system_prompt") {
		t.Fatalf("minimal disposable requirements.toml retained unknown Grok field repo_status_in_system_prompt: %s", reqBytes)
	}
	wantSections := map[string]map[string]string{
		"": {
			"fail_closed":                    "true",
			"allow_managed_mcp_servers_only": "true",
			"enable_all_project_mcp_servers": "false",
			"allowed_mcp_servers":            "[]",
			"plugin_auto_update":             "false",
		},
		"compat.claude": {
			"agents":   "false",
			"hooks":    "false",
			"mcps":     "false",
			"rules":    "false",
			"sessions": "false",
			"skills":   "false",
		},
		"compat.codex": {
			"hooks":    "false",
			"sessions": "false",
			"skills":   "false",
		},
		"compat.cursor": {
			"agents":   "false",
			"hooks":    "false",
			"mcps":     "false",
			"rules":    "false",
			"sessions": "false",
			"skills":   "false",
		},
		"features": {
			"campaigns":                  "false",
			"codebase_indexing":          "false",
			"managed_config":             "false",
			"mcp_auto_restart":           "false",
			"mcp_liveness_watchers":      "false",
			"mcp_recursive_config_watch": "false",
		},
		"paths": {
			"extra_rule_dirs":  "[]",
			"extra_skill_dirs": "[]",
		},
		"plugins": {
			"enabled": "[]",
			"paths":   "[]",
		},
	}
	gotSections := parseFlatTOMLSections(t, string(reqBytes))
	if !reflect.DeepEqual(gotSections, wantSections) {
		t.Fatalf("disposable requirements.toml lockdown sections mismatch:\ngot:  %#v\nwant: %#v", gotSections, wantSections)
	}
	if strings.Contains(string(reqBytes), fx.nativeHome.String()) || strings.Contains(string(reqBytes), "/Users/") {
		t.Fatalf("minimal disposable requirements.toml embedded native path: %s", reqBytes)
	}
	if _, err := os.Lstat(filepath.Join(wantGrokHome, "sandbox.toml")); !os.IsNotExist(err) {
		t.Fatalf("obsolete sandbox.toml was created: %v", err)
	}

	argv, err := profile.BuildArgv(inv)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(argv, "--trust") {
		t.Fatalf("Grok argv %q missing exact --trust flag", argv)
	}
	joined := strings.Join(argv, " ")
	for _, token := range []string{
		"--no-auto-update",
		"--no-leader",
		"--disable-web-search",
		"--no-subagents",
		"--no-plan",
		"--no-memory",
		"--deny MCPTool",
		"--permission-mode bypassPermissions",
		"--trust",
		"--no-alt-screen",
		"--tools read_file,grep,list_dir,Write",
		"-m grok-4.7",
		"--reasoning-effort high",
		"--cwd " + fx.neutralCWD.String(),
	} {
		if !strings.Contains(joined, token) {
			t.Fatalf("Grok argv %q missing %q", joined, token)
		}
	}
	for _, arg := range argv {
		for _, forbidden := range []string{"agent", "stdio", "--sandbox", "--prompt", "-p"} {
			if arg == forbidden {
				t.Fatalf("Grok terminal argv %q retained forbidden flag %q", argv, forbidden)
			}
		}
	}
	for _, purpose := range []terminalInvocationPurpose{
		terminalPurposeReview,
		terminalPurposeExtraction,
		terminalPurposeQualification,
	} {
		purposeInv := inv
		purposeInv.Purpose = purpose
		purposeArgv, buildErr := profile.BuildArgv(purposeInv)
		if buildErr != nil {
			t.Fatalf("BuildArgv(purpose=%q): %v", purpose, buildErr)
		}
		if !slices.Contains(purposeArgv, "--trust") {
			t.Fatalf("Grok argv for purpose %q missing exact --trust flag: %q", purpose, purposeArgv)
		}
		if !slices.Contains(purposeArgv, "--cwd") || !slices.Contains(purposeArgv, fx.neutralCWD.String()) {
			t.Fatalf("Grok argv for purpose %q missing neutral --cwd binding: %q", purpose, purposeArgv)
		}
	}
	initialInput := profile.BuildInitialInput(inv)
	if !strings.Contains(initialInput, "line offsets until EOF") || !strings.Contains(initialInput, inv.PromptPath) || !strings.Contains(initialInput, inv.OutputPath) {
		t.Fatalf("Grok initial input missing pagination hint or paths: %q", initialInput)
	}
	extractInv := inv
	extractInv.Purpose = terminalPurposeExtraction
	extractInv.CompletionNonce = "nonce123"
	extractInput := profile.BuildInitialInput(extractInv)
	extractTrailer := string(profile.BuildPromptTrailer(extractInv))
	if !strings.Contains(extractInput, "brief plain-text refusal if refusing transcription") {
		t.Fatalf("Grok extraction initial input does not permit plain-text refusal: %q", extractInput)
	}
	if !strings.Contains(extractTrailer, "brief plain-text refusal if refusing transcription") ||
		!strings.Contains(extractTrailer, "After the end of your extraction output, add a newline") ||
		!strings.Contains(extractTrailer, terminalCompletionNoncePrefix+"nonce123\n") {
		t.Fatalf("Grok extraction trailer mismatch: %q", extractTrailer)
	}
}

func parseFlatTOMLSections(t *testing.T, body string) map[string]map[string]string {
	t.Helper()
	sections := map[string]map[string]string{"": {}}
	current := ""
	for lineNo, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			current = strings.TrimSpace(line[1 : len(line)-1])
			if current == "" {
				t.Fatalf("requirements.toml line %d: empty section header", lineNo+1)
			}
			if _, exists := sections[current]; !exists {
				sections[current] = map[string]string{}
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("requirements.toml line %d: malformed assignment %q", lineNo+1, line)
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key == "" || value == "" {
			t.Fatalf("requirements.toml line %d: empty key or value in %q", lineNo+1, line)
		}
		if _, dup := sections[current][key]; dup {
			t.Fatalf("requirements.toml line %d: duplicate key %q in section %q", lineNo+1, key, current)
		}
		sections[current][key] = value
	}
	return sections
}

func TestGrokRegistryLiveReviewExtractionAndLabelScopedDrain(t *testing.T) {
	for _, tc := range []struct {
		name      string
		scope     domain.LiveSourceScope
		purpose   ports.ProviderInvocationPurpose
		wantTools string
		wantBash  bool
		wantFile  string
	}{
		{
			name:      "workspace review shell-free",
			scope:     domain.LiveSourceWorkspace,
			purpose:   ports.ProviderInvocationInitial,
			wantTools: grokToolsWorkspaceReview,
			wantBash:  false,
			wantFile:  stagedOutputFilename,
		},
		{
			name:      "stage review B-1 Bash gate",
			scope:     domain.LiveSourceStage,
			purpose:   ports.ProviderInvocationInitial,
			wantTools: grokToolsGitReview,
			wantBash:  true,
			wantFile:  stagedOutputFilename,
		},
		{
			name:      "structured extraction shell-free",
			scope:     domain.LiveSourceStage,
			purpose:   ports.ProviderInvocationExtract,
			wantTools: grokToolsPromptBound,
			wantBash:  false,
			wantFile:  stagedExtractionOutputFilename,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			nativeHomeDir := filepath.Join(base, "native-home")
			projectDir := filepath.Join(base, "project")
			nsBaseDir := filepath.Join(base, "namespaces")
			for _, dir := range []string{filepath.Join(nativeHomeDir, ".grok"), projectDir, nsBaseDir} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(nativeHomeDir, ".grok", "auth.json"), []byte(`{"token":"test"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(projectDir, "main.go"), []byte("package main\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			git := func(args ...string) {
				cmd := exec.Command("/usr/bin/git", append([]string{"-C", projectDir}, args...)...)
				cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/var/empty", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("git %v: %v (%s)", args, err, out)
				}
			}
			git("init", "--quiet")
			git("add", "main.go")
			git("-c", "user.name=T", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "init")

			nativeHomeRoot, err := ports.NewAnchoredRoot(nativeHomeDir)
			if err != nil {
				t.Fatal(err)
			}
			reviewerHome, err := OpenReviewerHome(nativeHomeRoot, []byte("shared guide\n"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = reviewerHome.Close() }()
			credRoot, err := ports.NewAnchoredRoot(filepath.Join(nativeHomeDir, ".grok"))
			if err != nil {
				t.Fatal(err)
			}
			cpRoots, cpLiterals, err := defaultControlPlanePathsForHome(nativeHomeRoot)
			if err != nil {
				t.Fatal(err)
			}
			sourceAdapter, err := gittargetadapter.NewLiveSourceAdapter(gittargetadapter.NewExecRunner(), []ports.AnchoredRoot{credRoot})
			if err != nil {
				t.Fatal(err)
			}
			projectRoot, err := ports.NewAnchoredRoot(projectDir)
			if err != nil {
				t.Fatal(err)
			}
			selector, err := ports.NewLiveSourceSelector(tc.scope, "")
			if err != nil {
				t.Fatal(err)
			}
			source, err := sourceAdapter.OpenLiveSource(ctx, projectRoot, selector)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = source.Close() }()
			baseExecution, err := ports.NewLiveReviewExecution(ctx, source, reviewerHome, []ports.AnchoredRoot{credRoot})
			if err != nil {
				t.Fatal(err)
			}
			execution, err := ports.NewLiveReviewExecutionWithControlPlane(baseExecution, cpRoots, cpLiterals)
			if err != nil {
				t.Fatal(err)
			}

			policy, err := RuntimeSafetyPolicyForFamily(CredentialSourceGrok)
			if err != nil {
				t.Fatal(err)
			}
			nsBase, err := NewNamespaceFactory(nsBaseDir)
			if err != nil {
				t.Fatal(err)
			}
			nsFactory, err := NewCredentialProjectingNamespaceFactoryWithPolicies(
				nsBase, nativeHomeDir,
				map[string]CredentialSourceFamily{"grok_live": CredentialSourceGrok},
				map[string]RuntimeSafetyPolicy{"grok_live": policy},
			)
			if err != nil {
				t.Fatal(err)
			}
			termRunner := &fakeTerminalSessionRunner{identity: defaultFakeTerminalIdentity(t)}
			defPort, err := (RuntimeBuilder{}).BuildProductionRuntime(ports.ProviderRuntimeSpec{
				Family:                      FamilyGrok,
				Instance:                    "grok_live",
				Executable:                  "/bin/echo",
				ExecutableSHA256:            "sha256:" + strings.Repeat("1", 64),
				Launcher:                    "/bin/echo",
				LauncherSHA256:              "sha256:" + strings.Repeat("1", 64),
				ProfileID:                   "grok_live",
				ProfileGeneration:           "live-test-gen",
				RuntimeSafetyPolicyIdentity: policy.Identity(),
				Timeout:                     2 * time.Minute,
			})
			if err != nil {
				t.Fatal(err)
			}
			def := defPort.(RuntimeDefinition)
			registry, err := NewProductionRegistryWithTerminalRunner(ctx, &countingRunner{}, termRunner, nsFactory, testSpawnVerifier{}, def)
			if err != nil {
				t.Fatal(err)
			}
			concreteLease := registry.namespaces["grok_live"].(*namespaceLease)

			var wantBody string
			if tc.purpose == ports.ProviderInvocationExtract {
				wantBody = `{"findings":[]}` + "\n"
			} else {
				wantBody = "# Grok Live Review\n\nClean.\n"
			}
			termRunner.runFunc = func(_ context.Context, req ports.TerminalExecutionRequest) (ports.TerminalExecutionObservation, error) {
				joined := strings.Join(req.Process().Argv(), " ")
				if !strings.Contains(joined, "--tools "+tc.wantTools) {
					t.Fatalf("argv %q missing --tools %s", joined, tc.wantTools)
				}
				boundary, guarded := req.Process().LiveReadOnlyBoundary()
				if !guarded || !boundary.PaneTTY() || boundary.BashGate() != tc.wantBash {
					t.Fatalf("boundary guarded=%t paneTTY=%t bash=%t, want true/true/%t", guarded, boundary.PaneTTY(), boundary.BashGate(), tc.wantBash)
				}
				if len(boundary.ControlPlaneRoots()) == 0 {
					t.Fatal("ControlPlaneRoots missing from Grok live boundary")
				}
				if req.Labels()[terminalRegistryLabelKey] != registry.terminalGeneration {
					t.Fatalf("pane labels = %#v, want generation %q", req.Labels(), registry.terminalGeneration)
				}
				nonce := extractPromptNonce(t, req.PromptFilePath().String())
				outPath := findStagedOutputPath(t, concreteLease.root, tc.wantFile)
				if err := os.WriteFile(outPath, []byte(wantBody+terminalCompletionNoncePrefix+nonce+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return makeTerminalSessionObservation(t, termRunner, req, ports.TerminalExecutionObservationInput{
					ProgramStatus: ports.TerminalProgramStatusDone,
					TurnCount:     1,
				}, ports.ProcessTerminationExited, 0, true, nil, nil), nil
			}

			packetBytes := []byte("live review prompt")
			attempt, _ := domain.ParseAttemptID("a_019f596a-cf80-7c67-b265-f37053d51ccf")
			inv, err := ports.NewProviderInvocation(domain.RoleLogic, "grok_live", attempt, tc.purpose, packetBytes, "i_019f596a-cf80-7c67-b265-f37053d51ccd", "019f596a-cf80-7c67-b265-f37053d51cce", testStdinDigest(packetBytes))
			if err != nil {
				t.Fatal(err)
			}
			inv, err = ports.NewProviderInvocationInLiveSource(inv, execution)
			if err != nil {
				t.Fatal(err)
			}
			observed, err := registry.Observe(ctx, inv)
			if err != nil {
				t.Fatalf("Observe failed: %v", err)
			}
			if observed.Status() != ports.ProviderExecutionStatusSucceeded {
				t.Fatalf("status = %q diagnostic=%q cause=%q", observed.Status(), observed.DiagnosticCode(), observed.PrimaryCause())
			}
			if observed.OutputTransport() != ports.ProviderOutputTransportStdout {
				t.Fatalf("result_transport = %q, want stdout", observed.OutputTransport())
			}
			result, ok := observed.Result()
			if !ok || string(result.Stdout()) != wantBody {
				t.Fatalf("result = %q (ok=%t), want %q", result.Stdout(), ok, wantBody)
			}

			receipt, err := registry.Close(ctx)
			if err != nil || !receipt.Valid() {
				t.Fatalf("Registry.Close failed: %v", err)
			}
			if len(termRunner.drainCalls) != 1 || termRunner.drainCalls[0][0] != terminalRegistryLabelKey || termRunner.drainCalls[0][1] != registry.terminalGeneration {
				t.Fatalf("drain calls = %v, want 1 label-scoped call for %q", termRunner.drainCalls, registry.terminalGeneration)
			}
			if termRunner.closeCalls != 0 {
				t.Fatalf("Registry.Close illegally called terminalRunner.Close %d times", termRunner.closeCalls)
			}
		})
	}
}

func TestGrokQualificationVersionZeroHerdrAndProofBindsStagedAndRuntimeIdentity(t *testing.T) {
	ctx := context.Background()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	nativeHomeDir := filepath.Join(base, "native-home")
	nsBaseDir := filepath.Join(base, "namespaces")
	fixtureDir := filepath.Join(base, "fixture")
	for _, dir := range []string{filepath.Join(nativeHomeDir, ".grok"), nsBaseDir, fixtureDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(nativeHomeDir, ".grok", "auth.json"), []byte(`{"token":"test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	policy, err := RuntimeSafetyPolicyForFamily(CredentialSourceGrok)
	if err != nil {
		t.Fatal(err)
	}
	nsBase, err := NewNamespaceFactory(nsBaseDir)
	if err != nil {
		t.Fatal(err)
	}
	nsFactory, err := NewCredentialProjectingNamespaceFactoryWithPolicies(
		nsBase, nativeHomeDir,
		map[string]CredentialSourceFamily{"grok_qual": CredentialSourceGrok},
		map[string]RuntimeSafetyPolicy{"grok_qual": policy},
	)
	if err != nil {
		t.Fatal(err)
	}
	termRunner := &fakeTerminalSessionRunner{identity: defaultFakeTerminalIdentity(t)}
	executable, err := filepath.EvalSymlinks("/bin/echo")
	if err != nil {
		t.Fatal(err)
	}
	defPort, err := (RuntimeBuilder{}).BuildProductionRuntime(ports.ProviderRuntimeSpec{
		Family:                      FamilyGrok,
		Instance:                    "grok_qual",
		Executable:                  executable,
		ExecutableSHA256:            "sha256:" + strings.Repeat("1", 64),
		Launcher:                    executable,
		LauncherSHA256:              "sha256:" + strings.Repeat("1", 64),
		ProfileID:                   "grok_qual",
		ProfileGeneration:           "qual-gen",
		RuntimeSafetyPolicyIdentity: policy.Identity(),
		Timeout:                     2 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	def := defPort.(RuntimeDefinition)

	versionRunner := &neutralVersionProbeRunner{
		observations: []ports.ProcessObservation{
			testProcessObservation(t, []byte("grok 2.0.25 (abcdef123456, public 1.0.116) [unified]\n"), nil, ports.ProcessTerminationExited, 0),
		},
	}
	registry, err := NewProductionRegistryWithTerminalRunner(ctx, versionRunner, termRunner, nsFactory, testSpawnVerifier{}, def)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = registry.Close(ctx) }()
	qualNS, ok := registry.QualificationNamespace("grok_qual")
	if !ok {
		t.Fatal("missing qualification namespace")
	}
	concreteLease := registry.namespaces["grok_qual"].(*namespaceLease)

	snapshotID, err := ports.NewWorkspaceSnapshotIdentity(
		fixtureDir, "snapshot-0123456789abcdef0123456789abcdef",
		"sha256:"+strings.Repeat("a", 64), "fixture-policy", 1, 1, 10, 1,
	)
	if err != nil {
		t.Fatal(err)
	}
	validatedFixtureRoot, err := ports.NewValidatedWorkspaceRoot(fixtureDir, snapshotID)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &currentProbeFixture{root: validatedFixtureRoot, identity: snapshotID, role: domain.RoleLogic}
	stagedJSON := []byte(`{"root":"nonce","link":"linked","role":"logic"}`)
	screenNoise := []byte("noisy TUI frame content that must never enter OutputSHA256")
	var capturedVersionCWD string
	sawTermCallsAtVersion := -1
	versionRunner.onRun = func() {
		sawTermCallsAtVersion = len(termRunner.requests)
	}
	termRunner.runFunc = func(_ context.Context, req ports.TerminalExecutionRequest) (ports.TerminalExecutionObservation, error) {
		if len(versionRunner.requests) != 1 {
			t.Fatalf("expected --version to run before capability; got %d plain calls", len(versionRunner.requests))
		}
		capturedVersionCWD = versionRunner.requests[0].WorkingDirectory()
		if req.Process().WorkingDirectory() != filepath.Join(nativeHomeDir, ".mulgae", "home") {
			t.Fatalf("Grok capability cwd = %q, want neutral ~/.mulgae/home", req.Process().WorkingDirectory())
		}

		if got := req.Labels()[terminalRegistryLabelKey]; got != registry.terminalGeneration {
			t.Fatalf("Grok qualification pane label %s = %q, want registry terminalGeneration %q (namespace gen %q)",
				terminalRegistryLabelKey, got, registry.terminalGeneration, qualNS.Generation())
		}
		outPath := findStagedOutputPath(t, concreteLease.root, stagedProbeOutputFilename)
		if err := os.WriteFile(outPath, stagedJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		return makeTerminalSessionObservation(t, termRunner, req, ports.TerminalExecutionObservationInput{
			ProgramStatus: ports.TerminalProgramStatusDone,
			TurnCount:     1,
			ScreenCapture: screenNoise,
		}, ports.ProcessTerminationExited, 0, true, screenNoise, screenNoise), nil
	}

	probe, err := NewCurrentProbeWithTerminalRunner(versionRunner, &currentProbeVerifier{}, termRunner)
	if err != nil {
		t.Fatal(err)
	}
	res, err := probe.QualifyCurrent(ctx, CurrentProbeRequest{
		Definition: def, Namespace: qualNS, Fixture: fixture, Invocation: NativeProbeInvocation{},
		Now: time.Unix(2000, 0).UTC(), TTL: time.Minute,
	})
	if err != nil {
		t.Fatalf("QualifyCurrent(Grok) failed: %v (unwrap=%v; versionCalls=%d termCalls=%d)", err, errors.Unwrap(err), len(versionRunner.requests), len(termRunner.requests))
	}
	if sawTermCallsAtVersion != 0 || len(versionRunner.requests) != 1 || len(termRunner.requests) != 1 {
		t.Fatalf("sawTermCallsAtVersion=%d plain calls=%d terminal calls=%d, want 0 / 1 / 1", sawTermCallsAtVersion, len(versionRunner.requests), len(termRunner.requests))
	}

	if _, closeErr := registry.Close(ctx); closeErr != nil {
		t.Fatalf("registry.Close after qualification failed: %v", closeErr)
	}
	if len(termRunner.drainCalls) != 1 || termRunner.drainCalls[0] != [2]string{terminalRegistryLabelKey, registry.terminalGeneration} {
		t.Fatalf("registry.Close drainCalls after Grok qualification = %v, want [[%s %s]]",
			termRunner.drainCalls, terminalRegistryLabelKey, registry.terminalGeneration)
	}
	if termRunner.closeCalls != 0 {
		t.Fatalf("registry.Close must never close shared terminalRunner; got %d close calls", termRunner.closeCalls)
	}
	wantNeutral := filepath.Join(nativeHomeDir, ".mulgae", "home")
	if capturedVersionCWD != wantNeutral {
		t.Fatalf("Grok --version cwd = %q, want neutral %q", capturedVersionCWD, wantNeutral)
	}
	if res.Version != "2.0.25" {
		t.Fatalf("version = %q, want 2.0.25", res.Version)
	}
	wantOutSum := sha256.Sum256(stagedJSON)
	wantOutSHA := "sha256:" + hex.EncodeToString(wantOutSum[:])
	rtDefID, err := currentProbeRuntimeDefinitionIdentity(def)
	if err != nil {
		t.Fatal(err)
	}
	wantCapID, err := currentProbeEvidenceID("capability", rtDefID, []string{wantOutSHA})
	if err != nil {
		t.Fatal(err)
	}
	receiptByKind := make(map[string]CurrentProbeReceipt, len(res.Receipts))
	for _, receipt := range res.Receipts {
		receiptByKind[receipt.Kind] = receipt
	}
	if receiptByKind["capability"].EvidenceID != wantCapID {
		t.Fatalf("capability receipt = %q, want staged JSON hash receipt %q (must not hash screen capture)", receiptByKind["capability"].EvidenceID, wantCapID)
	}
	for _, wantKind := range []string{
		"workspace", "manifest", "namespace", "environment", "transport",
		"native-reference", "version", "capability", "base-role", "assignment",
	} {
		if receipt, ok := receiptByKind[wantKind]; !ok || receipt.EvidenceID == "" {
			t.Fatalf("expected %s receipt in %#v", wantKind, receiptByKind)
		}
	}

	altID, err := ports.NewTerminalRuntimeIdentity("/opt/homebrew/bin/herdr-core", "sha256:"+strings.Repeat("b", 64), "0.1.0", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := concreteLease.bindGrokTerminalRuntimeIdentity(altID); err == nil {
		t.Fatal("same-namespace herdr-core identity drift was not rejected after first qualification")
	}
	termRunner.identity = altID
	versionRunner.observations = []ports.ProcessObservation{
		testProcessObservation(t, []byte("grok 2.0.25 (abcdef123456, public 1.0.116) [unified]\n"), nil, ports.ProcessTerminationExited, 0),
	}
	versionRunner.requests = nil

	registry2, err := NewProductionRegistryWithTerminalRunner(ctx, versionRunner, termRunner, nsFactory, testSpawnVerifier{}, def)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = registry2.Close(ctx) }()
	qualNS2, _ := registry2.QualificationNamespace("grok_qual")
	concreteLease = registry2.namespaces["grok_qual"].(*namespaceLease)
	termRunner.runFunc = func(_ context.Context, req ports.TerminalExecutionRequest) (ports.TerminalExecutionObservation, error) {
		if got := req.Labels()[terminalRegistryLabelKey]; got != registry2.terminalGeneration {
			t.Fatalf("second Grok qualification pane label = %q, want %q", got, registry2.terminalGeneration)
		}
		outPath := findStagedOutputPath(t, concreteLease.root, stagedProbeOutputFilename)
		if err := os.WriteFile(outPath, stagedJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		return makeTerminalSessionObservation(t, termRunner, req, ports.TerminalExecutionObservationInput{
			ProgramStatus: ports.TerminalProgramStatusDone,
			TurnCount:     1,
			ScreenCapture: screenNoise,
		}, ports.ProcessTerminationExited, 0, true, screenNoise, screenNoise), nil
	}
	res2, err := probe.QualifyCurrent(ctx, CurrentProbeRequest{
		Definition: def, Namespace: qualNS2, Fixture: fixture, Invocation: NativeProbeInvocation{},
		Now: time.Unix(2000, 0).UTC(), TTL: time.Minute,
	})
	if err != nil || len(res2.Receipts) != 10 {
		t.Fatalf("second QualifyCurrent(Grok) failed: %v (receipts=%d)", err, len(res2.Receipts))
	}

	if err := concreteLease.bindGrokTerminalRuntimeIdentity(defaultFakeTerminalIdentity(t)); err == nil {
		t.Fatal("same-namespace herdr-core identity drift was not rejected")
	}
}

type neutralVersionProbeRunner struct {
	observations []ports.ProcessObservation
	requests     []ports.ProcessRequest
	onRun        func()
}

func (r *neutralVersionProbeRunner) Run(_ context.Context, req ports.ProcessRequest) (ports.ProcessObservation, error) {
	if r.onRun != nil {
		r.onRun()
	}
	r.requests = append(r.requests, req)
	dir, _, ok := req.LaunchDirectory()
	if !ok || dir == nil {
		return ports.ProcessObservation{}, errors.New("missing neutral launch directory")
	}
	_ = dir.Close()
	if len(r.observations) == 0 {
		return ports.ProcessObservation{}, errors.New("no version observation queued")
	}
	obs := r.observations[0]
	r.observations = r.observations[1:]
	return obs, nil
}

type tripwireTerminalRunner struct{ t *testing.T }

func (r tripwireTerminalRunner) RunTerminal(context.Context, ports.TerminalExecutionRequest) (ports.TerminalExecutionObservation, error) {
	r.t.Fatal("unexpected herdr-core RunTerminal for non-Grok provider")
	return ports.TerminalExecutionObservation{}, errors.New("forbidden")
}
func (r tripwireTerminalRunner) DrainLabeledPanes(context.Context, string, string) error {
	r.t.Fatal("unexpected herdr-core DrainLabeledPanes for non-Grok provider")
	return errors.New("forbidden")
}
func (r tripwireTerminalRunner) RuntimeIdentity(context.Context) (ports.TerminalRuntimeIdentity, error) {
	r.t.Fatal("unexpected herdr-core RuntimeIdentity for non-Grok provider")
	return ports.TerminalRuntimeIdentity{}, errors.New("forbidden")
}
func (r tripwireTerminalRunner) Close(context.Context) error {
	r.t.Fatal("unexpected herdr-core Close from Registry")
	return errors.New("forbidden")
}

type liveCaptureRunner struct {
	onConverse func(ports.ProcessRequest) (ports.ProcessObservation, error)
}

func (r *liveCaptureRunner) Run(_ context.Context, req ports.ProcessRequest) (ports.ProcessObservation, error) {
	return r.onConverse(req)
}

func TestGrokInstalledBinaryInsideProtectedGrokHomeExecutesUnderSeatbelt(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fakeHome := filepath.Join(base, "home")
	grokDir := filepath.Join(fakeHome, ".grok")
	downloadsDir := filepath.Join(grokDir, "downloads")
	writableDir := filepath.Join(base, "writable")
	neutralDir := filepath.Join(fakeHome, ".mulgae", "home")
	for _, dir := range []string{downloadsDir, writableDir, neutralDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	selfExec, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	selfBytes, err := os.ReadFile(selfExec)
	if err != nil {
		t.Fatal(err)
	}
	installedGrok := filepath.Join(downloadsDir, "grok-2.0.25-test")
	if err := os.WriteFile(installedGrok, selfBytes, 0o700); err != nil {
		t.Fatal(err)
	}
	authPath := filepath.Join(grokDir, "auth.json")
	if err := os.WriteFile(authPath, []byte(`{"secret":"DO_NOT_READ"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	controlDir := filepath.Join(base, "control")
	if err := os.MkdirAll(controlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	homeRoot, _ := ports.NewAnchoredRoot(fakeHome)
	grokRoot, _ := ports.NewAnchoredRoot(grokDir)
	writableRoot, _ := ports.NewAnchoredRoot(writableDir)
	neutralRoot, _ := ports.NewAnchoredRoot(neutralDir)
	controlRoot, _ := ports.NewAnchoredRoot(controlDir)
	boundary, err := ports.NewLiveReadOnlyBoundary([]ports.AnchoredRoot{neutralRoot}, []ports.AnchoredRoot{grokRoot}, writableRoot)
	if err != nil {
		t.Fatal(err)
	}
	boundary, err = ports.NewLiveReadOnlyBoundaryWithControlPlane(boundary, []ports.AnchoredRoot{controlRoot}, nil)
	if err != nil {
		t.Fatal(err)
	}
	boundary, err = ports.NewLiveReadOnlyBoundaryWithPaneTTY(boundary, homeRoot)
	if err != nil {
		t.Fatal(err)
	}

	builder := processadapter.NewPaneLaunchBuilder()
	packet, _ := ports.NewProviderPacketFromBytes([]byte("test"))
	binding, _ := ports.NewTerminalProviderPacketBinding(packet)

	execReq, err := ports.NewProviderTerminalProcessRequest(installedGrok, []string{installedGrok, "GROK_EXEC_OK"}, nil, neutralRoot.String(), binding, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	execReq, err = ports.NewLiveReadOnlyProcessRequest(execReq, boundary)
	if err != nil {
		t.Fatal(err)
	}
	launchDir1, err := os.Open(neutralRoot.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = launchDir1.Close() }()
	execReq, err = ports.NewNeutralBoundProcessRequest(execReq, neutralRoot, launchDir1)
	if err != nil {
		t.Fatal(err)
	}
	paneReq1, err := ports.NewPaneLaunchRequest(execReq, controlRoot)
	if err != nil {
		t.Fatal(err)
	}
	spec1, err := builder.BuildPaneLaunch(context.Background(), paneReq1)
	if err != nil {
		t.Fatalf("BuildPaneLaunch(installedGrok): %v", err)
	}
	cmd1 := exec.Command("/usr/bin/sandbox-exec", "-D", "PANE_TTY=/dev/ttys999", "-f", spec1.ProfileFilePath(), "--", installedGrok, "-test.run=^TestGrokExecSentinelHelper$")
	cmd1.Dir = neutralRoot.String()
	cmd1.Env = []string{"PATH=/usr/bin:/bin", "MULGAE_GROK_EXEC_HELPER=1"}
	out1, err := cmd1.CombinedOutput()
	if err != nil || !bytes.Contains(out1, []byte("GROK_EXEC_OK")) {
		t.Fatalf("executing Mach-O inside ~/.grok/downloads/ failed: err=%v out=%q", err, out1)
	}

	cmd2 := exec.Command("/usr/bin/sandbox-exec", "-D", "PANE_TTY=/dev/ttys999", "-f", spec1.ProfileFilePath(), "--", "/bin/cat", authPath)
	cmd2.Dir = neutralRoot.String()
	out2, err := cmd2.CombinedOutput()
	if err == nil || bytes.Contains(out2, []byte("DO_NOT_READ")) {
		t.Fatalf("~/.grok/auth.json read succeeded under Seatbelt: err=%v out=%q", err, out2)
	}
	if !strings.Contains(string(out2), "Operation not permitted") {
		t.Fatalf("expected Operation not permitted reading ~/.grok/auth.json, got %q", out2)
	}
}

func TestGrokExecSentinelHelper(t *testing.T) {
	if os.Getenv("MULGAE_GROK_EXEC_HELPER") != "1" {
		return
	}
	_, _ = os.Stdout.WriteString("GROK_EXEC_OK\n")
}

var _ = json.Valid

func TestGrokQualificationVersionBelowMinimumNeverStartsTerminalRunner(t *testing.T) {
	ctx := context.Background()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	nativeHomeDir := filepath.Join(base, "native-home")
	nsBaseDir := filepath.Join(base, "namespaces")
	fixtureDir := filepath.Join(base, "fixture")
	for _, dir := range []string{filepath.Join(nativeHomeDir, ".grok"), nsBaseDir, fixtureDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(nativeHomeDir, ".grok", "auth.json"), []byte(`{"token":"test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	policy, err := RuntimeSafetyPolicyForFamily(CredentialSourceGrok)
	if err != nil {
		t.Fatal(err)
	}
	nsBase, err := NewNamespaceFactory(nsBaseDir)
	if err != nil {
		t.Fatal(err)
	}
	nsFactory, err := NewCredentialProjectingNamespaceFactoryWithPolicies(
		nsBase, nativeHomeDir,
		map[string]CredentialSourceFamily{"grok_old": CredentialSourceGrok},
		map[string]RuntimeSafetyPolicy{"grok_old": policy},
	)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := filepath.EvalSymlinks("/bin/echo")
	if err != nil {
		t.Fatal(err)
	}
	defPort, err := (RuntimeBuilder{}).BuildProductionRuntime(ports.ProviderRuntimeSpec{
		Family: FamilyGrok, Instance: "grok_old", Executable: executable,
		ExecutableSHA256: "sha256:" + strings.Repeat("1", 64),
		Launcher:         executable, LauncherSHA256: "sha256:" + strings.Repeat("1", 64),
		ProfileID: "grok_old", ProfileGeneration: "old-gen",
		RuntimeSafetyPolicyIdentity: policy.Identity(),
		Timeout:                     2 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	def := defPort.(RuntimeDefinition)
	versionRunner := &neutralVersionProbeRunner{
		observations: []ports.ProcessObservation{
			testProcessObservation(t, []byte("grok 1.0.116 (abcdef123456) [stable]\n"), nil, ports.ProcessTerminationExited, 0),
		},
	}
	termRunner := &fakeTerminalSessionRunner{identity: defaultFakeTerminalIdentity(t)}
	registry, err := NewProductionRegistryWithTerminalRunner(ctx, versionRunner, termRunner, nsFactory, testSpawnVerifier{}, def)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = registry.Close(ctx) }()
	qualNS, _ := registry.QualificationNamespace("grok_old")
	snapshotID, err := ports.NewWorkspaceSnapshotIdentity(
		fixtureDir, "snapshot-0123456789abcdef0123456789abcdef",
		"sha256:"+strings.Repeat("a", 64), "fixture-policy", 1, 1, 10, 1,
	)
	if err != nil {
		t.Fatal(err)
	}
	validatedFixtureRoot, err := ports.NewValidatedWorkspaceRoot(fixtureDir, snapshotID)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &currentProbeFixture{root: validatedFixtureRoot, identity: snapshotID, role: domain.RoleLogic}
	probe, err := NewCurrentProbeWithTerminalRunner(versionRunner, &currentProbeVerifier{}, termRunner)
	if err != nil {
		t.Fatal(err)
	}
	_, qualErr := probe.QualifyCurrent(ctx, CurrentProbeRequest{
		Definition: def, Namespace: qualNS, Fixture: fixture, Invocation: NativeProbeInvocation{},
		Now: time.Unix(2000, 0).UTC(), TTL: time.Minute,
	})
	if qualErr == nil {
		t.Fatal("QualifyCurrent accepted Grok 1.0.116 below minimum 2.0.25")
	}
	if len(termRunner.requests) != 0 || termRunner.runtimeIDCalls != 0 {
		t.Fatalf("failed --version still invoked terminalRunner: requests=%d runtimeIDCalls=%d",
			len(termRunner.requests), termRunner.runtimeIDCalls)
	}
}

func TestClassifyProbeFailurePreservesTerminalDriverStatusPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    ports.ProviderExecutionStatus
		diag      string
		cause     domain.RuntimeDiagnosticCause
		cleanup   domain.RuntimeDiagnosticCause
		wantClass domain.FailureClass
	}{
		{
			name:      "StartSecurity maps to FailureSecurityPolicy",
			status:    ports.ProviderExecutionStatusSecurityViolation,
			diag:      "process_security",
			cause:     domain.DiagnosticCauseProviderSpawnFailed,
			wantClass: domain.FailureSecurityPolicy,
		},
		{
			name:      "MutationViolation maps to FailureSecurityPolicy",
			status:    ports.ProviderExecutionStatusMutationViolation,
			diag:      "process_mutation",
			cause:     domain.DiagnosticCauseProviderSpawnFailed,
			wantClass: domain.FailureSecurityPolicy,
		},
		{
			name:      "StartConfiguration maps to FailureConfiguration",
			status:    ports.ProviderExecutionStatusConfigurationViolation,
			diag:      "process_configuration",
			cause:     domain.DiagnosticCauseProviderSpawnFailed,
			wantClass: domain.FailureConfiguration,
		},
		{
			name:      "StartFailed maps to FailureInternal",
			status:    ports.ProviderExecutionStatusInternalFailure,
			diag:      "process_internal",
			cause:     domain.DiagnosticCauseProviderSpawnFailed,
			wantClass: domain.FailureInternal,
		},
		{
			name:      "Cleanup failure on terminalDriverFailure maps to FailureSecurityPolicy",
			status:    ports.ProviderExecutionStatusUnavailable,
			diag:      "provider_execution_failed",
			cause:     domain.DiagnosticCauseProviderExecutionFailed,
			cleanup:   domain.DiagnosticCauseProcessGroupCleanupFailed,
			wantClass: domain.FailureSecurityPolicy,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tf := newTerminalDriverFailure(tc.status, tc.diag, tc.cause, tc.cleanup, errors.New("start failed"))
			classified := classifyProbeFailure(context.Background(), FamilyGrok, tf, nil, nil)
			var failure *domain.Failure
			if !errors.As(classified, &failure) || failure.Class() != tc.wantClass {
				t.Fatalf("classifyProbeFailure(%s) = %#v, want class %q", tc.name, failure, tc.wantClass)
			}
		})
	}
}

func TestUnsafeHerdrCoreBinaryFailsClosedSecurityInQualificationAndLiveExecution(t *testing.T) {
	ctx := context.Background()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	nativeHomeDir := filepath.Join(base, "native-home")
	nsBaseDir := filepath.Join(base, "namespaces")
	fixtureDir := filepath.Join(base, "fixture")
	projectDir := filepath.Join(base, "project")
	for _, dir := range []string{filepath.Join(nativeHomeDir, ".grok"), nsBaseDir, fixtureDir, projectDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(nativeHomeDir, ".grok", "auth.json"), []byte(`{"token":"test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projectDir, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	unsafeBin := filepath.Join(base, "unsafe-herdr-core")
	if err := os.WriteFile(unsafeBin, []byte("#!/bin/sh\nexit 0\n"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unsafeBin, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Setenv(herdradapter.EnvHerdrCoreBin, unsafeBin)

	nativeHomeRoot, err := ports.NewAnchoredRoot(nativeHomeDir)
	if err != nil {
		t.Fatal(err)
	}
	session, err := herdradapter.NewSession(herdradapter.SessionOptions{
		Clock:         runtimeadapter.SystemClock{},
		LaunchBuilder: processadapter.NewPaneLaunchBuilder(),
		NativeHome:    nativeHomeRoot,
		BaseDir:       filepath.Join(base, "mgh-unsafe"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close(ctx) }()

	policy, err := RuntimeSafetyPolicyForFamily(CredentialSourceGrok)
	if err != nil {
		t.Fatal(err)
	}
	nsBase, err := NewNamespaceFactory(nsBaseDir)
	if err != nil {
		t.Fatal(err)
	}
	nsFactory, err := NewCredentialProjectingNamespaceFactoryWithPolicies(
		nsBase, nativeHomeDir,
		map[string]CredentialSourceFamily{"grok_unsafe": CredentialSourceGrok},
		map[string]RuntimeSafetyPolicy{"grok_unsafe": policy},
	)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := filepath.EvalSymlinks("/bin/echo")
	if err != nil {
		t.Fatal(err)
	}
	defPort, err := (RuntimeBuilder{}).BuildProductionRuntime(ports.ProviderRuntimeSpec{
		Family: FamilyGrok, Instance: "grok_unsafe", Executable: executable,
		ExecutableSHA256: "sha256:" + strings.Repeat("1", 64),
		Launcher:         executable, LauncherSHA256: "sha256:" + strings.Repeat("1", 64),
		ProfileID: "grok_unsafe", ProfileGeneration: "unsafe-gen",
		RuntimeSafetyPolicyIdentity: policy.Identity(),
		Timeout:                     2 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	def := defPort.(RuntimeDefinition)

	versionRunner := &neutralVersionProbeRunner{
		observations: []ports.ProcessObservation{
			testProcessObservation(t, []byte("grok 2.0.25 (abcdef123456, public 1.0.116) [unified]\n"), nil, ports.ProcessTerminationExited, 0),
		},
	}
	registry, err := NewProductionRegistryWithTerminalRunner(ctx, versionRunner, session, nsFactory, testSpawnVerifier{}, def)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = registry.Close(ctx) }()

	qualNS, _ := registry.QualificationNamespace("grok_unsafe")
	snapshotID, err := ports.NewWorkspaceSnapshotIdentity(
		fixtureDir, "snapshot-0123456789abcdef0123456789abcdef",
		"sha256:"+strings.Repeat("a", 64), "fixture-policy", 1, 1, 10, 1,
	)
	if err != nil {
		t.Fatal(err)
	}
	validatedFixtureRoot, err := ports.NewValidatedWorkspaceRoot(fixtureDir, snapshotID)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &currentProbeFixture{root: validatedFixtureRoot, identity: snapshotID, role: domain.RoleLogic}
	probe, err := NewCurrentProbeWithTerminalRunner(versionRunner, &currentProbeVerifier{}, session)
	if err != nil {
		t.Fatal(err)
	}
	_, qualErr := probe.QualifyCurrent(ctx, CurrentProbeRequest{
		Definition: def, Namespace: qualNS, Fixture: fixture, Invocation: NativeProbeInvocation{},
		Now: time.Unix(2000, 0).UTC(), TTL: time.Minute,
	})
	var failure *domain.Failure
	if !errors.As(qualErr, &failure) || failure.Class() != domain.FailureSecurityPolicy {
		t.Fatalf("qualification with unsafe herdr-core = %#v (err=%v), want FailureSecurityPolicy", failure, qualErr)
	}

	reviewerHome, err := OpenReviewerHome(nativeHomeRoot, []byte("guide\n"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reviewerHome.Close() }()
	grokCredRoot, _ := ports.NewAnchoredRoot(filepath.Join(nativeHomeDir, ".grok"))
	sourceAdapter, err := gittargetadapter.NewLiveSourceAdapter(gittargetadapter.NewExecRunner(), []ports.AnchoredRoot{grokCredRoot})
	if err != nil {
		t.Fatal(err)
	}
	projectRoot, _ := ports.NewAnchoredRoot(projectDir)
	selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	source, err := sourceAdapter.OpenLiveSource(ctx, projectRoot, selector)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = source.Close() }()
	execution, err := ports.NewLiveReviewExecution(ctx, source, reviewerHome, []ports.AnchoredRoot{grokCredRoot})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := ports.NewProviderInvocationInLiveSource(testInvocation(t, "grok_unsafe"), execution)
	if err != nil {
		t.Fatal(err)
	}
	obs, obsErr := registry.Observe(ctx, inv)
	if obsErr != nil {
		t.Fatalf("Observe(unsafe herdr-core) returned raw error %v, want partial SecurityViolation observation", obsErr)
	}
	if obs.Status() != ports.ProviderExecutionStatusSecurityViolation || obs.PrimaryCause() != domain.DiagnosticCauseTransportVerificationFailed {
		t.Fatalf("Observe(unsafe herdr-core) = status:%q cause:%q, want security_violation / transport_verification_failed",
			obs.Status(), obs.PrimaryCause())
	}
}

type fakeCredentialFileInfo struct {
	name string
	size int64
	mode fs.FileMode
	stat syscall.Stat_t
}

func (f fakeCredentialFileInfo) Name() string       { return f.name }
func (f fakeCredentialFileInfo) Size() int64        { return f.size }
func (f fakeCredentialFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeCredentialFileInfo) ModTime() time.Time { return time.Unix(0, 0) }
func (f fakeCredentialFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeCredentialFileInfo) Sys() any           { return &f.stat }

const fakeMachOGrokUnpackSource = `package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var buildSalt = "v1"

const runtimeHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func main() {
	_ = buildSalt
	if len(os.Args) < 3 || os.Args[1] != "agent-host" || os.Args[2] != "run" {
		os.Exit(0)
	}
	rtDir := os.Getenv("GROK_AGENT_HOST_RUNTIME_DIR")
	if rtDir == "" {
		os.Exit(2)
	}
	countPath := filepath.Join(rtDir, ".unpack-count")
	count := 0
	if raw, err := os.ReadFile(countPath); err == nil {
		if n, parseErr := strconv.Atoi(strings.TrimSpace(string(raw))); parseErr == nil && n >= 0 {
			count = n
		}
	}
	if err := os.WriteFile(countPath, []byte(strconv.Itoa(count+1)+"\n"), 0o600); err != nil {
		os.Exit(3)
	}
	exe, _ := os.Executable()
	mode := "success"
	if raw, err := os.ReadFile(exe + ".mode"); err == nil {
		if trimmed := strings.TrimSpace(string(raw)); trimmed != "" {
			mode = trimmed
		}
	}
	switch mode {
	case "fail":
		os.Exit(1)
	case "fail_unremovable":
		lockedDir := filepath.Join(rtDir, "locked")
		_ = os.MkdirAll(lockedDir, 0o700)
		_ = os.WriteFile(filepath.Join(lockedDir, "child"), []byte("x"), 0o600)
		_ = os.Chmod(lockedDir, 0o500)
		os.Exit(1)
	case "corrupt":
		hashDir := filepath.Join(rtDir, runtimeHash)
		nodeBin := filepath.Join(hashDir, "node", "bin")
		_ = os.MkdirAll(nodeBin, 0o700)
		_ = os.WriteFile(filepath.Join(hashDir, ".unpacked"), []byte("ok\n"), 0o600)
		_ = os.WriteFile(filepath.Join(nodeBin, "node"), []byte("not-exec\n"), 0o600)
		os.Exit(2)
	default:
		hashDir := filepath.Join(rtDir, runtimeHash)
		nodeBin := filepath.Join(hashDir, "node", "bin")
		if err := os.MkdirAll(nodeBin, 0o700); err != nil {
			os.Exit(4)
		}
		if err := os.WriteFile(filepath.Join(hashDir, ".unpacked"), []byte("ok\n"), 0o600); err != nil {
			os.Exit(5)
		}
		if err := os.WriteFile(filepath.Join(nodeBin, "node"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			os.Exit(6)
		}
		os.Exit(2)
	}
}
`

func buildFakeMachOGrokUnpackBinary(t *testing.T, dir, name, salt string) string {
	t.Helper()
	srcDir := filepath.Join(dir, "src-"+salt)
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(fakeMachOGrokUnpackSource), 0o600); err != nil {
		t.Fatal(err)
	}
	outBin := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-ldflags", "-X main.buildSalt="+salt, "-o", outBin, srcFile)
	cmd.Env = os.Environ()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake Mach-O Grok unpack binary: %v\n%s", err, out)
	}
	return outBin
}

func TestGrokUnpackedRuntimeSingleUnpackReuseFailClosedAndDrain(t *testing.T) {
	ctx := context.Background()
	fx := newTerminalTestFixture(t)
	profile := grokTerminalProfile{}

	binDir := filepath.Join(fx.root, "fake-grok-macho")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeGrokV1 := buildFakeMachOGrokUnpackBinary(t, binDir, "grok-v1", "v1")
	fakeGrokV2 := buildFakeMachOGrokUnpackBinary(t, binDir, "grok-v2", "v2")
	if !isGrokMachOBinary(fakeGrokV1) || !isGrokMachOBinary(fakeGrokV2) {
		t.Fatalf("expected compiled fake Grok binaries to be recognized as Mach-O >= 1 MiB")
	}
	if isGrokMachOBinary("/private/bin/grok") || isGrokMachOBinary("/bin/echo") {
		t.Fatalf("expected nonexistent and <1 MiB test stubs to be non-Mach-O")
	}

	nsBaseDir := filepath.Join(fx.root, "rt-namespaces")
	if err := os.MkdirAll(nsBaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	nsFactory, err := NewNamespaceFactory(nsBaseDir)
	if err != nil {
		t.Fatal(err)
	}
	acquireLease := func(t *testing.T, instance string) *namespaceLease {
		t.Helper()
		portLease, err := nsFactory.AcquireProviderNamespace(ctx, instance, FamilyGrok)
		if err != nil {
			t.Fatal(err)
		}
		concrete := portLease.(*namespaceLease)
		t.Cleanup(func() {
			_, _ = concrete.DrainTerminal(context.Background())
		})
		return concrete
	}
	makeDef := func(t *testing.T, exe string) RuntimeDefinition {
		t.Helper()
		def, err := NewRuntimeDefinition(FamilyGrok, "grok_rt", "2.0.25", exe, "", "grok_rt", []string{exe}, nil, fx.neutralCWD.String(), 2*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return def
	}

	t.Run("non_macho_stubs_passthrough_empty_runtime_dir", func(t *testing.T) {
		for _, stub := range []string{"/private/bin/grok", "/bin/echo"} {
			lease := acquireLease(t, "grok-stub")
			inv := terminalProfileInvocation{
				Definition:   makeDef(t, stub),
				Purpose:      terminalPurposeReview,
				LiveScope:    domain.LiveSourceWorkspace,
				HasLiveScope: true,
				Namespace:    lease,
				NativeHome:   fx.nativeHome,
				SourceRoot:   fx.sourceRoot,
			}
			prep, err := profile.PrepareHost(ctx, &inv)
			if err != nil {
				t.Fatalf("PrepareHost(stub=%q): %v", stub, err)
			}
			if inv.GrokAgentHostRuntimeDir != "" {
				t.Fatalf("PrepareHost(stub=%q) set GrokAgentHostRuntimeDir=%q, want empty", stub, inv.GrokAgentHostRuntimeDir)
			}
			if prep.cleanup != nil {
				_ = prep.cleanup()
			}
			if _, err := lease.DrainTerminal(ctx); err != nil {
				t.Fatalf("DrainTerminal(stub=%q): %v", stub, err)
			}
		}
	})

	t.Run("single_unpack_reused_across_all_purposes_and_drained", func(t *testing.T) {
		lease := acquireLease(t, "grok-reuse")
		def := makeDef(t, fakeGrokV1)
		purposes := []struct {
			purpose      terminalInvocationPurpose
			scope        domain.LiveSourceScope
			hasLiveScope bool
		}{
			{terminalPurposeReview, domain.LiveSourceWorkspace, true},
			{terminalPurposeReview, domain.LiveSourceStage, true},
			{terminalPurposeExtraction, "", false},
			{terminalPurposeQualification, "", false},
		}
		wantStagePath := grokUnpackedRuntimePath(lease.Generation())
		wantRtDir := filepath.Join(wantStagePath, "rt")
		for idx, step := range purposes {
			inv := terminalProfileInvocation{
				Definition:   def,
				Purpose:      step.purpose,
				LiveScope:    step.scope,
				HasLiveScope: step.hasLiveScope,
				Namespace:    lease,
				NativeHome:   fx.nativeHome,
				SourceRoot:   fx.sourceRoot,
			}
			if _, err := profile.PrepareHost(ctx, &inv); err != nil {
				t.Fatalf("PrepareHost step %d (%s): %v", idx, step.purpose, err)
			}
			if inv.GrokAgentHostRuntimeDir != wantRtDir {
				t.Fatalf("step %d (%s) GrokAgentHostRuntimeDir = %q, want %q", idx, step.purpose, inv.GrokAgentHostRuntimeDir, wantRtDir)
			}
		}
		countRaw, err := os.ReadFile(filepath.Join(wantRtDir, ".unpack-count"))
		if err != nil || strings.TrimSpace(string(countRaw)) != "1" {
			t.Fatalf("unpack count across 4 invocations = %q (%v), want 1", countRaw, err)
		}
		receipt, err := lease.DrainTerminal(ctx)
		if err != nil || !receipt.Valid() {
			t.Fatalf("DrainTerminal = %#v, %v", receipt, err)
		}
		if _, err := os.Lstat(wantStagePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unpacked runtime stage %q survived DrainTerminal: %v", wantStagePath, err)
		}
		if _, err := os.Lstat(grokRuntimeTempPath(lease.Generation())); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("socket runtime temp survived DrainTerminal: %v", err)
		}
	})

	assertSpawnRuntimeError := func(t *testing.T, err error, wantSubstring string) {
		t.Helper()
		var rtErr *ports.ProviderRuntimeError
		if err == nil || !errors.As(err, &rtErr) || rtErr.Cause() != domain.DiagnosticCauseProviderSpawnFailed || rtErr.Unwrap() == nil || !strings.Contains(rtErr.Unwrap().Error(), wantSubstring) {
			var unwrapped error
			if rtErr != nil {
				unwrapped = rtErr.Unwrap()
			}
			t.Fatalf("PrepareHost error = %v (unwrap=%v), want ProviderRuntimeError(provider_spawn_failed) containing %q", err, unwrapped, wantSubstring)
		}
	}

	t.Run("macho_unpack_or_validation_failure_fails_closed", func(t *testing.T) {
		for _, mode := range []string{"fail", "corrupt"} {
			modeBin := filepath.Join(binDir, "grok-"+mode)
			raw, err := os.ReadFile(fakeGrokV1)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(modeBin, raw, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(modeBin+".mode", []byte(mode+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			lease := acquireLease(t, "grok-"+mode)
			inv := terminalProfileInvocation{
				Definition:   makeDef(t, modeBin),
				Purpose:      terminalPurposeReview,
				LiveScope:    domain.LiveSourceWorkspace,
				HasLiveScope: true,
				Namespace:    lease,
				NativeHome:   fx.nativeHome,
				SourceRoot:   fx.sourceRoot,
			}
			_, prepErr := profile.PrepareHost(ctx, &inv)
			assertSpawnRuntimeError(t, prepErr, "unpack agent-host runtime failed validation")
			stagePath := grokUnpackedRuntimePath(lease.Generation())
			if _, statErr := os.Lstat(stagePath); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("failed unpack mode %q leaked stage path %q: %v", mode, stagePath, statErr)
			}
		}

		// Double-fault path (F1): unpack fails AND initial stage removal fails
		// (0500 nested dir). Descriptors must stay open on the lease so
		// DrainTerminal succeeds once the obstacle clears, while reuse before
		// drain fails closed.
		unremBin := filepath.Join(binDir, "grok-fail-unremovable")
		raw, err := os.ReadFile(fakeGrokV1)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unremBin, raw, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unremBin+".mode", []byte("fail_unremovable\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		leaseUnrem := acquireLease(t, "grok-fail-unremovable")
		invUnrem := terminalProfileInvocation{
			Definition:   makeDef(t, unremBin),
			Purpose:      terminalPurposeReview,
			LiveScope:    domain.LiveSourceWorkspace,
			HasLiveScope: true,
			Namespace:    leaseUnrem,
			NativeHome:   fx.nativeHome,
			SourceRoot:   fx.sourceRoot,
		}
		_, prepErr := profile.PrepareHost(ctx, &invUnrem)
		assertSpawnRuntimeError(t, prepErr, "unpack agent-host runtime failed validation")
		owner := leaseUnrem.grokUnpackedRuntimeOwner
		if owner == nil || owner.parentDirectory == nil || owner.rootDirectory == nil {
			t.Fatalf("expected failed unpack removal to retain open owner descriptors on lease, got %#v", owner)
		}
		quarantinedPath := filepath.Join(grokUnpackedRuntimeParent(), owner.rootName)
		lockedDir := filepath.Join(quarantinedPath, "rt", "locked")
		t.Cleanup(func() {
			_ = os.Chmod(lockedDir, 0o700)
			_ = os.RemoveAll(quarantinedPath)
		})
		_, retryErr := profile.PrepareHost(ctx, &invUnrem)
		assertSpawnRuntimeError(t, retryErr, "prior unpacked runtime cleanup pending drain")
		if err := os.Chmod(lockedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		receipt, drainErr := leaseUnrem.DrainTerminal(ctx)
		if drainErr != nil || !receipt.Valid() {
			t.Fatalf("DrainTerminal after clearing stage removal obstacle = %#v, %v", receipt, drainErr)
		}
		if _, statErr := os.Lstat(quarantinedPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("quarantined stage path %q survived DrainTerminal: %v", quarantinedPath, statErr)
		}
	})

	t.Run("reuse_rejects_contents_stage_and_sha256_drift", func(t *testing.T) {
		// 1. Unpacked runtime contents drift (.unpacked marker removed).
		leaseContents := acquireLease(t, "grok-contents-drift")
		inv1 := terminalProfileInvocation{
			Definition: makeDef(t, fakeGrokV1), Purpose: terminalPurposeReview,
			LiveScope: domain.LiveSourceWorkspace, HasLiveScope: true,
			Namespace: leaseContents, NativeHome: fx.nativeHome, SourceRoot: fx.sourceRoot,
		}
		if _, err := profile.PrepareHost(ctx, &inv1); err != nil {
			t.Fatal(err)
		}
		const wantHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		if err := os.Remove(filepath.Join(inv1.GrokAgentHostRuntimeDir, wantHash, ".unpacked")); err != nil {
			t.Fatal(err)
		}
		inv2 := inv1
		inv2.Purpose = terminalPurposeExtraction
		inv2.HasLiveScope = false
		_, err := profile.PrepareHost(ctx, &inv2)
		assertSpawnRuntimeError(t, err, "unpacked runtime contents drift")

		// 2. Executable SHA-256 drift across invocations on the same lease.
		driftBin := filepath.Join(binDir, "grok-mutable")
		v1Bytes, err := os.ReadFile(fakeGrokV1)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(driftBin, v1Bytes, 0o700); err != nil {
			t.Fatal(err)
		}
		leaseSHA := acquireLease(t, "grok-sha-drift")
		invSHA1 := terminalProfileInvocation{
			Definition: makeDef(t, driftBin), Purpose: terminalPurposeReview,
			LiveScope: domain.LiveSourceWorkspace, HasLiveScope: true,
			Namespace: leaseSHA, NativeHome: fx.nativeHome, SourceRoot: fx.sourceRoot,
		}
		if _, err := profile.PrepareHost(ctx, &invSHA1); err != nil {
			t.Fatal(err)
		}
		v2Bytes, err := os.ReadFile(fakeGrokV2)
		if err != nil {
			t.Fatal(err)
		}
		tmpDrift := driftBin + ".next"
		if err := os.WriteFile(tmpDrift, v2Bytes, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmpDrift, driftBin); err != nil {
			t.Fatal(err)
		}
		invSHA2 := invSHA1
		invSHA2.Purpose = terminalPurposeExtraction
		invSHA2.HasLiveScope = false
		_, err = profile.PrepareHost(ctx, &invSHA2)
		assertSpawnRuntimeError(t, err, "unpacked runtime executable SHA-256 drift")

		// 3. Stage directory descriptor drift (swapped directory inode).
		leaseStage := acquireLease(t, "grok-stage-drift")
		invStage1 := terminalProfileInvocation{
			Definition: makeDef(t, fakeGrokV1), Purpose: terminalPurposeReview,
			LiveScope: domain.LiveSourceWorkspace, HasLiveScope: true,
			Namespace: leaseStage, NativeHome: fx.nativeHome, SourceRoot: fx.sourceRoot,
		}
		if _, err := profile.PrepareHost(ctx, &invStage1); err != nil {
			t.Fatal(err)
		}
		stagePath := grokUnpackedRuntimePath(leaseStage.Generation())
		movedStage := stagePath + "-moved"
		if err := os.Rename(stagePath, movedStage); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.RemoveAll(stagePath)
			_ = os.RemoveAll(movedStage)
		})
		if err := os.Mkdir(stagePath, 0o700); err != nil {
			t.Fatal(err)
		}
		invStage2 := invStage1
		invStage2.Purpose = terminalPurposeExtraction
		invStage2.HasLiveScope = false
		_, err = profile.PrepareHost(ctx, &invStage2)
		assertSpawnRuntimeError(t, err, "unpacked runtime stage drift")
		_ = os.RemoveAll(stagePath)
		_ = os.Rename(movedStage, stagePath)
	})
}
