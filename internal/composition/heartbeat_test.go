//go:build darwin && arm64

package composition

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"

	"github.com/irootkernel/mulgae/internal/adapters/providercli"

	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type stableHeartbeatLocalityAttestor struct{}

func (stableHeartbeatLocalityAttestor) Attest(context.Context, ports.ConfigLocalityRequest) (ports.ConfigLocalityContext, error) {
	return ports.ConfigLocalityContext{}, nil
}

func (stableHeartbeatLocalityAttestor) Revalidate(context.Context, ports.ConfigLocalityRequest, ports.ConfigLocalityContext) error {
	return nil
}

func TestHeartbeatBindsSyntheticQualificationLocality(t *testing.T) {
	rootPath := canonicalTestTempDir(t)
	if err := os.Mkdir(filepath.Join(rootPath, ".mulgae"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootPath, ".mulgae", "config.yaml"), []byte(compositionProjectConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootPath, ".mulgae", "local.yaml"), []byte(compositionLocalConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := ports.NewAnchoredRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	local, err := adapterconfig.NewLocalConfigSource(root, false)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := local.Observation().Proof()
	if err != nil {
		t.Fatal(err)
	}
	request, err := ports.NewConfigLocalityRequest(root, proof, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := &configuredProductionCandidateSource{
		source: local, attestor: stableHeartbeatLocalityAttestor{}, staticRequest: request,
	}
	ctx, err := source.bindSyntheticQualifiedRunContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	inner := &recordingReviewSpawnVerifier{}
	verifier, err := boundLocalitySpawnVerifier(ctx, inner)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyProviderSpawn(ctx, providercli.RuntimeDefinition{}); err != nil {
		t.Fatal(err)
	}
	if !inner.called {
		t.Fatal("synthetic qualification did not reach the bound spawn verifier")
	}
}

func TestConfiguredProviderSettingsReachSharedReviewAndHeartbeatSource(t *testing.T) {
	source := &configuredProductionCandidateSource{config: adapterconfig.Config{Providers: adapterconfig.ProvidersConfig{
		ZCode: &adapterconfig.ZCodeProviderConfig{Model: "account:zai-individual-coding-plan/GLM-5.3", ReasoningEffort: "high"},
		Grok:  &adapterconfig.GrokProviderConfig{Model: "grok-4.5", ReasoningEffort: "high-precision"},
	}}}
	zcodeModel, zcodeEffort, grokModel, grokEffort := source.providerSettings()
	if zcodeModel != "account:zai-individual-coding-plan/GLM-5.3" || zcodeEffort != "high" || grokModel != "grok-4.5" || grokEffort != "high-precision" {
		t.Fatalf("provider settings = %q/%q/%q/%q", zcodeModel, zcodeEffort, grokModel, grokEffort)
	}
	heartbeatSource := *source
	heartbeatZCodeModel, heartbeatZCodeEffort, heartbeatGrokModel, heartbeatGrokEffort := heartbeatSource.providerSettings()
	if heartbeatZCodeModel != zcodeModel || heartbeatZCodeEffort != zcodeEffort || heartbeatGrokModel != grokModel || heartbeatGrokEffort != grokEffort {
		t.Fatalf("heartbeat settings = %q/%q/%q/%q", heartbeatZCodeModel, heartbeatZCodeEffort, heartbeatGrokModel, heartbeatGrokEffort)
	}
}

func TestHeartbeatFailureClassification(t *testing.T) {
	tests := []struct {
		class      domain.FailureClass
		wantStatus string
		wantReason string
	}{
		{domain.FailureAuthentication, "authentication_failure", "authentication_required"},
		{domain.FailureTimeout, "timeout", "provider_timeout"},
		{domain.FailureInvalidOutput, "malformed_response", "heartbeat_response_malformed"},
		{domain.FailureProviderUnavailable, "provider_failure", "provider_failure"},
		{domain.FailureQuota, "provider_failure", "provider_failure"},
		{domain.FailureRateLimit, "provider_failure", "provider_failure"},
		{domain.FailureInternal, "execution_failure", "provider_execution_failed"},
	}
	for _, test := range tests {
		failure, err := domain.NewFailure("reviewrun.qualification", test.class, "heartbeat failure", errors.New("redacted"))
		if err != nil {
			t.Fatal(err)
		}
		status, reason := heartbeatFailure(failure)
		if status != test.wantStatus || reason != test.wantReason {
			t.Errorf("class %q = %q/%q, want %q/%q", test.class, status, reason, test.wantStatus, test.wantReason)
		}
	}
	auth, err := domain.NewFailure("capability", domain.FailureAuthentication, "provider login required", ports.ErrProviderLoginRequired)
	if err != nil {
		t.Fatal(err)
	}
	login := reviewrun.NewProviderLoginRequiredError([]string{"zcode-logic"}, auth)
	if status, reason := heartbeatFailure(login); status != "authentication_failure" || reason != "authentication_required" || !heartbeatLiveAttempted(login) {
		t.Fatalf("typed heartbeat login = %s / %s", status, reason)
	}
	cleanup, err := domain.NewFailure("capability.teardown", domain.FailureArtifact, "unverified teardown", nil)
	if err != nil {
		t.Fatal(err)
	}
	if status, reason := heartbeatFailure(errors.Join(cleanup, login)); status != "execution_failure" || reason != "provider_execution_failed" {
		t.Fatalf("heartbeat cleanup precedence = %s / %s", status, reason)
	}
}

func TestHeartbeatAttemptedRemainsFalseForPreRequestVersionRejection(t *testing.T) {
	versionFailure, err := domain.NewFailure("reviewrun.qualification", domain.FailureConfiguration, "provider version is incompatible", nil)
	if err != nil {
		t.Fatal(err)
	}
	if heartbeatLiveAttempted(versionFailure) {
		t.Fatal("version rejection was reported as a live request attempt")
	}
	capabilityFailure, err := domain.NewFailure("reviewrun.qualification", domain.FailureInvalidOutput, "capability response invalid", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !heartbeatLiveAttempted(capabilityFailure) {
		t.Fatal("capability failure omitted the live request attempt")
	}
}

type heartbeatSeqNonceGenerator struct {
	mu      sync.Mutex
	counter int
	last    []string
}

func (g *heartbeatSeqNonceGenerator) NewProbeNonce() (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.counter++
	sum := sha256.Sum256([]byte(fmt.Sprintf("heartbeat-nonce-%d", g.counter)))
	nonce := hex.EncodeToString(sum[:])
	g.last = append(g.last, nonce)
	return nonce, nil
}

func (g *heartbeatSeqNonceGenerator) latestPair() (rootNonce, linkNonce string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.last) < 2 {
		return "", ""
	}
	return g.last[len(g.last)-2], g.last[len(g.last)-1]
}

type heartbeatProbeProcessRunner struct {
	t *testing.T
}

func (r *heartbeatProbeProcessRunner) Run(_ context.Context, request ports.ProcessRequest) (ports.ProcessObservation, error) {
	r.t.Helper()
	if file, _, ok := request.LaunchDirectory(); ok && file != nil {
		_ = file.Close()
	}
	emptyDigest := heartbeatStdinDigest(nil)
	stdin, err := ports.NewStdinWriteReceipt(0, 0, emptyDigest, true)
	if err != nil {
		r.t.Fatal(err)
	}
	exitCode := 0
	return ports.NewProcessObservation(
		[]byte("grok 2.0.25 (abcdef123456, public 1.0.116) [unified]\n"), nil, &exitCode, ports.ProcessTerminationExited, stdin,
		time.Unix(0, 0).UTC(), time.Unix(1, 0).UTC(),
	)
}

type heartbeatProbeTerminalRunner struct {
	t *testing.T

	nonces           *heartbeatSeqNonceGenerator
	onRunTerminal    func(projectedAuthPath string) error
	failLiveDrainErr error

	mu                 sync.Mutex
	projectedAuthPath  string
	stagedPrompt       string
	drainCalls         int
	cancelledDrains    int
	liveDrains         int
	liveDrainDeadlines int
}

func (r *heartbeatProbeTerminalRunner) RunTerminal(_ context.Context, req ports.TerminalExecutionRequest) (ports.TerminalExecutionObservation, error) {
	r.t.Helper()
	if file, _, ok := req.Process().LaunchDirectory(); ok && file != nil {
		_ = file.Close()
	}
	homeDir := ""
	for _, env := range req.Process().Environment() {
		if env.Name() == "HOME" {
			homeDir = env.Value()
			break
		}
	}
	authPath := filepath.Join(homeDir, ".grok", "auth.json")
	if _, err := os.Lstat(authPath); err != nil {
		r.t.Fatalf("expected projected credential %q before probe completion: %v", authPath, err)
	}
	r.mu.Lock()
	r.projectedAuthPath = authPath
	r.mu.Unlock()

	if r.onRunTerminal != nil {
		if err := r.onRunTerminal(authPath); err != nil {
			return ports.TerminalExecutionObservation{}, err
		}
	}

	promptBytes, err := os.ReadFile(req.PromptFilePath().String())
	if err != nil {
		r.t.Fatalf("read staged prompt file: %v", err)
	}
	r.mu.Lock()
	r.stagedPrompt = string(promptBytes)
	r.mu.Unlock()
	promptPacket, err := ports.NewProviderPacketFromBytes(promptBytes)
	if err != nil {
		r.t.Fatalf("prompt packet identity: %v", err)
	}
	outputPath := ""
	for _, field := range strings.Fields(req.InitialInput()) {
		trimmed := strings.Trim(field, ".,;:\"'()")
		if strings.HasSuffix(trimmed, "/probe.json") {
			outputPath = trimmed
			break
		}
	}
	if outputPath == "" {
		r.t.Fatalf("could not find probe.json path in initial input %q", req.InitialInput())
	}
	rootNonce, linkNonce := r.nonces.latestPair()
	payload, err := json.Marshal(struct {
		Root string `json:"root"`
		Link string `json:"link"`
		Role string `json:"role"`
	}{Root: rootNonce, Link: linkNonce, Role: string(domain.RoleLogic)})
	if err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(outputPath, append(payload, '\n'), 0o600); err != nil {
		r.t.Fatalf("write staged probe.json: %v", err)
	}

	binding, _ := req.Process().ProviderPacketBinding()
	stdin, err := ports.NewStdinWriteReceipt(0, 0, heartbeatStdinDigest(nil), true)
	if err != nil {
		r.t.Fatal(err)
	}
	transport, err := ports.NewTerminalProviderPacketTransportReceipt(binding.PacketIdentity(), promptPacket.Identity(), promptPacket.Identity())
	if err != nil {
		r.t.Fatal(err)
	}
	sig, err := ports.NewProcessSignal(15, "SIGTERM")
	if err != nil {
		r.t.Fatal(err)
	}
	sigReceipt, err := ports.NewAcceptedProcessGroupSignalRequestReceipt(ports.ProcessGroupSignalRequestTerminalTeardown, sig)
	if err != nil {
		r.t.Fatal(err)
	}
	final, err := ports.NewSignaledProcessFinalTermination(sig)
	if err != nil {
		r.t.Fatal(err)
	}
	lifecycle, err := ports.NewProcessLifecycleReceipt(final, true, []ports.ProcessGroupSignalRequestReceipt{sigReceipt})
	if err != nil {
		r.t.Fatal(err)
	}
	procObs, err := ports.NewStartedProviderProcessObservation(
		[]byte("grok terminal screen"), nil, ports.ProcessTerminationSignaled, stdin, transport, lifecycle,
		time.Unix(0, 0).UTC(), time.Unix(1, 0).UTC(),
	)
	if err != nil {
		r.t.Fatal(err)
	}
	rtIdentity, err := r.RuntimeIdentity(context.Background())
	if err != nil {
		r.t.Fatal(err)
	}
	return ports.NewTerminalExecutionObservation(ports.TerminalExecutionObservationInput{
		Process:         procObs,
		RuntimeIdentity: rtIdentity,
		ProgramStatus:   ports.TerminalProgramStatusDone,
		Reported:        true,
		TurnCount:       1,
		ScreenCapture:   []byte("grok terminal screen"),
		PaneID:          "pane-1",
	})
}

func (r *heartbeatProbeTerminalRunner) DrainLabeledPanes(ctx context.Context, _, _ string) error {
	r.mu.Lock()
	r.drainCalls++
	if err := ctx.Err(); err != nil {
		r.cancelledDrains++
		r.mu.Unlock()
		return err
	}
	r.liveDrains++
	if _, ok := ctx.Deadline(); ok {
		r.liveDrainDeadlines++
	}
	failErr := r.failLiveDrainErr
	r.mu.Unlock()
	return failErr
}

func (*heartbeatProbeTerminalRunner) RuntimeIdentity(context.Context) (ports.TerminalRuntimeIdentity, error) {
	return ports.NewTerminalRuntimeIdentity("/opt/homebrew/bin/hc", "sha256:"+strings.Repeat("a", 64), "0.1.20", 1)
}

func (*heartbeatProbeTerminalRunner) Close(context.Context) error { return nil }

func heartbeatStdinDigest(content []byte) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("Mulgae-PROVIDER-STDIN/1"))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write(content)
	return hex.EncodeToString(hash.Sum(nil))
}

type heartbeatSpawnVerifierStub struct{}

func (heartbeatSpawnVerifierStub) VerifyProviderSpawn(context.Context, providercli.RuntimeDefinition) error {
	return nil
}

type heartbeatCleanupOwnerStub struct {
	mu           sync.Mutex
	calls        int
	liveCalls    int
	hasDeadlines int
	drainErr     error
	receipt      reviewrun.QualifiedRunTerminalReceipt
}

func (stub *heartbeatCleanupOwnerStub) Provider() ports.ObservedReviewProvider { return nil }
func (stub *heartbeatCleanupOwnerStub) Planner() reviewrun.ExecutionPlanner    { return nil }
func (stub *heartbeatCleanupOwnerStub) BuildIdentity() reviewrun.BuildIdentity {
	return reviewrun.BuildIdentity{}
}
func (stub *heartbeatCleanupOwnerStub) DrainTerminal(ctx context.Context) (reviewrun.QualifiedRunTerminalReceipt, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.calls++
	if err := ctx.Err(); err != nil {
		return reviewrun.QualifiedRunTerminalReceipt{}, err
	}
	stub.liveCalls++
	if _, ok := ctx.Deadline(); ok {
		stub.hasDeadlines++
	}
	if stub.drainErr != nil {
		return reviewrun.QualifiedRunTerminalReceipt{}, stub.drainErr
	}
	return stub.receipt, nil
}

type heartbeatRetainedCleanupOwnerError struct {
	cause error
	owner reviewrun.RunAuthority
}

func (err heartbeatRetainedCleanupOwnerError) Error() string                        { return err.cause.Error() }
func (err heartbeatRetainedCleanupOwnerError) Unwrap() error                        { return err.cause }
func (err heartbeatRetainedCleanupOwnerError) CleanupOwner() reviewrun.RunAuthority { return err.owner }
