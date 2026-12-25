package providercli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"sort"
	"sync"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestClassifyProviderFailureKeepsNativeSignalAuthorityByCaller(t *testing.T) {
	tests := []struct {
		name              string
		stdout            []byte
		stderr            []byte
		allowNativeStdout bool
		wantStatus        ports.ProviderExecutionStatus
		wantDiagnostic    string
		wantCause         domain.RuntimeDiagnosticCause
	}{
		{
			name:           "review model authored stdout",
			stdout:         []byte("The review discusses rate limit handling."),
			stderr:         []byte("Error: Turn execution failed"),
			wantStatus:     ports.ProviderExecutionStatusUnavailable,
			wantDiagnostic: "provider_turn_failed",
			wantCause:      domain.DiagnosticCauseProviderTurnFailed,
		},
		{
			name:           "review model authored login marker",
			stdout:         []byte("The review discusses auth.login_required handling."),
			stderr:         []byte("Provider exited"),
			wantStatus:     ports.ProviderExecutionStatusUnavailable,
			wantDiagnostic: "provider_execution_failed",
			wantCause:      domain.DiagnosticCauseProviderExecutionFailed,
		},
		{
			name:           "review generic retry prose",
			stderr:         []byte("Please try again later.\nError: Turn execution failed"),
			wantStatus:     ports.ProviderExecutionStatusUnavailable,
			wantDiagnostic: "provider_turn_failed",
			wantCause:      domain.DiagnosticCauseProviderTurnFailed,
		},
		{
			name:           "review unrelated rate limit prose",
			stderr:         []byte("Loaded rate limit policy from configuration.\nError: Turn execution failed"),
			wantStatus:     ports.ProviderExecutionStatusUnavailable,
			wantDiagnostic: "provider_turn_failed",
			wantCause:      domain.DiagnosticCauseProviderTurnFailed,
		},
		{
			name:           "review unrelated standalone 429",
			stderr:         []byte("Elapsed 429 ms.\nError: Turn execution failed"),
			wantStatus:     ports.ProviderExecutionStatusUnavailable,
			wantDiagnostic: "provider_turn_failed",
			wantCause:      domain.DiagnosticCauseProviderTurnFailed,
		},
		{
			name:              "qualification native stdout",
			stdout:            []byte("rate_limit"),
			stderr:            []byte("Provider exited"),
			allowNativeStdout: true,
			wantStatus:        ports.ProviderExecutionStatusRateLimit,
			wantDiagnostic:    "provider_rate_limit",
			wantCause:         domain.DiagnosticCauseRateLimited,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			observation := testProcessObservation(t, test.stdout, test.stderr, ports.ProcessTerminationExited, 1)
			classifier := classifyReviewProviderFailure
			if test.allowNativeStdout {
				classifier = classifyProviderFailure
			}
			status, diagnostic, cause := classifier(FamilyZcode, observation)
			if status != test.wantStatus || diagnostic != test.wantDiagnostic || cause != test.wantCause {
				t.Fatalf("status = %q, diagnostic = %q, cause = %q; want %q, %q, %q", status, diagnostic, cause, test.wantStatus, test.wantDiagnostic, test.wantCause)
			}
		})
	}
}

func TestNativeProviderOutcomePrefersZCodeQuotaOverRateLimitAndTurnFailure(t *testing.T) {
	for _, stderr := range [][]byte{
		[]byte("quota_exceeded\nError: Turn execution failed"),
		[]byte("quota_exceeded\nrate_limit_error\nError: Turn execution failed"),
	} {
		status, diagnostic, cause, ok := nativeProviderOutcome(FamilyZcode, nil, stderr)
		if !ok || status != ports.ProviderExecutionStatusQuota || diagnostic != "provider_quota" || cause != domain.DiagnosticCauseQuotaExceeded {
			t.Fatalf("stderr = %q: status = %q, diagnostic = %q, cause = %q, ok = %t", stderr, status, diagnostic, cause, ok)
		}
	}
}

func TestNativeProviderOutcomeRecognizesZCodeRateLimitErrorIdentifier(t *testing.T) {
	tests := []struct {
		name       string
		marker     string
		wantStatus ports.ProviderExecutionStatus
		wantCause  domain.RuntimeDiagnosticCause
	}{
		{"colon suffix", "rate_limit_error:", ports.ProviderExecutionStatusRateLimit, domain.DiagnosticCauseRateLimited},
		{"period suffix", "rate_limit_error.", ports.ProviderExecutionStatusRateLimit, domain.DiagnosticCauseRateLimited},
		{"quoted", `"rate_limit_error"`, ports.ProviderExecutionStatusRateLimit, domain.DiagnosticCauseRateLimited},
		{"embedded identifier", "x_rate_limit_error_y", ports.ProviderExecutionStatusUnavailable, domain.DiagnosticCauseProviderTurnFailed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			stderr := []byte(test.marker + "\nError: Turn execution failed")
			status, _, cause, ok := nativeProviderOutcome(FamilyZcode, nil, stderr)
			if !ok || status != test.wantStatus || cause != test.wantCause {
				t.Fatalf("stderr = %q: status = %q, cause = %q, ok = %t; want %q, %q", stderr, status, cause, ok, test.wantStatus, test.wantCause)
			}
		})
	}
}

type observationRunner struct {
	observation ports.ProcessObservation
	request     ports.ProcessRequest
	err         error
}

func (runner *observationRunner) Run(_ context.Context, request ports.ProcessRequest) (ports.ProcessObservation, error) {
	runner.request = request
	return runner.observation, runner.err
}

func testProcessObservation(t *testing.T, stdout, stderr []byte, termination ports.ProcessTermination, exitCode int) ports.ProcessObservation {
	t.Helper()
	packet := []byte("review bytes")
	receipt, err := ports.NewStdinWriteReceipt(0, 0, testStdinDigest(nil), true)
	if err != nil {
		t.Fatal(err)
	}
	packetIdentity, err := ports.NewProviderPacketIdentity(len(packet), testStdinDigest(packet))
	if err != nil {
		t.Fatal(err)
	}
	transport, err := ports.NewTerminalProviderPacketTransportReceipt(packetIdentity, packetIdentity, packetIdentity)
	if err != nil {
		t.Fatal(err)
	}
	startedAt := time.Unix(0, 0).UTC()
	endedAt := time.Unix(1, 0).UTC()
	switch termination {
	case ports.ProcessTerminationStartFailed, ports.ProcessTerminationStartUnavailable,
		ports.ProcessTerminationStartConfiguration, ports.ProcessTerminationStartSecurity:
		observation, err := ports.NewProcessObservation(stdout, stderr, nil, termination, receipt, startedAt, endedAt)
		if err != nil {
			t.Fatal(err)
		}
		return observation
	}
	if termination == ports.ProcessTerminationExited {
		observation, err := ports.NewProviderProcessObservation(stdout, stderr, &exitCode, termination, receipt, transport, startedAt, endedAt)
		if err != nil {
			t.Fatal(err)
		}
		return observation
	}
	if termination == ports.ProcessTerminationSignaled {
		signal, err := ports.NewProcessSignal(15, "SIGTERM")
		if err != nil {
			t.Fatal(err)
		}
		observation, err := ports.NewProviderProcessObservation(stdout, stderr, nil, termination, receipt, transport, startedAt, endedAt, signal)
		if err != nil {
			t.Fatal(err)
		}
		return observation
	}
	observation, err := ports.NewProviderProcessObservation(stdout, stderr, nil, termination, receipt, transport, startedAt, endedAt)
	if err != nil {
		t.Fatal(err)
	}
	return observation
}

func equalStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for index := range got {
		if got[index] != want[index] {
			return false
		}
	}
	return true
}

func TestProviderFailureProjectionKeepsTransportLifecycleSubtypesSecurityClosed(t *testing.T) {
	for _, cause := range []domain.RuntimeDiagnosticCause{
		domain.DiagnosticCausePromptFilePreStartFailed,
		domain.DiagnosticCausePromptFilePostEndFailed,
		domain.DiagnosticCauseTransportReceiptMismatch,
		domain.DiagnosticCauseLifecycleReceiptInvalid,
		domain.DiagnosticCauseOutputFrameMismatch,
		domain.DiagnosticCauseSignalReceiptMismatch,
	} {
		status, diagnostic := providerFailureProjection(cause)
		if status != ports.ProviderExecutionStatusSecurityViolation || diagnostic != "process_security" {
			t.Fatalf("cause %q projection = (%q, %q)", cause, status, diagnostic)
		}
	}
}

func TestProviderFailureProjectionPreservesProtocolEventDecodeCause(t *testing.T) {
	status, diagnostic := providerFailureProjection(domain.DiagnosticCauseProtocolEventDecodeFailed)
	if status != ports.ProviderExecutionStatusArtifactFailure || diagnostic != "invalid_provider_output" {
		t.Fatalf("protocol event decode projection = (%q, %q)", status, diagnostic)
	}
}

type barrierRunner struct {
	started     chan struct{}
	release     chan struct{}
	mu          sync.Mutex
	active      int
	directories []string
}

func (runner *barrierRunner) Run(_ context.Context, request ports.ProcessRequest) (ports.ProcessObservation, error) {
	runner.mu.Lock()
	runner.active++
	runner.directories = append(runner.directories, request.WorkingDirectory())
	runner.mu.Unlock()
	defer func() {
		runner.mu.Lock()
		runner.active--
		runner.mu.Unlock()
	}()
	runner.started <- struct{}{}
	<-runner.release
	if directory, _, ok := request.BoundLaunchDirectory(); ok {
		_ = directory.Close()
	}
	receipt, err := ports.NewStdinWriteReceipt(0, 0, testStdinDigest(nil), true)
	if err != nil {
		return ports.ProcessObservation{}, err
	}
	packetIdentity, err := ports.NewProviderPacketIdentity(len([]byte("review bytes")), testStdinDigest([]byte("review bytes")))
	if err != nil {
		return ports.ProcessObservation{}, err
	}
	transport, err := ports.NewTerminalProviderPacketTransportReceipt(packetIdentity, packetIdentity, packetIdentity)
	if err != nil {
		return ports.ProcessObservation{}, err
	}
	exitCode := 0
	return ports.NewProviderProcessObservation([]byte("{}"), nil, &exitCode, ports.ProcessTerminationExited, receipt, transport, time.Unix(0, 0).UTC(), time.Unix(1, 0).UTC())
}

func (runner *barrierRunner) workingDirectories() []string {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	result := append([]string(nil), runner.directories...)
	sort.Strings(result)
	return result
}

func (runner *barrierRunner) activeCount() int {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	return runner.active
}

type countingRunner struct {
	calls int
}

func (runner *countingRunner) Run(_ context.Context, _ ports.ProcessRequest) (ports.ProcessObservation, error) {
	runner.calls++
	return ports.ProcessObservation{}, errors.New("unexpected process run")
}

func mustEnvironment(t *testing.T, name, value string) ports.EnvironmentVariable {
	t.Helper()
	variable, err := ports.NewEnvironmentVariable(name, value)
	if err != nil {
		t.Fatal(err)
	}
	return variable
}

func testProfile(t *testing.T, family, instance, version, executableSHA256 string) RuntimeDefinition {
	t.Helper()
	executable := "/private/bin/" + family
	profile, err := NewRuntimeDefinition(
		family, instance, version, executable, executableSHA256, instance,
		[]string{executable}, nil, "/private/work", time.Second)

	if err != nil {
		t.Fatal(err)
	}
	return profile
}

func testDefinition(t *testing.T, family, instance string) definition {
	t.Helper()
	return definition(testProfile(t, family, instance, "", ""))
}

func testInvocation(t *testing.T, instance string) ports.ProviderInvocation {
	t.Helper()
	attempt, err := domain.ParseAttemptID("a_019f596a-cf80-7c67-b265-f37053d51ccf")
	if err != nil {
		t.Fatal(err)
	}
	stdin := []byte("review bytes")
	invocation, err := ports.NewProviderInvocation(
		domain.RoleSecurity,
		instance,
		attempt,
		ports.ProviderInvocationInitial,
		stdin,
		"i_019f596a-cf80-7c67-b265-f37053d51ccd",
		"019f596a-cf80-7c67-b265-f37053d51cce",
		testStdinDigest(stdin),
	)
	if err != nil {
		t.Fatal(err)
	}
	return invocation
}

func testStdinDigest(stdin []byte) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("Mulgae-PROVIDER-STDIN/1"))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write(stdin)
	return hex.EncodeToString(hash.Sum(nil))
}

type scriptedNamespaceFactory struct {
	leases           map[string]*scriptedNamespace
	capture          func(context.Context, string)
	acquisitionError error
}

func (factory scriptedNamespaceFactory) AcquireProviderNamespace(ctx context.Context, instance, family string) (ports.ProviderNamespaceLease, error) {
	if factory.capture != nil {
		factory.capture(ctx, instance)
	}
	if factory.acquisitionError != nil && factory.leases[instance] == nil {
		return nil, factory.acquisitionError
	}
	lease, err := ports.AcquireProviderNamespaceLease(ctx, instance, func(_ context.Context, _ string, binding ports.ProviderNamespaceTerminalBinding) (ports.ProviderNamespaceLease, error) {
		lease := factory.leases[instance]
		if lease == nil {
			return nil, errors.New("missing scripted namespace")
		}
		drain, err := binding.Bind(lease.generation, lease.drainTerminalEffects)
		if err != nil {
			return nil, err
		}
		lease.terminalDrain = drain
		return lease, nil
	})
	return lease, errors.Join(err, factory.acquisitionError)
}

type scriptedNamespace struct {
	instance, generation        string
	runtimeSafetyPolicyIdentity string
	mu                          sync.Mutex
	terminalDrain               ports.ProviderNamespaceTerminalDrain
	validateErr                 error
	drainCalls                  int
	failCalls                   int
	drainContext                func(context.Context)
}

func (lease *scriptedNamespace) ProviderInstance() string { return lease.instance }
func (lease *scriptedNamespace) Generation() string       { return lease.generation }
func (lease *scriptedNamespace) Environment() []ports.EnvironmentVariable {
	return nil
}
func (lease *scriptedNamespace) RuntimeSafetyPolicyIdentity() string {
	return lease.runtimeSafetyPolicyIdentity
}
func (*scriptedNamespace) ProjectCredential(context.Context, ports.CredentialProjectionRequest) (ports.CredentialProjectionReceipt, error) {
	return ports.CredentialProjectionReceipt{}, errors.New("unexpected credential projection")
}
func (lease *scriptedNamespace) ValidateForSpawn() error { return lease.validateErr }
func (lease *scriptedNamespace) DrainTerminal(ctx context.Context) (ports.ProviderNamespaceTerminalReceipt, error) {
	if lease == nil || lease.terminalDrain == nil {
		return ports.ProviderNamespaceTerminalReceipt{}, errors.New("missing scripted terminal drain")
	}
	return lease.terminalDrain(ctx)
}

func (lease *scriptedNamespace) drainTerminalEffects(ctx context.Context) error {
	if lease.drainContext != nil {
		lease.drainContext(ctx)
	}
	lease.mu.Lock()
	defer lease.mu.Unlock()
	lease.drainCalls++
	if ctx.Err() != nil || lease.failCalls > 0 {
		if lease.failCalls > 0 {
			lease.failCalls--
		}
		return context.Canceled
	}
	return nil
}

type testSpawnVerifier struct{}

func (testSpawnVerifier) VerifyProviderSpawn(context.Context, RuntimeDefinition) error { return nil }

func TestNewRuntimeDefinitionAllowsOptionalProvenance(t *testing.T) {
	for _, provenance := range []struct {
		name      string
		version   string
		hash      string
		profileID string
	}{
		{"empty", "", "", ""},
		{"arbitrary", "future-build+unknown", "not-a-sha", "vendor profile 2030.4"},
		{"different hash", "0.23.6", "1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "grok.default"},
	} {
		for _, family := range []string{FamilyGrok, FamilyZcode, FamilyGrok} {
			t.Run(family+"/"+provenance.name, func(t *testing.T) {
				profile := testProfile(t, family, family+"_default", provenance.version, provenance.hash)
				profile.profileID = provenance.profileID
				registry, err := NewRegistry(&countingRunner{}, profile)
				if err != nil || registry == nil {
					t.Fatalf("registry=%v err=%v", registry, err)
				}
			})
		}
	}
}

func TestNewRegistryRejectsMalformedProfilesAndUnlistedFamilies(t *testing.T) {
	profile := testProfile(t, FamilyGrok, "grok_default", "", "")
	tests := map[string]func(*RuntimeDefinition){
		"unlisted family": func(p *RuntimeDefinition) { p.family = "other" },
		"relative executable": func(p *RuntimeDefinition) {
			p.executable, p.baseArgv[0] = "grok", "grok"
		},
		"unclean executable": func(p *RuntimeDefinition) {
			p.executable, p.baseArgv[0] = "/private/bin/../grok", "/private/bin/../grok"
		},
		"invalid argv": func(p *RuntimeDefinition) { p.baseArgv = []string{p.executable, ""} },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			invalid := cloneRuntimeDefinition(profile)
			mutate(&invalid)
			if registry, err := NewRegistry(&countingRunner{}, invalid); err == nil || registry != nil {
				t.Fatalf("registry=%v err=%v", registry, err)
			}
		})
	}
}

func TestNewRegistryPreservesProfileAndDefensiveCopies(t *testing.T) {
	argv := []string{"/private/bin/grok", "--safe"}
	environment := []ports.EnvironmentVariable{mustEnvironment(t, "HOME", "/private/home")}
	profile, err := NewRuntimeDefinition(FamilyGrok, "grok_default", "", argv[0], "", "grok_default", argv, environment, "/private/work", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	argv[1] = "--mutated"
	environment[0] = mustEnvironment(t, "HOME", "/mutated")
	registry, err := NewRegistry(&countingRunner{}, profile)
	if err != nil {
		t.Fatal(err)
	}
	if got := registry.definitions["grok_default"].baseArgv; !equalStrings(got, []string{"/private/bin/grok", "--safe"}) {
		t.Fatalf("runnable argv = %q", got)
	}
	if got := registry.definitions["grok_default"].environment[0].Value(); got != "/private/home" {
		t.Fatalf("runnable environment value = %q", got)
	}
}

func cloneRuntimeDefinition(profile RuntimeDefinition) RuntimeDefinition {
	profile.baseArgv = append([]string(nil), profile.baseArgv...)
	profile.environment = append([]ports.EnvironmentVariable(nil), profile.environment...)
	return profile
}

func protocolTeardownObservationWithStderr(t *testing.T, stdout, stderr []byte) ports.ProcessObservation {
	t.Helper()
	packet := []byte("review bytes")
	packetIdentity, err := ports.NewProviderPacketIdentity(len(packet), testStdinDigest(packet))
	if err != nil {
		t.Fatal(err)
	}
	transport, err := ports.NewTerminalProviderPacketTransportReceipt(packetIdentity, packetIdentity, packetIdentity)
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := ports.NewStdinWriteReceipt(0, 0, testStdinDigest(nil), true)
	if err != nil {
		t.Fatal(err)
	}
	signal, err := ports.NewProcessSignal(15, "SIGTERM")
	if err != nil {
		t.Fatal(err)
	}
	request, err := ports.NewAcceptedProcessGroupSignalRequestReceipt(ports.ProcessGroupSignalRequestTerminalTeardown, signal)
	if err != nil {
		t.Fatal(err)
	}
	final, err := ports.NewSignaledProcessFinalTermination(signal)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := ports.NewProcessLifecycleReceipt(final, true, []ports.ProcessGroupSignalRequestReceipt{request})
	if err != nil {
		t.Fatal(err)
	}
	observation, err := ports.NewStartedProviderProcessObservation(
		stdout, stderr, ports.ProcessTerminationSignaled, stdin, transport, lifecycle,
		time.Unix(0, 0).UTC(), time.Unix(1, 0).UTC(),
	)
	if err != nil {
		t.Fatal(err)
	}
	return observation
}
