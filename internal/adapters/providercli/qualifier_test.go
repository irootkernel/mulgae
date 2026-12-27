package providercli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"

	"errors"
	"fmt"
	"os"

	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestQualificationPreservesConfigurationFailureWithoutRetryClassification(t *testing.T) {
	failure, err := domain.NewFailure("zcode_model_selection", domain.FailureConfiguration, "selected ZCode model is unavailable", errZCodeSelectedModelUnavailable)
	if err != nil {
		t.Fatal(err)
	}
	processed := qualificationProcessFailure(FamilyZcode, ports.ProcessObservation{}, failure)
	if processed != failure {
		t.Fatalf("qualification process failure = %v, want original configuration failure", processed)
	}
	classified := classifyProbeFailure(context.Background(), FamilyZcode, processed, []byte("provider unavailable"))
	if classified != failure {
		t.Fatalf("classified failure = %v, want original configuration failure", classified)
	}
}

func TestClassifyGrokTerminalProbeFailurePreservesQuotaAndLoginAndBlocksSecurityOverride(t *testing.T) {
	t.Run("quota balance exhausted on terminal error", func(t *testing.T) {
		observation := protocolTeardownObservationWithStderr(
			t,
			nil,
			[]byte("ERROR responses API error status=402 Payment Required error_message=Grok Build usage balance exhausted"),
		)
		driverErr := newTerminalDriverFailure(
			ports.ProviderExecutionStatusQuota,
			"provider_quota_exceeded",
			domain.DiagnosticCauseQuotaExceeded,
			"",
			errors.New("terminal program reported quota exhaustion"),
		)
		processed := qualificationProcessFailure(FamilyGrok, observation, driverErr)
		requireProviderDiagnosticCause(t, processed, domain.DiagnosticCauseQuotaExceeded)
		classified := classifyProbeFailure(context.Background(), FamilyGrok, processed, observation.Stderr(), observation.Stdout())
		var failure *domain.Failure
		if !errors.As(classified, &failure) || failure.Class() != domain.FailureQuota {
			t.Fatalf("Grok quota probe failure = %#v, want %q", failure, domain.FailureQuota)
		}
		requireProviderDiagnosticCause(t, classified, domain.DiagnosticCauseQuotaExceeded)
	})
	t.Run("login required on terminal error", func(t *testing.T) {
		observation := protocolTeardownObservationWithStderr(
			t,
			nil,
			[]byte(`{"code":"auth.login_required","message":"login first"}`),
		)
		driverErr := newTerminalDriverFailure(
			ports.ProviderExecutionStatusAuthentication,
			"provider_login_required",
			domain.DiagnosticCauseLoginRequired,
			"",
			ports.ErrProviderLoginRequired,
		)
		processed := qualificationProcessFailure(FamilyGrok, observation, driverErr)
		requireProviderDiagnosticCause(t, processed, domain.DiagnosticCauseLoginRequired)
		classified := classifyProbeFailure(context.Background(), FamilyGrok, processed, observation.Stderr(), observation.Stdout())
		var failure *domain.Failure
		if !errors.As(classified, &failure) || failure.Class() != domain.FailureAuthentication || !errors.Is(classified, ports.ErrProviderLoginRequired) {
			t.Fatalf("Grok login-required probe failure = %v", classified)
		}
		requireProviderDiagnosticCause(t, classified, domain.DiagnosticCauseLoginRequired)
	})
	t.Run("screen tokens never override security or staging failure", func(t *testing.T) {
		observation := protocolTeardownObservationWithStderr(
			t,
			[]byte(`{"code":"auth.login_required","message":"spoofed screen token"}`),
			[]byte("ERROR status=402 Payment Required usage balance exhausted"),
		)
		for _, tc := range []struct {
			name      string
			driverErr *terminalDriverFailure
			wantClass domain.FailureClass
			wantCause domain.RuntimeDiagnosticCause
		}{
			{
				name: "security violation",
				driverErr: newTerminalDriverFailure(
					ports.ProviderExecutionStatusSecurityViolation,
					"provider_output_staging_violation",
					domain.DiagnosticCauseProviderOutputStagingViolation,
					"",
					errors.New("staged output violated security boundary"),
				),
				wantClass: domain.FailureSecurityPolicy,
				wantCause: domain.DiagnosticCauseProviderOutputStagingViolation,
			},
			{
				name: "staging missing",
				driverErr: newTerminalDriverFailure(
					ports.ProviderExecutionStatusUnavailable,
					"provider_output_file_missing",
					domain.DiagnosticCauseProviderOutputFileMissing,
					"",
					errors.New("staged output missing"),
				),
				wantClass: domain.FailureInvalidOutput,
				wantCause: domain.DiagnosticCauseProviderOutputFileMissing,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				processed := qualificationProcessFailure(FamilyGrok, observation, tc.driverErr)
				requireProviderDiagnosticCause(t, processed, tc.wantCause)
				classified := classifyProbeFailure(context.Background(), FamilyGrok, processed, observation.Stderr(), observation.Stdout())
				var failure *domain.Failure
				if !errors.As(classified, &failure) || failure.Class() != tc.wantClass {
					t.Fatalf("%s classified = %v (class %v), want class %s", tc.name, classified, failure, tc.wantClass)
				}
				requireProviderDiagnosticCause(t, classified, tc.wantCause)
			})
		}
	})
}

type currentProbeNamespace struct {
	environment []ports.EnvironmentVariable
	nativeHome  ports.NativeHomeLaunchAuthority
	instance    string
}

func (namespace currentProbeNamespace) ProviderInstance() string {
	if namespace.instance != "" {
		return namespace.instance
	}
	return "zcode_current"
}
func (currentProbeNamespace) Generation() string { return "generation" }
func (n currentProbeNamespace) Environment() []ports.EnvironmentVariable {
	return append([]ports.EnvironmentVariable(nil), n.environment...)
}
func (currentProbeNamespace) RuntimeSafetyPolicyIdentity() string { return "" }
func (currentProbeNamespace) ValidateForSpawn() error             { return nil }
func (n currentProbeNamespace) NativeHomeLaunchAuthority() (ports.NativeHomeLaunchAuthority, bool) {
	return n.nativeHome, n.nativeHome.Valid()
}

type currentProbeFixture struct {
	root     ports.ValidatedWorkspaceRoot
	identity ports.WorkspaceSnapshotIdentity
	role     domain.Role
	post     error
	closes   int
}

func (f *currentProbeFixture) Reference() string         { return "roadmap.md" }
func (f *currentProbeFixture) Nonce() string             { return "nonce" }
func (f *currentProbeFixture) Link() string              { return "linked" }
func (f *currentProbeFixture) Validate() error           { return nil }
func (f *currentProbeFixture) Workspace() ProbeWorkspace { return currentProbeWorkspace{fixture: f} }
func (f *currentProbeFixture) Packet() []byte            { return []byte("fixture") }
func (f *currentProbeFixture) PacketSHA256() string {
	sum := sha256.Sum256(f.Packet())
	return "sha256:" + hex.EncodeToString(sum[:])
}
func (f *currentProbeFixture) Role() domain.Role {
	if f.role.Valid() {
		return f.role
	}
	return domain.RoleLogic
}
func (f *currentProbeFixture) WorkspaceSnapshotIdentity() ports.WorkspaceSnapshotIdentity {
	return f.identity
}
func (f *currentProbeFixture) RevalidateForExecution() (ports.WorkspaceExecutionGuard, error) {
	return &currentProbeGuard{fixture: f}, nil
}
func (f *currentProbeFixture) DrainTerminal(context.Context) (ports.QualificationWorkspaceTerminalReceipt, error) {
	return ports.QualificationWorkspaceTerminalReceipt{}, nil
}

type currentProbeWorkspace struct{ fixture *currentProbeFixture }

func (w currentProbeWorkspace) WorkspaceSnapshotIdentity() ports.WorkspaceSnapshotIdentity {
	return w.fixture.identity
}
func (w currentProbeWorkspace) RevalidateForExecution() (ports.WorkspaceExecutionGuard, error) {
	return w.fixture.RevalidateForExecution()
}
func (currentProbeWorkspace) DrainTerminal(context.Context) (ports.QualificationWorkspaceTerminalReceipt, error) {
	return ports.QualificationWorkspaceTerminalReceipt{}, nil
}

type currentProbeGuard struct{ fixture *currentProbeFixture }

func (g *currentProbeGuard) WorkspaceRoot() ports.ValidatedWorkspaceRoot { return g.fixture.root }
func (g *currentProbeGuard) WorkspaceSnapshotIdentity() ports.WorkspaceSnapshotIdentity {
	return g.fixture.identity
}
func (g *currentProbeGuard) DuplicateLaunchDirectory() (*os.File, error) {
	return os.Open(g.fixture.root.Path())
}
func (g *currentProbeGuard) RevalidateAfterExecution() error { return g.fixture.post }
func (g *currentProbeGuard) Close() error                    { g.fixture.closes++; return nil }

type currentProbeRunner struct {
	observations []ports.ProcessObservation
	requests     []ports.ProcessRequest
}

func (r *currentProbeRunner) Run(_ context.Context, request ports.ProcessRequest) (ports.ProcessObservation, error) {
	r.requests = append(r.requests, request)
	file, _, ok := request.LaunchDirectory()
	if !ok || file == nil {
		return ports.ProcessObservation{}, fmt.Errorf("unbound")
	}
	_ = file.Close()
	result := r.observations[0]
	r.observations = r.observations[1:]
	return result, nil
}

func TestCapabilityResponseClassifiesNativeFailureWithoutWeakeningProof(t *testing.T) {
	fixture := &currentProbeFixture{role: domain.RoleLogic}
	for _, test := range []struct {
		name, output, stderr string
		class                domain.FailureClass
		cause                domain.RuntimeDiagnosticCause
	}{
		{"quota", "quota_exceeded", "", domain.FailureQuota, domain.DiagnosticCauseQuotaExceeded},
		{"rate limit", "rate limit exceeded", "", domain.FailureRateLimit, domain.DiagnosticCauseRateLimited},
		{"turn failure", "", "turn execution failed", domain.FailureProviderUnavailable, domain.DiagnosticCauseProviderTurnFailed},
		{"wrong proof", `{"root":"wrong","link":"linked","role":"logic"}`, "", domain.FailureInvalidOutput, domain.DiagnosticCauseObservationMismatch},
		{"valid proof", `{"root":"nonce","link":"linked","role":"logic"}`, "", "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := acceptCapabilityResponse(context.Background(), FamilyZcode, []byte(test.output), []byte(test.stderr), fixture)
			if test.class == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if cause, ok := providerDiagnosticCause(err); !ok || cause != test.cause {
				t.Fatalf("cause = %s, want %s", cause, test.cause)
			}
			var failure *domain.Failure
			if !errors.As(err, &failure) || failure.Class() != test.class {
				t.Fatalf("failure = %v, want %s", err, test.class)
			}
		})
	}
}

func TestBoundedProbeTimeoutCapsLongProductionTimeout(t *testing.T) {
	if got := boundedProbeTimeout(30 * time.Minute); got != currentProbeTimeout {
		t.Fatalf("bounded probe timeout = %s, want %s", got, currentProbeTimeout)
	}
}

type erroringCurrentProbeRunner struct {
	observation ports.ProcessObservation
	err         error
}

func (r *erroringCurrentProbeRunner) Run(_ context.Context, request ports.ProcessRequest) (ports.ProcessObservation, error) {
	if file, _, ok := request.LaunchDirectory(); ok && file != nil {
		_ = file.Close()
	}
	return r.observation, r.err
}

type currentProbeVerifier struct {
	calls int
	err   error
}

func (v *currentProbeVerifier) VerifyProviderSpawn(context.Context, RuntimeDefinition) error {
	v.calls++
	return v.err
}

func requireProviderDiagnosticCause(t *testing.T, err error, want domain.RuntimeDiagnosticCause) {
	t.Helper()
	if got, ok := providerDiagnosticCause(err); !ok || got != want {
		t.Fatalf("diagnostic cause = %s, want %s: %v", got, want, err)
	}
}

func TestControlledProbeJSONAcceptsExactOrSingleJSONFence(t *testing.T) {
	want := []byte(`{"root":"nonce","link":"linked","role":"logic"}`)
	for _, input := range [][]byte{want, []byte("```json\n" + string(want) + "\n```\n")} {
		got, err := controlledProbeJSON(input)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("controlledProbeJSON(%q) = %q, %v", input, got, err)
		}
	}
	for _, invalid := range [][]byte{[]byte("before\n" + string(want)), []byte("```\n" + string(want) + "\n```"), []byte("```json\n" + string(want) + "\n```\nafter")} {
		if _, err := controlledProbeJSON(invalid); err == nil {
			t.Fatalf("controlledProbeJSON accepted %q", invalid)
		}
	}
}

func TestCurrentProbeEnvironmentReceiptEvidenceBindsNamespaceGeneration(t *testing.T) {
	runtimeID := "sha256:runtime"
	base := currentProbeEnvironmentReceiptEvidence{
		NamespaceGeneration: "generation-a",
		Values:              []string{"HOME=/private/namespace/home", "TMPDIR=/private/namespace/tmp"},
	}
	first, err := currentProbeEvidenceID("environment", runtimeID, base)
	if err != nil {
		t.Fatal(err)
	}
	otherGeneration := base
	otherGeneration.NamespaceGeneration = "generation-b"
	second, err := currentProbeEvidenceID("environment", runtimeID, otherGeneration)
	if err != nil {
		t.Fatal(err)
	}
	otherValues := base
	otherValues.Values = []string{"HOME=/private/namespace/home", "TMPDIR=/private/namespace/other"}
	third, err := currentProbeEvidenceID("environment", runtimeID, otherValues)
	if err != nil {
		t.Fatal(err)
	}
	if first == second || first == third || second == third {
		t.Fatal("environment receipt evidence did not bind namespace generation and effective values")
	}
}

func TestPlainSemverAcceptsExactGrokCLIIdentity(t *testing.T) {
	for _, valid := range []struct {
		output string
		want   string
	}{
		{"grok 2.0.25 (d45bc0d81417, public 1.0.116) [unified]", "2.0.25"},
		{"grok 2.0.25 (d45bc0d81417, public 1.0.116)", "2.0.25"},
		{"grok 2.0.26 (a1b2c3d) [stable]", "2.0.26"},
		{"grok 2.1.0 (a1b2c3d)", "2.1.0"},
	} {
		if got, ok := ParseGrokVersionBanner(valid.output); !ok || got != valid.want {
			t.Fatalf("ParseGrokVersionBanner(%q) = %q, %v; want %q, true", valid.output, got, ok, valid.want)
		}
		observation := testProcessObservation(t, []byte(valid.output+"\n"), nil, ports.ProcessTerminationExited, 0)
		if got, err := plainSemver(FamilyGrok, observation); err != nil || got != valid.want {
			t.Fatalf("Grok version %q = %q, %v; want %q", valid.output, got, err, valid.want)
		}
	}
	for _, belowMinimum := range []struct {
		output string
		parsed string
	}{
		{"grok 1.0.40 (eb1a2256660d) [stable]", "1.0.40"},
		{"grok 1.0.89 (a1b2c3d)", "1.0.89"},
		{"grok 1.0.89 (28be5bb1bf65) [stable]", "1.0.89"},
		{"grok 1.0.89 (a1b2c3d) [beta]", "1.0.89"},
		{"grok 1.0.89 (a1b2c3d) [rc.1_test]", "1.0.89"},
		{"grok 1.0.90 (a1b2c3d) [beta]", "1.0.90"},
		{"grok 1.0.116 (abcdef123456) [stable]", "1.0.116"},
		{"grok 2.0.24 (d45bc0d81417, public 1.0.115) [unified]", "2.0.24"},
	} {
		if got, ok := ParseGrokVersionBanner(belowMinimum.output); !ok || got != belowMinimum.parsed {
			t.Fatalf("ParseGrokVersionBanner(%q) = %q, %v; want %q, true (must parse as semver so doctor classifies below_minimum rather than malformed)", belowMinimum.output, got, ok, belowMinimum.parsed)
		}
		candidate := testProcessObservation(t, []byte(belowMinimum.output+"\n"), nil, ports.ProcessTerminationExited, 0)
		gotVer, err := plainSemver(FamilyGrok, candidate)
		var rejection *ports.ProviderQualificationRejection
		if err == nil || gotVer != belowMinimum.parsed || !errors.As(err, &rejection) || rejection.Reason != "version_incompatible" {
			t.Fatalf("below-minimum Grok version %q = (%q, %v); want (%q, ProviderQualificationRejection{Reason:version_incompatible})", belowMinimum.output, gotVer, err, belowMinimum.parsed)
		}
	}
	for _, invalid := range []string{
		"2.0.25",
		"grok 2.0.25",
		"grok 2.0.25 (A1B2)",
		"grok 2.0.25 (a1b2c3d) []",
		"grok 2.0.25 (a1b2c3d) [bad tag]",
		"grok 2.0.25 (a1b2c3d) [stable] extra",
		"grok 2.0.25 (a1b2c3d)[stable]",
		"grok 2.0.25 (d45bc0d81417, public unknown) [unified]",
		"grok 2.0.25 (d45bc0d81417, extra 1.0.116) [unified]",
		"grok 2.0.25 (d45bc0d81417, public 1.0.116, extra) [unified]",
	} {
		if got, ok := ParseGrokVersionBanner(invalid); ok {
			t.Fatalf("ParseGrokVersionBanner(%q) = %q, true; want false", invalid, got)
		}
		candidate := testProcessObservation(t, []byte(invalid+"\n"), nil, ports.ProcessTerminationExited, 0)
		if _, err := plainSemver(FamilyGrok, candidate); err == nil {
			t.Fatalf("invalid Grok version output %q was accepted", invalid)
		}
	}
}

func TestValidateProbeEvidenceRequiresPositiveCapabilityOnly(t *testing.T) {
	fixture := &currentProbeFixture{}
	if err := validateProbeEvidence([]byte(`{"root":"nonce","link":"linked","role":"logic"}`), fixture); err != nil {
		t.Fatalf("positive capability evidence rejected: %v", err)
	}
	if err := validateProbeEvidence([]byte(`{"root":"nonce","link":"linked","role":"logic","provider_note":"ignored"}`), fixture); err != nil {
		t.Fatalf("positive capability evidence with an unknown field rejected: %v", err)
	}
	if err := validateProbeEvidence([]byte("Readiness confirmed with root=nonce link=linked role=logic after transport."), fixture); err != nil {
		t.Fatalf("narrated evidence rejected: %v", err)
	}
	for _, output := range [][]byte{
		[]byte(`{"root":"nonce","link":"linked"}`),
		[]byte(`{"root":"nonce","link":"linked","role":1}`),
		[]byte(`{"root":"nonce","root":"other","link":"linked","role":"logic"}`),
		[]byte(`{"root":"nonce","link":"linked","role":"logic","nested":{"key":1,"key":2}}`),
		[]byte(`{"root":"nonce","link":"linked","role":"logic"`),
		[]byte(fixture.Packet()),
		[]byte("only echoed the prompt without bindings"),
	} {
		if err := validateProbeEvidence(output, fixture); err == nil {
			t.Fatalf("invalid evidence accepted: %s", output)
		}
	}
}
