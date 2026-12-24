package providercli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func directExecutionNamespaceEnvironment(t *testing.T, root, home string) []ports.EnvironmentVariable {
	t.Helper()
	return []ports.EnvironmentVariable{
		mustEnvironment(t, "HOME", home),
		mustEnvironment(t, "XDG_CONFIG_HOME", filepath.Join(root, "settings")),
		mustEnvironment(t, "XDG_DATA_HOME", filepath.Join(root, "auth")),
		mustEnvironment(t, "XDG_CACHE_HOME", filepath.Join(root, "cache")),
		mustEnvironment(t, "TMPDIR", filepath.Join(root, "tmp")),
		mustEnvironment(t, "TMP", filepath.Join(root, "tmp")),
		mustEnvironment(t, "TEMP", filepath.Join(root, "tmp")),
		mustEnvironment(t, "MULGAE_PROVIDER_SCRATCH", filepath.Join(root, "scratch")),
	}
}

func TestRuntimeSafetyPolicyIdentitiesAreDeterministicAndDistinct(t *testing.T) {
	zcodePolicy, err := RuntimeSafetyPolicyForFamily(CredentialSourceZCode)
	if err != nil || !validSHA256Identity(zcodePolicy.Identity()) {
		t.Fatalf("ZCode policy = %#v, %v", zcodePolicy, err)
	}
	grokPolicy, err := RuntimeSafetyPolicyForFamily(CredentialSourceGrok)
	if err != nil || !validSHA256Identity(grokPolicy.Identity()) {
		t.Fatalf("Grok policy = %#v, %v", grokPolicy, err)
	}
	if zcodePolicy.Identity() == grokPolicy.Identity() {
		t.Fatal("distinct provider families shared runtime safety policy identity")
	}
	runtimeIdentity, err := ports.NewTerminalRuntimeIdentity("/private/bin/hc", "sha256:"+strings.Repeat("a", 64), "0.1.20", 1)
	if err != nil {
		t.Fatal(err)
	}
	grokTerminal, err := RuntimeSafetyPolicyForGrokTerminal(runtimeIdentity)
	if err != nil || !validSHA256Identity(grokTerminal.Identity()) || grokTerminal.Identity() == grokPolicy.Identity() {
		t.Fatalf("Grok terminal policy = %#v, %v", grokTerminal, err)
	}
}

func TestScratchWorkspaceFactoryMaterializesDetectsDriftAndDrains(t *testing.T) {
	rawDir := t.TempDir()
	canonical, err := filepath.EvalSymlinks(rawDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(canonical, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := ports.NewAnchoredRoot(canonical)
	if err != nil {
		t.Fatal(err)
	}
	factory, err := NewScratchWorkspaceFactory(root)
	if err != nil {
		t.Fatalf("NewScratchWorkspaceFactory: %v", err)
	}
	rel, err := ports.NewSafeRelativePath("fixture_file")
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("synthetic-fixture-body")
	sum := sha256.Sum256(body)
	file, err := ports.NewWorkspaceSnapshotFile(rel, body, "sha256:"+hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	req, err := ports.NewWorkspaceSnapshotRequest([]ports.WorkspaceSnapshotFile{file}, "scratch-test-v1")
	if err != nil {
		t.Fatal(err)
	}
	lease, err := factory.MaterializeQualificationLease(t.Context(), req)
	if err != nil {
		t.Fatalf("MaterializeQualificationLease: %v", err)
	}
	guard, err := lease.RevalidateForExecution()
	if err != nil {
		t.Fatalf("RevalidateForExecution: %v", err)
	}
	dir, err := guard.DuplicateLaunchDirectory()
	if err != nil {
		t.Fatalf("DuplicateLaunchDirectory: %v", err)
	}
	_ = dir.Close()
	if err := guard.RevalidateAfterExecution(); err != nil {
		t.Fatalf("RevalidateAfterExecution: %v", err)
	}
	snapshotPath := lease.WorkspaceSnapshotIdentity().SnapshotPath()
	extra := filepath.Join(snapshotPath, "unexpected_entry")
	if err := os.WriteFile(extra, []byte("drift"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := guard.RevalidateAfterExecution(); !errors.Is(err, ports.ErrWorkspaceSnapshotDrift) {
		t.Fatalf("RevalidateAfterExecution after extra file = %v, want ErrWorkspaceSnapshotDrift", err)
	}
	_ = os.Remove(extra)
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	receipt, err := lease.DrainTerminal(t.Context())
	if err != nil || !receipt.Valid() {
		t.Fatalf("DrainTerminal = %#v, %v", receipt, err)
	}
	if _, statErr := os.Lstat(snapshotPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("snapshot directory survived DrainTerminal: %v", statErr)
	}
}

func TestCurrentProbeAdmitOfflineChecksVersionAndGrokCredentialSeed(t *testing.T) {
	rawDir := t.TempDir()
	baseDir, err := filepath.EvalSymlinks(rawDir)
	if err != nil {
		t.Fatal(err)
	}
	nativeHome := filepath.Join(baseDir, "native")
	nsDir := filepath.Join(baseDir, "ns")
	for _, p := range []string{filepath.Join(nativeHome, ".grok"), nsDir} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	baseNS, err := NewNamespaceFactory(nsDir)
	if err != nil {
		t.Fatal(err)
	}
	grokPolicy, err := RuntimeSafetyPolicyForFamily(CredentialSourceGrok)
	if err != nil {
		t.Fatal(err)
	}
	const instance = "grok-logic"
	projectedMissingAuth, err := NewCredentialProjectingNamespaceFactoryWithPolicies(
		baseNS, nativeHome,
		map[string]CredentialSourceFamily{instance: CredentialSourceGrok},
		map[string]RuntimeSafetyPolicy{instance: grokPolicy},
	)
	if err != nil {
		t.Fatal(err)
	}
	defPort, err := (RuntimeBuilder{}).BuildProductionRuntime(ports.ProviderRuntimeSpec{
		Family: FamilyGrok, Instance: instance, Executable: "/private/bin/grok",
		ExecutableSHA256: "sha256:" + strings.Repeat("a", 64),
		Launcher:         "/private/bin/grok", LauncherSHA256: "sha256:" + strings.Repeat("a", 64),
		ProfileID: instance, ProfileGeneration: "v1", RuntimeSafetyPolicyIdentity: grokPolicy.Identity(),
		Timeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	def := defPort.(RuntimeDefinition)
	runner := &currentProbeRunner{
		observations: []ports.ProcessObservation{
			testProcessObservation(t, []byte("grok 2.0.25 (abcdef123456)\n"), nil, ports.ProcessTerminationExited, 0),
			testProcessObservation(t, []byte("grok 2.0.25 (abcdef123456)\n"), nil, ports.ProcessTerminationExited, 0),
		},
	}
	reg1, err := NewProductionRegistryWithContext(t.Context(), runner, projectedMissingAuth, testSpawnVerifier{}, def)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = reg1.Close(context.Background()) }()
	ns1, _ := reg1.QualificationNamespace(instance)
	probe, err := NewCurrentProbe(runner, testSpawnVerifier{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = probe.AdmitOffline(t.Context(), OfflineProbeRequest{
		Definition: def, Namespace: ns1, Invocation: NativeProbeInvocation{}, Now: time.Now().UTC(),
	})
	if !errors.Is(err, ports.ErrProviderLoginRequired) {
		t.Fatalf("AdmitOffline without Grok auth.json = %v, want ErrProviderLoginRequired", err)
	}

	if err := os.WriteFile(filepath.Join(nativeHome, ".grok", "auth.json"), []byte(`{"token":"ok"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	projectedWithAuth, err := NewCredentialProjectingNamespaceFactoryWithPolicies(
		baseNS, nativeHome,
		map[string]CredentialSourceFamily{instance: CredentialSourceGrok},
		map[string]RuntimeSafetyPolicy{instance: grokPolicy},
	)
	if err != nil {
		t.Fatal(err)
	}
	reg2, err := NewProductionRegistryWithContext(t.Context(), runner, projectedWithAuth, testSpawnVerifier{}, def)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = reg2.Close(context.Background()) }()
	ns2, _ := reg2.QualificationNamespace(instance)
	res, err := probe.AdmitOffline(t.Context(), OfflineProbeRequest{
		Definition: def, Namespace: ns2, Invocation: NativeProbeInvocation{}, Now: time.Now().UTC(),
	})
	if err != nil || res.Version != "2.0.25" {
		t.Fatalf("AdmitOffline with Grok auth.json = %+v, %v", res, err)
	}
	var _ = domain.RoleLogic
}
