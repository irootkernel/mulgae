package providercli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/irootkernel/mulgae/internal/ports"
)

func TestCredentialSourceProjectsOnlyDeclaredFamilyFiles(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Darwin descriptor traversal is required")
	}
	cases := []struct {
		name        string
		family      CredentialSourceFamily
		source      string
		destination ports.CredentialProjectionDestination
		contents    string
		wantSeeds   int
	}{
		{"grok_auth", CredentialSourceGrok, ".grok/auth.json", ports.CredentialProjectionGrokAuth, "declared", 1},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			home := credentialSourceTempDir(t)
			writeCredentialSource(t, home, test.source, test.contents)
			base, err := NewNamespaceFactory(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			families := map[string]CredentialSourceFamily{"provider": test.family}
			var factory ports.ProviderNamespaceFactory
			factory, err = NewCredentialProjectingNamespaceFactoryWithPoliciesAndNativeHomes(base, home, families, map[string]RuntimeSafetyPolicy{"provider": mustCredentialSourcePolicy(t, test.family)}, nil)
			if err != nil {
				t.Fatal(err)
			}
			lease, err := factory.AcquireProviderNamespace(context.Background(), "provider", string(test.family))
			if err != nil {
				t.Fatal(err)
			}
			defer lease.DrainTerminal(context.Background())
			concrete := lease.(*namespaceLease)
			path, ok := credentialDestination(test.destination)
			if !ok {
				t.Fatal("unknown destination")
			}
			bytes, err := os.ReadFile(filepath.Join(concrete.root, path))
			if err != nil || string(bytes) != test.contents {
				t.Fatalf("declared source not projected: %v", err)
			}
			if len(concrete.seeds) != test.wantSeeds {
				t.Fatalf("projected %d files, want %d", len(concrete.seeds), test.wantSeeds)
			}
		})
	}
}

func TestGrokCredentialProjectionRejectsNonPrivateAuth(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Darwin descriptor traversal is required")
	}
	home := credentialSourceTempDir(t)
	writeCredentialSource(t, home, ".grok/auth.json", "credential")
	if err := os.Chmod(filepath.Join(home, ".grok", "auth.json"), 0644); err != nil {
		t.Fatal(err)
	}
	base, err := NewNamespaceFactory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	policy := mustCredentialSourcePolicy(t, CredentialSourceGrok)
	factory, err := NewCredentialProjectingNamespaceFactoryWithPolicies(
		base,
		home,
		map[string]CredentialSourceFamily{"grok": CredentialSourceGrok},
		map[string]RuntimeSafetyPolicy{"grok": policy},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := factory.AcquireProviderNamespace(context.Background(), "grok", FamilyGrok); err == nil {
		t.Fatalf("non-private Grok auth error = %v", err)
	}
}

func TestGrokCredentialProjectionRejectsHardlinkedAndEmptyAuth(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Darwin descriptor traversal is required")
	}
	t.Run("rejects 0-byte auth.json at admission", func(t *testing.T) {
		home := credentialSourceTempDir(t)
		writeCredentialSource(t, home, ".grok/auth.json", "")
		base, err := NewNamespaceFactory(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		policy := mustCredentialSourcePolicy(t, CredentialSourceGrok)
		factory, err := NewCredentialProjectingNamespaceFactoryWithPolicies(
			base, home,
			map[string]CredentialSourceFamily{"grok": CredentialSourceGrok},
			map[string]RuntimeSafetyPolicy{"grok": policy},
		)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := factory.AcquireProviderNamespace(context.Background(), "grok", FamilyGrok); err == nil {
			t.Fatal("0-byte Grok auth.json was admitted")
		}
	})

	t.Run("rejects hardlinked auth.json at admission", func(t *testing.T) {
		home := credentialSourceTempDir(t)
		writeCredentialSource(t, home, ".grok/auth.json", `{"token":"secret"}`)
		authPath := filepath.Join(home, ".grok", "auth.json")
		aliasPath := filepath.Join(home, ".grok", "auth-hardlink.json")
		if err := os.Link(authPath, aliasPath); err != nil {
			t.Fatal(err)
		}
		base, err := NewNamespaceFactory(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		policy := mustCredentialSourcePolicy(t, CredentialSourceGrok)
		factory, err := NewCredentialProjectingNamespaceFactoryWithPolicies(
			base, home,
			map[string]CredentialSourceFamily{"grok": CredentialSourceGrok},
			map[string]RuntimeSafetyPolicy{"grok": policy},
		)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := factory.AcquireProviderNamespace(context.Background(), "grok", FamilyGrok); err == nil {
			t.Fatal("hardlinked Grok auth.json (Nlink > 1) was admitted")
		}
	})

	t.Run("rejects hardlink added after projection on ValidateForSpawn", func(t *testing.T) {
		home := credentialSourceTempDir(t)
		writeCredentialSource(t, home, ".grok/auth.json", `{"token":"secret"}`)
		base, err := NewNamespaceFactory(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		policy := mustCredentialSourcePolicy(t, CredentialSourceGrok)
		factory, err := NewCredentialProjectingNamespaceFactoryWithPolicies(
			base, home,
			map[string]CredentialSourceFamily{"grok": CredentialSourceGrok},
			map[string]RuntimeSafetyPolicy{"grok": policy},
		)
		if err != nil {
			t.Fatal(err)
		}
		lease, err := factory.AcquireProviderNamespace(context.Background(), "grok", FamilyGrok)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.DrainTerminal(context.Background())
		if err := lease.ValidateForSpawn(); err != nil {
			t.Fatalf("initial ValidateForSpawn failed: %v", err)
		}
		authPath := filepath.Join(home, ".grok", "auth.json")
		aliasPath := filepath.Join(home, ".grok", "auth-post-hardlink.json")
		if err := os.Link(authPath, aliasPath); err != nil {
			t.Fatal(err)
		}
		if err := lease.ValidateForSpawn(); err == nil {
			t.Fatal("ValidateForSpawn failed to reject post-projection hardlink on Grok auth.json")
		}
	})
}

func mustCredentialSourcePolicy(t *testing.T, family CredentialSourceFamily) RuntimeSafetyPolicy {
	t.Helper()
	policy, err := RuntimeSafetyPolicyForFamily(family)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func writeCredentialSource(t *testing.T, home, relative, contents string) {
	t.Helper()
	path := filepath.Join(home, relative)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}
func credentialSourceEnvironment(environment []ports.EnvironmentVariable) map[string]string {
	values := make(map[string]string, len(environment))
	for _, variable := range environment {
		values[variable.Name()] = variable.Value()
	}
	return values
}

type staticLeaseFactory struct{ lease ports.ProviderNamespaceLease }

func (factory staticLeaseFactory) AcquireProviderNamespace(context.Context, string, string) (ports.ProviderNamespaceLease, error) {
	return factory.lease, nil
}

type failingProjectionLease struct {
	drained bool
	drain   ports.ProviderNamespaceTerminalDrain
}

func (*failingProjectionLease) ProviderInstance() string                 { return "provider" }
func (*failingProjectionLease) Generation() string                       { return "generation" }
func (*failingProjectionLease) Environment() []ports.EnvironmentVariable { return nil }
func (*failingProjectionLease) ProjectCredential(context.Context, ports.CredentialProjectionRequest) (ports.CredentialProjectionReceipt, error) {
	return ports.CredentialProjectionReceipt{}, fmt.Errorf("projection failed")
}
func (*failingProjectionLease) ValidateForSpawn() error { return nil }
func (lease *failingProjectionLease) DrainTerminal(ctx context.Context) (ports.ProviderNamespaceTerminalReceipt, error) {
	return lease.drain(ctx)
}

func credentialSourceTempDir(t *testing.T) string {
	t.Helper()
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return path
}
