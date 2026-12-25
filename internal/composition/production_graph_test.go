//go:build darwin && arm64

package composition

import (
	"context"
	"errors"

	"reflect"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/providercli"
	appconfig "github.com/irootkernel/mulgae/internal/app/config"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"

	"github.com/irootkernel/mulgae/internal/ports"
)

func testProductionRuntimeSafetyPolicies(t *testing.T) map[reviewrun.Family]providercli.RuntimeSafetyPolicy {
	t.Helper()
	policies := make(map[reviewrun.Family]providercli.RuntimeSafetyPolicy, len(reviewrun.Families()))
	for _, item := range []struct {
		family     reviewrun.Family
		credential providercli.CredentialSourceFamily
	}{
		{reviewrun.FamilyZCode, providercli.CredentialSourceZCode},
		{reviewrun.FamilyGrok, providercli.CredentialSourceGrok},
	} {
		policy, err := providercli.RuntimeSafetyPolicyForFamily(item.credential)
		if err != nil {
			t.Fatalf("runtime safety policy for %s: %v", item.family, err)
		}
		policies[item.family] = policy
	}
	return policies
}

func TestProductionInstanceFamiliesRegistersSyntheticGrokLogicWhenConfigured(t *testing.T) {
	policies := testProductionRuntimeSafetyPolicies(t)
	cfg := appconfig.Config{
		Providers: appconfig.ProvidersConfig{
			ZCode: &appconfig.ZCodeProviderConfig{AppBundle: "/Applications/ZCode.app"},
			Grok:  &appconfig.GrokProviderConfig{Executable: "/opt/homebrew/bin/grok"},
		},
		Roles: appconfig.RolesConfig{
			Logic:    appconfig.RoleConfig{Enabled: true, PrimaryProvider: "zcode"},
			Security: appconfig.RoleConfig{Enabled: true, PrimaryProvider: "zcode"},
		},
	}

	families, instancePolicies, sourceRoots, err := productionInstanceFamilies(cfg, policies)
	if err != nil {
		t.Fatalf("productionInstanceFamilies() error = %v", err)
	}
	wantFamilies := map[string]providercli.CredentialSourceFamily{
		"zcode-logic":    providercli.CredentialSourceZCode,
		"zcode-security": providercli.CredentialSourceZCode,
		"grok-logic":     providercli.CredentialSourceGrok,
	}
	if !reflect.DeepEqual(families, wantFamilies) {
		t.Fatalf("instanceFamilies = %v, want %v", families, wantFamilies)
	}
	if got := instancePolicies["grok-logic"]; got.Identity() != policies[reviewrun.FamilyGrok].Identity() {
		t.Fatalf("grok-logic policy identity = %q, want %q", got.Identity(), policies[reviewrun.FamilyGrok].Identity())
	}
	if len(instancePolicies) != len(families) {
		t.Fatalf("len(instancePolicies) = %d, want %d", len(instancePolicies), len(families))
	}
	if len(sourceRoots) != 0 {
		t.Fatalf("sourceRoots = %v, want empty", sourceRoots)
	}
}

func TestProductionInstanceFamiliesRegistersSyntheticZCodeLogicWhenConfigured(t *testing.T) {
	policies := testProductionRuntimeSafetyPolicies(t)
	config := appconfig.Config{
		Providers: appconfig.ProvidersConfig{ZCode: &appconfig.ZCodeProviderConfig{AppBundle: "/Applications/ZCode.app"}},
		Roles: appconfig.RolesConfig{
			Security: appconfig.RoleConfig{Enabled: true, PrimaryProvider: "zcode"},
		},
	}
	families, instancePolicies, _, err := productionInstanceFamilies(config, policies)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]providercli.CredentialSourceFamily{
		"zcode-logic": providercli.CredentialSourceZCode, "zcode-security": providercli.CredentialSourceZCode,
	}
	if !reflect.DeepEqual(families, want) ||
		instancePolicies["zcode-logic"].Identity() != policies[reviewrun.FamilyZCode].Identity() {
		t.Fatalf("synthetic ZCode heartbeat route did not receive the configured family policy: %v", families)
	}
}

func TestProductionInstanceFamiliesOmitsGrokLogicWhenUnconfigured(t *testing.T) {
	policies := testProductionRuntimeSafetyPolicies(t)
	cfg := appconfig.Config{
		Providers: appconfig.ProvidersConfig{
			ZCode: &appconfig.ZCodeProviderConfig{AppBundle: "/Applications/ZCode.app"},
		},
		Roles: appconfig.RolesConfig{
			Logic: appconfig.RoleConfig{Enabled: true, PrimaryProvider: "zcode"},
		},
	}

	families, instancePolicies, sourceRoots, err := productionInstanceFamilies(cfg, policies)
	if err != nil {
		t.Fatalf("productionInstanceFamilies() error = %v", err)
	}
	if _, exists := families["grok-logic"]; exists {
		t.Fatalf("grok-logic registered without Providers.Grok: %v", families)
	}
	if _, exists := instancePolicies["grok-logic"]; exists {
		t.Fatalf("grok-logic policy registered without Providers.Grok")
	}
	wantFamilies := map[string]providercli.CredentialSourceFamily{
		"zcode-logic": providercli.CredentialSourceZCode,
	}
	if !reflect.DeepEqual(families, wantFamilies) {
		t.Fatalf("instanceFamilies = %v, want %v", families, wantFamilies)
	}
	if len(sourceRoots) != 0 {
		t.Fatalf("sourceRoots = %v, want empty", sourceRoots)
	}
}

func TestProductionInstanceFamiliesPreservesProviderRegistrations(t *testing.T) {
	policies := testProductionRuntimeSafetyPolicies(t)
	cfg := appconfig.Config{
		Providers: appconfig.ProvidersConfig{
			ZCode: &appconfig.ZCodeProviderConfig{AppBundle: "/Applications/ZCode.app"},
			Grok:  &appconfig.GrokProviderConfig{Executable: "/opt/homebrew/bin/grok"},
		},
		Roles: appconfig.RolesConfig{
			Logic:           appconfig.RoleConfig{Enabled: true, PrimaryProvider: "zcode"},
			Security:        appconfig.RoleConfig{Enabled: true, PrimaryProvider: "zcode"},
			Maintainability: appconfig.RoleConfig{Enabled: true, PrimaryProvider: "grok"},
			Product:         appconfig.RoleConfig{Enabled: true, PrimaryProvider: "grok"},
			Documentation:   appconfig.RoleConfig{Enabled: true, PrimaryProvider: "zcode"},
			Testing:         appconfig.RoleConfig{Enabled: false, PrimaryProvider: "zcode"},
		},
	}

	families, instancePolicies, sourceRoots, err := productionInstanceFamilies(cfg, policies)
	if err != nil {
		t.Fatalf("productionInstanceFamilies() error = %v", err)
	}
	wantFamilies := map[string]providercli.CredentialSourceFamily{
		"zcode-logic":          providercli.CredentialSourceZCode,
		"zcode-security":       providercli.CredentialSourceZCode,
		"grok-maintainability": providercli.CredentialSourceGrok,
		"grok-product":         providercli.CredentialSourceGrok,
		"zcode-documentation":  providercli.CredentialSourceZCode,
		"grok-logic":           providercli.CredentialSourceGrok,
	}
	if !reflect.DeepEqual(families, wantFamilies) {
		t.Fatalf("instanceFamilies = %v, want %v", families, wantFamilies)
	}
	if len(instancePolicies) != len(wantFamilies) {
		t.Fatalf("len(instancePolicies) = %d, want %d", len(instancePolicies), len(wantFamilies))
	}
	for instance, sourceFamily := range wantFamilies {
		wantPolicy := policies[reviewrun.Family(sourceFamily)]
		if got := instancePolicies[instance]; got.Identity() != wantPolicy.Identity() {
			t.Fatalf("instancePolicies[%q] identity = %q, want %q", instance, got.Identity(), wantPolicy.Identity())
		}
	}
	if len(sourceRoots) != 0 {
		t.Fatalf("sourceRoots = %v, want empty", sourceRoots)
	}

	invalid := cfg
	invalid.Roles.Testing = appconfig.RoleConfig{Enabled: true, PrimaryProvider: "unknown"}
	if _, _, _, err := productionInstanceFamilies(invalid, policies); err == nil {
		t.Fatal("invalid configured provider family was accepted")
	}
}

type stubTerminalSession struct {
	closeCalls int
	closeErr   error
	onClose    func()
}

func (s *stubTerminalSession) RunTerminal(context.Context, ports.TerminalExecutionRequest) (ports.TerminalExecutionObservation, error) {
	return ports.TerminalExecutionObservation{}, errors.New("unused")
}

func (s *stubTerminalSession) DrainLabeledPanes(context.Context, string, string) error {
	return nil
}

func (s *stubTerminalSession) RuntimeIdentity(context.Context) (ports.TerminalRuntimeIdentity, error) {
	return ports.TerminalRuntimeIdentity{}, errors.New("unused")
}

func (s *stubTerminalSession) Close(context.Context) error {
	s.closeCalls++
	if s.onClose != nil {
		s.onClose()
	}
	return s.closeErr
}
