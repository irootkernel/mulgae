//go:build darwin && arm64

package composition

import (
	"context"
	"errors"
	"slices"
	"testing"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestResumeProviderDiscoverySkipsRetainedFamily(t *testing.T) {
	const grok = "/opt/providers/grok"
	probe := &resumeDiscoveryProbe{stop: errors.New("reached pending provider discovery")}
	source := &configuredProductionCandidateSource{inspector: probe, config: adapterconfig.Config{
		Providers: adapterconfig.ProvidersConfig{
			ZCode: &adapterconfig.ZCodeProviderConfig{AppBundle: "/opt/providers/ZCode.app"},
			Grok:  &adapterconfig.GrokProviderConfig{Executable: grok},
		},
		Roles: adapterconfig.RolesConfig{
			Logic:    adapterconfig.RoleConfig{Enabled: true, PrimaryProvider: "zcode"},
			Security: adapterconfig.RoleConfig{Enabled: true, PrimaryProvider: "grok"},
		},
	}}
	selection, err := reviewrun.NewRunSelection([]domain.Role{domain.RoleSecurity}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(t.Context(), reviewLocalityContextKey{}, reviewLocalityBinding{})
	_, err = source.NewLiveQualifiedRunCandidates(ctx, ports.LiveSourceTarget{}, selection)
	if !errors.Is(err, probe.stop) || !slices.Equal(probe.calls, []string{grok}) {
		t.Fatalf("pending discovery = %v, probes = %v", err, probe.calls)
	}
}

type resumeDiscoveryProbe struct {
	ports.EnvironmentInspector
	calls []string
	stop  error
}

func (probe *resumeDiscoveryProbe) ObserveExecutableIdentity(_ context.Context, path string) (ports.ExecutableObservation, error) {
	probe.calls = append(probe.calls, path)
	return ports.ExecutableObservation{}, probe.stop
}

func (probe *resumeDiscoveryProbe) ObserveExecutable(_ context.Context, path string) (ports.ExecutableObservation, error) {
	probe.calls = append(probe.calls, path)
	return ports.ExecutableObservation{}, probe.stop
}

func (probe *resumeDiscoveryProbe) ObserveReadableFileIdentity(_ context.Context, path string) (ports.FileIdentityObservation, error) {
	probe.calls = append(probe.calls, path)
	return ports.FileIdentityObservation{}, probe.stop
}

func (probe *resumeDiscoveryProbe) ObserveZCodeCompanion(_ context.Context, bundle string, _ ...string) (ports.ZCodeCompanionObservation, error) {
	probe.calls = append(probe.calls, bundle)
	return ports.ZCodeCompanionObservation{}, probe.stop
}
