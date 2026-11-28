package reviewrun

import (
	"errors"
	"slices"
	"testing"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestCrossStageTerminalLoginReduction(t *testing.T) {
	for _, conditional := range []struct {
		reason string
		class  domain.FailureClass
	}{
		{"provider_unavailable", domain.FailureProviderUnavailable},
		{"quota", domain.FailureQuota},
		{"rate_limit", domain.FailureRateLimit},
		{"provider_timeout", domain.FailureTimeout},
		{"version_incompatible", domain.FailureProviderUnavailable},
		{"application_version_incompatible", domain.FailureProviderUnavailable},
		{"login_required", domain.FailureAuthentication},
	} {
		t.Run(conditional.reason, func(t *testing.T) {
			for _, loginStage := range []string{domain.FailureStageQualification, domain.FailureStageExecution} {
				for _, peerStage := range []string{domain.FailureStageQualification, domain.FailureStageExecution} {
					if peerStage == domain.FailureStageExecution && (conditional.reason == "version_incompatible" || conditional.reason == "application_version_incompatible") {
						continue
					}
					login := terminalMatrixFact(t, domain.RoleLogic, "zcode", loginStage, "login_required", domain.FailureAuthentication)
					peer := terminalMatrixFact(t, domain.RoleSecurity, "grok", peerStage, conditional.reason, conditional.class)
					facts := []TerminalProviderFailure{login, peer}
					for order := 0; order < 2; order++ {
						failure := terminalExecutionFailure("", 0, facts)
						list, ok := ProviderLoginRequiredProvidersFromError(failure)
						want := []string{"zcode-logic"}
						if conditional.reason == "login_required" {
							want = []string{"grok-security", "zcode-logic"}
						}
						if !ok || !slices.Equal(list, want) {
							t.Fatalf("stages %s/%s order %d: login = %v, want %v", loginStage, peerStage, order, list, want)
						}
						if failure := terminalExecutionFailure("", 1, facts); failure != nil {
							t.Fatalf("accepted peer should allow partial result: %v", failure)
						}
						for _, protected := range []domain.FailureClass{domain.FailureSecurityPolicy, domain.FailureConfiguration, domain.FailureArtifact, domain.FailureCancelled, domain.FailureInternal} {
							failure := terminalExecutionFailure(protected, 0, facts)
							var typed *domain.Failure
							if !errors.As(failure, &typed) || typed.Class() != protected || errors.Is(failure, ports.ErrProviderLoginRequired) {
								t.Fatalf("protected %s: %v", protected, failure)
							}
						}
						slices.Reverse(facts)
					}
				}
			}
		})
	}
}

func terminalMatrixFact(t *testing.T, role domain.Role, family string, stage string, reason string, class domain.FailureClass) TerminalProviderFailure {
	t.Helper()
	instance := family + "-" + string(role)
	if stage == domain.FailureStageQualification {
		block, err := domain.NewQualificationBlock(role, instance, family, class, reason)
		if err != nil {
			t.Fatal(err)
		}
		return qualificationTerminalFailures([]domain.QualificationBlock{block})[0]
	}
	failure, err := NewProviderExecutionFailure(instance, role, reason, class)
	if err != nil {
		t.Fatal(err)
	}
	return failure
}

func TestAttemptedProviderWinsEqualClassQualificationAttribution(t *testing.T) {
	for _, roles := range [][2]domain.Role{{domain.RoleLogic, domain.RoleSecurity}, {domain.RoleSecurity, domain.RoleLogic}} {
		blocked := terminalMatrixFact(t, roles[0], "zcode", domain.FailureStageQualification, "authentication_failed", domain.FailureAuthentication)
		attempted := terminalMatrixFact(t, roles[1], "grok", domain.FailureStageExecution, "provider_permission_denied", domain.FailureAuthentication)
		err := newProviderExecutionFailuresError([]TerminalProviderFailure{blocked, attempted})
		winner, ok := AttemptedProviderFailureFromError(err)
		if !ok || winner.Role() != roles[1] || winner.ReasonCode() != "provider_permission_denied" || winner.RoleFailure().AttemptCount != 1 {
			t.Fatalf("attempted role %s lost winning attribution: %+v", roles[1], winner)
		}
	}
}
