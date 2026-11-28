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

func TestSettledResumeQualificationReductionRequiresCompleteProviderLocalRoster(t *testing.T) {
	roles := []domain.Role{domain.RoleLogic, domain.RoleSecurity}
	plan := reviewRunPlanWithRoutes(t, roles, func(role domain.Role) string {
		if role == domain.RoleLogic {
			return "grok-logic"
		}
		return "zcode-security"
	})
	missing := terminalMatrixFact(t, domain.RoleLogic, "grok", domain.FailureStageQualification, "provider_unavailable", domain.FailureProviderUnavailable).qualification
	version := terminalMatrixFact(t, domain.RoleSecurity, "zcode", domain.FailureStageQualification, "application_version_incompatible", domain.FailureProviderUnavailable).qualification
	login := terminalMatrixFact(t, domain.RoleLogic, "grok", domain.FailureStageQualification, "login_required", domain.FailureAuthentication).qualification
	legacy, _ := domain.NewFailure("qualification", domain.FailureConfiguration, "legacy qualification failure", nil)
	protected, _ := domain.NewFailure("qualification.cleanup", domain.FailureSecurityPolicy, "unverified cleanup", nil)
	for _, tc := range []struct {
		name    string
		blocks  []domain.QualificationBlock
		resume  bool
		cleanup error
		want    domain.FailureClass
	}{
		{"mixed resume", []domain.QualificationBlock{missing, version}, true, nil, domain.FailureProviderUnavailable},
		{"incomplete roster", []domain.QualificationBlock{version}, true, nil, domain.FailureConfiguration},
		{"ordinary review", []domain.QualificationBlock{missing, version}, false, nil, domain.FailureConfiguration},
		{"protected cleanup", []domain.QualificationBlock{missing, version}, true, protected, domain.FailureSecurityPolicy},
		{"login precedence", []domain.QualificationBlock{login, version}, true, nil, domain.FailureAuthentication},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outcome := &qualificationOutcomeError{error: legacy, blocks: tc.blocks, allBlocked: true}
			err := newQualifiedRunConstructionError(errors.Join(outcome, tc.cleanup), ports.NewEmptyProviderRunTerminalReceipt())
			got := reduceSettledQualificationFailure(err, plan, tc.blocks, tc.resume)
			if class := runtimeDiagnosticFailureClass(got); class != tc.want {
				t.Fatalf("terminal class = %q, want %q: %v", class, tc.want, got)
			}
			if tc.want == domain.FailureAuthentication {
				if providers, ok := ProviderLoginRequiredProvidersFromError(got); !ok || !slices.Equal(providers, []string{"grok-logic"}) {
					t.Fatalf("login attribution = %v, %t", providers, ok)
				}
			}
		})
	}

	t.Run("all rate limited", func(t *testing.T) {
		blocks := []domain.QualificationBlock{
			terminalMatrixFact(t, domain.RoleLogic, "grok", domain.FailureStageQualification, "rate_limit", domain.FailureRateLimit).qualification,
			terminalMatrixFact(t, domain.RoleSecurity, "zcode", domain.FailureStageQualification, "rate_limit", domain.FailureRateLimit).qualification,
		}
		var failures []ProviderQualificationFailure
		cause, _ := domain.NewFailure("provider.qualify", domain.FailureRateLimit, "provider rate limited qualification", nil)
		for _, block := range blocks {
			failure, err := NewProviderQualificationFailure(block.Instance(), Family(block.Family()), block.Reason(), cause)
			if err != nil {
				t.Fatal(err)
			}
			failures = append(failures, failure)
		}
		outcome := &qualificationOutcomeError{error: providerQualificationReadinessError(failures), blocks: blocks, allBlocked: true}
		err := newQualifiedRunConstructionError(outcome, ports.NewEmptyProviderRunTerminalReceipt())
		got := reduceSettledQualificationFailure(err, plan, blocks, true)
		if class := runtimeDiagnosticFailureClass(got); !class.ProviderFault() {
			t.Fatalf("terminal class = %q, want readiness: %v", class, got)
		}
		records, ok := ProviderQualificationFailuresFromError(got)
		if !ok || len(records) != len(blocks) {
			t.Fatalf("rate-limited qualification records were lost: %v", got)
		}
		for _, record := range records {
			if record.ReasonCode() != string(domain.FailureRateLimit) || record.DiagnosticCause() != domain.DiagnosticCauseRateLimited {
				t.Fatalf("rate-limit qualification attribution changed: %+v", record)
			}
		}
	})
}
