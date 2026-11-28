package domain

const (
	FailureStageQualification = "qualification"
	FailureStageExecution     = "execution"
)

// RoleFailure identifies one checked role outcome without retaining provider bytes.
type RoleFailure struct {
	Role             Role         `json:"role"`
	ProviderInstance string       `json:"provider_instance"`
	ProviderFamily   string       `json:"provider_family,omitempty"`
	Stage            string       `json:"stage"`
	Class            FailureClass `json:"class"`
	ReasonCode       string       `json:"reason_code"`
	AttemptCount     int          `json:"attempt_count"`
}

func (block QualificationBlock) RoleFailure() RoleFailure {
	return RoleFailure{
		Role: block.Role(), ProviderInstance: block.Instance(), ProviderFamily: block.Family(),
		Stage: FailureStageQualification, Class: block.Class(), ReasonCode: block.Reason(),
	}
}

func (failure RoleFailure) Valid() bool {
	if failure.Stage == FailureStageQualification {
		return failure.AttemptCount == 0 && (QualificationBlock{
			role: failure.Role, instance: failure.ProviderInstance, family: failure.ProviderFamily,
			class: failure.Class, reason: failure.ReasonCode,
		}).Valid()
	}
	if failure.Stage != FailureStageExecution || failure.ProviderFamily != "" || !failure.Role.Valid() ||
		!failure.Class.Valid() || failure.AttemptCount < 1 || failure.AttemptCount > 2 ||
		!validExecutionFailureProvider(failure.ProviderInstance) {
		return false
	}
	switch failure.ReasonCode {
	case "invalid_provider_output", "unrepairable_provider_output", "invalid_evidence_claim", "unrepairable_evidence_claim",
		"semantic_contradiction", "provider_unavailable", "provider_turn_failed", "provider_spawn_failed", "timeout", "auth",
		"login_required", "quota", "rate_limit", "security_violation", "mutation_violation", "configuration_violation",
		"artifact_failure", "cancelled", "internal_invariant", "provider_permission_denied", "provider_timeout",
		"provider_output_missing", "provider_output_decode_failed", "provider_protocol_event_decode_failed":
		return true
	default:
		return false
	}
}

// ValidRuntimeDiagnostic checks the narrower diagnostic status provider identity.
// Verified publications bind failed roles to their recorded provider routes.
func (failure RoleFailure) ValidRuntimeDiagnostic() bool {
	return failure.Valid() && (failure.Stage == FailureStageQualification ||
		failure.ProviderInstance == "zcode-"+string(failure.Role) || failure.ProviderInstance == "grok-"+string(failure.Role))
}

func validExecutionFailureProvider(instance string) bool {
	if len(instance) == 0 || len(instance) > 64 || instance[0] < 'a' || instance[0] > 'z' {
		return false
	}
	for index := 1; index < len(instance); index++ {
		value := instance[index]
		if !(value >= 'a' && value <= 'z' || value >= '0' && value <= '9' || value == '.' || value == '_' || value == '-') {
			return false
		}
	}
	return true
}
