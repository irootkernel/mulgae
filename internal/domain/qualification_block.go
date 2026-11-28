package domain

import "fmt"

const QualificationBlockedOutcome = "qualification_blocked"
const QualificationBlockedLimitation = "Role coverage is incomplete because provider qualification blocked execution."

// QualificationBlock is a configured route that was rejected before review dispatch.
type QualificationBlock struct {
	role     Role
	instance string
	family   string
	class    FailureClass
	reason   string
}

func NewQualificationBlock(role Role, instance, family string, class FailureClass, reason string) (QualificationBlock, error) {
	block := QualificationBlock{role: role, instance: instance, family: family, class: class, reason: reason}
	if !block.Valid() {
		return QualificationBlock{}, fmt.Errorf("invalid qualification block")
	}
	return block, nil
}

func (block QualificationBlock) Role() Role          { return block.role }
func (block QualificationBlock) Instance() string    { return block.instance }
func (block QualificationBlock) Family() string      { return block.family }
func (block QualificationBlock) Class() FailureClass { return block.class }
func (block QualificationBlock) Reason() string      { return block.reason }

func (block QualificationBlock) Valid() bool {
	if !block.role.Valid() || (block.family != "zcode" && block.family != "grok") ||
		block.instance != block.family+"-"+string(block.role) {
		return false
	}
	switch block.class {
	case FailureAuthentication:
		return block.reason == "login_required" || block.reason == "provider_permission_denied" || block.reason == "authentication_failed"
	case FailureProviderUnavailable:
		return block.reason == "provider_unavailable" || block.reason == "version_incompatible" || block.reason == "application_version_incompatible"
	case FailureTimeout:
		return block.reason == "provider_timeout"
	case FailureQuota, FailureRateLimit:
		return block.reason == string(block.class)
	case FailureInvalidOutput:
		return block.reason == "qualification_output_rejected"
	default:
		return false
	}
}
