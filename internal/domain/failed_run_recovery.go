package domain

import (
	"errors"
	"strings"
)

// FailedRunRecovery projects failed-run recovery metadata in status responses.
// Captured-era failed-run recovery manifests are retired; active live runs
// report unavailable failed-run recovery status with explicit reason codes.
type FailedRunRecovery struct {
	Available         bool                            `json:"available"`
	SourceKind        *string                         `json:"source_kind"`
	RunID             *string                         `json:"run_id"`
	ManifestSHA256    *string                         `json:"manifest_sha256"`
	AcceptedRoles     []Role                          `json:"accepted_roles"`
	RetryAttempts     []FailedRunRecoveryRetryAttempt `json:"retry_attempts"`
	UnavailableReason *string                         `json:"unavailable_reason"`
}

// FailedRunRecoveryRetryAttempt identifies one retryable role attempt.
type FailedRunRecoveryRetryAttempt struct {
	Role      Role   `json:"role"`
	AttemptID string `json:"attempt_id"`
}

// UnavailableFailedRunRecovery constructs an unavailable failed-run recovery status.
func UnavailableFailedRunRecovery(reason string) FailedRunRecovery {
	return FailedRunRecovery{
		AcceptedRoles:     []Role{},
		RetryAttempts:     []FailedRunRecoveryRetryAttempt{},
		UnavailableReason: &reason,
	}
}

// ValidateFor checks structural invariants of FailedRunRecovery for expected.
func (status FailedRunRecovery) ValidateFor(expected RunID) error {
	if status.AcceptedRoles == nil || status.RetryAttempts == nil {
		return errors.New("failed-run recovery slices must be non-nil")
	}
	if !status.Available {
		if status.SourceKind != nil || status.RunID != nil || status.ManifestSHA256 != nil ||
			len(status.AcceptedRoles) != 0 || len(status.RetryAttempts) != 0 ||
			status.UnavailableReason == nil || strings.TrimSpace(*status.UnavailableReason) == "" {
			return errors.New("unavailable failed-run recovery status is malformed")
		}
		return nil
	}
	if status.UnavailableReason != nil || status.SourceKind == nil || *status.SourceKind != "failed_run_recovery" ||
		status.RunID == nil || *status.RunID != expected.String() ||
		status.ManifestSHA256 == nil || !strings.HasPrefix(*status.ManifestSHA256, "sha256:") || len(*status.ManifestSHA256) != 71 ||
		len(status.RetryAttempts) == 0 {
		return errors.New("available failed-run recovery status is malformed")
	}
	accepted := make(map[Role]bool, len(status.AcceptedRoles))
	for _, role := range status.AcceptedRoles {
		if !role.Valid() || accepted[role] {
			return errors.New("failed-run recovery accepted roles are invalid")
		}
		accepted[role] = true
	}
	retried := make(map[Role]bool, len(status.RetryAttempts))
	for _, retry := range status.RetryAttempts {
		if !retry.Role.Valid() || accepted[retry.Role] || retried[retry.Role] {
			return errors.New("failed-run recovery retry attempts overlap or are invalid")
		}
		if _, err := ParseAttemptID(retry.AttemptID); err != nil {
			return errors.New("failed-run recovery retry attempt ID is invalid")
		}
		retried[retry.Role] = true
	}
	return nil
}
