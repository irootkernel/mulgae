package query

import (
	"slices"

	"github.com/irootkernel/mulgae/internal/domain"
)

func (status RunStatus) FailedRunRecovery() domain.FailedRunRecovery {
	result := status.failedRunRecovery
	result.AcceptedRoles = slices.Clone(result.AcceptedRoles)
	result.RetryAttempts = slices.Clone(result.RetryAttempts)
	for _, field := range []**string{&result.SourceKind, &result.RunID, &result.ManifestSHA256, &result.UnavailableReason} {
		if *field != nil {
			value := **field
			*field = &value
		}
	}
	return result
}
