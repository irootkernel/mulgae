package mcpentry

import (
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
)

func mapReviewBinding(value *string) (domain.ProjectBinding, error) {
	if value == nil {
		return domain.ProjectBinding{}, nil
	}
	binding, err := domain.ParseProjectBinding(*value)
	if err != nil {
		return domain.ProjectBinding{}, reviewrun.ErrGuardInvalid
	}
	return binding, nil
}
