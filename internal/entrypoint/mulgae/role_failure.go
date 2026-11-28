package mulgae

import (
	"fmt"

	"github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/domain"
)

func roleFailureMessage(failure domain.RoleFailure) string {
	message := fmt.Sprintf("Stage %s. Role %s. Provider %s. Review attempts %d. Reason %s.",
		failure.Stage, failure.Role, failure.ProviderInstance, failure.AttemptCount, failure.ReasonCode)
	if failure.ReasonCode == "login_required" && failure.Class == domain.FailureAuthentication {
		message += " Authenticate outside Mulgae before starting a new review."
	}
	return message
}

func roleFailureRead(data, human []byte, failures []domain.RoleFailure) (execution, error) {
	result := execution{data: data, human: human}
	for _, failure := range failures {
		if !failure.Valid() {
			return execution{}, fmt.Errorf("invalid verified role failure")
		}
		message := roleFailureMessage(failure)
		reason, err := app.NewDiagnosticWithRetryable(failure.Stage, failure.Class, failure.ReasonCode, message, false)
		if err != nil {
			return execution{}, err
		}
		result.readReasons = append(result.readReasons, reason)
		result.human = append(result.human, '\n')
		result.human = append(result.human, message...)
	}
	return result, nil
}
