package reviewrun

import (
	"errors"
	"fmt"
	"sort"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/domain"
)

// TerminalProviderFailure is one safe terminal provider fact. It contains no
// native output, path, credential material, or free-form provider text.
type TerminalProviderFailure struct {
	providerInstance string
	role             domain.Role
	reasonCode       string
	class            domain.FailureClass
	timeoutFacts     review.ProviderTimeoutFacts
	hasTimeoutFacts  bool
	qualification    domain.QualificationBlock
	attemptCount     int
}

func (failure TerminalProviderFailure) RoleFailure() domain.RoleFailure {
	if failure.qualification.Valid() {
		return failure.qualification.RoleFailure()
	}
	return domain.RoleFailure{Role: failure.role, ProviderInstance: failure.providerInstance, Stage: domain.FailureStageExecution,
		Class: failure.class, ReasonCode: failure.reasonCode, AttemptCount: failure.attemptCount}
}

func qualificationTerminalFailures(blocks []domain.QualificationBlock) []TerminalProviderFailure {
	failures := make([]TerminalProviderFailure, 0, len(blocks))
	for _, block := range blocks {
		failures = append(failures, TerminalProviderFailure{
			providerInstance: block.Instance(), role: block.Role(), reasonCode: block.Reason(), class: block.Class(), qualification: block,
		})
	}
	return failures
}
func (failure TerminalProviderFailure) ProviderInstance() string { return failure.providerInstance }
func (failure TerminalProviderFailure) Role() domain.Role        { return failure.role }
func (failure TerminalProviderFailure) ReasonCode() string       { return failure.reasonCode }
func (failure TerminalProviderFailure) FailureClass() domain.FailureClass {
	return failure.class
}
func (failure TerminalProviderFailure) LoginRequired() bool {
	return failure.class == domain.FailureAuthentication && failure.reasonCode == string(review.AttemptConditionLoginRequired)
}
func (failure TerminalProviderFailure) ProviderTimeoutFacts() (review.ProviderTimeoutFacts, bool) {
	return failure.timeoutFacts, failure.hasTimeoutFacts
}

// NewProviderExecutionFailure constructs one closed safe terminal provider fact.
func NewProviderExecutionFailure(
	providerInstance string,
	role domain.Role,
	reasonCode string,
	class domain.FailureClass,
) (TerminalProviderFailure, error) {
	failure := TerminalProviderFailure{
		providerInstance: providerInstance,
		role:             role,
		reasonCode:       reasonCode,
		class:            class,
		attemptCount:     1,
	}
	if err := failure.validate(); err != nil {
		return TerminalProviderFailure{}, err
	}
	return failure, nil
}

func NewProviderExecutionFailureWithTimeoutFacts(
	providerInstance string,
	role domain.Role,
	reasonCode string,
	class domain.FailureClass,
	facts review.ProviderTimeoutFacts,
) (TerminalProviderFailure, error) {
	failure := TerminalProviderFailure{
		providerInstance: providerInstance,
		role:             role,
		reasonCode:       reasonCode,
		class:            class,
		attemptCount:     1,
		timeoutFacts:     facts,
		hasTimeoutFacts:  true,
	}
	if err := failure.validate(); err != nil {
		return TerminalProviderFailure{}, err
	}
	return failure, nil
}

func (failure TerminalProviderFailure) validate() error {
	if failure.qualification.Valid() {
		return nil
	}
	if failure.providerInstance == "" || !failure.role.Valid() ||
		!failure.class.Valid() ||
		!review.AttemptCondition(failure.reasonCode).Valid() {
		return fmt.Errorf("review run: invalid provider execution failure")
	}
	if failure.hasTimeoutFacts && (!failure.timeoutFacts.Valid() ||
		review.AttemptCondition(failure.reasonCode) != review.AttemptConditionProviderTimeout ||
		failure.class != domain.FailureTimeout) {
		return fmt.Errorf("review run: invalid provider timeout facts")
	}
	return nil
}

type ProviderExecutionFailuresError struct {
	failures        []TerminalProviderFailure
	attemptedWinner TerminalProviderFailure
}

func newProviderExecutionFailuresError(failures []TerminalProviderFailure) error {
	canonical := append([]TerminalProviderFailure(nil), failures...)
	for _, failure := range canonical {
		if err := failure.validate(); err != nil {
			return err
		}
	}
	sort.Slice(canonical, func(left, right int) bool {
		leftOrdinal := roleOrdinal(canonical[left].role)
		rightOrdinal := roleOrdinal(canonical[right].role)
		if leftOrdinal != rightOrdinal {
			return leftOrdinal < rightOrdinal
		}
		return canonical[left].providerInstance < canonical[right].providerInstance
	})
	if len(canonical) == 0 {
		return fmt.Errorf("review run: provider execution failure is empty")
	}
	aggregate := &ProviderExecutionFailuresError{failures: canonical}
	for _, fact := range canonical {
		if fact.attemptCount > 0 && coreapp.FailurePrecedence(fact.class) > coreapp.FailurePrecedence(aggregate.attemptedWinner.class) {
			aggregate.attemptedWinner = fact
		}
	}
	return aggregate
}

// NewProviderExecutionFailuresError constructs a canonical safe aggregate.
func NewProviderExecutionFailuresError(failures []TerminalProviderFailure) error {
	return newProviderExecutionFailuresError(failures)
}

func (failure *ProviderExecutionFailuresError) Error() string {
	return "review run: configured provider execution failed"
}

// ProviderExecutionFailuresFromError returns only closed safe provider facts.
func ProviderExecutionFailuresFromError(err error) ([]TerminalProviderFailure, bool) {
	var failure *ProviderExecutionFailuresError
	if !errors.As(err, &failure) || failure == nil || len(failure.failures) == 0 {
		return nil, false
	}
	return append([]TerminalProviderFailure(nil), failure.failures...), true
}

// AttemptedProviderFailureFromError returns the winning execution-stage fact.
// A qualification-only fact cannot supply attempted execution attribution.
func AttemptedProviderFailureFromError(err error) (TerminalProviderFailure, bool) {
	var failure *ProviderExecutionFailuresError
	if !errors.As(err, &failure) || failure == nil || failure.attemptedWinner.attemptCount == 0 {
		return TerminalProviderFailure{}, false
	}
	return failure.attemptedWinner, true
}
