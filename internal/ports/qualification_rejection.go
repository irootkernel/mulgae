package ports

import (
	"context"
	"errors"

	"github.com/irootkernel/mulgae/internal/domain"
)

// ProviderQualificationRejection records the adapter's explicit provider-local
// classification. The application still owns route binding and settlement.
type ProviderQualificationRejection struct {
	Class  domain.FailureClass
	Reason string
	Cause  error
}

func (rejection *ProviderQualificationRejection) Error() string {
	return "provider qualification rejected"
}
func (rejection *ProviderQualificationRejection) Unwrap() error { return rejection.Cause }

// QualificationAcquisitionError carries cleanup authority even if a usable
// lease never crossed the acquisition boundary. Its retry callback verifies
// the producer-specific terminal effects and receipts before returning nil.
type QualificationAcquisitionError struct {
	cause                       error
	retry                       func(context.Context) (ProviderNamespaceTerminalReceipt, error)
	preBindingNamespaceRollback bool
	namespace                   ProviderNamespaceTerminalReceipt
	workspace                   QualificationWorkspaceTerminalReceipt
	cleaned                     bool
}

func (failure *QualificationAcquisitionError) Error() string { return failure.cause.Error() }
func (failure *QualificationAcquisitionError) Unwrap() error { return failure.cause }

func NewQualificationNoAcquisition(cause error) error {
	return &QualificationAcquisitionError{cause: cause}
}

func NewQualificationAcquisitionRollback(cause error, namespace ProviderNamespaceTerminalReceipt) error {
	return &QualificationAcquisitionError{cause: cause, namespace: namespace, cleaned: true}
}

// NewQualificationWorkspaceRollback retains the exact workspace receipt that
// settled the failed acquisition.
func NewQualificationWorkspaceRollback(cause error, workspace QualificationWorkspaceTerminalReceipt) error {
	return &QualificationAcquisitionError{cause: cause, workspace: workspace, cleaned: true}
}

func (failure *QualificationAcquisitionError) NoAcquisition() bool {
	return !failure.cleaned && !failure.Retained()
}

func (failure *QualificationAcquisitionError) WorkspaceReceipt() (QualificationWorkspaceTerminalReceipt, bool) {
	return failure.workspace, failure.workspace.Valid()
}

func NewRetainedQualificationAcquisition(cause, rollback error, retry func(context.Context) (ProviderNamespaceTerminalReceipt, error)) error {
	return newRetainedQualificationAcquisition(cause, rollback, retry)
}

func newRetainedQualificationAcquisition(cause, rollback error, retry func(context.Context) (ProviderNamespaceTerminalReceipt, error)) *QualificationAcquisitionError {
	failure, _ := domain.NewFailure("qualification.acquisition.rollback", domain.FailureInternal, "qualification acquisition cleanup unverified", rollback)
	return &QualificationAcquisitionError{cause: errors.Join(cause, failure), retry: retry}
}

// NewRetainedPreBindingNamespaceRollback retains cleanup before a namespace
// generation was bound. A successful retry carries no generation receipt.
func NewRetainedPreBindingNamespaceRollback(cause, rollback error, retry func(context.Context) error) error {
	retained := newRetainedQualificationAcquisition(cause, rollback, func(ctx context.Context) (ProviderNamespaceTerminalReceipt, error) {
		if err := ctx.Err(); err != nil {
			return ProviderNamespaceTerminalReceipt{}, err
		}
		return ProviderNamespaceTerminalReceipt{}, retry(ctx)
	})
	retained.preBindingNamespaceRollback = true
	return retained
}

// DrainNamespaceRollback verifies the retained acquisition's terminal result.
// Only a pre-binding rollback can settle without a generation receipt.
func (failure *QualificationAcquisitionError) DrainNamespaceRollback(ctx context.Context) (ProviderRunTerminalReceipt, error) {
	receipt, err := failure.Drain(ctx)
	if err != nil {
		return ProviderRunTerminalReceipt{}, err
	}
	if failure.preBindingNamespaceRollback {
		return NewEmptyProviderRunTerminalReceipt(), nil
	}
	return NewProviderRunTerminalReceipt([]ProviderNamespaceTerminalReceipt{receipt})
}

// NewUnverifiedQualificationAcquisition blocks settlement when a producer
// returned neither a lease nor evidence that its acquisition was harmless.
func NewUnverifiedQualificationAcquisition(cause error) error {
	unknown := errors.New("qualification acquisition did not establish cleanup custody")
	return NewRetainedQualificationAcquisition(cause, unknown, func(context.Context) (ProviderNamespaceTerminalReceipt, error) {
		return ProviderNamespaceTerminalReceipt{}, unknown
	})
}

func QualificationAcquisitionFromError(err error) (*QualificationAcquisitionError, bool) {
	var failure *QualificationAcquisitionError
	ok := errors.As(err, &failure) && failure != nil
	return failure, ok
}

// RetainedQualificationAcquisitions traverses joined boundary errors so a
// completed rollback cannot hide another acquisition that still owns effects.
func RetainedQualificationAcquisitions(err error) []*QualificationAcquisitionError {
	var owners []*QualificationAcquisitionError
	seen := make(map[*QualificationAcquisitionError]bool)
	var walk func(error)
	walk = func(err error) {
		if failure, ok := err.(*QualificationAcquisitionError); ok && failure.Retained() && !seen[failure] {
			seen[failure] = true
			owners = append(owners, failure)
		}
		switch cause := err.(type) {
		case interface{ Unwrap() []error }:
			for _, child := range cause.Unwrap() {
				walk(child)
			}
		case interface{ Unwrap() error }:
			walk(cause.Unwrap())
		}
	}
	walk(err)
	return owners
}

func (failure *QualificationAcquisitionError) Retained() bool { return failure.retry != nil }

func (failure *QualificationAcquisitionError) Drain(ctx context.Context) (ProviderNamespaceTerminalReceipt, error) {
	if failure.retry != nil {
		return failure.retry(ctx)
	}
	return failure.namespace, nil
}
