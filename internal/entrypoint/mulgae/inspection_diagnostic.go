package mulgae

import (
	"context"
	"errors"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// A missing publication can authorize diagnostic projection only when no other
// failure is present. Corruption, cancellation and cleanup errors stay failures.
func solelyMissingPublication(err error) bool {
	if err == ports.ErrPublicationRunNotFound {
		return true
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		found := false
		for _, child := range joined.Unwrap() {
			if child == nil {
				continue
			}
			if !solelyMissingPublication(child) {
				return false
			}
			found = true
		}
		return found
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		return solelyMissingPublication(wrapped.Unwrap())
	}
	return false
}

// inspectDiagnostic also returns the admission the diagnostic status records,
// for observation output.
func (application *Application) inspectDiagnostic(ctx context.Context, request VerifiedReadRequest, root string) (execution, ports.RuntimeDiagnosticAdmission, error) {
	unknown := ports.UnknownRunAdmission()
	if nilApplicationDependency(application.diagnosticQueries) {
		return execution{}, unknown, ports.ErrPublicationRunNotFound
	}
	_, artifactRoot, err := publicationRoots(root)
	if err != nil {
		return execution{}, unknown, err
	}
	runID, err := domain.ParseRunID(request.RunID)
	if err != nil {
		return execution{}, unknown, err
	}
	status, err := application.diagnosticQueries.ReadRunStatus(ctx, artifactRoot, runID)
	if err != nil {
		return execution{}, unknown, err
	}
	data, err := diagnosticStatusResultData(StatusRequest{runID: request.RunID}, status)
	if err != nil {
		return execution{}, unknown, err
	}
	if _, _, err = application.resolvePublicationRun(ctx, root, request.RunID); !solelyMissingPublication(err) {
		return execution{}, unknown, typedHandlerFailure("query.inspect", domain.FailureArtifact, "publication changed during diagnostic inspection", errors.New("observation changed"))
	}
	result, err := roleFailureRead(data, diagnosticStatusHumanOutput(status), status.RoleFailures())
	return result, status.Admission(), err
}

// companionAdmission reads the admission of a non-committed publication from
// its companion runtime status: same session and run. A missing, unreadable
// or foreign companion, and runtime status v2 to v4, give the unknown
// admission; the read itself never fails on it.
func (application *Application) companionAdmission(ctx context.Context, root string, run ports.PublicationRun) ports.RuntimeDiagnosticAdmission {
	unknown := ports.UnknownRunAdmission()
	if nilApplicationDependency(application.diagnosticQueries) {
		return unknown
	}
	_, artifactRoot, err := publicationRoots(root)
	if err != nil {
		return unknown
	}
	status, err := application.diagnosticQueries.ReadSessionRunStatus(ctx, artifactRoot, run.SessionID(), run.RunID())
	if err != nil || status.SessionID() != run.SessionID() || status.RunID() != run.RunID() {
		return unknown
	}
	return status.Admission()
}
