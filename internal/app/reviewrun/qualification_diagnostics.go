package reviewrun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type qualificationDiagnostics struct {
	mu        sync.Mutex
	lifecycle *runtimeDiagnosticLifecycle
	ids       review.IdentityGenerator
}

func qualificationDiagnosticContext(ctx context.Context, lifecycle *runtimeDiagnosticLifecycle, ids review.IdentityGenerator) context.Context {
	return ports.WithQualificationProbeObserver(ctx, &qualificationDiagnostics{lifecycle: lifecycle, ids: ids})
}

func (observer *qualificationDiagnostics) ObserveQualificationProbe(ctx context.Context, observation ports.QualificationProbeObservation) error {
	observer.mu.Lock()
	defer observer.mu.Unlock()
	lifecycle := observer.lifecycle
	now := lifecycle.clock.Now()
	attempt, err := observer.ids.NewAttemptID(now)
	if err != nil {
		return err
	}
	invocation, err := observer.ids.NewSourceInvocationID(now)
	if err != nil {
		return err
	}
	base := domain.RuntimeDiagnosticEventInput{
		Level: domain.RuntimeDiagnosticInfo, Event: domain.DiagnosticIOObserved,
		Component: "qualification", SessionID: lifecycle.identity.sessionID, RunID: lifecycle.identity.runID,
		AttemptID: attempt, InvocationID: invocation, Role: observation.Role, Provider: observation.Provider,
	}
	for _, phase := range []struct {
		name           string
		stdout, stderr []byte
		process        ports.ProcessObservation
		failure        error
	}{
		{"request", observation.Packet, nil, ports.ProcessObservation{}, nil},
		{"version", observation.Version.Stdout(), observation.Version.Stderr(), observation.Version, observation.VersionError},
		{"capability", observation.Capability.Stdout(), observation.Capability.Stderr(), observation.Capability, observation.CapabilityError},
	} {
		event := base
		var processFailure *ports.ProcessExecutionError
		if errors.As(phase.failure, &processFailure) {
			if len(phase.stdout) == 0 {
				phase.stdout = processFailure.Stdout()
			}
			if len(phase.stderr) == 0 {
				phase.stderr = processFailure.Stderr()
			}
		}
		if phase.failure != nil {
			event.Cause = qualificationDiagnosticCause(phase.failure)
		}
		event.Operation = phase.name
		event.Termination = string(phase.process.Termination())
		event.ExitCode, event.HasExitCode = phase.process.ExitCode()
		if len(phase.stdout) == 0 && len(phase.stderr) == 0 {
			if _, err := lifecycle.emit(ctx, event); err != nil {
				return err
			}
		}
		for _, stream := range []struct {
			kind domain.RuntimeDiagnosticStream
			body []byte
		}{
			{domain.DiagnosticStdout, phase.stdout}, {domain.DiagnosticStderr, phase.stderr},
		} {
			if len(stream.body) == 0 {
				continue
			}
			request, err := ports.NewQualificationDiagnosticRawRequest(attempt, invocation, phase.name, stream.kind, bytes.NewReader(stream.body), int64(len(stream.body)))
			if err != nil {
				return err
			}
			result, err := lifecycle.sink.PersistRaw(ctx, request)
			if err != nil {
				var rejection *ports.RuntimeDiagnosticSecurityRejectionError
				drop, dropped := result.Drop()
				if !errors.As(err, &rejection) || !result.ValidFor(stream.kind) || !dropped || drop.Channel() != rejection.Drop().Channel() || drop.Detector() != rejection.Drop().Detector() || drop.Count() != rejection.Drop().Count() || !slices.Equal(drop.SourceIDs(), rejection.Drop().SourceIDs()) {
					return diagnosticArtifactFailure("reviewrun.diagnostics.qualification", err)
				}
				event.State = "security_dropped"
			} else {
				uri, ok := result.URI()
				if !ok || !result.ValidFor(stream.kind) {
					return fmt.Errorf("qualification diagnostic: missing raw receipt")
				}
				event.ArtifactRef = uri.String()
			}
			event.Stream, event.Length = stream.kind, int64(len(stream.body))
			if _, err := lifecycle.emit(ctx, event); err != nil {
				return err
			}
			event.ArtifactRef, event.State = "", ""
		}
	}
	base.Operation = "result"
	base.Outcome = qualificationOutcomeQualified
	if observation.Err != nil {
		base.Outcome = qualificationOutcomeRejected
		base.Cause = qualificationDiagnosticCause(observation.Err)
		base.Failure = qualificationFailureToken(observation.Err)
	}
	_, err = lifecycle.emit(ctx, base)
	return err
}
