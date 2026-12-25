//go:build darwin && arm64

package process

import (
	"fmt"
	"reflect"
	"time"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type Runner struct {
	clock         ports.Clock
	probeInterval time.Duration
}

func (runner *Runner) effectiveProbeInterval() time.Duration {
	if runner != nil && runner.probeInterval > 0 {
		return runner.probeInterval
	}
	return processGroupProbeInterval
}

func normalizeProbeInterval(interval time.Duration) time.Duration {
	if interval <= 0 {
		return processGroupProbeInterval
	}
	return interval
}

var _ ports.ProcessRunner = (*Runner)(nil)

func NewRunner(clock ports.Clock) (*Runner, error) {
	if nilClock(clock) {
		return nil, fmt.Errorf("process runner: nil clock")
	}
	return &Runner{clock: clock}, nil
}

func (runner *Runner) timestamp() (time.Time, error) {
	if runner == nil || nilClock(runner.clock) {
		return time.Time{}, fmt.Errorf("process runner: nil clock")
	}

	timestamp := runner.clock.Now().Round(0).UTC()
	if timestamp.IsZero() {
		return time.Time{}, fmt.Errorf("process runner: clock returned zero time")
	}
	return timestamp, nil
}

func processExecutionFailure(
	primaryCause domain.RuntimeDiagnosticCause,
	cleanupCause domain.RuntimeDiagnosticCause,
	stdout, stderr []byte,
	err error,
) (ports.ProcessObservation, error) {
	failure, constructErr := ports.NewProcessExecutionError(primaryCause, cleanupCause, stdout, stderr, err)
	if constructErr != nil {
		return ports.ProcessObservation{}, fmt.Errorf("process runner: construct typed failure: %w", constructErr)
	}
	return ports.ProcessObservation{}, failure
}

type ClockRegressionError struct {
	StartedAt time.Time
	EndedAt   time.Time
}

func (err *ClockRegressionError) Error() string {
	return fmt.Sprintf(
		"process runner: clock regression: ended at %s before started at %s",
		err.EndedAt.Format(time.RFC3339Nano),
		err.StartedAt.Format(time.RFC3339Nano),
	)
}

func (runner *Runner) observation(
	stdout, stderr []byte,
	exitCode *int,
	termination ports.ProcessTermination,
	stdinWriteReceipt ports.StdinWriteReceipt,
	startedAt time.Time,
) (ports.ProcessObservation, error) {
	return runner.observationWithTransport(
		stdout, stderr, exitCode, termination, stdinWriteReceipt, nil, startedAt,
	)
}

func (runner *Runner) observationWithTransport(
	stdout, stderr []byte,
	exitCode *int,
	termination ports.ProcessTermination,
	stdinWriteReceipt ports.StdinWriteReceipt,
	transportReceipt *ports.ProviderPacketTransportReceipt,
	startedAt time.Time,
) (ports.ProcessObservation, error) {
	endedAt, err := runner.timestamp()
	if err != nil {
		return processExecutionFailure(domain.DiagnosticCauseObservationInvalid, "", stdout, stderr, err)
	}
	if endedAt.Before(startedAt) {
		return processExecutionFailure(domain.DiagnosticCauseObservationInvalid, "", stdout, stderr, &ClockRegressionError{
			StartedAt: startedAt,
			EndedAt:   endedAt,
		})
	}

	var observation ports.ProcessObservation
	if transportReceipt != nil {
		observation, err = ports.NewProviderProcessObservation(
			stdout,
			stderr,
			exitCode,
			termination,
			stdinWriteReceipt,
			*transportReceipt,
			startedAt,
			endedAt,
		)
	} else {
		observation, err = ports.NewProcessObservation(
			stdout,
			stderr,
			exitCode,
			termination,
			stdinWriteReceipt,
			startedAt,
			endedAt,
		)
	}
	if err != nil {
		return processExecutionFailure(domain.DiagnosticCauseObservationInvalid, "", stdout, stderr,
			fmt.Errorf("process runner: construct observation: %w", err))
	}
	return observation, nil
}

func nilClock(clock ports.Clock) bool {
	if clock == nil {
		return true
	}

	value := reflect.ValueOf(clock)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
