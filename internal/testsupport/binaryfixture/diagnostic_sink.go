//go:build darwin && arm64

package binaryfixture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type inMemoryRuntimeDiagnosticSink struct {
	mu                    sync.Mutex
	request               ports.RuntimeDiagnosticOpenRequest
	now                   func() time.Time
	sequence, lastElapsed uint64
	events                []domain.RuntimeDiagnosticEvent
	raw                   map[string][]byte
	finalized             bool
}

func NewInMemoryRuntimeDiagnosticSink(request ports.RuntimeDiagnosticOpenRequest) (ports.RuntimeDiagnosticSink, error) {
	if !request.Root().Valid() {
		return nil, fmt.Errorf("in-memory runtime diagnostic sink: invalid request")
	}
	return &inMemoryRuntimeDiagnosticSink{
		request: request,
		now: func() time.Time {
			return time.Now().UTC()
		},
		raw: make(map[string][]byte),
	}, nil
}

func (sink *inMemoryRuntimeDiagnosticSink) Emit(ctx context.Context, draft domain.RuntimeDiagnosticEventDraft) (domain.RuntimeDiagnosticEvent, error) {
	if err := ctx.Err(); err != nil {
		return domain.RuntimeDiagnosticEvent{}, err
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if sink.finalized {
		return domain.RuntimeDiagnosticEvent{}, errors.New("runtime diagnostic sink finalized")
	}
	return sink.appendEventLocked(draft)
}

func (sink *inMemoryRuntimeDiagnosticSink) appendEventLocked(draft domain.RuntimeDiagnosticEventDraft) (domain.RuntimeDiagnosticEvent, error) {
	input := draft.Input()
	if input.SessionID != sink.request.SessionID() || input.RunID != sink.request.RunID() {
		return domain.RuntimeDiagnosticEvent{}, errors.New("runtime diagnostic event identity does not match sink")
	}
	now := sink.now()
	elapsed := now.Sub(sink.request.StartedAt())
	if elapsed < 0 {
		elapsed = 0
	}
	millis := uint64(elapsed / time.Millisecond)
	if millis < sink.lastElapsed {
		millis = sink.lastElapsed
	}
	sink.sequence++
	event, err := domain.StampRuntimeDiagnosticEvent(draft, sink.sequence, now, millis)
	if err != nil {
		sink.sequence--
		return domain.RuntimeDiagnosticEvent{}, err
	}
	sink.lastElapsed = millis
	sink.events = append(sink.events, event)
	return event, nil
}

func (sink *inMemoryRuntimeDiagnosticSink) PersistRaw(ctx context.Context, request ports.RuntimeDiagnosticRawRequest) (ports.RuntimeDiagnosticRawResult, error) {
	if err := ctx.Err(); err != nil {
		return ports.RuntimeDiagnosticRawResult{}, err
	}
	limited := io.LimitReader(request.Source(), request.MaxBytes()+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		request.Abort()(err)
		return ports.RuntimeDiagnosticRawResult{}, err
	}
	if int64(len(data)) > request.MaxBytes() {
		err = errors.New("runtime diagnostic raw stream exceeds cap")
		request.Abort()(err)
		drop, _ := ports.NewDropMetadata(string(request.Stream()), "maximum_bytes_exceeded", 1, request.SourceIDs())
		result, resultErr := ports.NewRuntimeDiagnosticRawResult(request.Stream(), ports.SafeRelativePath{}, &drop, 0)
		if resultErr != nil {
			return ports.RuntimeDiagnosticRawResult{}, ports.NewRuntimeDiagnosticPersistenceError(ports.DiagnosticPersistenceRaw, ports.DiagnosticPersistenceResultInvalid, resultErr)
		}
		return result, ports.NewRuntimeDiagnosticSecurityRejectionError(drop, err)
	}
	uri, _ := sink.diagnosticRawPath(request)
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if sink.finalized {
		return ports.RuntimeDiagnosticRawResult{}, errors.New("runtime diagnostic sink finalized")
	}
	sink.raw[uri.String()] = append([]byte(nil), data...)
	return ports.NewRuntimeDiagnosticRawResult(request.Stream(), uri, nil, int64(len(data)))
}

func (sink *inMemoryRuntimeDiagnosticSink) ReplaceRunStatus(_ context.Context, status ports.RuntimeDiagnosticRunStatus) error {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if sink.finalized {
		return errors.New("runtime diagnostic sink finalized")
	}
	if status.SessionID() != sink.request.SessionID() || status.RunID() != sink.request.RunID() {
		return errors.New("runtime diagnostic run status identity does not match sink")
	}
	return nil
}

func (sink *inMemoryRuntimeDiagnosticSink) ReplaceAttemptStatus(_ context.Context, status ports.RuntimeDiagnosticAttemptStatus) error {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if sink.finalized {
		return errors.New("runtime diagnostic sink finalized")
	}
	if status.SessionID() != sink.request.SessionID() || status.RunID() != sink.request.RunID() {
		return errors.New("runtime diagnostic attempt status identity does not match sink")
	}
	return nil
}

func (sink *inMemoryRuntimeDiagnosticSink) ReplaceInvocationStatus(_ context.Context, status ports.RuntimeDiagnosticInvocationStatus) error {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if sink.finalized {
		return errors.New("runtime diagnostic sink finalized")
	}
	if status.SessionID() != sink.request.SessionID() || status.RunID() != sink.request.RunID() {
		return errors.New("runtime diagnostic invocation status identity does not match sink")
	}
	return nil
}

func (sink *inMemoryRuntimeDiagnosticSink) Finalize(ctx context.Context, request ports.RuntimeDiagnosticFinalizeRequest) (ports.RuntimeDiagnosticFinalizeResult, error) {
	if err := ctx.Err(); err != nil {
		return ports.RuntimeDiagnosticFinalizeResult{}, err
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if sink.finalized {
		return ports.RuntimeDiagnosticFinalizeResult{}, errors.New("runtime diagnostic sink already finalized")
	}
	status := request.Status()
	if status.SessionID() != sink.request.SessionID() || status.RunID() != sink.request.RunID() {
		return ports.RuntimeDiagnosticFinalizeResult{}, errors.New("runtime diagnostic final status identity does not match sink")
	}
	level := domain.RuntimeDiagnosticInfo
	terminalEvent := domain.DiagnosticRunCompleted
	if request.State() == domain.RunFailed || request.State() == domain.RunCancelled {
		level = domain.RuntimeDiagnosticError
		terminalEvent = domain.DiagnosticRunStopped
	}
	terminal, err := domain.NewRuntimeDiagnosticEventDraft(domain.RuntimeDiagnosticEventInput{
		Level: level, Component: "runtime", Operation: "finalize", Event: terminalEvent,
		SessionID: sink.request.SessionID(), RunID: sink.request.RunID(), Cause: request.Cause(), State: string(request.State()),
	})
	if err != nil {
		return ports.RuntimeDiagnosticFinalizeResult{}, err
	}
	if _, err := sink.appendEventLocked(terminal); err != nil {
		return ports.RuntimeDiagnosticFinalizeResult{}, err
	}
	closed, err := domain.NewRuntimeDiagnosticEventDraft(domain.RuntimeDiagnosticEventInput{
		Level: domain.RuntimeDiagnosticInfo, Component: "runtime", Operation: "finalize", Event: domain.DiagnosticRuntimeClosed,
		SessionID: sink.request.SessionID(), RunID: sink.request.RunID(), State: string(request.State()),
	})
	if err != nil {
		return ports.RuntimeDiagnosticFinalizeResult{}, err
	}
	if _, err := sink.appendEventLocked(closed); err != nil {
		return ports.RuntimeDiagnosticFinalizeResult{}, err
	}
	sink.finalized = true
	return ports.NewRuntimeDiagnosticFinalizeResult(sink.request.RunPath(), sink.sequence)
}

func (sink *inMemoryRuntimeDiagnosticSink) URI() (ports.SafeRelativePath, bool) {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	return sink.request.RunPath(), true
}

func (sink *inMemoryRuntimeDiagnosticSink) diagnosticRawPath(request ports.RuntimeDiagnosticRawRequest) (ports.SafeRelativePath, error) {
	if phase := request.QualificationPhase(); phase != "" {
		return ports.NewSafeRelativePath(fmt.Sprintf("%s/qualification/%s/%s/%s.raw", sink.request.RunPath().String(), request.AttemptID().String(), phase, request.Stream()))
	}
	return ports.NewSafeRelativePath(fmt.Sprintf("%s/attempts/%s/invocations/%03d-%s/%s.raw", sink.request.RunPath().String(), request.AttemptID().String(), request.Ordinal(), request.Purpose(), request.Stream()))
}

type runtimeDiagnosticStaticFactory struct{}

func NewInMemoryRuntimeDiagnosticSinkFactory() ports.RuntimeDiagnosticSinkFactory {
	return runtimeDiagnosticStaticFactory{}
}

func (runtimeDiagnosticStaticFactory) Open(_ context.Context, request ports.RuntimeDiagnosticOpenRequest) (ports.RuntimeDiagnosticSink, error) {
	return NewInMemoryRuntimeDiagnosticSink(request)
}
