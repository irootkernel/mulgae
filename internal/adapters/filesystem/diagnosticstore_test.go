//go:build darwin && arm64

package filesystem

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type diagnosticStoreTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (clock *diagnosticStoreTestClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	current := clock.now
	clock.now = clock.now.Add(time.Millisecond)
	return current
}

type diagnosticStoreFixture struct {
	root    string
	request ports.RuntimeDiagnosticOpenRequest
	store   ports.RuntimeDiagnosticSink
	clock   *diagnosticStoreTestClock
}

func newDiagnosticStoreFixture(t *testing.T) diagnosticStoreFixture {
	t.Helper()
	rootPath := t.TempDir()
	root, err := ports.NewAnchoredRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	session, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	run, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	started := time.Date(2026, 7, 23, 6, 0, 0, 0, time.UTC)
	request, err := ports.NewRuntimeDiagnosticOpenRequest(root, session, run, started)
	if err != nil {
		t.Fatal(err)
	}
	clock := &diagnosticStoreTestClock{now: started}
	factory, err := NewDiagnosticStoreFactory(NewSecureWriter(), clock)
	if err != nil {
		t.Fatal(err)
	}
	sink, err := factory.Open(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	return diagnosticStoreFixture{root: rootPath, request: request, store: sink, clock: clock}
}

func diagnosticStorePath(fixture diagnosticStoreFixture, suffix string) string {
	return filepath.Join(fixture.root, filepath.FromSlash(fixture.request.RunPath().String()), filepath.FromSlash(suffix))
}

func diagnosticStoreDraft(t *testing.T, fixture diagnosticStoreFixture, code domain.RuntimeDiagnosticEventCode) domain.RuntimeDiagnosticEventDraft {
	t.Helper()
	draft, err := domain.NewRuntimeDiagnosticEventDraft(domain.RuntimeDiagnosticEventInput{Level: domain.RuntimeDiagnosticInfo, Component: "runtime", Operation: "test", Event: code, SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID()})
	if err != nil {
		t.Fatal(err)
	}
	return draft
}

func TestDiagnosticStoreOpenCreatesPrivateInstalledRun(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	uri, installed := fixture.store.URI()
	if !installed || uri != fixture.request.RunPath() {
		t.Fatalf("URI = %q, %v", uri.String(), installed)
	}
	for _, path := range []string{"", "status.json", "mulgae-runtime.jsonl"} {
		info, err := os.Stat(diagnosticStorePath(fixture, path))
		if err != nil {
			t.Fatal(err)
		}
		want := os.FileMode(0o600)
		if path == "" {
			want = 0o700
		}
		if info.Mode().Perm() != want {
			t.Fatalf("%s mode = %o, want %o", path, info.Mode().Perm(), want)
		}
	}
	statusBytes, err := os.ReadFile(diagnosticStorePath(fixture, "status.json"))
	if err != nil {
		t.Fatal(err)
	}
	var status runtimeDiagnosticRunStatusWire
	if err := json.Unmarshal(statusBytes, &status); err != nil {
		t.Fatal(err)
	}
	if status.SchemaVersion != ports.RuntimeDiagnosticRunStatusSchema || status.State != domain.RunRunning || !status.DiagnosticOnly || status.PublicationAuthority {
		t.Fatalf("unexpected initial status: %#v", status)
	}
}

func TestDiagnosticStatusReaderResolvesDiagnosticOnlyRunByRunID(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	completed := fixture.request.StartedAt().Add(time.Second)
	terminal, err := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{
		SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), State: domain.RunFailed,
		StartedAt: fixture.request.StartedAt(), UpdatedAt: completed, CompletedAt: completed, HasCompletedAt: true,
		SelectedRoles: []domain.Role{domain.RoleTesting}, RolePathTotal: 1, RolePathFailed: 1,
		TerminalCause: domain.DiagnosticCausePublicationInstallationFailed,
		TerminalPhase: domain.DiagnosticPhasePublicationInstallation,
	})
	if err != nil {
		t.Fatal(err)
	}
	finalize, err := ports.NewRuntimeDiagnosticFinalizeRequest(domain.RunFailed, domain.DiagnosticCausePublicationInstallationFailed, terminal)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.Finalize(context.Background(), finalize); err != nil {
		t.Fatal(err)
	}
	root, err := ports.NewAnchoredRoot(fixture.root)
	if err != nil {
		t.Fatal(err)
	}
	status, err := NewDiagnosticStatusReader().ReadRunStatus(context.Background(), root, fixture.request.RunID())
	if err != nil {
		t.Fatal(err)
	}
	if status.SessionID() != fixture.request.SessionID() || status.RunID() != fixture.request.RunID() || status.State() != domain.RunFailed ||
		status.TerminalCause() != domain.DiagnosticCausePublicationInstallationFailed || status.TerminalPhase() != domain.DiagnosticPhasePublicationInstallation {
		t.Fatalf("diagnostic status = session %s run %s state %s", status.SessionID(), status.RunID(), status.State())
	}
	direct, err := NewDiagnosticStatusReader().ReadSessionRunStatus(context.Background(), root, fixture.request.SessionID(), fixture.request.RunID())
	if err != nil || direct.SessionID() != fixture.request.SessionID() || direct.RunID() != fixture.request.RunID() {
		t.Fatalf("direct diagnostic status = %#v, %v", direct, err)
	}
	otherSession, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51cce")
	if _, err := NewDiagnosticStatusReader().ReadSessionRunStatus(context.Background(), root, otherSession, fixture.request.RunID()); !errors.Is(err, ports.ErrRuntimeDiagnosticRunNotFound) {
		t.Fatalf("mismatched session diagnostic error = %v", err)
	}
	missing, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243bb")
	if _, err := NewDiagnosticStatusReader().ReadRunStatus(context.Background(), root, missing); !errors.Is(err, ports.ErrRuntimeDiagnosticRunNotFound) {
		t.Fatalf("missing diagnostic error = %v", err)
	}
}

func TestDiagnosticStatusReaderRejectsDuplicateRunAcrossSessions(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	original := diagnosticStorePath(fixture, "status.json")
	data, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	otherSession, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51cce")
	var wire runtimeDiagnosticRunStatusWire
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	wire.SessionID = otherSession.String()
	data, err = json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(fixture.root, "diagnostics", otherSession.String(), fixture.request.RunID().String())
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "status.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	root, _ := ports.NewAnchoredRoot(fixture.root)
	if _, err := NewDiagnosticStatusReader().ReadRunStatus(context.Background(), root, fixture.request.RunID()); err == nil || !strings.Contains(err.Error(), "multiple matching runs") {
		t.Fatalf("duplicate run error = %v", err)
	}
}

func TestDiagnosticStatusReaderRejectsStatusWithForeignSessionIdentity(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	path := diagnosticStorePath(fixture, "status.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var wire runtimeDiagnosticRunStatusWire
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	wire.SessionID = "s_019f596a-cf80-7c67-b265-f37053d51cce"
	data, err = json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := ports.NewAnchoredRoot(fixture.root)
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewDiagnosticStatusReader().ReadSessionRunStatus(context.Background(), root, fixture.request.SessionID(), fixture.request.RunID())
	if err == nil || errors.Is(err, ports.ErrRuntimeDiagnosticRunNotFound) || !strings.Contains(err.Error(), "status identity or authority mismatch") {
		t.Fatalf("foreign session status error = %v", err)
	}
}

func TestDiagnosticStatusReaderTreatsMissingStatusDocumentAsNotFound(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	if err := os.Remove(diagnosticStorePath(fixture, "status.json")); err != nil {
		t.Fatal(err)
	}
	root, err := ports.NewAnchoredRoot(fixture.root)
	if err != nil {
		t.Fatal(err)
	}
	reader := NewDiagnosticStatusReader()
	if _, err := reader.ReadSessionRunStatus(context.Background(), root, fixture.request.SessionID(), fixture.request.RunID()); !errors.Is(err, ports.ErrRuntimeDiagnosticRunNotFound) {
		t.Fatalf("direct missing status error = %v", err)
	}
	if _, err := reader.ReadRunStatus(context.Background(), root, fixture.request.RunID()); !errors.Is(err, ports.ErrRuntimeDiagnosticRunNotFound) {
		t.Fatalf("scanned missing status error = %v", err)
	}
}

func TestDiagnosticStatusDecoderRejectsLegacyVocabularyWithTypedCause(t *testing.T) {
	t.Parallel()
	sessionID, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	runID, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")

	for name, document := range map[string]string{
		"v1 schema":       `{"schema_version":"mulgae-runtime-run-status.v1"}`,
		"old field in v2": `{"schema_version":"mulgae-runtime-run-status.v2","lane_total":1}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := decodeDiagnosticRunStatus([]byte(document), sessionID, runID)
			if !errors.Is(err, ports.ErrRuntimeDiagnosticContractUnsupported) {
				t.Fatalf("decode legacy diagnostic status error = %v, want typed unsupported contract", err)
			}
		})
	}
}

func TestDiagnosticStatusDecoderReadsV2WithSummary(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	data, err := os.ReadFile(diagnosticStorePath(fixture, "status.json"))
	if err != nil {
		t.Fatal(err)
	}
	var wire runtimeDiagnosticRunStatusWire
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	wire.SchemaVersion = "mulgae-runtime-run-status.v2"
	wire.RoleFailures = nil
	// v2 predates the v5 admission members.
	wire.ContextRefs, wire.ParentRunID, wire.Scope, wire.BaseOID, wire.HeadOID, wire.HeadState = nil, nil, nil, nil, nil, nil
	wire.DiagnosticSummary = &runtimeDiagnosticSummaryWire{
		InvariantID: ports.ProviderObservationInvariantRejected, Component: "provider_registry", Phase: "provider_observation",
		ProtocolTerminal: "failed", ProviderSessionFingerprint: "sha256:" + strings.Repeat("a", 64),
	}
	data, err = json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	status, err := decodeDiagnosticRunStatus(data, fixture.request.SessionID(), fixture.request.RunID())
	if err != nil {
		t.Fatalf("v2 status rejected: %v", err)
	}
	if summary, ok := status.DiagnosticSummary(); !ok || summary.InvariantID() != ports.ProviderObservationInvariantRejected {
		t.Fatalf("v2 summary = %#v, present = %t", summary.Input(), ok)
	}
}

func TestDiagnosticStoreRetainsInvariantSummaryOverLaterProtocolSummary(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	attempt, _ := domain.ParseAttemptID("a_019f596a-d048-79e7-b2b7-59822f012273")
	for _, input := range []domain.RuntimeDiagnosticEventInput{
		{Level: domain.RuntimeDiagnosticInfo, Component: "provider_runtime", Operation: "protocol", Event: domain.DiagnosticProviderProtocolTerminal,
			SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), AttemptID: attempt,
			Provider: "zcode_first", ProtocolPhase: "turn", ProtocolTerminal: "failed"},
		{Level: domain.RuntimeDiagnosticError, Component: "provider_registry", Operation: "assemble", Event: domain.DiagnosticInternalInvariantDetected,
			SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), AttemptID: attempt,
			Provider: "zcode_invariant", Cause: domain.DiagnosticCauseObservationInvalid, ProtocolPhase: "provider_observation",
			ProtocolTerminal: "failed", InvariantID: ports.ProviderObservationInvariantRejected},
		{Level: domain.RuntimeDiagnosticInfo, Component: "provider_runtime", Operation: "protocol", Event: domain.DiagnosticProviderProtocolTerminal,
			SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), AttemptID: attempt,
			Provider: "zcode_late", ProtocolPhase: "turn", ProtocolTerminal: "failed"},
	} {
		draft, err := domain.NewRuntimeDiagnosticEventDraft(input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fixture.store.Emit(context.Background(), draft); err != nil {
			t.Fatal(err)
		}
	}
	concrete := fixture.store.(*DiagnosticStore)
	if !concrete.hasDiagnosticSummary || concrete.diagnosticSummary.InvariantID() != ports.ProviderObservationInvariantRejected || concrete.diagnosticSummary.Provider() != "zcode_invariant" {
		t.Fatalf("selected summary = %#v", concrete.diagnosticSummary.Input())
	}
}

func TestDiagnosticStoreCoordinationSummaryOverridesOnlyAtOwnedBoundary(t *testing.T) {
	for _, component := range []string{"coordination", "caller"} {
		t.Run(component, func(t *testing.T) {
			fixture := newDiagnosticStoreFixture(t)
			attempt, _ := domain.ParseAttemptID("a_019f596a-d048-79e7-b2b7-59822f012273")
			draft, err := domain.NewRuntimeDiagnosticEventDraft(domain.RuntimeDiagnosticEventInput{Level: domain.RuntimeDiagnosticInfo, Component: "provider_runtime", Operation: "protocol", Event: domain.DiagnosticProviderProtocolTerminal, SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), AttemptID: attempt, Provider: "zcode_original", ProtocolPhase: "turn", ProtocolTerminal: "failed"})
			if err != nil {
				t.Fatal(err)
			}
			event, err := fixture.store.Emit(context.Background(), draft)
			if err != nil {
				t.Fatal(err)
			}
			summary, _ := ports.NewRuntimeDiagnosticSummary(ports.RuntimeDiagnosticSummaryInput{Component: component, Phase: "release", InvariantID: string(domain.DiagnosticCauseCoordinationDispositionFailed)})
			completed := fixture.request.StartedAt().Add(time.Second)
			status, err := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), State: domain.RunFailed, StartedAt: fixture.request.StartedAt(), UpdatedAt: completed, CompletedAt: completed, HasCompletedAt: true, LastSequence: event.Sequence(), TerminalCause: domain.DiagnosticCauseCoordinationDispositionFailed, DiagnosticSummary: summary, HasDiagnosticSummary: true})
			if err != nil {
				t.Fatal(err)
			}
			request, err := ports.NewRuntimeDiagnosticFinalizeRequest(domain.RunFailed, domain.DiagnosticCauseCoordinationDispositionFailed, status)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fixture.store.Finalize(context.Background(), request); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(diagnosticStorePath(fixture, "status.json"))
			if err != nil {
				t.Fatal(err)
			}
			persisted, err := decodeDiagnosticRunStatus(data, fixture.request.SessionID(), fixture.request.RunID())
			if err != nil {
				t.Fatal(err)
			}
			selected, ok := persisted.DiagnosticSummary()
			if !ok || component == "coordination" && selected != summary || component != "coordination" && selected.Provider() != "zcode_original" {
				t.Fatalf("summary priority crossed owned boundary: %+v", selected.Input())
			}
		})
	}
}

func TestDiagnosticStorePersistsPreparationInvariantSummary(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	cause := domain.DiagnosticCauseReviewProviderRuntimePreparationFailed
	draft, err := domain.NewRuntimeDiagnosticEventDraft(domain.RuntimeDiagnosticEventInput{
		Level: domain.RuntimeDiagnosticError, Component: "reviewrun", Operation: "provider_runtime",
		Event: domain.DiagnosticInternalInvariantDetected, SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(),
		Cause: cause, Failure: "review_preparation_failed", ProtocolPhase: "provider_runtime", InvariantID: string(cause),
	})
	if err != nil {
		t.Fatal(err)
	}
	event, err := fixture.store.Emit(context.Background(), draft)
	if err != nil {
		t.Fatal(err)
	}
	completed := fixture.request.StartedAt().Add(time.Second)
	status, err := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{
		SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), State: domain.RunFailed,
		StartedAt: fixture.request.StartedAt(), UpdatedAt: completed, CompletedAt: completed, HasCompletedAt: true,
		LastSequence: event.Sequence(), TerminalCause: cause,
	})
	if err != nil {
		t.Fatal(err)
	}
	finalize, err := ports.NewRuntimeDiagnosticFinalizeRequest(domain.RunFailed, cause, status)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.Finalize(context.Background(), finalize); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(diagnosticStorePath(fixture, "status.json"))
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := decodeDiagnosticRunStatus(data, fixture.request.SessionID(), fixture.request.RunID())
	if err != nil {
		t.Fatal(err)
	}
	summary, ok := persisted.DiagnosticSummary()
	if !ok || summary.InvariantID() != string(cause) || summary.Component() != "reviewrun" || summary.Phase() != "provider_runtime" {
		t.Fatalf("preparation diagnostic summary = %#v, present = %t", summary.Input(), ok)
	}
}

func TestDiagnosticStoreAppendsCompleteEventsAndFinalizesExactlyOnce(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	event, err := fixture.store.Emit(context.Background(), diagnosticStoreDraft(t, fixture, domain.DiagnosticRunStarted))
	if err != nil {
		t.Fatal(err)
	}
	if event.Sequence() != 1 {
		t.Fatalf("sequence = %d", event.Sequence())
	}
	completed := fixture.request.StartedAt().Add(time.Second)
	status, err := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), State: domain.RunCompleted, StartedAt: fixture.request.StartedAt(), UpdatedAt: completed, CompletedAt: completed, HasCompletedAt: true, LastSequence: event.Sequence()})
	if err != nil {
		t.Fatal(err)
	}
	finalize, err := ports.NewRuntimeDiagnosticFinalizeRequest(domain.RunCompleted, "", status)
	if err != nil {
		t.Fatal(err)
	}
	result, err := fixture.store.Finalize(context.Background(), finalize)
	if err != nil {
		t.Fatal(err)
	}
	if result.LastSequence() != 3 || result.URI() != fixture.request.RunPath() {
		t.Fatalf("unexpected finalize result: %#v", result)
	}
	if _, err := fixture.store.Finalize(context.Background(), finalize); err == nil {
		t.Fatal("second finalize accepted")
	}
	logBytes, err := os.ReadFile(diagnosticStorePath(fixture, "mulgae-runtime.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(logBytes), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("log lines = %d", len(lines))
	}
	for index, line := range lines {
		var wire runtimeDiagnosticEventWire
		if err := json.Unmarshal([]byte(line), &wire); err != nil {
			t.Fatal(err)
		}
		if wire.Sequence != uint64(index+1) {
			t.Fatalf("line %d sequence = %d", index, wire.Sequence)
		}
	}
	statusBytes, _ := os.ReadFile(diagnosticStorePath(fixture, "status.json"))
	var final runtimeDiagnosticRunStatusWire
	if err := json.Unmarshal(statusBytes, &final); err != nil {
		t.Fatal(err)
	}
	if final.State != domain.RunCompleted || final.LastSequence != 3 || final.PublicationAuthority {
		t.Fatalf("unexpected final status: %#v", final)
	}
	var closed runtimeDiagnosticEventWire
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &closed); err != nil {
		t.Fatal(err)
	}
	if closed.Event != domain.DiagnosticRuntimeClosed {
		t.Fatalf("last event = %q, want %q", closed.Event, domain.DiagnosticRuntimeClosed)
	}
}

func TestDiagnosticStoreAtomicallyReplacesAttemptAndInvocationStatus(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	event, err := fixture.store.Emit(context.Background(), diagnosticStoreDraft(t, fixture, domain.DiagnosticAttemptStarted))
	if err != nil {
		t.Fatal(err)
	}
	attempt, _ := domain.ParseAttemptID("a_019f596a-d048-79e7-b2b7-59822f012273")
	now := fixture.request.StartedAt().Add(time.Second)
	attemptStatus, err := ports.NewRuntimeDiagnosticAttemptStatus(ports.RuntimeDiagnosticAttemptStatusInput{SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), AttemptID: attempt, Role: domain.RoleSecurity, Provider: "zcode-main", Selection: ports.RuntimeDiagnosticPrimary, State: domain.AttemptRunning, StartedAt: fixture.request.StartedAt(), UpdatedAt: now, InvocationCount: 1, LastSequence: event.Sequence()})
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.store.ReplaceAttemptStatus(context.Background(), attemptStatus); err != nil {
		t.Fatal(err)
	}
	protocol, err := ports.NewProviderSessionObservation(ports.ProviderSessionObservationInput{Phase: ports.ProviderSessionPhaseTurn, Terminal: ports.ProviderSessionFailed, ProviderSessionID: "zcode-session-private", ProviderTurnID: "zcode-turn-private", CreateAccepted: true, SendAccepted: true, TurnObserved: true})
	if err != nil {
		t.Fatal(err)
	}
	invocationStatus, err := ports.NewRuntimeDiagnosticInvocationStatus(ports.RuntimeDiagnosticInvocationStatusInput{SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), AttemptID: attempt, InvocationID: "i_019f596a-d04a-7a7a-8b3c-123456789abc", ExecutionInvocationID: "019f596a-d04b-7a7a-8b3c-123456789abc", Ordinal: 1, Purpose: ports.ProviderInvocationInitial, ProcessState: domain.InvocationRunning, ParseState: domain.ParseNotStarted, ValidationState: domain.ValidationNotStarted, StartedAt: fixture.request.StartedAt(), UpdatedAt: now, LastSequence: event.Sequence(), SessionObservation: protocol, HasSessionObservation: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.store.ReplaceInvocationStatus(context.Background(), invocationStatus); err != nil {
		t.Fatal(err)
	}
	runStatus, err := os.ReadFile(diagnosticStorePath(fixture, "status.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(runStatus, []byte("zcode-session-private")) || bytes.Contains(runStatus, []byte("zcode-turn-private")) {
		t.Fatalf("public run status leaked private provider correlation: %s", runStatus)
	}
	invocationBytes, err := os.ReadFile(diagnosticStorePath(fixture, "attempts/"+attempt.String()+"/invocations/001-initial/status.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"zcode-session-private", "zcode-turn-private", "019f596a-d04b-7a7a-8b3c-123456789abc"} {
		if !bytes.Contains(invocationBytes, []byte(value)) {
			t.Fatalf("private invocation status omitted %q: %s", value, invocationBytes)
		}
	}
	for _, relative := range []string{"attempts/" + attempt.String() + "/status.json", "attempts/" + attempt.String() + "/invocations/001-initial/status.json"} {
		info, err := os.Stat(diagnosticStorePath(fixture, relative))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o", relative, info.Mode().Perm())
		}
	}
	if err := fixture.store.ReplaceAttemptStatus(context.Background(), attemptStatus); err != nil {
		t.Fatalf("atomic replacement failed: %v", err)
	}
}

func diagnosticRawRequest(t *testing.T, stream domain.RuntimeDiagnosticStream, content string, maximum int64, aborted *atomic.Bool) ports.RuntimeDiagnosticRawRequest {
	t.Helper()
	attempt, _ := domain.ParseAttemptID("a_019f596a-d048-79e7-b2b7-59822f012273")
	request, err := ports.NewRuntimeDiagnosticRawRequest(attempt, "i_019f596a-d04a-7a7a-8b3c-123456789abc", 1, ports.ProviderInvocationInitial, stream, strings.NewReader(content), maximum, []string{"provider:" + string(stream)}, func(error) { aborted.Store(true) })
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func TestDiagnosticStorePersistsSeparatedBoundedRawStreamsThroughScanner(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	var aborted atomic.Bool
	stdout, err := fixture.store.PersistRaw(context.Background(), diagnosticRawRequest(t, domain.DiagnosticStdout, "safe stdout\n", 64, &aborted))
	if err != nil {
		t.Fatal(err)
	}
	stdoutURI, ok := stdout.URI()
	if !ok || !strings.HasSuffix(stdoutURI.String(), "/stdout.raw") || stdout.ByteLength() != int64(len("safe stdout\n")) {
		t.Fatalf("stdout result = %#v", stdout)
	}
	stdoutBytes, err := os.ReadFile(filepath.Join(fixture.root, filepath.FromSlash(stdoutURI.String())))
	if err != nil {
		t.Fatal(err)
	}
	if string(stdoutBytes) != "safe stdout\n" {
		t.Fatalf("stdout bytes = %q", stdoutBytes)
	}
	info, _ := os.Stat(filepath.Join(fixture.root, filepath.FromSlash(stdoutURI.String())))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("stdout mode = %o", info.Mode().Perm())
	}
	secret := "KKACHI_SECRET_password=value_7f20c84d"
	dropped, err := fixture.store.PersistRaw(context.Background(), diagnosticRawRequest(t, domain.DiagnosticStderr, secret, 1024, &aborted))
	if err == nil {
		t.Fatal("secret stream persisted")
	}
	var rejection *ports.RuntimeDiagnosticSecurityRejectionError
	var persistence *ports.RuntimeDiagnosticPersistenceError
	if !errors.As(err, &rejection) || errors.As(err, &persistence) {
		t.Fatalf("secret rejection classification = %T, %v", err, err)
	}
	drop, ok := dropped.Drop()
	if !ok || drop.Channel() != "provider_stderr" || !aborted.Load() {
		t.Fatalf("secret drop = %#v, aborted=%v", dropped, aborted.Load())
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("secret leaked through error")
	}
	if _, statErr := os.Stat(diagnosticStorePath(fixture, "attempts/a_019f596a-d048-79e7-b2b7-59822f012273/invocations/001-initial/stderr.raw")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("dropped stderr exists: %v", statErr)
	}
}

func TestDiagnosticStoreRawOverflowReturnsSafeDropAndRemovesTemporary(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	var aborted atomic.Bool
	result, err := fixture.store.PersistRaw(context.Background(), diagnosticRawRequest(t, domain.DiagnosticStdout, "overflow", 2, &aborted))
	if err == nil {
		t.Fatal("overflow persisted")
	}
	var rejection *ports.RuntimeDiagnosticSecurityRejectionError
	if !errors.As(err, &rejection) {
		t.Fatalf("overflow classification = %T, %v", err, err)
	}
	drop, ok := result.Drop()
	if !ok || drop.Detector() != "maximum_bytes_exceeded" || !aborted.Load() {
		t.Fatalf("overflow result = %#v, aborted=%v", result, aborted.Load())
	}
	directory := diagnosticStorePath(fixture, "attempts/a_019f596a-d048-79e7-b2b7-59822f012273/invocations/001-initial")
	entries, readErr := os.ReadDir(directory)
	if readErr != nil {
		t.Fatal(readErr)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp") || entry.Name() == "stdout.raw" {
			t.Fatalf("unsafe overflow artifact remains: %s", entry.Name())
		}
	}
}

func TestDiagnosticStoreReservesTerminalTailAndRecordsOrdinaryDrops(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	concrete := fixture.store.(*DiagnosticStore)
	concrete.mu.Lock()
	concrete.logBytes = ports.RuntimeDiagnosticLogMaxBytes - ports.RuntimeDiagnosticTailReserveBytes
	concrete.mu.Unlock()
	if _, err := fixture.store.Emit(context.Background(), diagnosticStoreDraft(t, fixture, domain.DiagnosticRolePathStarted)); !errors.Is(err, ports.ErrRuntimeDiagnosticEventDropped) {
		t.Fatalf("ordinary cap error = %v", err)
	}
	attempt, _ := domain.ParseAttemptID("a_019f596a-d048-79e7-b2b7-59822f012273")
	invariantDraft, err := domain.NewRuntimeDiagnosticEventDraft(domain.RuntimeDiagnosticEventInput{
		Level: domain.RuntimeDiagnosticError, Component: "provider_registry", Operation: "assemble",
		Event: domain.DiagnosticInternalInvariantDetected, SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(),
		AttemptID: attempt, InvocationID: "i_019f596a-d04a-7a7a-8b3c-123456789abc", Provider: "zcode-main",
		Cause: domain.DiagnosticCauseObservationInvalid, ProtocolPhase: "provider_observation", ProtocolTerminal: "failed",
		InvariantID: ports.ProviderObservationInvariantRejected, ProviderSessionFingerprint: "sha256:" + strings.Repeat("a", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.Emit(context.Background(), invariantDraft); err != nil {
		t.Fatalf("mandatory invariant did not use tail reserve: %v", err)
	}
	event, err := fixture.store.Emit(context.Background(), diagnosticStoreDraft(t, fixture, domain.DiagnosticRunStarted))
	if err != nil {
		t.Fatalf("mandatory event did not use tail reserve: %v", err)
	}
	if event.Sequence() != 2 {
		t.Fatalf("mandatory sequence = %d", event.Sequence())
	}
	completed := fixture.request.StartedAt().Add(time.Second)
	status, _ := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), State: domain.RunCompleted, StartedAt: fixture.request.StartedAt(), UpdatedAt: completed, CompletedAt: completed, HasCompletedAt: true, LastSequence: event.Sequence()})
	finalize, _ := ports.NewRuntimeDiagnosticFinalizeRequest(domain.RunCompleted, "", status)
	if _, err := fixture.store.Finalize(context.Background(), finalize); err != nil {
		t.Fatal(err)
	}
	statusBytes, _ := os.ReadFile(diagnosticStorePath(fixture, "status.json"))
	var wire runtimeDiagnosticRunStatusWire
	if err := json.Unmarshal(statusBytes, &wire); err != nil {
		t.Fatal(err)
	}
	if wire.DroppedEvents != 1 {
		t.Fatalf("dropped events = %d", wire.DroppedEvents)
	}
	if wire.DiagnosticSummary == nil || wire.DiagnosticSummary.InvariantID != ports.ProviderObservationInvariantRejected {
		t.Fatalf("terminal diagnostic summary = %#v", wire.DiagnosticSummary)
	}
}

func TestDiagnosticStoreRecoversPartialJSONLineBeforeAppend(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	concrete := fixture.store.(*DiagnosticStore)
	originalWrite := concrete.operations.write
	first := true
	concrete.operations.write = func(fd int, data []byte) (int, error) {
		if first {
			first = false
			count, err := originalWrite(fd, data[:len(data)/2])
			if err != nil {
				return count, err
			}
			return count, io.ErrShortWrite
		}
		return originalWrite(fd, data)
	}
	if _, err := fixture.store.Emit(context.Background(), diagnosticStoreDraft(t, fixture, domain.DiagnosticRolePathStarted)); err == nil {
		t.Fatal("partial append reported success")
	}
	concrete.closeLog()
	factory, _ := NewDiagnosticStoreFactory(NewSecureWriter(), fixture.clock)
	reopened, err := factory.Open(context.Background(), fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	event, err := reopened.Emit(context.Background(), diagnosticStoreDraft(t, fixture, domain.DiagnosticRunStarted))
	if err != nil {
		t.Fatal(err)
	}
	if event.Sequence() != 1 {
		t.Fatalf("recovered sequence = %d", event.Sequence())
	}
	logBytes, _ := os.ReadFile(diagnosticStorePath(fixture, "mulgae-runtime.jsonl"))
	if len(logBytes) == 0 || logBytes[len(logBytes)-1] != '\n' || strings.Count(string(logBytes), "\n") != 1 {
		t.Fatalf("recovered log is not one complete line: %q", logBytes)
	}
}

func TestDiagnosticStoreRollsBackPartialAppendBeforeSameSinkFinalize(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	concrete := fixture.store.(*DiagnosticStore)
	originalWrite := concrete.operations.write
	first := true
	concrete.operations.write = func(fd int, data []byte) (int, error) {
		if first {
			first = false
			count, err := originalWrite(fd, data[:len(data)/2])
			return count, errors.Join(err, io.ErrShortWrite)
		}
		return originalWrite(fd, data)
	}
	if _, err := fixture.store.Emit(context.Background(), diagnosticStoreDraft(t, fixture, domain.DiagnosticRolePathStarted)); err == nil {
		t.Fatal("partial append reported success")
	}
	completed := fixture.request.StartedAt().Add(time.Second)
	status, _ := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), State: domain.RunCompleted, StartedAt: fixture.request.StartedAt(), UpdatedAt: completed, CompletedAt: completed, HasCompletedAt: true})
	finalize, _ := ports.NewRuntimeDiagnosticFinalizeRequest(domain.RunCompleted, "", status)
	result, err := fixture.store.Finalize(context.Background(), finalize)
	if err != nil || result.LastSequence() != 2 {
		t.Fatalf("same-sink finalize = %#v, %v", result, err)
	}
	assertDiagnosticLogSequences(t, diagnosticStorePath(fixture, "mulgae-runtime.jsonl"), 2)
}

func TestDiagnosticStoreRollsBackAppendAfterSyncFailure(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	concrete := fixture.store.(*DiagnosticStore)
	originalSync := concrete.operations.fsync
	injected := errors.New("injected sync failure")
	first := true
	concrete.operations.fsync = func(fd int) error {
		if first {
			first = false
			return injected
		}
		return originalSync(fd)
	}
	if _, err := fixture.store.Emit(context.Background(), diagnosticStoreDraft(t, fixture, domain.DiagnosticRolePathStarted)); !errors.Is(err, injected) {
		t.Fatalf("sync failure = %v", err)
	}
	event, err := fixture.store.Emit(context.Background(), diagnosticStoreDraft(t, fixture, domain.DiagnosticRunStarted))
	if err != nil || event.Sequence() != 1 {
		t.Fatalf("event after recovered sync failure = %#v, %v", event, err)
	}
	assertDiagnosticLogSequences(t, diagnosticStorePath(fixture, "mulgae-runtime.jsonl"), 1)
}

func TestDiagnosticStoreFinalizeRetryDoesNotDuplicateTerminalEvent(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	concrete := fixture.store.(*DiagnosticStore)
	originalClose := concrete.operations.close
	injected := errors.New("injected close failure")
	concrete.operations.close = func(int) error { return injected }
	completed := fixture.request.StartedAt().Add(time.Second)
	status, _ := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), State: domain.RunCompleted, StartedAt: fixture.request.StartedAt(), UpdatedAt: completed, CompletedAt: completed, HasCompletedAt: true})
	finalize, _ := ports.NewRuntimeDiagnosticFinalizeRequest(domain.RunCompleted, "", status)
	if _, err := fixture.store.Finalize(context.Background(), finalize); !errors.Is(err, injected) {
		t.Fatalf("first finalize error = %v", err)
	}
	concrete.operations.close = originalClose
	result, err := fixture.store.Finalize(context.Background(), finalize)
	if err != nil || result.LastSequence() != 2 {
		t.Fatalf("retry finalize = %#v, %v", result, err)
	}
	assertDiagnosticLogSequences(t, diagnosticStorePath(fixture, "mulgae-runtime.jsonl"), 2)
}

func TestDiagnosticStoreRejectsReopenOfFinalizedRunWithoutChangingStatus(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	completed := fixture.request.StartedAt().Add(time.Second)
	status, _ := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), State: domain.RunCompleted, StartedAt: fixture.request.StartedAt(), UpdatedAt: completed, CompletedAt: completed, HasCompletedAt: true})
	finalize, _ := ports.NewRuntimeDiagnosticFinalizeRequest(domain.RunCompleted, "", status)
	if _, err := fixture.store.Finalize(context.Background(), finalize); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(diagnosticStorePath(fixture, "status.json"))
	factory, _ := NewDiagnosticStoreFactory(NewSecureWriter(), fixture.clock)
	if _, err := factory.Open(context.Background(), fixture.request); err == nil {
		t.Fatal("finalized run reopened")
	}
	after, _ := os.ReadFile(diagnosticStorePath(fixture, "status.json"))
	if string(before) != string(after) {
		t.Fatal("terminal status changed during rejected reopen")
	}
}

func TestDiagnosticStoreRejectsPostInstallNamespaceSubstitution(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	concrete := fixture.store.(*DiagnosticStore)
	runPath := diagnosticStorePath(fixture, "")
	displaced := runPath + ".displaced"
	concrete.operations.afterStatusInstall = func() {
		concrete.operations.afterStatusInstall = func() {}
		if err := os.Rename(runPath, displaced); err != nil {
			t.Error(err)
			return
		}
		if err := os.Mkdir(runPath, 0o700); err != nil {
			t.Error(err)
		}
	}
	updated := fixture.request.StartedAt().Add(time.Second)
	status, _ := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), State: domain.RunRunning, StartedAt: fixture.request.StartedAt(), UpdatedAt: updated})
	err := fixture.store.ReplaceRunStatus(context.Background(), status)
	if !errors.Is(err, errDiagnosticNamespaceUncertain) {
		t.Fatalf("namespace substitution error = %v", err)
	}
	if _, installed := fixture.store.URI(); installed {
		t.Fatal("substituted namespace retained an installed diagnostic URI")
	}
	if _, err := os.Stat(filepath.Join(runPath, "status.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replacement namespace received status: %v", err)
	}
}

func assertDiagnosticLogSequences(t *testing.T, path string, want int) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != want {
		t.Fatalf("log line count = %d, want %d", len(lines), want)
	}
	for index, line := range lines {
		var wire runtimeDiagnosticEventWire
		if err := json.Unmarshal([]byte(line), &wire); err != nil || wire.Sequence != uint64(index+1) {
			t.Fatalf("line %d is not a complete sequential event: %v", index, err)
		}
	}
}

func TestDiagnosticStoreConcurrentAppendProducesCompleteUniqueSequence(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	const count = 32
	var wait sync.WaitGroup
	sequences := make(chan uint64, count)
	for index := 0; index < count; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			event, err := fixture.store.Emit(context.Background(), diagnosticStoreDraft(t, fixture, domain.DiagnosticRolePathStarted))
			if err != nil {
				t.Error(err)
				return
			}
			sequences <- event.Sequence()
		}()
	}
	wait.Wait()
	close(sequences)
	seen := map[uint64]bool{}
	for sequence := range sequences {
		if seen[sequence] {
			t.Fatalf("duplicate sequence %d", sequence)
		}
		seen[sequence] = true
	}
	if len(seen) != count {
		t.Fatalf("sequence count = %d", len(seen))
	}
	logBytes, _ := os.ReadFile(diagnosticStorePath(fixture, "mulgae-runtime.jsonl"))
	lines := strings.Split(strings.TrimSuffix(string(logBytes), "\n"), "\n")
	if len(lines) != count {
		t.Fatalf("line count = %d", len(lines))
	}
	for _, line := range lines {
		var wire runtimeDiagnosticEventWire
		if err := json.Unmarshal([]byte(line), &wire); err != nil {
			t.Fatalf("interleaved JSON line: %v", err)
		}
	}
}

func TestDiagnosticStoreRejectsSymlinkEscapeAndUnsafePermissions(t *testing.T) {
	for _, test := range []struct {
		name    string
		prepare func(string) error
	}{
		{"symlink", func(root string) error { return os.Symlink(t.TempDir(), filepath.Join(root, "diagnostics")) }},
		{"permissions", func(root string) error { return os.Mkdir(filepath.Join(root, "diagnostics"), 0o755) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			rootPath := t.TempDir()
			if err := test.prepare(rootPath); err != nil {
				t.Fatal(err)
			}
			root, _ := ports.NewAnchoredRoot(rootPath)
			session, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
			run, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
			request, _ := ports.NewRuntimeDiagnosticOpenRequest(root, session, run, time.Now().UTC())
			factory, _ := NewDiagnosticStoreFactory(NewSecureWriter(), &diagnosticStoreTestClock{now: time.Now().UTC()})
			if _, err := factory.Open(context.Background(), request); err == nil {
				t.Fatal("unsafe diagnostics namespace accepted")
			}
		})
	}
}

type diagnosticFailingRawWriter struct {
	delegate ports.SecureFileWriter
	failure  error
}

func (writer diagnosticFailingRawWriter) EnsurePrivateDir(root ports.AnchoredRoot, path ports.SafeRelativePath) error {
	return writer.delegate.EnsurePrivateDir(root, path)
}
func (writer diagnosticFailingRawWriter) Write(ctx context.Context, request ports.SecureWriteRequest) (ports.SecureWriteReceipt, *ports.DropMetadata, error) {
	if strings.HasPrefix(request.Channel(), "provider_") {
		return ports.SecureWriteReceipt{}, nil, writer.failure
	}
	return writer.delegate.Write(ctx, request)
}

func TestDiagnosticStoreClassifiesRawWriterFailure(t *testing.T) {
	rootPath := t.TempDir()
	root, _ := ports.NewAnchoredRoot(rootPath)
	session, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	run, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	started := time.Now().UTC()
	request, _ := ports.NewRuntimeDiagnosticOpenRequest(root, session, run, started)
	injected := errors.New("injected writer failure")
	factory, _ := NewDiagnosticStoreFactory(diagnosticFailingRawWriter{delegate: NewSecureWriter(), failure: injected}, &diagnosticStoreTestClock{now: started})
	sink, err := factory.Open(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	var aborted atomic.Bool
	_, err = sink.PersistRaw(context.Background(), diagnosticRawRequest(t, domain.DiagnosticStdout, "safe", 8, &aborted))
	var persistence *ports.RuntimeDiagnosticPersistenceError
	if !errors.As(err, &persistence) || persistence.Operation() != ports.DiagnosticPersistenceRaw || !errors.Is(err, injected) {
		t.Fatalf("writer error classification = %T %v", err, err)
	}
}

func TestQualificationDiagnosticStreamsUsePrivateScannerAndSeparatePaths(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	attempt, _ := domain.ParseAttemptID("a_019f596a-d048-79e7-b2b7-59822f012273")
	for _, phase := range []string{"request", "version", "capability"} {
		for _, body := range []string{"private probe response", "KKACHI_SECRET_password=value_7f20c84d"} {
			stream := domain.DiagnosticStdout
			if strings.HasPrefix(body, "KKACHI_SECRET") {
				stream = domain.DiagnosticStderr
			}
			request, err := ports.NewQualificationDiagnosticRawRequest(attempt, "i_019f596a-d04a-7a7a-8b3c-123456789abc", phase, stream, strings.NewReader(body), int64(len(body)))
			if err != nil {
				t.Fatal(err)
			}
			result, err := fixture.store.PersistRaw(context.Background(), request)
			relative := "qualification/" + attempt.String() + "/" + phase + "/" + string(stream) + ".raw"
			if stream == domain.DiagnosticStderr {
				var rejection *ports.RuntimeDiagnosticSecurityRejectionError
				if !errors.As(err, &rejection) {
					t.Fatalf("secret not rejected: %v", err)
				}
				if _, err := os.Stat(diagnosticStorePath(fixture, relative)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("secret persisted: %v", err)
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			uri, ok := result.URI()
			if !ok || !strings.HasSuffix(uri.String(), relative) {
				t.Fatalf("wrong probe path: %v", result)
			}
			stored, err := os.ReadFile(diagnosticStorePath(fixture, relative))
			if err != nil || string(stored) != body {
				t.Fatalf("probe changed: %q %v", stored, err)
			}
			info, err := os.Stat(diagnosticStorePath(fixture, relative))
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("probe permissions: %v %v", info, err)
			}
		}
	}
}

func TestRuntimeDiagnosticRunStatusV5SchemaConformance(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	sessionID, runID := fixture.request.SessionID(), fixture.request.RunID()
	validator, err := jsonschema.New(t.Context(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	id, err := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-runtime-run-status.v5.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	block, err := domain.NewQualificationBlock(domain.RoleSecurity, "zcode-security", "zcode", domain.FailureAuthentication, "login_required")
	if err != nil {
		t.Fatal(err)
	}
	peer := domain.RoleFailure{Role: domain.RoleLogic, ProviderInstance: "grok-logic", Stage: domain.FailureStageExecution, Class: domain.FailureQuota, ReasonCode: "quota", AttemptCount: 1}
	summary, err := ports.NewRuntimeDiagnosticSummary(ports.RuntimeDiagnosticSummaryInput{
		InvariantID: "provider_execution_observation_rejected", Component: "provider_registry", Phase: "provider_observation",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		rows []domain.RoleFailure
	}{
		{name: "initial"},
		{name: "terminal"},
		{name: "qualification", rows: []domain.RoleFailure{block.RoleFailure()}},
		{name: "execution", rows: []domain.RoleFailure{peer}},
		{name: "mixed", rows: []domain.RoleFailure{peer, block.RoleFailure()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := fixture.request.StartedAt()
			input := ports.RuntimeDiagnosticRunStatusInput{SessionID: sessionID, RunID: runID, State: domain.RunRunning, StartedAt: now, UpdatedAt: now}
			if tc.name != "initial" {
				input.State, input.HasCompletedAt, input.CompletedAt = domain.RunFailed, true, now
				input.SelectedRoles = []domain.Role{domain.RoleSecurity, domain.RoleLogic}
				input.RolePathTotal, input.RolePathFailed = 2, len(tc.rows)
				input.TerminalCause = domain.DiagnosticCauseLoginRequired
				input.RoleFailures = tc.rows
			}
			status, err := ports.NewRuntimeDiagnosticRunStatus(input)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "mixed" {
				status, err = ports.WithRuntimeDiagnosticSummary(status, summary)
				if err != nil {
					t.Fatal(err)
				}
			}
			raw, err := encodeRuntimeDiagnosticRunStatus(status)
			if err != nil {
				t.Fatal(err)
			}
			if err := validator.Validate(t.Context(), id, raw); err != nil {
				t.Fatalf("encoded status rejected: %v\n%s", err, raw)
			}
			query, err := decodeDiagnosticRunStatus(raw, sessionID, runID)
			if err != nil {
				t.Fatal(err)
			}
			clean, err := decodeCleanupDiagnosticStatus(raw, sessionID, runID)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(query.RoleFailures(), status.RoleFailures()) || !slices.Equal(clean.RoleFailures(), status.RoleFailures()) {
				t.Fatalf("role facts lost in round trip: status=%v query=%v clean=%v", status.RoleFailures(), query.RoleFailures(), clean.RoleFailures())
			}
			if tc.name == "mixed" {
				if got, ok := query.DiagnosticSummary(); !ok || got != summary {
					t.Fatalf("mixed status summary = %+v, present=%t", got, ok)
				}
			}
			if tc.name == "initial" && !bytes.Contains(raw, []byte(`"role_failures":[]`)) {
				t.Fatalf("missing explicit empty initial role failures: %s", raw)
			}
			var legacy map[string]json.RawMessage
			if err := json.Unmarshal(raw, &legacy); err != nil {
				t.Fatal(err)
			}
			originalRows := legacy["role_failures"]
			legacy["schema_version"] = json.RawMessage(`"mulgae-runtime-run-status.v3"`)
			delete(legacy, "role_failures")
			for _, member := range []string{"context_refs", "parent_run_id", "scope", "base_oid", "head_oid", "head_state"} {
				delete(legacy, member)
			}
			original, err := json.Marshal(legacy)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeDiagnosticRunStatus(original, sessionID, runID); err != nil {
				t.Fatalf("original v3 query status rejected: %v", err)
			}
			if _, err := decodeCleanupDiagnosticStatus(original, sessionID, runID); err != nil {
				t.Fatalf("original v3 clean status rejected: %v", err)
			}
			for _, rows := range []json.RawMessage{json.RawMessage("null"), json.RawMessage("[]"), originalRows} {
				legacy["role_failures"] = rows
				injected, err := json.Marshal(legacy)
				if err != nil {
					t.Fatal(err)
				}
				if validator.Validate(t.Context(), id, injected) == nil {
					t.Fatal("v4 schema accepted v3 field injection")
				}
				if _, err := decodeDiagnosticRunStatus(injected, sessionID, runID); err == nil {
					t.Fatal("query decoder accepted v3 role failures")
				}
				if _, err := decodeCleanupDiagnosticStatus(injected, sessionID, runID); err == nil {
					t.Fatal("clean decoder accepted v3 role failures")
				}
				if tc.name == "initial" {
					path := diagnosticStorePath(fixture, "status.json")
					if err := os.WriteFile(path, injected, 0600); err != nil {
						t.Fatal(err)
					}
					if _, err := fixture.store.(*DiagnosticStore).validateExistingRunStatus(); err == nil {
						t.Fatal("restart decoder accepted v3 role failures")
					}
				}
			}
			for _, field := range []string{`"lane_total":0`, `"lane_completed":0`, `"lane_failed":0`, `"legacy_only":true`} {
				injected := append([]byte("{"+field+","), raw[1:]...)
				if validator.Validate(t.Context(), id, injected) == nil {
					t.Fatalf("embedded schema accepted %s", field)
				}
				if _, err := decodeDiagnosticRunStatus(injected, sessionID, runID); err == nil {
					t.Fatalf("query decoder accepted %s", field)
				}
				if _, err := decodeCleanupDiagnosticStatus(injected, sessionID, runID); err == nil {
					t.Fatalf("cleanup decoder accepted %s", field)
				}
				if tc.name == "initial" {
					path := diagnosticStorePath(fixture, "status.json")
					if err := os.WriteFile(path, injected, 0600); err != nil {
						t.Fatal(err)
					}
					if _, err := fixture.store.(*DiagnosticStore).validateExistingRunStatus(); err == nil {
						t.Fatalf("resume decoder accepted %s", field)
					}
				}
			}
		})
	}
}

func TestDiagnosticV4RejectsMalformedRoleFailures(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	session, run, now := fixture.request.SessionID(), fixture.request.RunID(), fixture.request.StartedAt()
	block, err := domain.NewQualificationBlock(domain.RoleSecurity, "zcode-security", "zcode", domain.FailureAuthentication, "login_required")
	if err != nil {
		t.Fatal(err)
	}
	input := ports.RuntimeDiagnosticRunStatusInput{
		SessionID: session, RunID: run, State: domain.RunFailed, StartedAt: now, UpdatedAt: now,
		CompletedAt: now, HasCompletedAt: true, SelectedRoles: []domain.Role{domain.RoleSecurity},
		RolePathTotal: 1, RolePathFailed: 1, RoleFailures: []domain.RoleFailure{block.RoleFailure()},
	}
	terminal, err := ports.NewRuntimeDiagnosticRunStatus(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []domain.RunState{domain.RunPending, domain.RunRunning} {
		input.State = state
		if _, err := ports.NewRuntimeDiagnosticRunStatus(input); err == nil {
			t.Fatalf("constructor accepted %s with failure rows and completed_at", state)
		}
	}
	data, err := encodeRuntimeDiagnosticRunStatus(terminal)
	if err != nil {
		t.Fatal(err)
	}
	validator, err := jsonschema.New(t.Context(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	schema, err := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-runtime-run-status.v5.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	input.State = domain.RunFailed
	input.RoleFailures = []domain.RoleFailure{{Role: domain.RoleSecurity, ProviderInstance: "provider.security", Stage: domain.FailureStageExecution,
		Class: domain.FailureTimeout, ReasonCode: "provider_timeout", AttemptCount: 1}}
	if _, err := ports.NewRuntimeDiagnosticRunStatus(input); err == nil {
		t.Fatal("diagnostic writer accepted a publication-only provider identity")
	}
	input.RoleFailures[0].ProviderInstance = "zcode-security"
	executed, err := ports.NewRuntimeDiagnosticRunStatus(input)
	if err != nil {
		t.Fatal(err)
	}
	executionData, err := encodeRuntimeDiagnosticRunStatus(executed)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		raw                                   []byte
		name, original, replacement, rowError string
	}{
		{data, "omitted attempt count", `,"attempt_count":0`, "", "missing diagnostic role failure attempt count"},
		{data, "null attempt count", `"attempt_count":0`, `"attempt_count":null`, "missing diagnostic role failure attempt count"},
		{data, "running with failures", `"state":"failed"`, `"state":"running"`, ""},
		{data, "pending with failures", `"state":"failed"`, `"state":"pending"`, ""},
		{executionData, "execution empty provider family", `"attempt_count":1`, `"attempt_count":1,"provider_family":""`, "diagnostic execution role failure contains provider family"},
		{executionData, "execution null provider family", `"attempt_count":1`, `"attempt_count":1,"provider_family":null`, "diagnostic execution role failure contains provider family"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutate := func(raw []byte) []byte {
				t.Helper()
				if !bytes.Contains(raw, []byte(tc.original)) {
					t.Fatalf("mutation anchor %q missing from %s", tc.original, raw)
				}
				return bytes.Replace(raw, []byte(tc.original), []byte(tc.replacement), 1)
			}
			malformed := mutate(tc.raw)
			if err := validator.Validate(t.Context(), schema, malformed); err == nil {
				t.Fatal("embedded schema accepted malformed v4 status")
			}
			if _, err := decodeDiagnosticRunStatus(malformed, session, run); err == nil {
				t.Fatal("query accepted malformed v4 status")
			}
			if _, err := decodeCleanupDiagnosticStatus(malformed, session, run); err == nil {
				t.Fatal("clean accepted malformed v4 status")
			}
			if tc.rowError != "" {
				// Ensure resume reaches row decoding, rather than rejecting the
				// record because it is already terminal.
				malformed = bytes.Replace(malformed, []byte(`"state":"failed"`), []byte(`"state":"running"`), 1)
			}
			if err := os.WriteFile(diagnosticStorePath(fixture, "status.json"), malformed, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := fixture.store.(*DiagnosticStore).validateExistingRunStatus(); err == nil ||
				tc.rowError != "" && !strings.Contains(err.Error(), tc.rowError) {
				t.Fatalf("restart rejected malformed v4 status incorrectly: %v", err)
			}
		})
	}
}
