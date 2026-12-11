package filesystem

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type DiagnosticStoreFactory struct {
	writer ports.SecureFileWriter
	clock  ports.Clock
}

func NewDiagnosticStoreFactory(writer ports.SecureFileWriter, clock ports.Clock) (*DiagnosticStoreFactory, error) {
	if nilInterface(writer) || nilInterface(clock) {
		return nil, fmt.Errorf("diagnostic store factory: nil secure writer or clock")
	}
	return &DiagnosticStoreFactory{writer: writer, clock: clock}, nil
}

type DiagnosticStore struct {
	mu                   sync.Mutex
	request              ports.RuntimeDiagnosticOpenRequest
	writer               ports.SecureFileWriter
	clock                ports.Clock
	logFD                int
	logIdentity          diagnosticFileIdentity
	sequence             uint64
	lastElapsed          uint64
	logBytes             int64
	droppedEvents        uint64
	state                diagnosticStoreState
	terminalState        domain.RunState
	terminalCause        domain.RuntimeDiagnosticCause
	terminalEvent        bool
	closedEvent          bool
	terminalStatus       bool
	installed            bool
	operations           diagnosticStoreOperations
	diagnosticSummary    ports.RuntimeDiagnosticSummary
	hasDiagnosticSummary bool
}

type diagnosticStoreState uint8

const (
	diagnosticStoreOpen diagnosticStoreState = iota
	diagnosticStoreFinalizing
	diagnosticStoreFinalized
	diagnosticStorePoisoned
)

type diagnosticFileIdentity struct {
	device uint64
	inode  uint64
}

type diagnosticStoreOperations struct {
	write              func(int, []byte) (int, error)
	fsync              func(int) error
	ftruncate          func(int, int64) error
	close              func(int) error
	afterStatusInstall func()
}

var _ ports.RuntimeDiagnosticSink = (*DiagnosticStore)(nil)
var _ ports.RuntimeDiagnosticSinkFactory = (*DiagnosticStoreFactory)(nil)

type runtimeDiagnosticEventWire struct {
	SchemaVersion              string                            `json:"schema_version"`
	Time                       string                            `json:"time"`
	Level                      domain.RuntimeDiagnosticLevel     `json:"level"`
	Message                    string                            `json:"msg"`
	Sequence                   uint64                            `json:"seq"`
	ElapsedMS                  uint64                            `json:"elapsed_ms"`
	Component                  string                            `json:"component"`
	Operation                  string                            `json:"operation"`
	Event                      domain.RuntimeDiagnosticEventCode `json:"event"`
	SessionID                  string                            `json:"session_id"`
	RunID                      string                            `json:"run_id"`
	AttemptID                  string                            `json:"attempt_id,omitempty"`
	InvocationID               string                            `json:"invocation_id,omitempty"`
	ExecutionInvocationID      string                            `json:"execution_invocation_id,omitempty"`
	Role                       domain.Role                       `json:"role,omitempty"`
	Provider                   string                            `json:"provider,omitempty"`
	Cause                      domain.RuntimeDiagnosticCause     `json:"cause,omitempty"`
	Failure                    string                            `json:"failure,omitempty"`
	Mitigation                 string                            `json:"mitigation,omitempty"`
	State                      string                            `json:"state,omitempty"`
	Outcome                    string                            `json:"outcome,omitempty"`
	Stream                     domain.RuntimeDiagnosticStream    `json:"stream,omitempty"`
	Offset                     *int64                            `json:"offset,omitempty"`
	Length                     *int64                            `json:"length,omitempty"`
	Termination                string                            `json:"termination,omitempty"`
	ProtocolPhase              string                            `json:"protocol_phase,omitempty"`
	ProtocolTerminal           string                            `json:"protocol_terminal,omitempty"`
	ProviderSessionFingerprint string                            `json:"provider_session_fingerprint,omitempty"`
	ProviderTurnFingerprint    string                            `json:"provider_turn_fingerprint,omitempty"`
	InvariantID                string                            `json:"invariant_id,omitempty"`
	ExitCode                   *int                              `json:"exit_code,omitempty"`
	ArtifactRef                string                            `json:"artifact_ref,omitempty"`
	DiscardedPaths             []string                          `json:"discarded_paths,omitempty"`
	DiscardedPathCount         int                               `json:"discarded_path_count,omitempty"`
}

func encodeRuntimeDiagnosticEvent(event domain.RuntimeDiagnosticEvent) ([]byte, error) {
	input := event.Input()
	wire := runtimeDiagnosticEventWire{SchemaVersion: event.SchemaVersion(), Time: event.Time().Format(time.RFC3339Nano), Level: event.Level(), Message: event.Message(), Sequence: event.Sequence(), ElapsedMS: event.ElapsedMillis(), Component: input.Component, Operation: input.Operation, Event: input.Event, SessionID: input.SessionID.String(), RunID: input.RunID.String(), AttemptID: input.AttemptID.String(), InvocationID: input.InvocationID, ExecutionInvocationID: input.ExecutionInvocationID, Role: input.Role, Provider: input.Provider, Cause: input.Cause, Failure: input.Failure, Mitigation: input.Mitigation, State: input.State, Outcome: input.Outcome, Stream: input.Stream, Termination: input.Termination, ProtocolPhase: input.ProtocolPhase, ProtocolTerminal: input.ProtocolTerminal, ProviderSessionFingerprint: input.ProviderSessionFingerprint, ProviderTurnFingerprint: input.ProviderTurnFingerprint, InvariantID: input.InvariantID, ArtifactRef: input.ArtifactRef, DiscardedPaths: append([]string(nil), input.DiscardedPaths...), DiscardedPathCount: input.DiscardedPathCount}
	if input.Stream.Valid() {
		offset, length := input.Offset, input.Length
		wire.Offset, wire.Length = &offset, &length
	}
	if input.HasExitCode {
		exitCode := input.ExitCode
		wire.ExitCode = &exitCode
	}
	encoded, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("encode runtime diagnostic event: %w", err)
	}
	return append(encoded, '\n'), nil
}

type runtimeDiagnosticRunStatusWire struct {
	RoleFailures         json.RawMessage               `json:"role_failures,omitempty"`
	SchemaVersion        string                        `json:"schema_version"`
	SessionID            string                        `json:"session_id"`
	RunID                string                        `json:"run_id"`
	State                domain.RunState               `json:"state"`
	StartedAt            string                        `json:"started_at"`
	UpdatedAt            string                        `json:"updated_at"`
	CompletedAt          string                        `json:"completed_at,omitempty"`
	SelectedRoles        []domain.Role                 `json:"selected_roles"`
	RolePathTotal        int                           `json:"role_path_total"`
	RolePathCompleted    int                           `json:"role_path_completed"`
	RolePathFailed       int                           `json:"role_path_failed"`
	LastSequence         uint64                        `json:"last_seq"`
	TerminalCause        domain.RuntimeDiagnosticCause `json:"terminal_cause,omitempty"`
	TerminalPhase        domain.RuntimeDiagnosticPhase `json:"terminal_phase,omitempty"`
	P2URI                string                        `json:"p2_uri,omitempty"`
	DroppedEvents        uint64                        `json:"dropped_events"`
	DiagnosticOnly       bool                          `json:"diagnostic_only"`
	PublicationAuthority bool                          `json:"publication_authority"`
	DiagnosticSummary    *runtimeDiagnosticSummaryWire `json:"diagnostic_summary,omitempty"`
	// The v5 admission members. They are raw so a reader can tell an absent
	// member from null; v5 requires all six and earlier versions carry none.
	ContextRefs json.RawMessage `json:"context_refs,omitempty"`
	ParentRunID json.RawMessage `json:"parent_run_id,omitempty"`
	Scope       json.RawMessage `json:"scope,omitempty"`
	BaseOID     json.RawMessage `json:"base_oid,omitempty"`
	HeadOID     json.RawMessage `json:"head_oid,omitempty"`
	HeadState   json.RawMessage `json:"head_state,omitempty"`
}

type runtimeDiagnosticSummaryWire struct {
	InvariantID                string `json:"invariant_id,omitempty"`
	Component                  string `json:"component"`
	Phase                      string `json:"phase"`
	Provider                   string `json:"provider_instance,omitempty"`
	AttemptID                  string `json:"attempt_id,omitempty"`
	InvocationID               string `json:"invocation_id,omitempty"`
	ProtocolTerminal           string `json:"protocol_terminal,omitempty"`
	ProviderSessionFingerprint string `json:"provider_session_fingerprint,omitempty"`
	ProviderTurnFingerprint    string `json:"provider_turn_fingerprint,omitempty"`
}

func acceptedDiagnosticRunStatusSchema(version string) bool {
	return version == ports.RuntimeDiagnosticRunStatusSchema || version == ports.RuntimeDiagnosticRunStatusSchemaV4 || version == "mulgae-runtime-run-status.v3" || version == "mulgae-runtime-run-status.v2"
}

// decodeRunStatusAdmission reads the admission members of one decoded run
// status for every reader. v5 requires all six members; v2 through v4 carry
// none and read as the unknown admission. A stored ref is read by grammar
// only, so a ref that today's redaction would alter stays readable.
func decodeRunStatusAdmission(wire runtimeDiagnosticRunStatusWire) (ports.RuntimeDiagnosticAdmission, error) {
	members := []json.RawMessage{wire.ContextRefs, wire.ParentRunID, wire.Scope, wire.BaseOID, wire.HeadOID, wire.HeadState}
	if wire.SchemaVersion != ports.RuntimeDiagnosticRunStatusSchema {
		for _, member := range members {
			if member != nil {
				return ports.RuntimeDiagnosticAdmission{}, errors.New("run status before v5 contains admission members")
			}
		}
		return ports.UnknownRunAdmission(), nil
	}
	for _, member := range members {
		if member == nil {
			return ports.RuntimeDiagnosticAdmission{}, errors.New("run status v5 lacks an admission member")
		}
	}
	var values []string
	if string(wire.ContextRefs) == "null" || json.Unmarshal(wire.ContextRefs, &values) != nil {
		return ports.RuntimeDiagnosticAdmission{}, errors.New("invalid run status context refs")
	}
	refs, err := domain.ParseContextRefs(values)
	if err != nil {
		return ports.RuntimeDiagnosticAdmission{}, errors.New("invalid run status context refs")
	}
	admission := ports.RuntimeDiagnosticAdmission{ContextRefs: refs}
	parent, err := optionalStatusString(wire.ParentRunID)
	if err != nil {
		return ports.RuntimeDiagnosticAdmission{}, errors.New("invalid run status parent run ID")
	}
	if parent != nil {
		id, err := domain.ParseRunID(*parent)
		if err != nil {
			return ports.RuntimeDiagnosticAdmission{}, errors.New("invalid run status parent run ID")
		}
		admission.ParentRunID = &id
	}
	for _, member := range []struct {
		raw    json.RawMessage
		target **string
	}{{wire.Scope, &admission.Anchors.Scope}, {wire.BaseOID, &admission.Anchors.BaseOID}, {wire.HeadOID, &admission.Anchors.HeadOID}} {
		if *member.target, err = optionalStatusString(member.raw); err != nil {
			return ports.RuntimeDiagnosticAdmission{}, errors.New("invalid run status target anchors")
		}
	}
	if string(wire.HeadState) == "null" || json.Unmarshal(wire.HeadState, &admission.Anchors.HeadState) != nil {
		return ports.RuntimeDiagnosticAdmission{}, errors.New("invalid run status head state")
	}
	if err := admission.Validate(); err != nil {
		return ports.RuntimeDiagnosticAdmission{}, err
	}
	return admission, nil
}

func optionalStatusString(raw json.RawMessage) (*string, error) {
	if string(raw) == "null" {
		return nil, nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, err
	}
	return &value, nil
}

// encodeRunStatusAdmission writes the six v5 admission members.
func encodeRunStatusAdmission(wire *runtimeDiagnosticRunStatusWire, admission ports.RuntimeDiagnosticAdmission) error {
	optional := func(value *string) any {
		if value == nil {
			return nil
		}
		return *value
	}
	var parent any
	if admission.ParentRunID != nil {
		parent = admission.ParentRunID.String()
	}
	for _, member := range []struct {
		target *json.RawMessage
		value  any
	}{
		{&wire.ContextRefs, admission.ContextRefs.RawValues()}, {&wire.ParentRunID, parent},
		{&wire.Scope, optional(admission.Anchors.Scope)}, {&wire.BaseOID, optional(admission.Anchors.BaseOID)},
		{&wire.HeadOID, optional(admission.Anchors.HeadOID)}, {&wire.HeadState, admission.Anchors.HeadState},
	} {
		encoded, err := json.Marshal(member.value)
		if err != nil {
			return err
		}
		*member.target = encoded
	}
	return nil
}

func diagnosticRoleFailures(wire runtimeDiagnosticRunStatusWire) ([]domain.RoleFailure, error) {
	if wire.SchemaVersion != ports.RuntimeDiagnosticRunStatusSchema && wire.SchemaVersion != ports.RuntimeDiagnosticRunStatusSchemaV4 {
		if wire.RoleFailures != nil {
			return nil, errors.New("legacy run status contains role failures")
		}
		return nil, nil
	}
	if wire.SelectedRoles == nil {
		return nil, errors.New("invalid diagnostic selected role array")
	}
	var fields []struct {
		domain.RoleFailure
		AttemptCount   *int            `json:"attempt_count"`
		ProviderFamily json.RawMessage `json:"provider_family"`
	}
	decoder := json.NewDecoder(bytes.NewReader(wire.RoleFailures))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&fields); err != nil || fields == nil {
		return nil, errors.New("invalid diagnostic role failure array")
	}
	rows := make([]domain.RoleFailure, 0, len(fields))
	for _, field := range fields {
		if field.AttemptCount == nil {
			return nil, errors.New("missing diagnostic role failure attempt count")
		}
		if field.ProviderFamily != nil {
			if field.Stage != domain.FailureStageQualification {
				return nil, errors.New("diagnostic execution role failure contains provider family")
			}
			if err := json.Unmarshal(field.ProviderFamily, &field.RoleFailure.ProviderFamily); err != nil {
				return nil, err
			}
		}
		field.RoleFailure.AttemptCount = *field.AttemptCount
		rows = append(rows, field.RoleFailure)
	}
	for index := 1; index < len(wire.SelectedRoles); index++ {
		if wire.SelectedRoles[index-1] >= wire.SelectedRoles[index] {
			return nil, errors.New("invalid diagnostic selected role order")
		}
	}
	return rows, nil
}

func rejectLegacyDiagnosticStatus(data []byte) error {
	var header struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return nil
	}
	if header.SchemaVersion == "mulgae-runtime-run-status.v1" ||
		bytes.Contains(data, []byte(`"lane_total"`)) ||
		bytes.Contains(data, []byte(`"lane_completed"`)) ||
		bytes.Contains(data, []byte(`"lane_failed"`)) {
		return fmt.Errorf("%w: v1 lane vocabulary", ports.ErrRuntimeDiagnosticContractUnsupported)
	}
	return nil
}

func encodeRuntimeDiagnosticRunStatus(status ports.RuntimeDiagnosticRunStatus) ([]byte, error) {
	return encodeRuntimeDiagnosticRunStatusAtSequence(status, status.LastSequence())
}

func encodeRuntimeDiagnosticRunStatusAtSequence(status ports.RuntimeDiagnosticRunStatus, lastSequence uint64) ([]byte, error) {
	return encodeRuntimeDiagnosticRunStatusAt(status, status.Admission(), lastSequence, status.DroppedEvents())
}

// encodeRuntimeDiagnosticRunStatusAt writes status with admission, the
// admission the store opened the run with.
func encodeRuntimeDiagnosticRunStatusAt(status ports.RuntimeDiagnosticRunStatus, admission ports.RuntimeDiagnosticAdmission, lastSequence, droppedEvents uint64) ([]byte, error) {
	total, completed, failed := status.RolePathCounts()
	completedAt, hasCompletedAt := status.CompletedAt()
	p2, hasP2 := status.P2URI()
	wire := runtimeDiagnosticRunStatusWire{SchemaVersion: status.SchemaVersion(), SessionID: status.SessionID().String(), RunID: status.RunID().String(), State: status.State(), StartedAt: status.StartedAt().Format(time.RFC3339Nano), UpdatedAt: status.UpdatedAt().Format(time.RFC3339Nano), SelectedRoles: status.SelectedRoles(), RolePathTotal: total, RolePathCompleted: completed, RolePathFailed: failed, LastSequence: lastSequence, TerminalCause: status.TerminalCause(), TerminalPhase: status.TerminalPhase(), DroppedEvents: droppedEvents, DiagnosticOnly: true, PublicationAuthority: false}
	rows, err := json.Marshal(append([]domain.RoleFailure{}, status.RoleFailures()...))
	if err != nil {
		return nil, err
	}
	wire.RoleFailures = rows
	wire.SelectedRoles = append([]domain.Role{}, wire.SelectedRoles...)
	if hasCompletedAt {
		wire.CompletedAt = completedAt.Format(time.RFC3339Nano)
	}
	if hasP2 {
		wire.P2URI = p2.String()
	}
	if summary, ok := status.DiagnosticSummary(); ok {
		wire.DiagnosticSummary = encodeRuntimeDiagnosticSummary(summary)
	}
	if err := encodeRunStatusAdmission(&wire, admission); err != nil {
		return nil, err
	}
	return marshalDiagnosticStatus(wire)
}

func encodeRuntimeDiagnosticSummary(summary ports.RuntimeDiagnosticSummary) *runtimeDiagnosticSummaryWire {
	return &runtimeDiagnosticSummaryWire{InvariantID: summary.InvariantID(), Component: summary.Component(), Phase: summary.Phase(),
		Provider: summary.Provider(), AttemptID: summary.AttemptID().String(), InvocationID: summary.InvocationID(),
		ProtocolTerminal: summary.ProtocolTerminal(), ProviderSessionFingerprint: summary.ProviderSessionFingerprint(),
		ProviderTurnFingerprint: summary.ProviderTurnFingerprint()}
}

type runtimeDiagnosticAttemptStatusWire struct {
	SchemaVersion   string                           `json:"schema_version"`
	SessionID       string                           `json:"session_id"`
	RunID           string                           `json:"run_id"`
	AttemptID       string                           `json:"attempt_id"`
	Role            domain.Role                      `json:"role"`
	Provider        string                           `json:"provider"`
	Selection       ports.RuntimeDiagnosticSelection `json:"selection"`
	State           domain.AttemptState              `json:"state"`
	StartedAt       string                           `json:"started_at"`
	UpdatedAt       string                           `json:"updated_at"`
	CompletedAt     string                           `json:"completed_at,omitempty"`
	InvocationCount int                              `json:"invocation_count"`
	LastSequence    uint64                           `json:"last_seq"`
	TerminalCause   domain.RuntimeDiagnosticCause    `json:"terminal_cause,omitempty"`
}

func encodeRuntimeDiagnosticAttemptStatus(status ports.RuntimeDiagnosticAttemptStatus) ([]byte, error) {
	completedAt, hasCompletedAt := status.CompletedAt()
	wire := runtimeDiagnosticAttemptStatusWire{SchemaVersion: status.SchemaVersion(), SessionID: status.SessionID().String(), RunID: status.RunID().String(), AttemptID: status.AttemptID().String(), Role: status.Role(), Provider: status.Provider(), Selection: status.Selection(), State: status.State(), StartedAt: status.StartedAt().Format(time.RFC3339Nano), UpdatedAt: status.UpdatedAt().Format(time.RFC3339Nano), InvocationCount: status.InvocationCount(), LastSequence: status.LastSequence(), TerminalCause: status.TerminalCause()}
	if hasCompletedAt {
		wire.CompletedAt = completedAt.Format(time.RFC3339Nano)
	}
	return marshalDiagnosticStatus(wire)
}

type runtimeDiagnosticDropWire struct {
	Channel   string   `json:"channel"`
	Detector  string   `json:"detector"`
	Count     int      `json:"count"`
	SourceIDs []string `json:"source_ids"`
}
type runtimeDiagnosticRawWire struct {
	URI        string                     `json:"uri,omitempty"`
	ByteLength int64                      `json:"byte_length"`
	Drop       *runtimeDiagnosticDropWire `json:"drop,omitempty"`
}
type runtimeDiagnosticInvocationStatusWire struct {
	SchemaVersion         string                          `json:"schema_version"`
	SessionID             string                          `json:"session_id"`
	RunID                 string                          `json:"run_id"`
	AttemptID             string                          `json:"attempt_id"`
	InvocationID          string                          `json:"invocation_id"`
	ExecutionInvocationID string                          `json:"execution_invocation_id,omitempty"`
	Ordinal               uint64                          `json:"ordinal"`
	Purpose               ports.ProviderInvocationPurpose `json:"purpose"`
	ProcessState          domain.InvocationState          `json:"process_state"`
	ParseState            domain.ParseState               `json:"parse_state"`
	ValidationState       domain.ValidationState          `json:"validation_state"`
	StartedAt             string                          `json:"started_at"`
	UpdatedAt             string                          `json:"updated_at"`
	CompletedAt           string                          `json:"completed_at,omitempty"`
	Termination           string                          `json:"termination,omitempty"`
	ExitCode              *int                            `json:"exit_code,omitempty"`
	LastSequence          uint64                          `json:"last_seq"`
	Stdout                *runtimeDiagnosticRawWire       `json:"stdout,omitempty"`
	Stderr                *runtimeDiagnosticRawWire       `json:"stderr,omitempty"`
	Protocol              *runtimeDiagnosticProtocolWire  `json:"protocol,omitempty"`
}

type runtimeDiagnosticProtocolWire struct {
	Phase             ports.ProviderSessionPhase    `json:"phase"`
	Terminal          ports.ProviderSessionTerminal `json:"terminal"`
	ProviderSessionID string                        `json:"provider_session_id,omitempty"`
	ProviderTurnID    string                        `json:"provider_turn_id,omitempty"`
	CreateAccepted    bool                          `json:"create_accepted"`
	SendAccepted      bool                          `json:"send_accepted"`
	TurnObserved      bool                          `json:"turn_observed"`
	MessagesReceived  bool                          `json:"messages_received"`
	CloseSent         bool                          `json:"close_sent"`
	CloseAccepted     bool                          `json:"close_accepted"`
	ProviderErrorCode *int                          `json:"provider_error_code,omitempty"`
}

func encodeRuntimeDiagnosticInvocationStatus(status ports.RuntimeDiagnosticInvocationStatus) ([]byte, error) {
	process, parse, validation := status.States()
	completedAt, hasCompletedAt := status.CompletedAt()
	exitCode, hasExitCode := status.ExitCode()
	wire := runtimeDiagnosticInvocationStatusWire{SchemaVersion: status.SchemaVersion(), SessionID: status.SessionID().String(), RunID: status.RunID().String(), AttemptID: status.AttemptID().String(), InvocationID: status.InvocationID(), ExecutionInvocationID: status.ExecutionInvocationID(), Ordinal: status.Ordinal(), Purpose: status.Purpose(), ProcessState: process, ParseState: parse, ValidationState: validation, StartedAt: status.StartedAt().Format(time.RFC3339Nano), UpdatedAt: status.UpdatedAt().Format(time.RFC3339Nano), Termination: status.Termination(), LastSequence: status.LastSequence()}
	if hasCompletedAt {
		wire.CompletedAt = completedAt.Format(time.RFC3339Nano)
	}
	if hasExitCode {
		wire.ExitCode = &exitCode
	}
	if stdout, ok := status.Stdout(); ok {
		wire.Stdout = diagnosticRawWire(stdout)
	}
	if stderr, ok := status.Stderr(); ok {
		wire.Stderr = diagnosticRawWire(stderr)
	}
	if protocol, ok := status.SessionObservation(); ok {
		create, send, turn, messages, closeSent, closeAccepted := protocol.Receipts()
		wire.Protocol = &runtimeDiagnosticProtocolWire{
			Phase: protocol.Phase(), Terminal: protocol.Terminal(), ProviderSessionID: protocol.ProviderSessionID(), ProviderTurnID: protocol.ProviderTurnID(),
			CreateAccepted: create, SendAccepted: send, TurnObserved: turn, MessagesReceived: messages, CloseSent: closeSent, CloseAccepted: closeAccepted,
		}
		if code, hasCode := protocol.ProviderErrorCode(); hasCode {
			wire.Protocol.ProviderErrorCode = &code
		}
	}
	return marshalDiagnosticStatus(wire)
}

func diagnosticRawWire(result ports.RuntimeDiagnosticRawResult) *runtimeDiagnosticRawWire {
	wire := &runtimeDiagnosticRawWire{ByteLength: result.ByteLength()}
	if uri, ok := result.URI(); ok {
		wire.URI = uri.String()
	}
	if drop, ok := result.Drop(); ok {
		wire.Drop = &runtimeDiagnosticDropWire{Channel: drop.Channel(), Detector: drop.Detector(), Count: drop.Count(), SourceIDs: drop.SourceIDs()}
	}
	return wire
}
func marshalDiagnosticStatus(value any) ([]byte, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode runtime diagnostic status: %w", err)
	}
	if int64(len(encoded)+1) > ports.RuntimeDiagnosticStatusMaxBytes {
		return nil, fmt.Errorf("runtime diagnostic status exceeds cap")
	}
	return append(encoded, '\n'), nil
}

func diagnosticPersistenceError(operation ports.RuntimeDiagnosticPersistenceOperation, detail string, err error) error {
	reason := ports.DiagnosticPersistenceInvalidInput
	switch detail {
	case "closed", "already_finalized":
		reason = ports.DiagnosticPersistenceClosed
	case "identity_mismatch":
		reason = ports.DiagnosticPersistenceIdentityMismatch
	case "clock":
		reason = ports.DiagnosticPersistenceClockFailure
	case "encode", "encode_attempt", "encode_invocation":
		reason = ports.DiagnosticPersistenceEncodingFailure
	case "log_cap":
		reason = ports.DiagnosticPersistenceCapacityExhausted
	case "namespace_changed":
		reason = ports.DiagnosticPersistenceNamespaceChanged
	case "append", "write", "replace_attempt", "replace_invocation", "terminal_status", "initial_status":
		reason = ports.DiagnosticPersistenceWriteFailure
	case "sync", "installed_undurable", "close_log":
		reason = ports.DiagnosticPersistenceSyncFailure
	case "post_sync_verification":
		reason = ports.DiagnosticPersistenceVerificationFailed
	case "terminal_event":
		reason = ports.DiagnosticPersistenceRecoveryFailed
	case "drop_result", "installed_result", "result":
		reason = ports.DiagnosticPersistenceResultInvalid
	}
	return ports.NewRuntimeDiagnosticPersistenceError(operation, reason, err)
}

func (store *DiagnosticStore) URI() (ports.SafeRelativePath, bool) {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.request.RunPath(), store.installed
}
