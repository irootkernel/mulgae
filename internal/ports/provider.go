package ports

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/irootkernel/mulgae/internal/domain"

	"path/filepath"
	"reflect"
	"time"
)

type ProviderInvocationPurpose string

const (
	ProviderInvocationInitial ProviderInvocationPurpose = "initial"
	ProviderInvocationRetry   ProviderInvocationPurpose = "retry"
	ProviderInvocationRepair  ProviderInvocationPurpose = "repair"
	ProviderInvocationExtract ProviderInvocationPurpose = "extract"
)

func (purpose ProviderInvocationPurpose) Valid() bool {
	return purpose == ProviderInvocationInitial || purpose == ProviderInvocationRetry || purpose == ProviderInvocationRepair || purpose == ProviderInvocationExtract
}

type ProviderOutputTransport string

const (
	ProviderOutputTransportStdout     ProviderOutputTransport = "stdout"
	ProviderOutputTransportStagedFile ProviderOutputTransport = "staged_file"
)

func (transport ProviderOutputTransport) Valid() bool {
	return transport == ProviderOutputTransportStdout || transport == ProviderOutputTransportStagedFile
}

type StagedOutputDestination struct {
	directory, filename string
}

func NewStagedOutputDestination(directory, filename string) (StagedOutputDestination, error) {
	if err := validateStagedOutputDirectory(directory); err != nil {
		return StagedOutputDestination{}, fmt.Errorf("staged output destination: directory %w", err)
	}
	if err := validateStagedOutputFilename(filename); err != nil {
		return StagedOutputDestination{}, fmt.Errorf("staged output destination: filename %w", err)
	}
	return StagedOutputDestination{directory: directory, filename: filename}, nil
}
func (destination StagedOutputDestination) Directory() string { return destination.directory }
func (destination StagedOutputDestination) Filename() string  { return destination.filename }
func (destination StagedOutputDestination) AbsolutePath() string {
	return filepath.Join(destination.directory, destination.filename)
}
func (destination StagedOutputDestination) Valid() bool {
	_, err := NewStagedOutputDestination(destination.directory, destination.filename)
	return err == nil
}

type ProviderPacketIdentity struct {
	byteLength     int
	completeSHA256 string
}

func NewProviderPacketIdentity(byteLength int, completeSHA256 string) (ProviderPacketIdentity, error) {
	if byteLength <= 0 {
		return ProviderPacketIdentity{}, fmt.Errorf("provider packet identity: byte length must be positive")
	}
	if err := validateRawSHA256(completeSHA256); err != nil {
		return ProviderPacketIdentity{}, fmt.Errorf("provider packet identity: invalid complete SHA-256: %w", err)
	}
	return ProviderPacketIdentity{byteLength: byteLength, completeSHA256: completeSHA256}, nil
}
func (identity ProviderPacketIdentity) ByteLength() int        { return identity.byteLength }
func (identity ProviderPacketIdentity) CompleteSHA256() string { return identity.completeSHA256 }
func (identity ProviderPacketIdentity) Valid() bool {
	_, err := NewProviderPacketIdentity(identity.byteLength, identity.completeSHA256)
	return err == nil
}

type ProviderPacket struct {
	bytes    []byte
	identity ProviderPacketIdentity
	proven   bool
}

func NewProviderPacketFromBytes(bytes []byte) (ProviderPacket, error) {
	retained := cloneBytes(bytes)
	identity, err := NewProviderPacketIdentity(len(retained), providerPacketDigest(retained))
	if err != nil {
		return ProviderPacket{}, err
	}
	return ProviderPacket{bytes: retained, identity: identity, proven: true}, nil
}
func NewProviderPacket(bytes []byte, completeSHA256 string) (ProviderPacket, error) {
	identity, err := NewProviderPacketIdentity(len(bytes), completeSHA256)
	if err != nil {
		return ProviderPacket{}, err
	}
	retained := cloneBytes(bytes)
	if providerPacketDigest(retained) != identity.completeSHA256 {
		return ProviderPacket{}, fmt.Errorf("provider packet: complete SHA-256 does not match bytes")
	}
	return ProviderPacket{bytes: retained, identity: identity, proven: true}, nil
}
func (packet ProviderPacket) Bytes() []byte                    { return cloneBytes(packet.bytes) }
func (packet ProviderPacket) Identity() ProviderPacketIdentity { return packet.identity }
func (packet ProviderPacket) Equal(other ProviderPacket) bool {
	return packet.identity == other.identity && bytes.Equal(packet.bytes, other.bytes)
}
func (packet ProviderPacket) withOwnedBytes() ProviderPacket {
	packet.bytes = cloneBytes(packet.bytes)
	return packet
}
func (packet ProviderPacket) Valid() bool {
	if packet.proven {
		return packet.identity.Valid() && len(packet.bytes) == packet.identity.byteLength
	}
	canonical, err := NewProviderPacket(packet.bytes, packet.identity.completeSHA256)
	return err == nil && canonical.identity == packet.identity
}

type ProviderInvocation struct {
	role                                      domain.Role
	providerInstance                          string
	attemptID                                 domain.AttemptID
	purpose                                   ProviderInvocationPurpose
	packet                                    ProviderPacket
	sourceInvocationID, executionInvocationID string
	workspace                                 WorkspaceExecutionAuthority
	workspaceIdentity                         WorkspaceSnapshotIdentity
	hasWorkspace                              bool
	stagedOutput                              StagedOutputDestination
	hasStagedOutput                           bool
	liveExecution                             LiveReviewExecution
	hasLiveExecution                          bool
}

func NewProviderInvocationWithPacket(role domain.Role, providerInstance string, attemptID domain.AttemptID, purpose ProviderInvocationPurpose, packet ProviderPacket, sourceInvocationID, executionInvocationID string) (ProviderInvocation, error) {
	if !role.Valid() || !validProviderInstanceID(providerInstance) {
		return ProviderInvocation{}, fmt.Errorf("provider invocation: invalid role or provider instance")
	}
	if _, err := domain.ParseAttemptID(attemptID.String()); err != nil || !purpose.Valid() || !packet.Valid() {
		return ProviderInvocation{}, fmt.Errorf("provider invocation: invalid attempt ID, purpose, or packet")
	}
	if err := validateProviderInvocationID(sourceInvocationID, "i_"); err != nil {
		return ProviderInvocation{}, fmt.Errorf("provider invocation: invalid source invocation ID: %w", err)
	}
	if err := validateProviderInvocationID(executionInvocationID, ""); err != nil {
		return ProviderInvocation{}, fmt.Errorf("provider invocation: invalid execution invocation ID: %w", err)
	}
	return ProviderInvocation{role: role, providerInstance: providerInstance, attemptID: attemptID, purpose: purpose, packet: packet, sourceInvocationID: sourceInvocationID, executionInvocationID: executionInvocationID}, nil
}
func NewProviderInvocationWithPacketInWorkspace(role domain.Role, providerInstance string, attemptID domain.AttemptID, purpose ProviderInvocationPurpose, packet ProviderPacket, sourceInvocationID, executionInvocationID string, workspace WorkspaceExecutionAuthority) (ProviderInvocation, error) {
	if nilWorkspaceExecutionAuthority(workspace) {
		return ProviderInvocation{}, fmt.Errorf("provider invocation: nil workspace authority")
	}
	identity := workspace.WorkspaceSnapshotIdentity()
	if !identity.Valid() {
		return ProviderInvocation{}, fmt.Errorf("provider invocation: invalid workspace identity")
	}
	invocation, err := NewProviderInvocationWithPacket(role, providerInstance, attemptID, purpose, packet, sourceInvocationID, executionInvocationID)
	if err != nil {
		return ProviderInvocation{}, err
	}
	invocation.workspace = workspace
	invocation.workspaceIdentity = identity
	invocation.hasWorkspace = true
	return invocation, nil
}
func NewProviderInvocationWithStagedOutput(invocation ProviderInvocation, destination StagedOutputDestination) (ProviderInvocation, error) {
	canonical, err := canonicalProviderInvocation(invocation)
	if err != nil {
		return ProviderInvocation{}, fmt.Errorf("provider invocation: %w", err)
	}
	return withStagedOutputDestination(canonical, destination)
}
func withStagedOutputDestination(invocation ProviderInvocation, destination StagedOutputDestination) (ProviderInvocation, error) {
	if !destination.Valid() || invocation.hasLiveExecution {
		return ProviderInvocation{}, fmt.Errorf("provider invocation: invalid staged output destination")
	}
	invocation.stagedOutput = destination
	invocation.hasStagedOutput = true
	return invocation, nil
}
func NewProviderInvocation(role domain.Role, providerInstance string, attemptID domain.AttemptID, purpose ProviderInvocationPurpose, stdin []byte, sourceInvocationID, executionInvocationID, completeStdinSHA256 string) (ProviderInvocation, error) {
	packet, err := NewProviderPacket(stdin, completeStdinSHA256)
	if err != nil {
		return ProviderInvocation{}, fmt.Errorf("provider invocation: %w", err)
	}
	return NewProviderInvocationWithPacket(role, providerInstance, attemptID, purpose, packet, sourceInvocationID, executionInvocationID)
}
func (invocation ProviderInvocation) Role() domain.Role                  { return invocation.role }
func (invocation ProviderInvocation) ProviderInstance() string           { return invocation.providerInstance }
func (invocation ProviderInvocation) AttemptID() domain.AttemptID        { return invocation.attemptID }
func (invocation ProviderInvocation) Purpose() ProviderInvocationPurpose { return invocation.purpose }
func (invocation ProviderInvocation) Packet() ProviderPacket             { return invocation.packet }
func (invocation ProviderInvocation) PacketBytes() []byte                { return invocation.packet.Bytes() }
func (invocation ProviderInvocation) InputIdentity() ProviderPacketIdentity {
	return invocation.packet.Identity()
}
func (invocation ProviderInvocation) Stdin() []byte { return invocation.PacketBytes() }
func (invocation ProviderInvocation) SourceInvocationID() string {
	return invocation.sourceInvocationID
}
func (invocation ProviderInvocation) ExecutionInvocationID() string {
	return invocation.executionInvocationID
}
func (invocation ProviderInvocation) ExecutionWorkspace() (WorkspaceExecutionAuthority, bool) {
	return invocation.workspace, invocation.hasWorkspace
}
func (invocation ProviderInvocation) WorkspaceSnapshotIdentity() (WorkspaceSnapshotIdentity, bool) {
	return invocation.workspaceIdentity, invocation.hasWorkspace
}
func (invocation ProviderInvocation) StagedOutputDestination() (StagedOutputDestination, bool) {
	return invocation.stagedOutput, invocation.hasStagedOutput
}
func (invocation ProviderInvocation) CompleteStdinSHA256() string {
	return invocation.InputIdentity().CompleteSHA256()
}

type ProviderResult struct {
	stdout        []byte
	inputIdentity ProviderPacketIdentity
}

func NewProviderResultForInput(stdout []byte, identity ProviderPacketIdentity) (ProviderResult, error) {
	if !identity.Valid() {
		return ProviderResult{}, fmt.Errorf("provider result: invalid input identity")
	}
	return ProviderResult{stdout: cloneBytes(stdout), inputIdentity: identity}, nil
}
func NewProviderResult(stdout []byte, stdinByteLength int, completeStdinSHA256 string) (ProviderResult, error) {
	identity, err := NewProviderPacketIdentity(stdinByteLength, completeStdinSHA256)
	if err != nil {
		return ProviderResult{}, err
	}
	return NewProviderResultForInput(stdout, identity)
}
func (result ProviderResult) Stdout() []byte                        { return cloneBytes(result.stdout) }
func (result ProviderResult) InputIdentity() ProviderPacketIdentity { return result.inputIdentity }
func (result ProviderResult) InputByteLength() int                  { return result.inputIdentity.ByteLength() }
func (result ProviderResult) CompleteInputSHA256() string {
	return result.inputIdentity.CompleteSHA256()
}
func (result ProviderResult) StdinByteLength() int        { return result.InputByteLength() }
func (result ProviderResult) CompleteStdinSHA256() string { return result.CompleteInputSHA256() }

type ReviewProvider interface {
	Invoke(context.Context, ProviderInvocation) (ProviderResult, error)
}

func validProviderInstanceID(value string) bool {
	if len(value) == 0 || len(value) > 64 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for index := 1; index < len(value); index++ {
		character := value[index]
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '.' || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}
func nilWorkspaceExecutionAuthority(authority WorkspaceExecutionAuthority) bool {
	if authority == nil {
		return true
	}
	value := reflect.ValueOf(authority)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
func validateStagedOutputDirectory(value string) error {
	if err := validateAnchoredRoot(value); err != nil {
		return err
	}
	if value == string(filepath.Separator) {
		return fmt.Errorf("must not be the filesystem root")
	}
	return nil
}
func validateStagedOutputFilename(value string) error {
	if err := validateSafeRelativePath(value); err != nil {
		return err
	}
	if filepath.Base(value) != value {
		return fmt.Errorf("must be a single base name")
	}
	return nil
}
func validateProviderInvocationID(value, prefix string) error {
	if len(value) < len(prefix) || value[:len(prefix)] != prefix {
		return fmt.Errorf("must start with %q", prefix)
	}
	return validateProviderUUIDv7(value[len(prefix):])
}
func validateProviderUUIDv7(value string) error {
	if len(value) != 36 {
		return fmt.Errorf("must contain 36 canonical UUID characters")
	}
	for index, character := range value {
		switch index {
		case 8, 13, 18, 23:
			if character != '-' {
				return fmt.Errorf("hyphen at byte %d is missing", index)
			}
		default:
			if !isLowerHex(character) {
				return fmt.Errorf("byte %d is not lowercase hexadecimal", index)
			}
		}
	}
	if value[14] != '7' {
		return fmt.Errorf("version nibble is not 7")
	}
	if value[19] != '8' && value[19] != '9' && value[19] != 'a' && value[19] != 'b' {
		return fmt.Errorf("variant nibble is not RFC 9562")
	}
	if value == "00000000-0000-7000-8000-000000000000" {
		return fmt.Errorf("zero-form UUIDv7 is not an issued identifier")
	}
	return nil
}
func validateRawSHA256(value string) error {
	if len(value) != 64 {
		return fmt.Errorf("must contain 64 lowercase hexadecimal characters")
	}
	for _, character := range value {
		if !isLowerHex(character) {
			return fmt.Errorf("must contain 64 lowercase hexadecimal characters")
		}
	}
	return nil
}
func providerPacketDigest(packet []byte) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("Mulgae-PROVIDER-STDIN/1"))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write(packet)
	return hex.EncodeToString(hash.Sum(nil))
}

var (
	ErrProviderLoginRequired         = errors.New("provider login required")
	ErrProviderInstanceAlreadyActive = errors.New("provider instance already active")
	ErrProviderSpawnEnvironmentDrift = errors.New("provider spawn environment drifted")
)

type ProviderRuntimeError struct {
	cause domain.RuntimeDiagnosticCause
	err   error
}

const ProviderObservationInvariantRejected = "provider_execution_observation_rejected"

func NewProviderRuntimeError(cause domain.RuntimeDiagnosticCause, err error) (*ProviderRuntimeError, error) {
	if !cause.Valid() {
		return nil, fmt.Errorf("provider runtime error: invalid cause")
	}
	return &ProviderRuntimeError{cause: cause, err: err}, nil
}
func (failure *ProviderRuntimeError) Error() string {
	if failure == nil || !failure.cause.Valid() {
		return "provider runtime failed"
	}
	return "provider runtime failed: " + string(failure.cause)
}
func (failure *ProviderRuntimeError) Unwrap() error {
	if failure == nil {
		return nil
	}
	return failure.err
}
func (failure *ProviderRuntimeError) Cause() domain.RuntimeDiagnosticCause {
	if failure == nil {
		return ""
	}
	return failure.cause
}

type ProviderExecutionStatus string

const (
	ProviderExecutionStatusSucceeded              ProviderExecutionStatus = "succeeded"
	ProviderExecutionStatusUnavailable            ProviderExecutionStatus = "unavailable"
	ProviderExecutionStatusTimedOut               ProviderExecutionStatus = "timeout"
	ProviderExecutionStatusAuthentication         ProviderExecutionStatus = "auth"
	ProviderExecutionStatusQuota                  ProviderExecutionStatus = "quota"
	ProviderExecutionStatusRateLimit              ProviderExecutionStatus = "rate_limit"
	ProviderExecutionStatusSecurityViolation      ProviderExecutionStatus = "security_violation"
	ProviderExecutionStatusMutationViolation      ProviderExecutionStatus = "mutation_violation"
	ProviderExecutionStatusConfigurationViolation ProviderExecutionStatus = "configuration_violation"
	ProviderExecutionStatusArtifactFailure        ProviderExecutionStatus = "artifact_failure"
	ProviderExecutionStatusCancelled              ProviderExecutionStatus = "cancelled"
	ProviderExecutionStatusInternalFailure        ProviderExecutionStatus = "internal_failure"
)

func (status ProviderExecutionStatus) Valid() bool {
	switch status {
	case ProviderExecutionStatusSucceeded, ProviderExecutionStatusUnavailable, ProviderExecutionStatusTimedOut, ProviderExecutionStatusAuthentication, ProviderExecutionStatusQuota, ProviderExecutionStatusRateLimit, ProviderExecutionStatusSecurityViolation, ProviderExecutionStatusMutationViolation, ProviderExecutionStatusConfigurationViolation, ProviderExecutionStatusArtifactFailure, ProviderExecutionStatusCancelled, ProviderExecutionStatusInternalFailure:
		return true
	default:
		return false
	}
}
func (status ProviderExecutionStatus) FailureClass() domain.FailureClass {
	switch status {
	case ProviderExecutionStatusUnavailable:
		return domain.FailureProviderUnavailable
	case ProviderExecutionStatusTimedOut:
		return domain.FailureTimeout
	case ProviderExecutionStatusAuthentication:
		return domain.FailureAuthentication
	case ProviderExecutionStatusQuota:
		return domain.FailureQuota
	case ProviderExecutionStatusRateLimit:
		return domain.FailureRateLimit
	case ProviderExecutionStatusSecurityViolation, ProviderExecutionStatusMutationViolation:
		return domain.FailureSecurityPolicy
	case ProviderExecutionStatusConfigurationViolation:
		return domain.FailureConfiguration
	case ProviderExecutionStatusArtifactFailure:
		return domain.FailureArtifact
	case ProviderExecutionStatusCancelled:
		return domain.FailureCancelled
	case ProviderExecutionStatusInternalFailure:
		return domain.FailureInternal
	default:
		return ""
	}
}

type NativeHomeLaunchAuthority struct {
	path          string
	device, inode uint64
	effectiveUID  uint32
}

func NewNativeHomeLaunchAuthority(path string, device, inode uint64, effectiveUID uint32) (NativeHomeLaunchAuthority, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || device == 0 || inode == 0 {
		return NativeHomeLaunchAuthority{}, fmt.Errorf("native home launch authority: invalid identity")
	}
	return NativeHomeLaunchAuthority{path: path, device: device, inode: inode, effectiveUID: effectiveUID}, nil
}
func (authority NativeHomeLaunchAuthority) Valid() bool {
	_, err := NewNativeHomeLaunchAuthority(authority.path, authority.device, authority.inode, authority.effectiveUID)
	return err == nil
}
func (authority NativeHomeLaunchAuthority) Path() string         { return authority.path }
func (authority NativeHomeLaunchAuthority) Device() uint64       { return authority.device }
func (authority NativeHomeLaunchAuthority) Inode() uint64        { return authority.inode }
func (authority NativeHomeLaunchAuthority) EffectiveUID() uint32 { return authority.effectiveUID }

type StagedOutputReceipt struct {
	sha256     string
	byteLength int64
}

func NewStagedOutputReceipt(sha256 string, byteLength int64) (StagedOutputReceipt, error) {
	if err := validateSHA256(sha256); err != nil {
		return StagedOutputReceipt{}, fmt.Errorf("staged output receipt: invalid SHA-256: %w", err)
	}
	if byteLength <= 0 {
		return StagedOutputReceipt{}, fmt.Errorf("staged output receipt: byte length must be positive")
	}
	return StagedOutputReceipt{sha256: sha256, byteLength: byteLength}, nil
}
func (receipt StagedOutputReceipt) SHA256() string    { return receipt.sha256 }
func (receipt StagedOutputReceipt) ByteLength() int64 { return receipt.byteLength }
func (receipt StagedOutputReceipt) Valid() bool {
	_, err := NewStagedOutputReceipt(receipt.sha256, receipt.byteLength)
	return err == nil
}

type ProviderExecutionObservation struct {
	status                     ProviderExecutionStatus
	invocation                 ProviderInvocation
	processObservation         ProcessObservation
	hasProcess                 bool
	result                     ProviderResult
	hasResult                  bool
	diagnosticCode             string
	primaryCause, cleanupCause domain.RuntimeDiagnosticCause
	stagedRejection            StagedOutputRejection
	stdout, stderr             []byte
	resultIsolated             bool
	outputTransport            ProviderOutputTransport
	stagedOutput               StagedOutputReceipt
	hasStagedOutput            bool
}
type StagedOutputRejection string

const (
	StagedOutputMissing                  StagedOutputRejection = "staged_output_missing"
	StagedOutputEmpty                    StagedOutputRejection = "staged_output_empty"
	StagedOutputInvalidText              StagedOutputRejection = "staged_output_invalid_text"
	StagedOutputCompletionMarkerMissing  StagedOutputRejection = "staged_output_completion_marker_missing"
	StagedOutputCompletionMarkerMismatch StagedOutputRejection = "staged_output_completion_marker_mismatch"
	StagedOutputCompletionMarkerInBody   StagedOutputRejection = "staged_output_completion_marker_in_body"
	StagedOutputCompletionMarkerUnbound  StagedOutputRejection = "staged_output_completion_marker_unbound"
	StagedOutputInvalidReceipt           StagedOutputRejection = "staged_output_invalid_receipt"
)

func (reason StagedOutputRejection) cause() domain.RuntimeDiagnosticCause {
	switch reason {
	case StagedOutputMissing:
		return domain.DiagnosticCauseProviderOutputFileMissing
	case StagedOutputEmpty, StagedOutputInvalidText, StagedOutputCompletionMarkerMissing, StagedOutputCompletionMarkerMismatch, StagedOutputCompletionMarkerInBody, StagedOutputCompletionMarkerUnbound, StagedOutputInvalidReceipt:
		return domain.DiagnosticCauseProviderOutputFileInvalid
	default:
		return ""
	}
}
func (observation ProviderExecutionObservation) WithStagedOutputRejection(reason StagedOutputRejection) (ProviderExecutionObservation, error) {
	if !observation.hasProcess || observation.status != ProviderExecutionStatusArtifactFailure || reason.cause() == "" || reason.cause() != observation.primaryCause {
		return ProviderExecutionObservation{}, fmt.Errorf("provider execution observation: invalid staged output rejection")
	}
	observation.stagedRejection = reason
	return observation, nil
}
func (observation ProviderExecutionObservation) StagedOutputRejection() StagedOutputRejection {
	return observation.stagedRejection
}
func NewSuccessfulProviderExecutionObservation(invocation ProviderInvocation, result ProviderResult, processObservation ProcessObservation) (ProviderExecutionObservation, error) {
	return newSuccessfulProviderExecutionObservation(invocation, result, processObservation, false)
}
func NewIsolatedSuccessfulProviderExecutionObservation(invocation ProviderInvocation, result ProviderResult, processObservation ProcessObservation) (ProviderExecutionObservation, error) {
	return newSuccessfulProviderExecutionObservation(invocation, result, processObservation, true)
}
func NewStagedFileSuccessfulProviderExecutionObservation(invocation ProviderInvocation, result ProviderResult, processObservation ProcessObservation, receipt StagedOutputReceipt) (ProviderExecutionObservation, error) {
	observation, err := newSuccessfulProviderExecutionObservation(invocation, result, processObservation, true)
	if err != nil {
		return ProviderExecutionObservation{}, err
	}
	observation.outputTransport = ProviderOutputTransportStagedFile
	observation.stagedOutput = receipt
	observation.hasStagedOutput = true
	if err := observation.Validate(); err != nil {
		return ProviderExecutionObservation{}, err
	}
	return observation, nil
}
func newSuccessfulProviderExecutionObservation(invocation ProviderInvocation, result ProviderResult, processObservation ProcessObservation, resultIsolated bool) (ProviderExecutionObservation, error) {
	canonicalInvocation, err := canonicalProviderInvocation(invocation)
	if err != nil {
		return ProviderExecutionObservation{}, fmt.Errorf("provider execution observation: invalid invocation: %w", err)
	}
	canonicalResult, err := canonicalProviderResult(result)
	if err != nil {
		return ProviderExecutionObservation{}, fmt.Errorf("provider execution observation: invalid result: %w", err)
	}
	canonicalProcess, err := canonicalProcessObservation(processObservation)
	if err != nil {
		return ProviderExecutionObservation{}, fmt.Errorf("provider execution observation: invalid process observation: %w", err)
	}
	observation := ProviderExecutionObservation{status: ProviderExecutionStatusSucceeded, invocation: canonicalInvocation, processObservation: canonicalProcess, hasProcess: true, result: canonicalResult, hasResult: true, stdout: canonicalProcess.stdout, stderr: canonicalProcess.stderr, resultIsolated: resultIsolated}
	if err := observation.Validate(); err != nil {
		return ProviderExecutionObservation{}, err
	}
	return observation, nil
}
func NewFailedProviderExecutionObservationWithCause(status ProviderExecutionStatus, invocation ProviderInvocation, processObservation ProcessObservation, diagnosticCode string, cause, cleanupCause domain.RuntimeDiagnosticCause) (ProviderExecutionObservation, error) {
	return newFailedProviderExecutionObservationWithCause(status, invocation, processObservation, diagnosticCode, cause, cleanupCause)
}
func newFailedProviderExecutionObservationWithCause(status ProviderExecutionStatus, invocation ProviderInvocation, processObservation ProcessObservation, diagnosticCode string, cause, cleanupCause domain.RuntimeDiagnosticCause) (ProviderExecutionObservation, error) {
	canonicalInvocation, err := canonicalProviderInvocation(invocation)
	if err != nil {
		return ProviderExecutionObservation{}, fmt.Errorf("provider execution observation: invalid invocation: %w", err)
	}
	canonicalProcess, err := canonicalProcessObservation(processObservation)
	if err != nil {
		return ProviderExecutionObservation{}, fmt.Errorf("provider execution observation: invalid process observation: %w", err)
	}
	observation := ProviderExecutionObservation{status: status, invocation: canonicalInvocation, processObservation: canonicalProcess, hasProcess: true, diagnosticCode: diagnosticCode, primaryCause: cause, cleanupCause: cleanupCause, stdout: canonicalProcess.stdout, stderr: canonicalProcess.stderr}
	if err := observation.Validate(); err != nil {
		return ProviderExecutionObservation{}, err
	}
	return observation, nil
}
func NewPartialFailedProviderExecutionObservation(status ProviderExecutionStatus, invocation ProviderInvocation, stdout, stderr []byte, diagnosticCode string, cause, cleanupCause domain.RuntimeDiagnosticCause) (ProviderExecutionObservation, error) {
	canonicalInvocation, err := canonicalProviderInvocation(invocation)
	if err != nil {
		return ProviderExecutionObservation{}, fmt.Errorf("provider execution observation: invalid invocation: %w", err)
	}
	observation := ProviderExecutionObservation{status: status, invocation: canonicalInvocation, diagnosticCode: diagnosticCode, primaryCause: cause, cleanupCause: cleanupCause, stdout: cloneBytes(stdout), stderr: cloneBytes(stderr)}
	if err := observation.Validate(); err != nil {
		return ProviderExecutionObservation{}, err
	}
	return observation, nil
}
func (observation ProviderExecutionObservation) Status() ProviderExecutionStatus {
	return observation.status
}
func (observation ProviderExecutionObservation) Succeeded() bool {
	return observation.status == ProviderExecutionStatusSucceeded
}
func (observation ProviderExecutionObservation) Invocation() ProviderInvocation {
	invocation, err := canonicalProviderInvocation(observation.invocation)
	if err != nil {
		return ProviderInvocation{}
	}
	invocation.packet = invocation.packet.withOwnedBytes()
	return invocation
}
func (observation ProviderExecutionObservation) ProcessObservation() ProcessObservation {
	return cloneProcessObservation(observation.processObservation)
}
func (observation ProviderExecutionObservation) AvailableProcessObservation() (ProcessObservation, bool) {
	if !observation.hasProcess {
		return ProcessObservation{}, false
	}
	return cloneProcessObservation(observation.processObservation), true
}
func (observation ProviderExecutionObservation) Termination() ProcessTermination {
	return observation.processObservation.Termination()
}
func (observation ProviderExecutionObservation) FinalTermination() (ProcessFinalTermination, bool) {
	return observation.processObservation.FinalTermination()
}
func (observation ProviderExecutionObservation) SignalRequests() []ProcessGroupSignalRequestReceipt {
	return observation.processObservation.SignalRequests()
}
func (observation ProviderExecutionObservation) ProcessGroupAbsent() bool {
	return observation.processObservation.ProcessGroupAbsent()
}
func (observation ProviderExecutionObservation) ExitCode() (int, bool) {
	return observation.processObservation.ExitCode()
}
func (observation ProviderExecutionObservation) StartedAt() time.Time {
	return observation.processObservation.StartedAt()
}
func (observation ProviderExecutionObservation) EndedAt() time.Time {
	return observation.processObservation.EndedAt()
}
func (observation ProviderExecutionObservation) StdinWriteReceipt() StdinWriteReceipt {
	return observation.processObservation.StdinWriteReceipt()
}
func (observation ProviderExecutionObservation) StdinByteLength() int64 {
	return observation.processObservation.StdinWriteReceipt().IntendedByteLength()
}
func (observation ProviderExecutionObservation) CompleteStdinSHA256() string {
	return observation.processObservation.StdinWriteReceipt().SHA256()
}
func (observation ProviderExecutionObservation) Result() (ProviderResult, bool) {
	if !observation.hasResult {
		return ProviderResult{}, false
	}
	result, err := canonicalProviderResult(observation.result)
	return result, err == nil
}
func (observation ProviderExecutionObservation) OutputTransport() ProviderOutputTransport {
	if observation.outputTransport == "" {
		return ProviderOutputTransportStdout
	}
	return observation.outputTransport
}
func (observation ProviderExecutionObservation) StagedOutputReceipt() (StagedOutputReceipt, bool) {
	return observation.stagedOutput, observation.hasStagedOutput
}
func (observation ProviderExecutionObservation) Stdout() []byte {
	return cloneBytes(observation.stdout)
}
func (observation ProviderExecutionObservation) Stderr() []byte {
	return cloneBytes(observation.stderr)
}
func (observation ProviderExecutionObservation) DiagnosticCode() string {
	return observation.diagnosticCode
}
func (observation ProviderExecutionObservation) PrimaryCause() domain.RuntimeDiagnosticCause {
	return observation.primaryCause
}
func (observation ProviderExecutionObservation) CleanupCause() (domain.RuntimeDiagnosticCause, bool) {
	return observation.cleanupCause, observation.cleanupCause != ""
}
func (observation ProviderExecutionObservation) FailureClass() domain.FailureClass {
	return observation.status.FailureClass()
}
func (observation ProviderExecutionObservation) Validate() error {
	if !observation.status.Valid() {
		return fmt.Errorf("provider execution observation: invalid status")
	}
	canonicalInvocation, err := canonicalProviderInvocation(observation.invocation)
	if err != nil {
		return fmt.Errorf("provider execution observation: invalid invocation: %w", err)
	}
	var canonicalProcess ProcessObservation
	if observation.hasProcess {
		canonicalProcess, err = canonicalProcessObservation(observation.processObservation)
		if err != nil {
			return fmt.Errorf("provider execution observation: invalid process observation: %w", err)
		}
	} else if observation.processObservation.Valid() {
		return fmt.Errorf("provider execution observation: unmarked process observation")
	}
	if observation.hasProcess {
		if err := validateProviderExecutionStdinReceipt(canonicalInvocation, canonicalProcess); err != nil {
			return fmt.Errorf("provider execution observation: %w", err)
		}
		if !bytes.Equal(observation.stdout, canonicalProcess.stdout) || !bytes.Equal(observation.stderr, canonicalProcess.stderr) {
			return fmt.Errorf("provider execution observation: streams do not match process observation")
		}
	}
	if err := observation.validateOutputTransport(); err != nil {
		return fmt.Errorf("provider execution observation: %w", err)
	}
	if observation.Succeeded() {
		if !observation.hasProcess {
			return fmt.Errorf("provider execution observation: successful status requires process observation")
		}
		transport, hasTransport := canonicalProcess.ProviderPacketTransportReceipt()
		if hasTransport && transport.Channel() == ProviderPacketChannelTerminal {
			if !canonicalProcess.TerminalSessionCompleted() {
				return fmt.Errorf("provider execution observation: successful terminal status requires a completed terminal process observation")
			}
		} else if !canonicalProcess.Succeeded() {
			return fmt.Errorf("provider execution observation: successful status requires a successful process observation")
		}
		if !observation.hasResult {
			return fmt.Errorf("provider execution observation: successful status requires a result")
		}
		if observation.diagnosticCode != "" {
			return fmt.Errorf("provider execution observation: successful status must not have a diagnostic code")
		}
		if observation.primaryCause != "" || observation.cleanupCause != "" {
			return fmt.Errorf("provider execution observation: successful status must not have a cause")
		}
		result, err := canonicalProviderResult(observation.result)
		if err != nil {
			return fmt.Errorf("provider execution observation: invalid result: %w", err)
		}
		if result.InputIdentity() != canonicalInvocation.InputIdentity() {
			return fmt.Errorf("provider execution observation: result input identity does not match invocation")
		}
		if hasTransport {
			if transport.Channel() == ProviderPacketChannelStdin && !canonicalProcess.StdinWriteReceipt().Complete() {
				return fmt.Errorf("provider execution observation: successful status requires complete packet transport")
			}
		} else if !canonicalProcess.StdinWriteReceipt().Complete() {
			return fmt.Errorf("provider execution observation: successful legacy stdin transport must be complete")
		}
		if !observation.resultIsolated && !bytes.Equal(result.stdout, canonicalProcess.stdout) {
			return fmt.Errorf("provider execution observation: result stdout does not match process stdout")
		}
		return nil
	}
	if observation.hasResult || !providerResultIsZero(observation.result) {
		return fmt.Errorf("provider execution observation: failed status must not have a result")
	}
	if observation.resultIsolated {
		return fmt.Errorf("provider execution observation: failed status must not have an isolated result")
	}
	if !validProviderExecutionDiagnosticCode(observation.diagnosticCode) {
		return fmt.Errorf("provider execution observation: diagnostic code must be non-empty and safe")
	}
	if !observation.primaryCause.Valid() {
		return fmt.Errorf("provider execution observation: failed status requires a typed cause")
	}
	if observation.cleanupCause != "" && observation.cleanupCause != domain.DiagnosticCauseProcessGroupCleanupFailed {
		return fmt.Errorf("provider execution observation: invalid cleanup cause")
	}
	if observation.FailureClass() == "" {
		return fmt.Errorf("provider execution observation: failed status has no failure class")
	}
	if observation.hasProcess && !providerExecutionStatusMatchesProcessObservation(observation.status, canonicalProcess) {
		if !(observation.status == ProviderExecutionStatusSecurityViolation && (providerSecurityCauseMayOverrideTermination(observation.primaryCause) || observation.cleanupCause == domain.DiagnosticCauseProcessGroupCleanupFailed)) {
			return fmt.Errorf("provider execution observation: status does not match process termination")
		}
	}
	return nil
}
func providerSecurityCauseMayOverrideTermination(cause domain.RuntimeDiagnosticCause) bool {
	switch cause {
	case domain.DiagnosticCauseTransportVerificationFailed, domain.DiagnosticCausePromptFilePreStartFailed, domain.DiagnosticCausePromptFilePostEndFailed, domain.DiagnosticCauseTransportReceiptMismatch, domain.DiagnosticCauseLifecycleReceiptInvalid, domain.DiagnosticCauseOutputFrameMismatch, domain.DiagnosticCauseSignalReceiptMismatch, domain.DiagnosticCauseWorkspaceRevalidationFailed, domain.DiagnosticCauseProviderOutputStagingViolation, domain.DiagnosticCauseProcessGroupCleanupFailed:
		return true
	default:
		return false
	}
}
func (observation ProviderExecutionObservation) validateOutputTransport() error {
	transport := observation.OutputTransport()
	if !transport.Valid() {
		return fmt.Errorf("invalid output transport")
	}
	if transport != ProviderOutputTransportStagedFile {
		if observation.hasStagedOutput || observation.stagedOutput != (StagedOutputReceipt{}) {
			return fmt.Errorf("stdout transport must not have a staged output receipt")
		}
		return nil
	}
	if !observation.hasResult {
		return fmt.Errorf("staged file transport requires a result")
	}
	if !observation.resultIsolated {
		return fmt.Errorf("staged file transport requires an isolated result")
	}
	if !observation.hasStagedOutput || !observation.stagedOutput.Valid() {
		return fmt.Errorf("staged file transport requires a valid staged output receipt")
	}
	stdout := observation.result.Stdout()
	if observation.stagedOutput.ByteLength() != int64(len(stdout)) {
		return fmt.Errorf("staged output receipt byte length does not match the result")
	}
	if observation.stagedOutput.SHA256() != sha256Identifier(stdout) {
		return fmt.Errorf("staged output receipt digest does not match the result")
	}
	return nil
}

type ProviderOutputStagingLocator interface {
	ProviderOutputStagingDestination(providerInstance string, attemptID domain.AttemptID, purpose ProviderInvocationPurpose) (StagedOutputDestination, ProviderOutputTransport, bool)
}
type ObservedReviewProvider interface {
	Observe(context.Context, ProviderInvocation) (ProviderExecutionObservation, error)
}

func canonicalProviderInvocation(invocation ProviderInvocation) (ProviderInvocation, error) {
	canonical, err := canonicalProviderInvocationIdentity(invocation)
	if err != nil {
		return ProviderInvocation{}, err
	}
	destination, ok := invocation.StagedOutputDestination()
	if !ok {
		return canonical, nil
	}
	return withStagedOutputDestination(canonical, destination)
}
func canonicalProviderInvocationIdentity(invocation ProviderInvocation) (ProviderInvocation, error) {
	if execution, live := invocation.LiveExecution(); live {
		if !execution.Valid() || invocation.hasWorkspace || invocation.hasStagedOutput {
			return ProviderInvocation{}, fmt.Errorf("provider invocation live authority changed")
		}
		canonical, err := NewProviderInvocationWithPacket(invocation.Role(), invocation.ProviderInstance(), invocation.AttemptID(), invocation.Purpose(), invocation.Packet(), invocation.SourceInvocationID(), invocation.ExecutionInvocationID())
		if err != nil {
			return ProviderInvocation{}, err
		}
		canonical.liveExecution, canonical.hasLiveExecution = execution, true
		return canonical, nil
	}
	if workspace, ok := invocation.ExecutionWorkspace(); ok {
		storedIdentity, hasStoredIdentity := invocation.WorkspaceSnapshotIdentity()
		if !hasStoredIdentity || workspace.WorkspaceSnapshotIdentity() != storedIdentity {
			return ProviderInvocation{}, fmt.Errorf("provider invocation workspace identity changed")
		}
		return NewProviderInvocationWithPacketInWorkspace(invocation.Role(), invocation.ProviderInstance(), invocation.AttemptID(), invocation.Purpose(), invocation.Packet(), invocation.SourceInvocationID(), invocation.ExecutionInvocationID(), workspace)
	}
	return NewProviderInvocationWithPacket(invocation.Role(), invocation.ProviderInstance(), invocation.AttemptID(), invocation.Purpose(), invocation.Packet(), invocation.SourceInvocationID(), invocation.ExecutionInvocationID())
}
func canonicalProviderResult(result ProviderResult) (ProviderResult, error) {
	return NewProviderResultForInput(result.stdout, result.inputIdentity)
}
func canonicalProcessObservation(observation ProcessObservation) (ProcessObservation, error) {
	if lifecycle, ok := observation.LifecycleReceipt(); ok {
		if receipt, hasTransport := observation.ProviderPacketTransportReceipt(); hasTransport {
			return NewStartedProviderProcessObservation(observation.stdout, observation.stderr, observation.Termination(), observation.StdinWriteReceipt(), receipt, lifecycle, observation.StartedAt(), observation.EndedAt())
		}
		return NewStartedProcessObservation(observation.stdout, observation.stderr, observation.Termination(), observation.StdinWriteReceipt(), lifecycle, observation.StartedAt(), observation.EndedAt())
	}
	var exitCode *int
	if value, ok := observation.ExitCode(); ok {
		exitCode = &value
	}
	var signals []ProcessSignal
	if number, name, ok := observation.Signal(); ok {
		signal, err := NewProcessSignal(number, name)
		if err != nil {
			return ProcessObservation{}, fmt.Errorf("invalid process signal: %w", err)
		}
		signals = []ProcessSignal{signal}
	}
	if receipt, ok := observation.ProviderPacketTransportReceipt(); ok {
		return NewProviderProcessObservation(observation.stdout, observation.stderr, exitCode, observation.Termination(), observation.StdinWriteReceipt(), receipt, observation.StartedAt(), observation.EndedAt(), signals...)
	}
	return NewProcessObservation(observation.stdout, observation.stderr, exitCode, observation.Termination(), observation.StdinWriteReceipt(), observation.StartedAt(), observation.EndedAt(), signals...)
}
func cloneProcessObservation(observation ProcessObservation) ProcessObservation {
	clone, err := canonicalProcessObservation(observation)
	if err != nil {
		return ProcessObservation{}
	}
	return clone
}
func validateProviderExecutionStdinReceipt(invocation ProviderInvocation, processObservation ProcessObservation) error {
	receipt := processObservation.StdinWriteReceipt()
	transport, hasTransport := processObservation.ProviderPacketTransportReceipt()
	if !hasTransport {
		switch processObservation.Termination() {
		case ProcessTerminationStartFailed, ProcessTerminationStartUnavailable, ProcessTerminationStartConfiguration, ProcessTerminationStartSecurity:
			if receipt.WrittenByteCount() != 0 {
				return fmt.Errorf("legacy stdin receipt claims delivery before process start")
			}
			if receipt.IntendedByteLength() == 0 && receipt.Complete() && receipt.SHA256() == providerPacketDigest(nil) {
				return nil
			}
			if receipt.Complete() {
				return fmt.Errorf("legacy stdin receipt claims complete non-empty delivery before process start")
			}
		}
		if receipt.IntendedByteLength() != int64(invocation.InputIdentity().ByteLength()) {
			return fmt.Errorf("legacy stdin receipt intended length does not match packet")
		}
		writtenByteCount := receipt.WrittenByteCount()
		packet := invocation.packet.bytes
		if writtenByteCount < 0 || writtenByteCount > int64(len(packet)) || receipt.SHA256() != providerPacketDigest(packet[:int(writtenByteCount)]) {
			return fmt.Errorf("legacy stdin receipt digest does not match written packet prefix")
		}
		return nil
	}
	if transport.PacketIdentity() != invocation.InputIdentity() {
		return fmt.Errorf("transport packet identity does not match invocation")
	}
	switch transport.Channel() {
	case ProviderPacketChannelStdin:
		if receipt.IntendedByteLength() != int64(invocation.InputIdentity().ByteLength()) {
			return fmt.Errorf("stdin receipt intended length does not match packet")
		}
		writtenByteCount := receipt.WrittenByteCount()
		packet := invocation.packet.bytes
		if receipt.SHA256() != providerPacketDigest(packet[:int(writtenByteCount)]) {
			return fmt.Errorf("stdin receipt digest does not match written packet prefix")
		}
	case ProviderPacketChannelTerminal:
		if !transport.PreStartIdentity().Valid() || !transport.PostTerminationIdentity().Valid() || transport.PreStartIdentity() != transport.PostTerminationIdentity() {
			return fmt.Errorf("terminal transport receipt requires matching pre-start and post-teardown prompt digests")
		}
		if receipt.IntendedByteLength() != 0 || receipt.WrittenByteCount() != 0 || !receipt.Complete() || receipt.SHA256() != providerPacketDigest(nil) {
			return fmt.Errorf("terminal packet transport must have a complete empty stdin receipt")
		}
	default:
		if receipt.IntendedByteLength() != 0 || receipt.WrittenByteCount() != 0 || !receipt.Complete() || receipt.SHA256() != providerPacketDigest(nil) {
			return fmt.Errorf("non-stdin packet transport must have a complete empty stdin receipt")
		}
	}
	return nil
}
func providerExecutionStatusMatchesProcessObservation(status ProviderExecutionStatus, processObservation ProcessObservation) bool {
	terminalCompleted := processObservation.TerminalSessionCompleted()
	switch status {
	case ProviderExecutionStatusTimedOut:
		return processObservation.Termination() == ProcessTerminationTimedOut || (processObservation.Termination() == ProcessTerminationExited && processObservation.StdinWriteReceipt().Complete()) || terminalCompleted
	case ProviderExecutionStatusCancelled:
		return processObservation.Termination() == ProcessTerminationCancelled
	case ProviderExecutionStatusArtifactFailure:
		switch processObservation.Termination() {
		case ProcessTerminationStdinIncomplete:
			return true
		case ProcessTerminationExited:
			return processObservation.StdinWriteReceipt().Complete()
		default:
			return terminalCompleted
		}
	case ProviderExecutionStatusUnavailable:
		return processObservation.Termination() == ProcessTerminationStartUnavailable || (processObservation.Termination() == ProcessTerminationExited && processObservation.StdinWriteReceipt().Complete()) || terminalCompleted
	case ProviderExecutionStatusSecurityViolation:
		switch processObservation.Termination() {
		case ProcessTerminationStartSecurity, ProcessTerminationResidualProcessGroup:
			return true
		case ProcessTerminationExited:
			return processObservation.StdinWriteReceipt().Complete()
		default:
			return terminalCompleted
		}
	case ProviderExecutionStatusConfigurationViolation:
		switch processObservation.Termination() {
		case ProcessTerminationStartConfiguration:
			return true
		case ProcessTerminationExited:
			return processObservation.StdinWriteReceipt().Complete()
		default:
			return terminalCompleted
		}
	case ProviderExecutionStatusAuthentication, ProviderExecutionStatusQuota, ProviderExecutionStatusRateLimit, ProviderExecutionStatusMutationViolation:
		return (processObservation.Termination() == ProcessTerminationExited && processObservation.StdinWriteReceipt().Complete()) || terminalCompleted
	case ProviderExecutionStatusInternalFailure:
		return processObservation.Termination() == ProcessTerminationSignaled || processObservation.Termination() == ProcessTerminationStartFailed || (processObservation.Termination() == ProcessTerminationExited && processObservation.StdinWriteReceipt().Complete()) || terminalCompleted
	default:
		return false
	}
}
func (observation ProcessObservation) TerminalSessionCompleted() bool {
	if !observation.Valid() || !observation.ProcessGroupAbsent() || (!observation.stdinWriteReceipt.Valid() || !observation.stdinWriteReceipt.Complete()) {
		return false
	}
	transport, ok := observation.ProviderPacketTransportReceipt()
	if !ok || !transport.Valid() || transport.Channel() != ProviderPacketChannelTerminal {
		return false
	}
	if observation.terminalTeardownCompleted() {
		return true
	}
	if observation.Termination() != ProcessTerminationExited || len(observation.SignalRequests()) != 0 {
		return false
	}
	exitCode, exited := observation.ExitCode()
	return exited && exitCode == 0
}
func (observation ProcessObservation) terminalTeardownCompleted() bool {
	switch observation.Termination() {
	case ProcessTerminationSignaled, ProcessTerminationExited:
	default:
		return false
	}
	transport, ok := observation.ProviderPacketTransportReceipt()
	if !ok || !transport.Valid() || transport.Channel() != ProviderPacketChannelTerminal {
		return false
	}
	lifecycle, ok := observation.LifecycleReceipt()
	if !ok || !lifecycle.Valid() || !lifecycle.ProcessGroupAbsent() {
		return false
	}
	requests := lifecycle.SignalRequests()
	if len(requests) == 0 {
		return false
	}
	for _, request := range requests {
		switch request.Reason() {
		case ProcessGroupSignalRequestTerminalTeardown, ProcessGroupSignalRequestTerminalTeardownEscalation:
		default:
			return false
		}
	}
	final := lifecycle.FinalTermination()
	switch observation.Termination() {
	case ProcessTerminationSignaled:
		sig, ok := final.Signal()
		if !ok {
			return false
		}
		for _, request := range requests {
			if request.Signal() == sig {
				return true
			}
		}
		return false
	case ProcessTerminationExited:
		_, ok := final.ExitCode()
		return ok
	default:
		return false
	}
}
func providerResultIsZero(result ProviderResult) bool {
	return result.stdout == nil && !result.inputIdentity.Valid()
}
func validProviderExecutionDiagnosticCode(value string) bool {
	if len(value) == 0 || len(value) > 64 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for index := 1; index < len(value); index++ {
		character := value[index]
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '_' {
			continue
		}
		return false
	}
	return true
}

type ProviderRuntimeDefinition interface {
	Family() string
	Instance() string
	Version() string
	Executable() string
	ExecutableSHA256() string
	Launcher() string
	LauncherSHA256() string
	ZCodeProviderConfig() string
	ZCodeProviderConfigSHA256() string
	ApplicationVersion() string
	ApplicationMetadata() string
	ApplicationMetadataSHA256() string
	ProfileGeneration() string
	RuntimeSafetyPolicyIdentity() string
	ProfileID() string
	Timeout() time.Duration
	FamilyQualificationKey() string
}
type ProviderRuntimeSpec struct {
	Family, Instance, Version, Executable, ExecutableSHA256, Launcher, LauncherSHA256, ZCodeProviderConfig, ZCodeProviderConfigSHA256, ApplicationVersion string
	ApplicationMetadata, ApplicationMetadataSHA256, ProfileID, ProfileGeneration, RuntimeSafetyPolicyIdentity, ZCodeModel, ZCodeReasoningEffort           string
	ZCodeCompanion                                                                                                                                        ZCodeCompanionObservation
	GrokModel, GrokReasoningEffort                                                                                                                        string
	Timeout                                                                                                                                               time.Duration
}
type ProviderRuntimeBuilder interface {
	RuntimeSafetyPolicyIdentity(string) (string, error)
	BuildProductionRuntime(ProviderRuntimeSpec) (ProviderRuntimeDefinition, error)
}
type ProviderQualificationNamespace interface {
	ProviderInstance() string
	Generation() string
	Environment() []EnvironmentVariable
	RuntimeSafetyPolicyIdentity() string
	ValidateForSpawn() error
	NativeHomeLaunchAuthority() (NativeHomeLaunchAuthority, bool)
}
type ProviderQualificationFixtureLease interface {
	Role() domain.Role
	WorkspaceSnapshotIdentity() WorkspaceSnapshotIdentity
	Validate() error
	DrainTerminal(context.Context) (QualificationWorkspaceTerminalReceipt, error)
}
type ProviderQualificationFixtureFactory interface {
	Acquire(context.Context, domain.Role) (ProviderQualificationFixtureLease, error)
}
type ProviderOfflineProbeRequest struct {
	Definition ProviderRuntimeDefinition
	Namespace  ProviderQualificationNamespace
	Now        time.Time
}
type ProviderOfflineProbeResult struct {
	VersionArgv []string
	Version     string
}
type ProviderOfflineProbe interface {
	AdmitProviderOffline(context.Context, ProviderOfflineProbeRequest) (ProviderOfflineProbeResult, error)
}
type ProviderCurrentProbeReceipt struct {
	Kind, EvidenceID string
	ExpiresAt        time.Time
}
type ProviderCurrentProbeRequest struct {
	Definition   ProviderRuntimeDefinition
	Namespace    ProviderQualificationNamespace
	Fixture      ProviderQualificationFixtureLease
	RoleFixtures []ProviderQualificationFixtureLease
	Now          time.Time
	TTL          time.Duration
}
type ProviderCurrentProbeResult struct {
	VersionArgv []string
	Version     string
	Receipts    []ProviderCurrentProbeReceipt
}
type ProviderCurrentProbe interface {
	QualifyProviderCurrent(context.Context, ProviderCurrentProbeRequest) (ProviderCurrentProbeResult, error)
}
type ProviderQualificationRegistry interface {
	ObservedReviewProvider
	QualificationNamespace(string) (ProviderQualificationNamespace, bool)
	Close(context.Context) (ProviderRunTerminalReceipt, error)
}
type ProviderQualificationRegistryFactory interface {
	NewProviderQualificationRegistry(context.Context, []ProviderRuntimeDefinition) (ProviderQualificationRegistry, error)
	RegistryFromConstructionError(error) (ProviderQualificationRegistry, bool)
}
type ProviderQualificationRejection struct {
	Class  domain.FailureClass
	Reason string
	Cause  error
}

func (rejection *ProviderQualificationRejection) Error() string {
	return "provider qualification rejected"
}
func (rejection *ProviderQualificationRejection) Unwrap() error { return rejection.Cause }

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
		case interface {
			Unwrap() []error
		}:
			for _, child := range cause.Unwrap() {
				walk(child)
			}
		case interface {
			Unwrap() error
		}:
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

type ZCodeCompanionObservation struct {
	Executable, ExecutableSHA256, PackageSHA256, Version, AppVersion, AppBundle, BundleOverride, MinimumAppVersion string
	DesktopBelowMinimum                                                                                            bool
}

func (o ZCodeCompanionObservation) PackageVerified() bool {
	executable, execErr := NewAnchoredRoot(o.Executable)
	return execErr == nil && validLivePolicyRoot(executable) && validateSHA256(o.ExecutableSHA256) == nil && validateRawSHA256(o.PackageSHA256) == nil
}
func (o ZCodeCompanionObservation) Valid() bool {
	bundle, bundleErr := NewAnchoredRoot(o.AppBundle)
	return o.PackageVerified() && bundleErr == nil && validLivePolicyRoot(bundle) && (o.BundleOverride == "" || o.BundleOverride == o.AppBundle) && o.Version != "" && o.AppVersion != "" && o.MinimumAppVersion != ""
}

type ZCodeCompanionObserver interface {
	ObserveZCodeCompanion(context.Context, string, ...string) (ZCodeCompanionObservation, error)
}
type ProviderZCodeCompanionDefinition interface {
	ZCodeCompanion() ZCodeCompanionObservation
}

// QualificationProbeObservation is private process evidence, not admission or
// publication authority. The observer consumes it before the fixture is drained.
type QualificationProbeObservation struct {
	Provider        string
	Role            domain.Role
	Packet          []byte
	Version         ProcessObservation
	VersionError    error
	Capability      ProcessObservation
	CapabilityError error
	Err             error
}

type QualificationProbeObserver interface {
	ObserveQualificationProbe(context.Context, QualificationProbeObservation) error
}

type qualificationObserverKey struct{}

func WithQualificationProbeObserver(ctx context.Context, observer QualificationProbeObserver) context.Context {
	return context.WithValue(ctx, qualificationObserverKey{}, observer)
}

func ObserveQualificationProbe(ctx context.Context, observation QualificationProbeObservation) error {
	observer, ok := ctx.Value(qualificationObserverKey{}).(QualificationProbeObserver)
	if !ok {
		return nil
	}
	return observer.ObserveQualificationProbe(ctx, observation)
}
