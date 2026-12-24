package ports

import (
	"bytes"
	"context"

	"errors"
	"fmt"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"sort"
	"strings"
)

var (
	ErrPublicationRunNotFound    = errors.New("publication run not found")
	ErrExactPublicationRunAbsent = errors.New("exact publication run absent")
	ErrResumePinIntegrity        = errors.New("resume pin integrity could not be verified")
)

type PublicationRun struct {
	root      AnchoredRoot
	sessionID domain.SessionID
	runID     domain.RunID
}

func NewPublicationRun(root AnchoredRoot, sessionID domain.SessionID, runID domain.RunID) (PublicationRun, error) {
	run := PublicationRun{root: root, sessionID: sessionID, runID: runID}
	if err := run.validate(); err != nil {
		return PublicationRun{}, fmt.Errorf("publication run: %w", err)
	}
	return run, nil
}
func (run PublicationRun) Root() AnchoredRoot          { return run.root }
func (run PublicationRun) SessionID() domain.SessionID { return run.sessionID }
func (run PublicationRun) RunID() domain.RunID         { return run.runID }
func (run PublicationRun) Valid() bool                 { return run.validate() == nil }
func (run PublicationRun) validate() error {
	if !run.root.Valid() {
		return fmt.Errorf("invalid root")
	}
	if !validSessionID(run.sessionID) {
		return fmt.Errorf("invalid session ID")
	}
	if !validRunID(run.runID) {
		return fmt.Errorf("invalid run ID")
	}
	return nil
}

type ResolvePublicationRunRequest struct {
	root         AnchoredRoot
	runID        domain.RunID
	maxReadBytes int64
}

func NewResolvePublicationRunRequest(root AnchoredRoot, runID domain.RunID, maxReadBytes int64) (ResolvePublicationRunRequest, error) {
	request := ResolvePublicationRunRequest{root: root, runID: runID, maxReadBytes: maxReadBytes}
	if !request.root.Valid() || !validRunID(request.runID) || request.maxReadBytes <= 0 {
		return ResolvePublicationRunRequest{}, fmt.Errorf("resolve publication run request: invalid root, run ID, or read limit")
	}
	return request, nil
}
func (request ResolvePublicationRunRequest) Root() AnchoredRoot  { return request.root }
func (request ResolvePublicationRunRequest) RunID() domain.RunID { return request.runID }
func (request ResolvePublicationRunRequest) MaxReadBytes() int64 { return request.maxReadBytes }

type IssuedReviewID struct {
	reviewID                 domain.ReviewID
	validatedCandidateSHA256 string
}

func NewIssuedReviewID(reviewID domain.ReviewID, validatedCandidateSHA256 string) (IssuedReviewID, error) {
	issued := IssuedReviewID{reviewID: reviewID, validatedCandidateSHA256: validatedCandidateSHA256}
	if err := issued.validate(); err != nil {
		return IssuedReviewID{}, fmt.Errorf("issued review ID: %w", err)
	}
	return issued, nil
}
func (issued IssuedReviewID) ReviewID() domain.ReviewID { return issued.reviewID }
func (issued IssuedReviewID) ValidatedCandidateSHA256() string {
	return issued.validatedCandidateSHA256
}
func (issued IssuedReviewID) Valid() bool { return issued.validate() == nil }
func (issued IssuedReviewID) validate() error {
	if !validReviewID(issued.reviewID) {
		return fmt.Errorf("invalid review ID")
	}
	if err := validateSHA256(issued.validatedCandidateSHA256); err != nil {
		return fmt.Errorf("validated candidate SHA-256: %w", err)
	}
	return nil
}

type FinalReviewIdentity struct {
	reviewID domain.ReviewID
	path     SafeRelativePath
	sha256   string
}

func NewFinalReviewIdentity(reviewID domain.ReviewID, path SafeRelativePath, sha256 string) (FinalReviewIdentity, error) {
	identity := FinalReviewIdentity{reviewID: reviewID, path: path, sha256: sha256}
	if err := identity.validate(); err != nil {
		return FinalReviewIdentity{}, fmt.Errorf("final review identity: %w", err)
	}
	return identity, nil
}
func (identity FinalReviewIdentity) ReviewID() domain.ReviewID { return identity.reviewID }
func (identity FinalReviewIdentity) Path() SafeRelativePath    { return identity.path }
func (identity FinalReviewIdentity) SHA256() string            { return identity.sha256 }
func (identity FinalReviewIdentity) Valid() bool               { return identity.validate() == nil }
func (identity FinalReviewIdentity) validate() error {
	if !validReviewID(identity.reviewID) {
		return fmt.Errorf("invalid review ID")
	}
	if !identity.path.Valid() {
		return fmt.Errorf("invalid final path")
	}
	if err := validateSHA256(identity.sha256); err != nil {
		return fmt.Errorf("final SHA-256: %w", err)
	}
	return nil
}

type ImmutablePublicationArtifact struct {
	path   SafeRelativePath
	sha256 string
	bytes  []byte
	proven bool
}

func NewImmutablePublicationArtifact(path SafeRelativePath, sha256 string, bytes []byte) (ImmutablePublicationArtifact, error) {
	artifact := ImmutablePublicationArtifact{path: path, sha256: sha256, bytes: cloneBytes(bytes)}
	if err := artifact.validate(); err != nil {
		return ImmutablePublicationArtifact{}, fmt.Errorf("immutable publication artifact: %w", err)
	}
	artifact.proven = true
	return artifact, nil
}
func (artifact ImmutablePublicationArtifact) Path() SafeRelativePath { return artifact.path }
func (artifact ImmutablePublicationArtifact) SHA256() string         { return artifact.sha256 }
func (artifact ImmutablePublicationArtifact) Bytes() []byte          { return cloneBytes(artifact.bytes) }
func (artifact ImmutablePublicationArtifact) ByteLength() int        { return len(artifact.bytes) }
func (artifact ImmutablePublicationArtifact) Equal(other ImmutablePublicationArtifact) bool {
	return artifact.path == other.path && artifact.sha256 == other.sha256 && bytes.Equal(artifact.bytes, other.bytes)
}
func (artifact ImmutablePublicationArtifact) Valid() bool { return artifact.validate() == nil }
func (artifact ImmutablePublicationArtifact) validate() error {
	if !artifact.path.Valid() {
		return fmt.Errorf("invalid path")
	}
	if err := validateSHA256(artifact.sha256); err != nil {
		return fmt.Errorf("SHA-256: %w", err)
	}
	if len(artifact.bytes) == 0 {
		return fmt.Errorf("bytes must be non-empty")
	}
	if artifact.proven {
		return nil
	}
	if sha256Identifier(artifact.bytes) != artifact.sha256 {
		return fmt.Errorf("bytes do not match SHA-256")
	}
	return nil
}

type AttemptArtifactKind string

const (
	AttemptArtifactInitialCandidate   AttemptArtifactKind = "initial_candidate"
	AttemptArtifactRetryCandidate     AttemptArtifactKind = "retry_candidate"
	AttemptArtifactRepairedCandidate  AttemptArtifactKind = "repaired_candidate"
	AttemptArtifactExtractedCandidate AttemptArtifactKind = "extracted_candidate"
	AttemptArtifactStdout             AttemptArtifactKind = "stdout"
	AttemptArtifactStderr             AttemptArtifactKind = "stderr"
)

func (kind AttemptArtifactKind) Valid() bool {
	return kind == AttemptArtifactInitialCandidate || kind == AttemptArtifactRetryCandidate || kind == AttemptArtifactRepairedCandidate || kind == AttemptArtifactExtractedCandidate || kind == AttemptArtifactStdout || kind == AttemptArtifactStderr
}

type CapturedAttemptArtifact struct {
	kind             AttemptArtifactKind
	bytes            []byte
	securityRejected bool
}

func NewCapturedAttemptArtifact(kind AttemptArtifactKind, bytes []byte, securityRejected bool) (CapturedAttemptArtifact, error) {
	artifact := CapturedAttemptArtifact{kind: kind, bytes: cloneBytes(bytes), securityRejected: securityRejected}
	if !artifact.Valid() {
		return CapturedAttemptArtifact{}, fmt.Errorf("captured attempt artifact: invalid kind or bytes")
	}
	return artifact, nil
}
func (artifact CapturedAttemptArtifact) Kind() AttemptArtifactKind { return artifact.kind }
func (artifact CapturedAttemptArtifact) Bytes() []byte             { return cloneBytes(artifact.bytes) }
func (artifact CapturedAttemptArtifact) SecurityRejected() bool    { return artifact.securityRejected }
func (artifact CapturedAttemptArtifact) Valid() bool {
	if !artifact.kind.Valid() {
		return false
	}
	if artifact.securityRejected {
		return len(artifact.bytes) == 0
	}
	return len(artifact.bytes) > 0
}

type FinalReviewArtifact struct {
	identity FinalReviewIdentity
	bytes    []byte
	proven   bool
}

func NewFinalReviewArtifact(identity FinalReviewIdentity, bytes []byte) (FinalReviewArtifact, error) {
	artifact := FinalReviewArtifact{identity: identity, bytes: cloneBytes(bytes)}
	if err := artifact.validate(); err != nil {
		return FinalReviewArtifact{}, fmt.Errorf("final review artifact: %w", err)
	}
	artifact.proven = true
	return artifact, nil
}
func (artifact FinalReviewArtifact) Identity() FinalReviewIdentity { return artifact.identity }
func (artifact FinalReviewArtifact) Bytes() []byte                 { return cloneBytes(artifact.bytes) }
func (artifact FinalReviewArtifact) ByteLength() int               { return len(artifact.bytes) }
func (artifact FinalReviewArtifact) Equal(other FinalReviewArtifact) bool {
	return artifact.identity == other.identity && bytes.Equal(artifact.bytes, other.bytes)
}
func (artifact FinalReviewArtifact) Valid() bool { return artifact.validate() == nil }
func (artifact FinalReviewArtifact) validate() error {
	if !artifact.identity.Valid() {
		return fmt.Errorf("invalid identity")
	}
	if len(artifact.bytes) == 0 {
		return fmt.Errorf("bytes must be non-empty")
	}
	if artifact.proven {
		return nil
	}
	if sha256Identifier(artifact.bytes) != artifact.identity.sha256 {
		return fmt.Errorf("bytes do not match final SHA-256")
	}
	return nil
}

type RunSupportArtifactKind string

const (
	RunSupportArtifactCompositeMetadata   RunSupportArtifactKind = "composite_metadata"
	RunSupportArtifactSourceFinding       RunSupportArtifactKind = "source_finding"
	RunSupportArtifactExcerpt             RunSupportArtifactKind = "excerpt"
	RunSupportArtifactAttemptStatus       RunSupportArtifactKind = "attempt_status"
	RunSupportArtifactInitialCandidate    RunSupportArtifactKind = "initial_candidate"
	RunSupportArtifactRetryCandidate      RunSupportArtifactKind = "retry_candidate"
	RunSupportArtifactRepairedCandidate   RunSupportArtifactKind = "repaired_candidate"
	RunSupportArtifactExtractedCandidate  RunSupportArtifactKind = "extracted_candidate"
	RunSupportArtifactInvocationStdout    RunSupportArtifactKind = "invocation_stdout"
	RunSupportArtifactInvocationStderr    RunSupportArtifactKind = "invocation_stderr"
	RunSupportArtifactTargetBytes         RunSupportArtifactKind = "target_bytes"
	RunSupportArtifactTargetManifest      RunSupportArtifactKind = "target_manifest"
	RunSupportArtifactCaptureManifest     RunSupportArtifactKind = "capture_manifest"
	RunSupportArtifactCapturedArchive     RunSupportArtifactKind = "captured_archive"
	RunSupportArtifactCapturedBlob        RunSupportArtifactKind = "captured_blob"
	RunSupportArtifactArtistBrief         RunSupportArtifactKind = "artist_brief"
	RunSupportArtifactArtistVisuals       RunSupportArtifactKind = "artist_visual_assets"
	RunSupportArtifactPromptStdin         RunSupportArtifactKind = "prompt_stdin"
	RunSupportArtifactPromptManifest      RunSupportArtifactKind = "prompt_manifest"
	RunSupportArtifactSupportIndex        RunSupportArtifactKind = "support_index"
	RunSupportArtifactRoleReport          RunSupportArtifactKind = "role_report"
	RunSupportArtifactRecoveryManifest    RunSupportArtifactKind = "recovery_manifest"
	RunSupportArtifactRecoveryBlob        RunSupportArtifactKind = "recovery_blob"
	RunSupportArtifactRequirementsInput   RunSupportArtifactKind = "requirements_input"
	RunSupportArtifactRequirementsContent RunSupportArtifactKind = "requirements_content"
	RunSupportArtifactRequirements        RunSupportArtifactKind = "requirements"
	RunSupportArtifactSelectiveRecovery   RunSupportArtifactKind = "selective_recovery"
	RunSupportArtifactLiveOriginReceipt   RunSupportArtifactKind = "live_origin_receipt"
	RunSupportArtifactLiveSource          RunSupportArtifactKind = "live_source"
	RunSupportArtifactSourceImage         RunSupportArtifactKind = "source_image"
)

func (kind RunSupportArtifactKind) Valid() bool {
	switch kind {
	case RunSupportArtifactCompositeMetadata, RunSupportArtifactSourceFinding, RunSupportArtifactSelectiveRecovery, RunSupportArtifactLiveOriginReceipt, RunSupportArtifactExcerpt, RunSupportArtifactAttemptStatus, RunSupportArtifactInitialCandidate, RunSupportArtifactRetryCandidate, RunSupportArtifactRepairedCandidate, RunSupportArtifactExtractedCandidate, RunSupportArtifactInvocationStdout, RunSupportArtifactInvocationStderr, RunSupportArtifactTargetBytes, RunSupportArtifactTargetManifest, RunSupportArtifactCaptureManifest, RunSupportArtifactCapturedArchive, RunSupportArtifactCapturedBlob, RunSupportArtifactArtistBrief, RunSupportArtifactArtistVisuals, RunSupportArtifactPromptStdin, RunSupportArtifactPromptManifest, RunSupportArtifactSupportIndex, RunSupportArtifactRoleReport, RunSupportArtifactRecoveryManifest, RunSupportArtifactRecoveryBlob, RunSupportArtifactLiveSource, RunSupportArtifactSourceImage, RunSupportArtifactRequirements, RunSupportArtifactRequirementsInput, RunSupportArtifactRequirementsContent:
		return true
	default:
		return false
	}
}
func (kind RunSupportArtifactKind) IsVariableSized() bool {
	switch kind {
	case RunSupportArtifactRequirementsInput, RunSupportArtifactRequirementsContent, RunSupportArtifactCaptureManifest, RunSupportArtifactInvocationStdout, RunSupportArtifactInvocationStderr, RunSupportArtifactRecoveryBlob, RunSupportArtifactTargetBytes, RunSupportArtifactSourceImage, RunSupportArtifactTargetManifest, RunSupportArtifactCapturedArchive, RunSupportArtifactCapturedBlob, RunSupportArtifactArtistBrief, RunSupportArtifactArtistVisuals, RunSupportArtifactPromptStdin, RunSupportArtifactSupportIndex:
		return true
	default:
		return false
	}
}

type PersistAuxiliaryArtifactRequest struct {
	run      PublicationRun
	artifact ImmutablePublicationArtifact
	kind     RunSupportArtifactKind
}

func NewPersistAuxiliaryArtifactRequest(run PublicationRun, artifact ImmutablePublicationArtifact) (PersistAuxiliaryArtifactRequest, error) {
	kind, err := classifyCanonicalRunSupportPath(run, artifact.Path())
	if err != nil {
		return PersistAuxiliaryArtifactRequest{}, fmt.Errorf("persist run support artifact: %w", err)
	}
	request := PersistAuxiliaryArtifactRequest{run: run, artifact: artifact, kind: kind}
	if err := request.validate(); err != nil {
		return PersistAuxiliaryArtifactRequest{}, fmt.Errorf("persist run support artifact request: %w", err)
	}
	return request, nil
}
func NewPersistRunSupportArtifactRequest(run PublicationRun, artifact ImmutablePublicationArtifact) (PersistAuxiliaryArtifactRequest, error) {
	return NewPersistAuxiliaryArtifactRequest(run, artifact)
}
func (request PersistAuxiliaryArtifactRequest) Run() PublicationRun { return request.run }
func (request PersistAuxiliaryArtifactRequest) Artifact() ImmutablePublicationArtifact {
	return request.artifact
}
func (request PersistAuxiliaryArtifactRequest) Kind() RunSupportArtifactKind { return request.kind }
func (request PersistAuxiliaryArtifactRequest) validate() error {
	if !request.run.Valid() || !request.artifact.Valid() || !request.kind.Valid() {
		return fmt.Errorf("invalid run, artifact, or kind")
	}
	kind, err := classifyCanonicalRunSupportPath(request.run, request.artifact.Path())
	if err != nil || kind != request.kind {
		return fmt.Errorf("artifact path is not canonical run support")
	}
	return nil
}

type AuxiliaryArtifactDurability string

const (
	AuxiliaryArtifactDurable   AuxiliaryArtifactDurability = "durable"
	AuxiliaryArtifactUndurable AuxiliaryArtifactDurability = "installed_undurable"
)

func (durability AuxiliaryArtifactDurability) Valid() bool {
	return durability == AuxiliaryArtifactDurable || durability == AuxiliaryArtifactUndurable
}

type PersistAuxiliaryArtifactResult struct {
	artifact   ImmutablePublicationArtifact
	receipt    SecureWriteReceipt
	durability AuxiliaryArtifactDurability
}

func NewPersistAuxiliaryArtifactResult(artifact ImmutablePublicationArtifact, receipt SecureWriteReceipt, durability AuxiliaryArtifactDurability) (PersistAuxiliaryArtifactResult, error) {
	result := PersistAuxiliaryArtifactResult{artifact: artifact, receipt: receipt, durability: durability}
	if err := result.validate(); err != nil {
		return PersistAuxiliaryArtifactResult{}, fmt.Errorf("persist auxiliary artifact result: %w", err)
	}
	return result, nil
}
func (result PersistAuxiliaryArtifactResult) Artifact() ImmutablePublicationArtifact {
	return result.artifact
}
func (result PersistAuxiliaryArtifactResult) Receipt() SecureWriteReceipt { return result.receipt }
func (result PersistAuxiliaryArtifactResult) Durability() AuxiliaryArtifactDurability {
	return result.durability
}
func (result PersistAuxiliaryArtifactResult) Valid() bool { return result.validate() == nil }
func (result PersistAuxiliaryArtifactResult) validate() error {
	if !result.artifact.Valid() || !result.durability.Valid() {
		return fmt.Errorf("invalid artifact or durability")
	}
	if err := validateSecureWriteReceipt(result.receipt); err != nil {
		return err
	}
	if result.receipt.Destination() != result.artifact.Path() || result.receipt.SHA256() != result.artifact.SHA256() || result.receipt.ByteLength() != int64(result.artifact.ByteLength()) {
		return fmt.Errorf("receipt does not match auxiliary artifact")
	}
	return nil
}

type ReadAuxiliaryArtifactRequest struct {
	run             PublicationRun
	path            SafeRelativePath
	kind            RunSupportArtifactKind
	sha256          string
	maxReadBytes    int64
	exactInspection bool
}

func (request ReadAuxiliaryArtifactRequest) ForExactInspection() ReadAuxiliaryArtifactRequest {
	request.exactInspection = true
	return request
}
func (request ReadAuxiliaryArtifactRequest) ExactInspection() bool { return request.exactInspection }
func NewReadAuxiliaryArtifactRequest(run PublicationRun, path SafeRelativePath, sha256 string, maxReadBytes int64) (ReadAuxiliaryArtifactRequest, error) {
	kind, err := classifyCanonicalRunSupportPath(run, path)
	if err != nil {
		return ReadAuxiliaryArtifactRequest{}, fmt.Errorf("read run support artifact: %w", err)
	}
	request := ReadAuxiliaryArtifactRequest{run: run, path: path, kind: kind, sha256: sha256, maxReadBytes: maxReadBytes}
	if err := request.validate(); err != nil {
		return ReadAuxiliaryArtifactRequest{}, fmt.Errorf("read run support artifact request: %w", err)
	}
	return request, nil
}
func NewReadRunSupportArtifactRequest(run PublicationRun, path SafeRelativePath, sha256 string, maxReadBytes int64) (ReadAuxiliaryArtifactRequest, error) {
	return NewReadAuxiliaryArtifactRequest(run, path, sha256, maxReadBytes)
}
func (request ReadAuxiliaryArtifactRequest) Run() PublicationRun          { return request.run }
func (request ReadAuxiliaryArtifactRequest) Path() SafeRelativePath       { return request.path }
func (request ReadAuxiliaryArtifactRequest) Kind() RunSupportArtifactKind { return request.kind }
func (request ReadAuxiliaryArtifactRequest) ExpectedSHA256() (string, bool) {
	return request.sha256, request.sha256 != ""
}
func (request ReadAuxiliaryArtifactRequest) MaxReadBytes() int64 { return request.maxReadBytes }
func (request ReadAuxiliaryArtifactRequest) validate() error {
	if !request.run.Valid() || !request.path.Valid() || !request.kind.Valid() || request.maxReadBytes <= 0 {
		return fmt.Errorf("invalid run, path, kind, or read cap")
	}
	if request.sha256 != "" && validateSHA256(request.sha256) != nil {
		return fmt.Errorf("invalid hash")
	}
	kind, err := classifyCanonicalRunSupportPath(request.run, request.path)
	if err != nil || kind != request.kind {
		return fmt.Errorf("path is not canonical run support")
	}
	return nil
}
func ClassifyRunSupportArtifactPath(sessionID domain.SessionID, runID domain.RunID, path SafeRelativePath) (RunSupportArtifactKind, error) {
	if sessionID.String() == "" || runID.String() == "" || !path.Valid() {
		return "", fmt.Errorf("invalid run scope or path")
	}
	return classifyCanonicalRunSupportPathValues(sessionID, runID, path)
}
func classifyCanonicalRunSupportPath(run PublicationRun, path SafeRelativePath) (RunSupportArtifactKind, error) {
	if !run.Valid() || !path.Valid() {
		return "", fmt.Errorf("invalid run or path")
	}
	return classifyCanonicalRunSupportPathValues(run.SessionID(), run.RunID(), path)
}
func classifyCanonicalRunSupportPathValues(sessionID domain.SessionID, runID domain.RunID, path SafeRelativePath) (RunSupportArtifactKind, error) {
	prefix := sessionID.String() + "/" + runID.String() + "/"
	value := path.String()
	if !strings.HasPrefix(value, prefix) {
		return "", fmt.Errorf("artifact path %q is outside the run", value)
	}
	relative := strings.TrimPrefix(value, prefix)
	if relative == "requirements/input.json" {
		return RunSupportArtifactRequirementsInput, nil
	}
	if relative == "requirements/support.json" {
		return RunSupportArtifactRequirements, nil
	}
	if strings.HasPrefix(relative, "requirements/items/") {
		name := strings.TrimPrefix(relative, "requirements/items/")
		if len(name) == 8 && name[0] == '0' && name[1] >= '0' && name[1] <= '9' && name[2] >= '0' && name[2] <= '9' && name[3:] == ".json" {
			return RunSupportArtifactRequirementsContent, nil
		}
		return "", fmt.Errorf("requirements content path is not canonical")
	}
	if relative == artifactwire.SelectiveRecoveryPath {
		return RunSupportArtifactSelectiveRecovery, nil
	}
	if name, ok := strings.CutPrefix(relative, "support/origins/"); ok {
		if role, hasSuffix := strings.CutSuffix(name, ".json"); hasSuffix && domain.Role(role).Valid() {
			return RunSupportArtifactLiveOriginReceipt, nil
		}
		return "", fmt.Errorf("live origin receipt path is not canonical")
	}
	if relative == "source/source.json" {
		return RunSupportArtifactLiveSource, nil
	}
	if name, ok := strings.CutPrefix(relative, "evidence/images/sha256-"); ok {
		digest, extension, found := strings.Cut(name, ".")
		if found && validateSHA256("sha256:"+digest) == nil && (extension == "png" || extension == "jpg" || extension == "webp") {
			return RunSupportArtifactSourceImage, nil
		}
		return "", fmt.Errorf("source image path is not canonical")
	}
	if relative == artifactwire.CompositeSupportPath {
		return RunSupportArtifactCompositeMetadata, nil
	}
	if name, ok := strings.CutPrefix(relative, "support/findings/"); ok {
		if strings.HasSuffix(name, ".json") && !strings.Contains(name, "_") && canonicalExcerptName(name) {
			return RunSupportArtifactSourceFinding, nil
		}
		return "", fmt.Errorf("composite finding path is not canonical")
	}
	if name, ok := strings.CutPrefix(relative, "support/sources/"); ok {
		role, rest, found := strings.Cut(name, "/")
		if !found || !domain.Role(role).Valid() || !strings.HasPrefix(rest, "target/") {
			return "", fmt.Errorf("composite capture path is not canonical")
		}
		canonical, err := NewSafeRelativePath(prefix + rest)
		if err != nil {
			return "", err
		}
		kind, err := classifyCanonicalRunSupportPathValues(sessionID, runID, canonical)
		if err != nil || kind != RunSupportArtifactCaptureManifest && kind != RunSupportArtifactCapturedArchive && kind != RunSupportArtifactCapturedBlob {
			return "", fmt.Errorf("composite capture path kind is invalid")
		}
		return kind, nil
	}
	if relative == artifactwire.RecoveryManifestPath {
		return RunSupportArtifactRecoveryManifest, nil
	}
	if digest, ok := strings.CutPrefix(relative, "recovery/blobs/sha256-"); ok {
		if validateSHA256("sha256:"+digest) == nil {
			return RunSupportArtifactRecoveryBlob, nil
		}
		return "", fmt.Errorf("recovery blob path %q is not canonical", value)
	}
	if name, ok := strings.CutPrefix(relative, "excerpts/"); ok {
		if canonicalExcerptName(name) {
			return RunSupportArtifactExcerpt, nil
		}
		return "", fmt.Errorf("excerpt path %q is not canonical", value)
	}
	if name, ok := strings.CutPrefix(relative, "attempts/"); ok {
		return classifyCanonicalAttemptSupportPath(name)
	}
	if relative == "target/target.bytes" {
		return RunSupportArtifactTargetBytes, nil
	}
	if relative == "target/target-manifest.json" {
		return RunSupportArtifactTargetManifest, nil
	}
	if relative == "target/capture-manifest.json" {
		return RunSupportArtifactCaptureManifest, nil
	}
	if relative == "target/captured-review.json" {
		return RunSupportArtifactCapturedArchive, nil
	}
	if name, ok := strings.CutPrefix(relative, "target/blobs/sha256-"); ok {
		if len(name) == 64 && strings.ToLower(name) == name {
			for _, character := range name {
				if character < '0' || character > '9' && character < 'a' || character > 'f' {
					return "", fmt.Errorf("captured blob path %q is not canonical", value)
				}
			}
			return RunSupportArtifactCapturedBlob, nil
		}
		return "", fmt.Errorf("captured blob path %q is not canonical", value)
	}
	if relative == "inputs/artist-brief.md" {
		return RunSupportArtifactArtistBrief, nil
	}
	if relative == "inputs/artist-visual-assets.json" {
		return RunSupportArtifactArtistVisuals, nil
	}
	if relative == artifactwire.SupportIndexPath {
		return RunSupportArtifactSupportIndex, nil
	}
	if name, ok := strings.CutPrefix(relative, "prompts/"); ok {
		return classifyCanonicalPromptSupportPath(name)
	}
	if name, ok := strings.CutPrefix(relative, "role-reports/"); ok {
		if canonicalRoleReportName(name) {
			return RunSupportArtifactRoleReport, nil
		}
		return "", fmt.Errorf("role report path %q is not canonical", value)
	}
	return "", fmt.Errorf("artifact path %q is not an allowed run-support path", value)
}
func canonicalRoleReportName(name string) bool {
	if strings.Contains(name, "/") || !strings.HasSuffix(name, ".md") {
		return false
	}
	roleName := strings.TrimSuffix(name, ".md")
	role := domain.Role(roleName)
	return role.Valid()
}
func canonicalExcerptName(name string) bool { return artifactwire.CanonicalExcerptName(name) }
func classifyCanonicalAttemptSupportPath(name string) (RunSupportArtifactKind, error) {
	parts := strings.Split(name, "/")
	if len(parts) < 2 || !validAttemptArtifactID(parts[0]) {
		return "", fmt.Errorf("attempt support path %q has an invalid attempt ID", name)
	}
	switch {
	case len(parts) == 2 && parts[1] == "status.json":
		return RunSupportArtifactAttemptStatus, nil
	case len(parts) == 2 && parts[1] == "candidate.initial.json":
		return RunSupportArtifactInitialCandidate, nil
	case len(parts) == 2 && strings.HasPrefix(parts[1], "candidate.retry.") && strings.HasSuffix(parts[1], ".json") && decimalIdentifier(strings.TrimSuffix(strings.TrimPrefix(parts[1], "candidate.retry."), ".json"), 3):
		return RunSupportArtifactRetryCandidate, nil
	case len(parts) == 2 && strings.HasPrefix(parts[1], "candidate.repaired.") && strings.HasSuffix(parts[1], ".json") && decimalIdentifier(strings.TrimSuffix(strings.TrimPrefix(parts[1], "candidate.repaired."), ".json"), 3):
		return RunSupportArtifactRepairedCandidate, nil
	case len(parts) == 2 && strings.HasPrefix(parts[1], "candidate.extracted.") && strings.HasSuffix(parts[1], ".json") && decimalIdentifier(strings.TrimSuffix(strings.TrimPrefix(parts[1], "candidate.extracted."), ".json"), 3):
		return RunSupportArtifactExtractedCandidate, nil
	case len(parts) == 4 && parts[1] == "invocations" && canonicalInvocationDirectory(parts[2]) && parts[3] == "stdout.raw":
		return RunSupportArtifactInvocationStdout, nil
	case len(parts) == 4 && parts[1] == "invocations" && canonicalInvocationDirectory(parts[2]) && parts[3] == "stderr.raw":
		return RunSupportArtifactInvocationStderr, nil
	default:
		return "", fmt.Errorf("attempt support path %q is not canonical", name)
	}
}
func classifyCanonicalPromptSupportPath(name string) (RunSupportArtifactKind, error) {
	parts := strings.Split(name, "/")
	if len(parts) != 2 || !validAttemptArtifactID(parts[0]) {
		return "", fmt.Errorf("prompt support path %q is not canonical", name)
	}
	sequence, suffix, ok := strings.Cut(parts[1], "-")
	if !ok || !decimalIdentifier(sequence, 3) {
		return "", fmt.Errorf("prompt support path %q is not canonical", name)
	}
	switch suffix {
	case "initial.stdin", "retry.stdin", "repair.stdin", "extract.stdin":
		return RunSupportArtifactPromptStdin, nil
	case "initial.manifest.json", "retry.manifest.json", "repair.manifest.json", "extract.manifest.json":
		return RunSupportArtifactPromptManifest, nil
	default:
		return "", fmt.Errorf("prompt support path %q is not canonical", name)
	}
}
func validAttemptArtifactID(value string) bool {
	_, err := domain.ParseAttemptID(value)
	return err == nil
}
func canonicalInvocationDirectory(value string) bool {
	return artifactwire.CanonicalInvocationDirectory(value)
}
func decimalIdentifier(value string, minimumWidth int) bool {
	return artifactwire.DecimalIdentifier(value, minimumWidth)
}

type IssueReviewIDRequest struct {
	run                      PublicationRun
	validatedCandidateSHA256 string
}

func NewIssueReviewIDRequest(run PublicationRun, validatedCandidateSHA256 string) (IssueReviewIDRequest, error) {
	request := IssueReviewIDRequest{run: run, validatedCandidateSHA256: validatedCandidateSHA256}
	if err := request.validate(); err != nil {
		return IssueReviewIDRequest{}, fmt.Errorf("issue review ID request: %w", err)
	}
	return request, nil
}
func (request IssueReviewIDRequest) Run() PublicationRun { return request.run }
func (request IssueReviewIDRequest) ValidatedCandidateSHA256() string {
	return request.validatedCandidateSHA256
}
func (request IssueReviewIDRequest) validate() error {
	if !request.run.Valid() {
		return fmt.Errorf("invalid run")
	}
	if err := validateSHA256(request.validatedCandidateSHA256); err != nil {
		return fmt.Errorf("validated candidate SHA-256: %w", err)
	}
	return nil
}

type ObserveRunRequest struct {
	run             PublicationRun
	maxReadBytes    int64
	exactInspection bool
}

func (request ObserveRunRequest) ForExactInspection() ObserveRunRequest {
	request.exactInspection = true
	return request
}
func (request ObserveRunRequest) ExactInspection() bool { return request.exactInspection }
func NewObserveRunRequest(run PublicationRun, maxReadBytes int64) (ObserveRunRequest, error) {
	request := ObserveRunRequest{run: run, maxReadBytes: maxReadBytes}
	if err := request.validate(); err != nil {
		return ObserveRunRequest{}, fmt.Errorf("observe run request: %w", err)
	}
	return request, nil
}
func (request ObserveRunRequest) Run() PublicationRun { return request.run }
func (request ObserveRunRequest) MaxReadBytes() int64 { return request.maxReadBytes }
func (request ObserveRunRequest) validate() error {
	if !request.run.Valid() {
		return fmt.Errorf("invalid run")
	}
	if request.maxReadBytes <= 0 {
		return fmt.Errorf("max read bytes must be positive")
	}
	return nil
}

type PublicationObservation struct {
	classifierInput   domain.PublicationClassifierInput
	storeEpoch        uint64
	committedSnapshot *CommittedPublicationSnapshot
}

func NewPublicationObservation(journalState domain.PersistedJournalState, observation domain.DurableObservationClass, storedNormalExit *domain.OperationalExitCode, ambiguityReasons []string, storeEpoch uint64) (PublicationObservation, error) {
	if storeEpoch == 0 || observation == domain.DurableObservationP2Committed {
		return PublicationObservation{}, fmt.Errorf("publication observation: invalid non-P2 observation")
	}
	input, err := domain.NewPublicationClassifierInput(journalState, observation, storedNormalExit, ambiguityReasons)
	if err != nil {
		return PublicationObservation{}, fmt.Errorf("publication observation: %w", err)
	}
	return PublicationObservation{classifierInput: input, storeEpoch: storeEpoch}, nil
}
func NewCommittedPublicationObservation(journalState domain.PersistedJournalState, storedNormalExit domain.OperationalExitCode, storeEpoch uint64, snapshot CommittedPublicationSnapshot) (PublicationObservation, error) {
	if storeEpoch == 0 || !snapshot.Valid() || snapshot.Epoch().Value() != storeEpoch {
		return PublicationObservation{}, fmt.Errorf("publication observation: invalid committed snapshot")
	}
	exit := storedNormalExit
	input, err := domain.NewPublicationClassifierInput(journalState, domain.DurableObservationP2Committed, &exit, nil)
	if err != nil {
		return PublicationObservation{}, fmt.Errorf("publication observation: %w", err)
	}
	snapCopy := snapshot
	return PublicationObservation{classifierInput: input, storeEpoch: storeEpoch, committedSnapshot: &snapCopy}, nil
}
func (o PublicationObservation) ClassifierInput() domain.PublicationClassifierInput {
	return o.classifierInput
}
func (o PublicationObservation) StoreEpoch() uint64 { return o.storeEpoch }
func (o PublicationObservation) CommittedSnapshot() (CommittedPublicationSnapshot, bool) {
	if o.committedSnapshot == nil || !o.committedSnapshot.Valid() {
		return CommittedPublicationSnapshot{}, false
	}
	return *o.committedSnapshot, true
}
func (o PublicationObservation) Valid() bool {
	if o.storeEpoch == 0 || !o.classifierInput.Valid() {
		return false
	}
	if o.classifierInput.Observation() == domain.DurableObservationP2Committed {
		return o.committedSnapshot != nil && o.committedSnapshot.Valid() && o.committedSnapshot.Epoch().Value() == o.storeEpoch
	}
	return o.committedSnapshot == nil
}

type PublicationEpoch struct {
	value  uint64
	record ImmutablePublicationArtifact
}

func NewPublicationEpoch(value uint64, record ImmutablePublicationArtifact) (PublicationEpoch, error) {
	epoch := PublicationEpoch{value: value, record: record}
	if err := epoch.validate(); err != nil {
		return PublicationEpoch{}, fmt.Errorf("publication epoch: %w", err)
	}
	return epoch, nil
}
func (epoch PublicationEpoch) Value() uint64                        { return epoch.value }
func (epoch PublicationEpoch) Record() ImmutablePublicationArtifact { return epoch.record }
func (epoch PublicationEpoch) Valid() bool                          { return epoch.validate() == nil }
func (epoch PublicationEpoch) validate() error {
	if epoch.value == 0 {
		return fmt.Errorf("epoch must be positive")
	}
	if !epoch.record.Valid() {
		return fmt.Errorf("invalid epoch record")
	}
	return nil
}

type CommitCompositeRequest struct {
	run                   PublicationRun
	final                 FinalReviewIdentity
	manifest, lineageEdge ImmutablePublicationArtifact
	epoch                 PublicationEpoch
}

func NewCommitCompositeRequest(run PublicationRun, final FinalReviewIdentity, manifest, lineageEdge ImmutablePublicationArtifact, epoch PublicationEpoch) (CommitCompositeRequest, error) {
	request := CommitCompositeRequest{run: run, final: final, manifest: manifest, lineageEdge: lineageEdge, epoch: epoch}
	if err := request.validate(); err != nil {
		return CommitCompositeRequest{}, fmt.Errorf("commit composite request: %w", err)
	}
	return request, nil
}
func (request CommitCompositeRequest) Run() PublicationRun        { return request.run }
func (request CommitCompositeRequest) Final() FinalReviewIdentity { return request.final }
func (request CommitCompositeRequest) Manifest() ImmutablePublicationArtifact {
	return request.manifest
}
func (request CommitCompositeRequest) LineageEdge() ImmutablePublicationArtifact {
	return request.lineageEdge
}
func (request CommitCompositeRequest) Epoch() PublicationEpoch { return request.epoch }
func (request CommitCompositeRequest) validate() error {
	if !request.run.Valid() || !request.final.Valid() || !request.manifest.Valid() || !request.lineageEdge.Valid() || !request.epoch.Valid() {
		return fmt.Errorf("invalid run, final, manifest, lineage edge, or epoch")
	}
	if err := validateCanonicalFinalPath(request.run, request.final); err != nil {
		return err
	}
	manifestPath, lineagePath, epochPath, err := canonicalCompositePaths(request.run, request.final, request.epoch.Value())
	if err != nil {
		return err
	}
	if request.manifest.Path() != manifestPath || request.lineageEdge.Path() != lineagePath || request.epoch.Record().Path() != epochPath {
		return fmt.Errorf("composite member paths are not canonical")
	}
	return nil
}

type ReadCommittedSnapshotRequest struct {
	run             PublicationRun
	maxReadBytes    int64
	exactInspection bool
}

func (request ReadCommittedSnapshotRequest) ForExactInspection() ReadCommittedSnapshotRequest {
	request.exactInspection = true
	return request
}
func (request ReadCommittedSnapshotRequest) ExactInspection() bool { return request.exactInspection }
func NewReadCommittedSnapshotRequest(run PublicationRun, maxReadBytes int64) (ReadCommittedSnapshotRequest, error) {
	request := ReadCommittedSnapshotRequest{run: run, maxReadBytes: maxReadBytes}
	if err := request.validate(); err != nil {
		return ReadCommittedSnapshotRequest{}, fmt.Errorf("read committed snapshot request: %w", err)
	}
	return request, nil
}
func (request ReadCommittedSnapshotRequest) Run() PublicationRun { return request.run }
func (request ReadCommittedSnapshotRequest) MaxReadBytes() int64 { return request.maxReadBytes }
func (request ReadCommittedSnapshotRequest) validate() error {
	if !request.run.Valid() {
		return fmt.Errorf("invalid run")
	}
	if request.maxReadBytes <= 0 {
		return fmt.Errorf("max read bytes must be positive")
	}
	return nil
}

type CommittedPublicationSnapshot struct {
	final                 FinalReviewArtifact
	manifest, lineageEdge ImmutablePublicationArtifact
	epoch                 PublicationEpoch
}

func NewCommittedPublicationSnapshot(final FinalReviewArtifact, manifest, lineageEdge ImmutablePublicationArtifact, epoch PublicationEpoch) (CommittedPublicationSnapshot, error) {
	snapshot := CommittedPublicationSnapshot{final: final, manifest: manifest, lineageEdge: lineageEdge, epoch: epoch}
	if err := snapshot.validate(); err != nil {
		return CommittedPublicationSnapshot{}, fmt.Errorf("committed publication snapshot: %w", err)
	}
	return snapshot, nil
}
func (snapshot CommittedPublicationSnapshot) Final() FinalReviewArtifact { return snapshot.final }
func (snapshot CommittedPublicationSnapshot) Manifest() ImmutablePublicationArtifact {
	return snapshot.manifest
}
func (snapshot CommittedPublicationSnapshot) LineageEdge() ImmutablePublicationArtifact {
	return snapshot.lineageEdge
}
func (snapshot CommittedPublicationSnapshot) Epoch() PublicationEpoch { return snapshot.epoch }
func (snapshot CommittedPublicationSnapshot) Valid() bool             { return snapshot.validate() == nil }
func (snapshot CommittedPublicationSnapshot) validate() error {
	if !snapshot.final.Valid() || !snapshot.manifest.Valid() || !snapshot.lineageEdge.Valid() || !snapshot.epoch.Valid() {
		return fmt.Errorf("invalid final, manifest, lineage edge, or epoch")
	}
	return requireDistinctPublicationPaths(snapshot.final.Identity().Path(), snapshot.manifest.Path(), snapshot.lineageEdge.Path(), snapshot.epoch.Record().Path())
}

type PublicationEpochCommitStore interface {
	WithNextPublicationEpoch(context.Context, AnchoredRoot, func(context.Context, uint64) error) error
}
type PublicationStore interface {
	IssueReviewID(context.Context, IssueReviewIDRequest) (IssuedReviewID, error)
	ResolveRun(context.Context, ResolvePublicationRunRequest) (PublicationRun, error)
	ObserveRun(context.Context, ObserveRunRequest) (PublicationObservation, error)
	PersistAuxiliaryArtifact(context.Context, PersistAuxiliaryArtifactRequest) (PersistAuxiliaryArtifactResult, error)
	ReadAuxiliaryArtifact(context.Context, ReadAuxiliaryArtifactRequest) (ImmutablePublicationArtifact, error)
	InstallFinalReview(context.Context, PublicationRun, FinalReviewArtifact) (SecureWriteReceipt, error)
	CommitPublication(context.Context, CommitCompositeRequest) (SecureWriteReceipt, error)
	ReadCommittedSnapshot(context.Context, ReadCommittedSnapshotRequest) (CommittedPublicationSnapshot, error)
}

func validSessionID(id domain.SessionID) bool {
	_, err := domain.ParseSessionID(id.String())
	return err == nil
}
func validRunID(id domain.RunID) bool {
	_, err := domain.ParseRunID(id.String())
	return err == nil
}
func validReviewID(id domain.ReviewID) bool {
	_, err := domain.ParseReviewID(id.String())
	return err == nil
}
func validateCanonicalFinalPath(run PublicationRun, final FinalReviewIdentity) error {
	expected, err := NewSafeRelativePath(artifactwire.FinalPath(run.SessionID().String(), run.RunID().String(), final.ReviewID().String()))
	if err != nil {
		return fmt.Errorf("canonical final path: %w", err)
	}
	if final.Path() != expected {
		return fmt.Errorf("final path %q is not canonical for review ID", final.Path().String())
	}
	return nil
}
func canonicalCompositePaths(run PublicationRun, final FinalReviewIdentity, epoch uint64) (SafeRelativePath, SafeRelativePath, SafeRelativePath, error) {
	if err := validateCanonicalFinalPath(run, final); err != nil {
		return SafeRelativePath{}, SafeRelativePath{}, SafeRelativePath{}, err
	}
	if epoch == 0 {
		return SafeRelativePath{}, SafeRelativePath{}, SafeRelativePath{}, fmt.Errorf("epoch must be positive")
	}
	manifest, err := NewSafeRelativePath(artifactwire.RunPath(run.SessionID().String(), run.RunID().String(), artifactwire.ManifestPath))
	if err != nil {
		return SafeRelativePath{}, SafeRelativePath{}, SafeRelativePath{}, err
	}
	lineage, err := NewSafeRelativePath(artifactwire.LineageEdgePath(final.ReviewID().String()))
	if err != nil {
		return SafeRelativePath{}, SafeRelativePath{}, SafeRelativePath{}, err
	}
	epochPath, err := NewSafeRelativePath(artifactwire.EpochPath(epoch))
	if err != nil {
		return SafeRelativePath{}, SafeRelativePath{}, SafeRelativePath{}, err
	}
	return manifest, lineage, epochPath, nil
}
func validateSecureWriteReceipt(receipt SecureWriteReceipt) error {
	_, err := NewSecureWriteReceipt(receipt.Root(), receipt.Destination(), receipt.SHA256(), receipt.ByteLength(), receipt.Channel(), receipt.SourceIDs())
	if err != nil {
		return fmt.Errorf("invalid secure write receipt: %w", err)
	}
	return nil
}
func requireDistinctPublicationPaths(paths ...SafeRelativePath) error {
	seen := make(map[SafeRelativePath]struct {
	}, len(paths))
	for _, path := range paths {
		if !path.Valid() {
			return fmt.Errorf("invalid path")
		}
		if _, exists := seen[path]; exists {
			return fmt.Errorf("duplicate immutable path %q", path.String())
		}
		seen[path] = struct {
		}{}
	}
	return nil
}

type RunNamespace uint8

const (
	RunNamespacePublication RunNamespace = iota + 1
	RunNamespaceDiagnostic
)

func (namespace RunNamespace) Valid() bool {
	return namespace == RunNamespacePublication || namespace == RunNamespaceDiagnostic
}

type RunCandidate struct {
	namespace RunNamespace
	sessionID domain.SessionID
	runID     domain.RunID
}

func NewRunCandidate(namespace RunNamespace, sessionID domain.SessionID, runID domain.RunID) (RunCandidate, error) {
	if !namespace.Valid() || !validSessionID(sessionID) || !validRunID(runID) {
		return RunCandidate{}, errors.New("run candidate: invalid namespace or identity")
	}
	return RunCandidate{namespace: namespace, sessionID: sessionID, runID: runID}, nil
}
func (candidate RunCandidate) Namespace() RunNamespace     { return candidate.namespace }
func (candidate RunCandidate) SessionID() domain.SessionID { return candidate.sessionID }
func (candidate RunCandidate) RunID() domain.RunID         { return candidate.runID }

type RunEnumeration struct {
	candidates         []RunCandidate
	unreadable         int
	artifactRootAbsent bool
	publication        map[string][]domain.SessionID
}

func NewRunEnumeration(candidates []RunCandidate, unreadable int) (RunEnumeration, error) {
	if unreadable < 0 {
		return RunEnumeration{}, errors.New("run enumeration: negative unreadable count")
	}
	enumeration := RunEnumeration{candidates: append([]RunCandidate(nil), candidates...), unreadable: unreadable, publication: make(map[string][]domain.SessionID)}
	seen := make(map[RunCandidate]struct {
	}, len(candidates))
	for _, candidate := range candidates {
		if !candidate.namespace.Valid() || !validSessionID(candidate.sessionID) || !validRunID(candidate.runID) {
			return RunEnumeration{}, errors.New("run enumeration: invalid candidate")
		}
		if _, duplicate := seen[candidate]; duplicate {
			return RunEnumeration{}, errors.New("run enumeration: duplicate candidate")
		}
		seen[candidate] = struct {
		}{}
		if candidate.namespace == RunNamespacePublication {
			key := candidate.runID.String()
			enumeration.publication[key] = append(enumeration.publication[key], candidate.sessionID)
		}
	}
	for _, sessions := range enumeration.publication {
		sort.Slice(sessions, func(i, j int) bool {
			return sessions[i].String() < sessions[j].String()
		})
	}
	return enumeration, nil
}
func AbsentRunEnumeration() RunEnumeration {
	return RunEnumeration{artifactRootAbsent: true, publication: map[string][]domain.SessionID{}}
}
func (enumeration RunEnumeration) Candidates() []RunCandidate {
	return append([]RunCandidate(nil), enumeration.candidates...)
}
func (enumeration RunEnumeration) Unreadable() int          { return enumeration.unreadable }
func (enumeration RunEnumeration) ArtifactRootAbsent() bool { return enumeration.artifactRootAbsent }
func (enumeration RunEnumeration) PublicationSessions(runID domain.RunID) []domain.SessionID {
	return append([]domain.SessionID(nil), enumeration.publication[runID.String()]...)
}

type RunListingEnumerator interface {
	EnumerateRuns(context.Context, AnchoredRoot) (RunEnumeration, error)
	CandidatePresent(context.Context, AnchoredRoot, RunCandidate) (bool, error)
}
type PublicationRunView interface {
	ResolveRun(context.Context, ResolvePublicationRunRequest) (PublicationRun, error)
	ObserveRun(context.Context, ObserveRunRequest) (PublicationObservation, error)
	ReadCommittedSnapshot(context.Context, ReadCommittedSnapshotRequest) (CommittedPublicationSnapshot, error)
	ReadAuxiliaryArtifact(context.Context, ReadAuxiliaryArtifactRequest) (ImmutablePublicationArtifact, error)
}
type ReadOnlyPublicationReader interface {
	WithRunView(context.Context, AnchoredRoot, RunEnumeration, func(PublicationRunView) error) error
}
