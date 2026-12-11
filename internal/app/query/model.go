// Package query exposes committed publication data to status, findings, excerpt,
// and report consumers. It never grants publication authority itself.
package query

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/irootkernel/mulgae/internal/app/compositesupport"
	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/recovery"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/strictjson"
)

// SchemaValidator validates final publication records against their consumer-owned
// embedded schema asset.
type SchemaValidator interface {
	Validate(context.Context, ports.AssetID, []byte) error
}

// CommittedReview is a defensive read view of a semantically verified P2 final
// review. Exact final and manifest bytes remain available only as copies.
type CommittedReview struct {
	// contextRefs are the caller refs the verified manifest records; empty
	// before run manifest v7 and composite run manifest v4.
	contextRefs        domain.ConstrainedContextRefs
	roleFailures       []domain.RoleFailure
	requirements       *verifiedRequirements
	liveSource         *evidence.LiveSourceRead
	liveComposition    *artifactwire.LiveComposition
	compositeSupport   *compositesupport.Document
	compositeArtifacts map[string]ports.ImmutablePublicationArtifact
	sessionID          domain.SessionID
	runID              domain.RunID
	reviewID           domain.ReviewID
	runType            domain.RunType
	runState           domain.RunState
	finalPath          ports.SafeRelativePath
	finalSHA256        string
	manifestPath       ports.SafeRelativePath
	manifestSHA256     string
	lineageEdgePath    ports.SafeRelativePath
	lineageEdgeSHA     string
	epoch              uint64
	epochPath          ports.SafeRelativePath
	targetSHA256       string
	severityThreshold  domain.Severity
	content            domain.ContentVerdict
	coverage           domain.CoverageStatus
	extraction         domain.StructuredExtractionStatus
	publication        domain.PublicationStatus
	ci                 domain.CIDecision
	followupOutcome    *FollowupOutcome
	roles              []Role
	roleReports        []RoleReport
	attempts           []AttemptSummary
	findings           []Finding
	finalBytes         []byte
	manifestBytes      []byte
	lineage            CommittedLineage
}

// RoleReport is one verified committed free-form role-report inventory entry.
type RoleReport struct {
	role             string
	path             string
	sha256           string
	byteLength       int
	providerInstance string
	attemptID        string
	contentType      string
}

// Role returns the selected Mulgae role for this report.
func (report RoleReport) Role() string { return report.role }

// Path returns the run-relative role-report path.
func (report RoleReport) Path() string { return report.path }

// SHA256 returns the committed report digest.
func (report RoleReport) SHA256() string { return report.sha256 }

// ByteLength returns the committed report byte length.
func (report RoleReport) ByteLength() int { return report.byteLength }

// ProviderInstance returns the selected provider instance.
func (report RoleReport) ProviderInstance() string { return report.providerInstance }

// AttemptID returns the selected attempt identity.
func (report RoleReport) AttemptID() string { return report.attemptID }

// ContentType returns the committed report media type.
func (report RoleReport) ContentType() string { return report.contentType }

// RoleReportURI is one project-relative role-report identity exposed only after
// independent P2 support-index and artifact verification.
type RoleReportURI struct {
	Role string
	URI  string
}

// SessionID returns the committed review's session identity.
func (review CommittedReview) SessionID() domain.SessionID { return review.sessionID }

// RunID returns the committed review's run identity.
func (review CommittedReview) RunID() domain.RunID { return review.runID }

// ReviewID returns the publisher-issued review identity.
func (review CommittedReview) ReviewID() domain.ReviewID { return review.reviewID }

// RunType returns the verified immutable run type.
func (review CommittedReview) RunType() domain.RunType { return review.runType }

// RunState returns the terminal run state recorded in the committed manifest.
func (review CommittedReview) RunState() domain.RunState { return review.runState }

// FinalPath returns the authoritative P2 final artifact path.
func (review CommittedReview) FinalPath() ports.SafeRelativePath { return review.finalPath }

// FinalSHA256 returns the authoritative P2 final artifact digest.
func (review CommittedReview) FinalSHA256() string { return review.finalSHA256 }

// ManifestPath returns the immutable committed manifest path.
func (review CommittedReview) ManifestPath() ports.SafeRelativePath { return review.manifestPath }

// ManifestSHA256 returns the immutable committed manifest digest.
func (review CommittedReview) ManifestSHA256() string { return review.manifestSHA256 }

// LineageEdgePath returns the immutable lineage edge path bound by the final.
func (review CommittedReview) LineageEdgePath() ports.SafeRelativePath { return review.lineageEdgePath }

// LineageEdgeSHA256 returns the immutable lineage edge digest bound by the final.
func (review CommittedReview) LineageEdgeSHA256() string { return review.lineageEdgeSHA }

// Epoch returns the positive immutable publication epoch.
func (review CommittedReview) Epoch() uint64 { return review.epoch }

// EpochPath returns the immutable epoch record path bound by the manifest.
func (review CommittedReview) EpochPath() ports.SafeRelativePath { return review.epochPath }

// TargetSHA256 returns the canonical current target digest bound by the final.
func (review CommittedReview) TargetSHA256() string { return review.targetSHA256 }

func (review CommittedReview) SourceIdentitySHA256() string {
	if review.liveSource == nil {
		return ""
	}
	return review.liveSource.Identity.SHA256()
}

func (review CommittedReview) LiveSource() (evidence.LiveSourceRead, bool) {
	if review.liveSource == nil {
		return evidence.LiveSourceRead{}, false
	}
	value := *review.liveSource
	value.BinaryEvidence = append([]evidence.LiveBinaryObservation(nil), value.BinaryEvidence...)
	return value, true
}

// RequestChangesThreshold returns the verified threshold persisted by the review.
func (review CommittedReview) RequestChangesThreshold() domain.Severity {
	return review.severityThreshold
}

// ContentVerdict returns the independent committed content axis.
func (review CommittedReview) ContentVerdict() domain.ContentVerdict { return review.content }

// CoverageStatus returns the independent committed coverage axis.
func (review CommittedReview) CoverageStatus() domain.CoverageStatus { return review.coverage }

// StructuredExtractionStatus returns the independent committed extraction axis.
func (review CommittedReview) StructuredExtractionStatus() domain.StructuredExtractionStatus {
	return review.extraction
}

// PublicationStatus returns the committed publication axis.
func (review CommittedReview) PublicationStatus() domain.PublicationStatus { return review.publication }

// CIDecision returns the independent committed CI axis.
func (review CommittedReview) CIDecision() domain.CIDecision { return review.ci }

// FollowupOutcome returns the committed followup resolution only for followup
// reviews. Its rationale and evidence are validated final/manifest data.
func (review CommittedReview) FollowupOutcome() (FollowupOutcome, bool) {
	if review.followupOutcome == nil {
		return FollowupOutcome{}, false
	}
	return cloneFollowupOutcome(*review.followupOutcome), true
}

// Roles returns caller-owned role views in final artifact order.
func (review CommittedReview) Roles() []Role { return cloneRoles(review.roles) }

// RoleReports returns caller-owned committed role-report inventory entries.
func (review CommittedReview) RoleReports() []RoleReport {
	return append([]RoleReport(nil), review.roleReports...)
}

// Attempts returns the verified manifest attempt inventory in committed order.
func (review CommittedReview) Attempts() []AttemptSummary {
	return append([]AttemptSummary(nil), review.attempts...)
}

// AttemptSummary is one schema- and semantics-verified manifest attempt.
type AttemptSummary struct {
	attemptID        domain.AttemptID
	role             domain.Role
	providerInstance string
	state            domain.AttemptState
}

func (attempt AttemptSummary) AttemptID() domain.AttemptID { return attempt.attemptID }
func (attempt AttemptSummary) Role() domain.Role           { return attempt.role }
func (attempt AttemptSummary) ProviderInstance() string    { return attempt.providerInstance }
func (attempt AttemptSummary) State() domain.AttemptState  { return attempt.state }

// Findings returns caller-owned finding views in final artifact order.
func (review CommittedReview) Findings() []Finding { return cloneFindings(review.findings) }

// FinalBytes returns a caller-owned copy of the exact final artifact bytes.
func (review CommittedReview) FinalBytes() []byte { return cloneBytes(review.finalBytes) }

// ManifestBytes returns a caller-owned copy of the exact committed manifest bytes.
func (review CommittedReview) ManifestBytes() []byte { return cloneBytes(review.manifestBytes) }

// Lineage returns the immutable, semantically verified run lineage.
func (review CommittedReview) Lineage() CommittedLineage { return review.lineage.clone() }

// CommittedLineage is the canonical immutable lineage projection for a committed review.
type CommittedLineage struct {
	parentRunID                  *domain.RunID
	sourceRunID                  *domain.RunID
	sourceReviewID               *domain.ReviewID
	sourceRecoveryManifestSHA256 *string
	sourceAttemptID              *domain.AttemptID
	sourceFindingRef             *string
	replayMode                   *ReplayMode
}

// ReplayMode is the validated prompt authority mode for a rerun.
type ReplayMode string

const (
	ReplayModeExact     ReplayMode = "exact"
	ReplayModeRecompose ReplayMode = "recompose"
)

// ParentRunID returns the parent run identity for a child review.
func (lineage CommittedLineage) ParentRunID() (domain.RunID, bool) {
	if lineage.parentRunID == nil {
		return domain.RunID{}, false
	}
	return *lineage.parentRunID, true
}

// SourceRunID returns the source run identity for a child review.
func (lineage CommittedLineage) SourceRunID() (domain.RunID, bool) {
	if lineage.sourceRunID == nil {
		return domain.RunID{}, false
	}
	return *lineage.sourceRunID, true
}

// SourceReviewID returns the source review identity for a child review.
func (lineage CommittedLineage) SourceReviewID() (domain.ReviewID, bool) {
	if lineage.sourceReviewID == nil {
		return domain.ReviewID{}, false
	}
	return *lineage.sourceReviewID, true
}

// SourceAttemptID returns the exact rerun source attempt when recorded by the
// publication. Legacy reruns may not carry this optional compatibility field.
func (lineage CommittedLineage) SourceAttemptID() (domain.AttemptID, bool) {
	if lineage.sourceAttemptID == nil {
		return domain.AttemptID{}, false
	}
	return *lineage.sourceAttemptID, true
}

// SourceFindingRef returns the source finding reference for a followup review.
func (lineage CommittedLineage) SourceFindingRef() (string, bool) {
	if lineage.sourceFindingRef == nil {
		return "", false
	}
	return *lineage.sourceFindingRef, true
}

// ReplayMode returns the replay authority mode for a rerun review.
func (lineage CommittedLineage) ReplayMode() (ReplayMode, bool) {
	if lineage.replayMode == nil {
		return "", false
	}
	return *lineage.replayMode, true
}

func (lineage CommittedLineage) clone() CommittedLineage {
	result := lineage
	if lineage.sourceRecoveryManifestSHA256 != nil {
		value := *lineage.sourceRecoveryManifestSHA256
		result.sourceRecoveryManifestSHA256 = &value
	}
	if lineage.parentRunID != nil {
		value := *lineage.parentRunID
		result.parentRunID = &value
	}
	if lineage.sourceRunID != nil {
		value := *lineage.sourceRunID
		result.sourceRunID = &value
	}
	if lineage.sourceReviewID != nil {
		value := *lineage.sourceReviewID
		result.sourceReviewID = &value
	}
	if lineage.sourceAttemptID != nil {
		value := *lineage.sourceAttemptID
		result.sourceAttemptID = &value
	}
	if lineage.sourceFindingRef != nil {
		value := *lineage.sourceFindingRef
		result.sourceFindingRef = &value
	}
	if lineage.replayMode != nil {
		value := *lineage.replayMode
		result.replayMode = &value
	}
	return result
}

// FollowupOutcome is the immutable committed resolution for a followup review.
type FollowupOutcome struct {
	resolution domain.FollowupResolution
	rationale  string
	evidence   []FollowupEvidence
}

// Resolution returns the validator-owned followup resolution.
func (outcome FollowupOutcome) Resolution() domain.FollowupResolution { return outcome.resolution }

// Rationale returns the committed followup rationale.
func (outcome FollowupOutcome) Rationale() string { return outcome.rationale }

// Evidence returns caller-owned committed followup evidence in final order.
func (outcome FollowupOutcome) Evidence() []FollowupEvidence {
	return cloneFollowupEvidence(outcome.evidence)
}

// FollowupEvidence is one immutable committed followup evidence claim.
type FollowupEvidence struct {
	sourceSessionID      domain.SessionID
	sourceRunID          domain.RunID
	sourceReviewID       domain.ReviewID
	sourceFindingID      string
	sourceTargetSHA256   string
	sourceExcerptSHA256  string
	targetSHA256         string
	currentExcerptSHA256 string
	side                 evidence.Side
	path                 ports.SafeRelativePath
	lineStart            int
	lineEnd              int
	quote                string
	verification         evidence.ReceiptStatus
}

func (item FollowupEvidence) SourceSessionID() domain.SessionID { return item.sourceSessionID }
func (item FollowupEvidence) SourceRunID() domain.RunID         { return item.sourceRunID }
func (item FollowupEvidence) SourceReviewID() domain.ReviewID   { return item.sourceReviewID }
func (item FollowupEvidence) SourceFindingID() string           { return item.sourceFindingID }
func (item FollowupEvidence) SourceTargetSHA256() string        { return item.sourceTargetSHA256 }
func (item FollowupEvidence) SourceExcerptSHA256() string       { return item.sourceExcerptSHA256 }
func (item FollowupEvidence) CurrentExcerptSHA256() string      { return item.currentExcerptSHA256 }
func (item FollowupEvidence) TargetSHA256() string              { return item.targetSHA256 }
func (item FollowupEvidence) Side() evidence.Side               { return item.side }
func (item FollowupEvidence) Path() ports.SafeRelativePath      { return item.path }
func (item FollowupEvidence) LineStart() int                    { return item.lineStart }
func (item FollowupEvidence) LineEnd() int                      { return item.lineEnd }
func (item FollowupEvidence) Quote() string                     { return item.quote }
func (item FollowupEvidence) Verification() evidence.ReceiptStatus {
	return item.verification
}

// RuntimeTarget is the immutable target material reconstructed from a committed
// P2 target manifest. Its bytes and identity are returned as defensive copies.
type RuntimeTarget struct {
	identity           domain.TargetIdentity
	bytes              []byte
	capturedArchive    []byte
	artistBrief        []byte
	artistVisualAssets []byte
}

func (target RuntimeTarget) Identity() domain.TargetIdentity { return target.identity }
func (target RuntimeTarget) Bytes() []byte                   { return cloneBytes(target.bytes) }
func (target RuntimeTarget) CapturedArchive() []byte         { return cloneBytes(target.capturedArchive) }

// ArtistBrief returns the exactly retained brief bytes when the runtime
// target manifest binds an artist brief.
func (target RuntimeTarget) ArtistBrief() ([]byte, bool) {
	return cloneBytes(target.artistBrief), target.artistBrief != nil
}

// ArtistVisualAssets returns the exactly retained artist visual manifest
// bytes when the runtime target manifest binds one.
func (target RuntimeTarget) ArtistVisualAssets() ([]byte, bool) {
	return cloneBytes(target.artistVisualAssets), target.artistVisualAssets != nil
}

// RuntimePrompt is exact persisted replay material from one initial invocation.
type RuntimePrompt struct {
	stdin                 []byte
	stdinSHA256           string
	completeStdinSHA256   string
	manifestPath          ports.SafeRelativePath
	manifestSHA256        string
	templateID            string
	templateVersion       string
	templateSHA256        string
	sourceInvocationID    string
	executionInvocationID string
	scope                 string
	role                  domain.Role
	adapterProfile        string
	adapterParameters     map[string]string
}

func (prompt RuntimePrompt) Stdin() []byte                        { return cloneBytes(prompt.stdin) }
func (prompt RuntimePrompt) StdinSHA256() string                  { return prompt.stdinSHA256 }
func (prompt RuntimePrompt) CompleteStdinSHA256() string          { return prompt.completeStdinSHA256 }
func (prompt RuntimePrompt) ManifestPath() ports.SafeRelativePath { return prompt.manifestPath }
func (prompt RuntimePrompt) ManifestSHA256() string               { return prompt.manifestSHA256 }
func (prompt RuntimePrompt) TemplateID() string                   { return prompt.templateID }
func (prompt RuntimePrompt) TemplateVersion() string              { return prompt.templateVersion }
func (prompt RuntimePrompt) TemplateSHA256() string               { return prompt.templateSHA256 }
func (prompt RuntimePrompt) SourceInvocationID() string           { return prompt.sourceInvocationID }
func (prompt RuntimePrompt) ExecutionInvocationID() string        { return prompt.executionInvocationID }
func (prompt RuntimePrompt) Scope() string                        { return prompt.scope }
func (prompt RuntimePrompt) Role() domain.Role                    { return prompt.role }
func (prompt RuntimePrompt) AdapterProfile() string               { return prompt.adapterProfile }
func (prompt RuntimePrompt) AdapterParameters() map[string]string {
	result := make(map[string]string, len(prompt.adapterParameters))
	for key, value := range prompt.adapterParameters {
		result[key] = value
	}
	return result
}

// CommittedAttempt is the unique P2-bound source projection for one attempt.
type CommittedAttempt struct {
	lineage   CommittedLineage
	sessionID domain.SessionID
	runID     domain.RunID
	reviewID  domain.ReviewID
	attemptID domain.AttemptID
	role      domain.Role
	provider  string
	target    RuntimeTarget
	prompt    RuntimePrompt
}

func (attempt CommittedAttempt) SessionID() domain.SessionID { return attempt.sessionID }
func (attempt CommittedAttempt) RunID() domain.RunID         { return attempt.runID }
func (attempt CommittedAttempt) ReviewID() domain.ReviewID   { return attempt.reviewID }
func (attempt CommittedAttempt) AttemptID() domain.AttemptID { return attempt.attemptID }
func (attempt CommittedAttempt) Role() domain.Role           { return attempt.role }
func (attempt CommittedAttempt) Provider() string            { return attempt.provider }
func (attempt CommittedAttempt) Target() RuntimeTarget {
	return RuntimeTarget{
		identity:           attempt.target.identity,
		bytes:              cloneBytes(attempt.target.bytes),
		capturedArchive:    cloneBytes(attempt.target.capturedArchive),
		artistBrief:        cloneBytes(attempt.target.artistBrief),
		artistVisualAssets: cloneBytes(attempt.target.artistVisualAssets),
	}
}
func (attempt CommittedAttempt) Prompt() RuntimePrompt {
	return RuntimePrompt{
		stdin: cloneBytes(attempt.prompt.stdin), stdinSHA256: attempt.prompt.stdinSHA256,
		completeStdinSHA256: attempt.prompt.completeStdinSHA256, manifestPath: attempt.prompt.manifestPath,
		manifestSHA256: attempt.prompt.manifestSHA256, templateID: attempt.prompt.templateID, templateVersion: attempt.prompt.templateVersion,
		templateSHA256: attempt.prompt.templateSHA256, sourceInvocationID: attempt.prompt.sourceInvocationID,
		executionInvocationID: attempt.prompt.executionInvocationID, scope: attempt.prompt.scope, role: attempt.prompt.role,
		adapterProfile: attempt.prompt.adapterProfile, adapterParameters: attempt.prompt.AdapterParameters(),
	}
}

// CommittedFindingSource contains the exact P2 support artifacts bound to a
// committed finding. All byte accessors return defensive copies.
type CommittedFindingSource struct {
	review     CommittedReview
	finding    Finding
	normalized []byte
	excerpt    []byte
}

func (source CommittedFindingSource) Review() CommittedReview { return source.review }
func (source CommittedFindingSource) Finding() Finding        { return source.finding }
func (source CommittedFindingSource) Normalized() []byte      { return cloneBytes(source.normalized) }
func (source CommittedFindingSource) Excerpt() []byte         { return cloneBytes(source.excerpt) }

type runtimeTargetManifestDTO = artifactwire.RuntimeTargetManifest

type selectedReplayPromptDTO = artifactwire.SelectedReplayPrompt

type runtimePromptManifestDTO = artifactwire.RuntimePromptManifest

// Role is the report-facing summary for one selected role.
type Role struct {
	qualification    domain.QualificationBlock
	role             domain.Role
	required         bool
	outcome          string
	attemptID        string
	providerInstance string
	selectedVia      string
	findingIDs       []string
	failureReason    string
	limitations      []string
	reportsOnly      bool
}

// Name returns the fixed Mulgae role.
func (role Role) Name() domain.Role { return role.role }

// QualificationBlock reports the role's verified pre-execution rejection.
func (role Role) QualificationBlock() (domain.QualificationBlock, bool) {
	return role.qualification, role.qualification.Valid()
}

// Required reports whether the role was required for coverage.
func (role Role) Required() bool { return role.required }

// Outcome returns completed, degraded, failed, or skipped as serialized.
func (role Role) Outcome() string { return role.outcome }

// AttemptID returns the selected terminal attempt ID, when one exists.
func (role Role) AttemptID() (domain.AttemptID, bool) {
	if role.attemptID == "" {
		return domain.AttemptID{}, false
	}
	attemptID, err := domain.ParseAttemptID(role.attemptID)
	return attemptID, err == nil
}

// ProviderInstance returns the selected provider instance, when one exists.
func (role Role) ProviderInstance() (string, bool) {
	return role.providerInstance, role.providerInstance != ""
}

// SelectedVia returns primary or fallback, when one exists.
func (role Role) SelectedVia() (string, bool) { return role.selectedVia, role.selectedVia != "" }

// ValidFindingIDs returns a caller-owned copy of the role's finding references.
func (role Role) ValidFindingIDs() []string { return append([]string(nil), role.findingIDs...) }

// FailureReason returns the terminal failure reason, when one exists.
func (role Role) FailureReason() (string, bool) { return role.failureReason, role.failureReason != "" }

// Limitations returns a caller-owned copy of the role limitations.
func (role Role) Limitations() []string { return append([]string(nil), role.limitations...) }

// ReportsOnly reports whether the selected terminal attempt was free-form
// reports-only rather than validated structured extraction.
func (role Role) ReportsOnly() bool { return role.reportsOnly }

// Finding is one immutable report-facing finding. Evidence carries claims only;
// callers must use RenderExcerpt to obtain freshly verified bytes.
type Finding struct {
	id               string
	fingerprint      string
	role             domain.Role
	providerInstance string
	severity         domain.Severity
	title            string
	description      string
	recommendation   string
	confidence       domain.Confidence
	lifecycle        domain.FindingLifecycle
	evidence         []Evidence
}

// ID returns the final deterministic finding ID.
func (finding Finding) ID() string { return finding.id }

// Fingerprint returns the canonical finding fingerprint digest.
func (finding Finding) Fingerprint() string { return finding.fingerprint }

// Role returns the producing fixed Mulgae role.
func (finding Finding) Role() domain.Role { return finding.role }

// ProviderInstance returns the producing provider instance.
func (finding Finding) ProviderInstance() string { return finding.providerInstance }

// Severity returns the normalized severity.
func (finding Finding) Severity() domain.Severity { return finding.severity }

// Title returns the concise finding title.
func (finding Finding) Title() string { return finding.title }

// Description returns the finding explanation.
func (finding Finding) Description() string { return finding.description }

// Recommendation returns the final recommendation.
func (finding Finding) Recommendation() string { return finding.recommendation }

// Confidence returns the normalized confidence.
func (finding Finding) Confidence() domain.Confidence { return finding.confidence }

// Lifecycle returns the final finding lifecycle.
func (finding Finding) Lifecycle() domain.FindingLifecycle { return finding.lifecycle }

// Evidence returns caller-owned evidence claim views in final artifact order.
func (finding Finding) Evidence() []Evidence { return cloneEvidence(finding.evidence) }

// Evidence binds one source identity to one current immutable-target claim.
type Evidence struct {
	liveSource           evidence.LiveSourceIdentity
	copiedAvailability   string
	sourceSessionID      domain.SessionID
	sourceRunID          domain.RunID
	sourceReviewID       domain.ReviewID
	sourceFindingID      string
	sourceTargetSHA256   string
	sourceExcerptSHA256  string
	targetSHA256         string
	currentExcerptSHA256 string
	side                 evidence.Side
	path                 ports.SafeRelativePath
	lineStart            int
	lineEnd              int
	quote                string
	verification         evidence.ReceiptStatus
}

// SourceSessionID returns the source review session identity.
func (item Evidence) SourceSessionID() domain.SessionID { return item.sourceSessionID }

// SourceRunID returns the source review run identity.
func (item Evidence) SourceRunID() domain.RunID { return item.sourceRunID }

// SourceReviewID returns the source review identity.
func (item Evidence) SourceReviewID() domain.ReviewID { return item.sourceReviewID }

// SourceFindingID returns the source finding reference.
func (item Evidence) SourceFindingID() string { return item.sourceFindingID }

// SourceTargetSHA256 returns the source immutable target digest.
func (item Evidence) SourceTargetSHA256() string { return item.sourceTargetSHA256 }

// SourceExcerptSHA256 returns the source excerpt digest.
func (item Evidence) SourceExcerptSHA256() string { return item.sourceExcerptSHA256 }

// CurrentExcerptSHA256 returns the current verified excerpt digest.
func (item Evidence) CurrentExcerptSHA256() string { return item.currentExcerptSHA256 }

// TargetSHA256 returns the current immutable target digest.
func (item Evidence) TargetSHA256() string         { return item.targetSHA256 }
func (item Evidence) SourceIdentitySHA256() string { return item.liveSource.SHA256() }

// Side returns the claimed immutable target side.
func (item Evidence) Side() evidence.Side { return item.side }

// Path returns the logical target path.
func (item Evidence) Path() ports.SafeRelativePath { return item.path }

// LineStart returns the inclusive one-based first line.
func (item Evidence) LineStart() int { return item.lineStart }

// LineEnd returns the inclusive one-based final line.
func (item Evidence) LineEnd() int { return item.lineEnd }

// CopiedAvailability reports verified or evidence_unavailable only for a
// composite claim whose copied support metadata has been independently verified.
// Ordinary review claims return an empty string and require a fresh excerpt read.
func (item Evidence) CopiedAvailability() string { return item.copiedAvailability }

// Verification returns the evidence verification state. A composite claim
// with no copied evidence is unverifiable.
func (item Evidence) Verification() evidence.ReceiptStatus { return item.verification }

// RunStatus is the safe status projection of one observed run. Content and final
// artifact details are present only after an independent P2 committed read.
// RoleReportURIs are present only after support-indexed artifact verification.
type RunStatus struct {
	compositeAttempts []CompositeAttempt
	roleFailures      []domain.RoleFailure
	selectedRoles     []domain.Role
	failedRunRecovery recovery.Status
	sessionID         domain.SessionID
	runID             domain.RunID
	publication       domain.PublicationStatus
	authority         domain.PublicationAuthority
	action            domain.RecoveryAction
	runState          domain.RunState
	hasRunState       bool
	content           domain.ContentVerdict
	coverage          domain.CoverageStatus
	ci                domain.CIDecision
	hasAxes           bool
	finalPath         ports.SafeRelativePath
	hasFinalPath      bool
	roleReportURIs    []RoleReportURI
	// anchors and parentRunID are the declared facts of a committed run, set
	// from the same verified review as the status projection.
	anchors     RunAnchors
	hasAnchors  bool
	parentRunID *domain.RunID
	contextRefs domain.ConstrainedContextRefs
	// observedReceipt and recordedReceipt are formed only by
	// ReadRunStatusBound; no transport serializes them.
	observedReceipt string
	recordedReceipt string
	// recordedInspection is a live composite's receipt formed from its
	// recorded binding while projecting composite attempts.
	recordedInspection *InspectionReceipt
}

// Anchors returns the target anchors of a committed run. Every other status
// has unknown anchors.
func (status RunStatus) Anchors() RunAnchors {
	if !status.hasAnchors {
		return UnknownRunAnchors()
	}
	return status.anchors
}

// ContextRefs returns the caller refs a committed run's manifest records.
// Every other status has none.
func (status RunStatus) ContextRefs() domain.ConstrainedContextRefs { return status.contextRefs }

// ParentRunID returns a committed live composite's immediate parent.
func (status RunStatus) ParentRunID() (domain.RunID, bool) {
	if status.parentRunID == nil {
		return domain.RunID{}, false
	}
	return *status.parentRunID, true
}

// ObservedPublicationReceipt returns the receipt identity formed for the
// binding passed to ReadRunStatusBound, or "" when none was formed.
func (status RunStatus) ObservedPublicationReceipt() string { return status.observedReceipt }

// RecordedPublicationReceipt returns a live composite's receipt identity
// formed from its recorded project binding by ReadRunStatusBound, or "".
func (status RunStatus) RecordedPublicationReceipt() string { return status.recordedReceipt }

func (status RunStatus) CompositeAttempts() []CompositeAttempt {
	return append([]CompositeAttempt(nil), status.compositeAttempts...)
}

// Status is the report-facing alias for one safe run status projection.
type Status = RunStatus

// SessionID returns the observed session identity.
func (status RunStatus) SessionID() domain.SessionID { return status.sessionID }

// RunID returns the observed run identity.
func (status RunStatus) RunID() domain.RunID { return status.runID }

// PublicationStatus returns the classifier-derived publication status.
func (status RunStatus) PublicationStatus() domain.PublicationStatus { return status.publication }

// Authority returns the classifier-derived durable authority.
func (status RunStatus) Authority() domain.PublicationAuthority { return status.authority }

// RecoveryAction returns the classifier-derived next recovery action.
func (status RunStatus) RecoveryAction() domain.RecoveryAction { return status.action }

// RunState returns a state from an independently verified publication or failed-run
// recovery manifest. Failed recovery does not grant final-review authority.
func (status RunStatus) RunState() (domain.RunState, bool) {
	return status.runState, status.hasRunState
}

// ContentVerdict returns a committed final axis only when safely available.
func (status RunStatus) ContentVerdict() (domain.ContentVerdict, bool) {
	return status.content, status.hasAxes
}

// CoverageStatus returns a committed final axis only when safely available.
func (status RunStatus) CoverageStatus() (domain.CoverageStatus, bool) {
	return status.coverage, status.hasAxes
}

// CIDecision returns a committed final axis only when safely available.
func (status RunStatus) CIDecision() (domain.CIDecision, bool) { return status.ci, status.hasAxes }

// FinalPath returns a P2 final path only after the committed review passed all
// schema and semantic checks.
func (status RunStatus) FinalPath() (ports.SafeRelativePath, bool) {
	return status.finalPath, status.hasFinalPath
}

// RoleReportURIs returns caller-owned project-relative role-report identities
// only after independent P2 support verification. Non-P2 and corrupt status
// always return none.
func (status RunStatus) RoleReportURIs() []RoleReportURI {
	return append([]RoleReportURI(nil), status.roleReportURIs...)
}

type finalDTO struct {
	LiveComposition            *artifactwire.LiveComposition `json:"live_composition,omitempty"`
	RecoverySupport            json.RawMessage               `json:"recovery_support,omitempty"`
	RequirementsSupport        json.RawMessage               `json:"requirements_support,omitempty"`
	SchemaVersion              string                        `json:"schema_version"`
	SessionID                  string                        `json:"session_id"`
	RunID                      string                        `json:"run_id"`
	ReviewID                   string                        `json:"review_id"`
	RunType                    string                        `json:"run_type"`
	CreatedAt                  string                        `json:"created_at"`
	Mulgae                     finalMulgaeDTO                `json:"mulgae"`
	ImmutableLineage           lineageDTO                    `json:"immutable_lineage"`
	FollowupOutcome            *followupOutcomeDTO           `json:"followup_outcome"`
	Target                     finalTargetDTO                `json:"target"`
	Validation                 finalValidationDTO            `json:"validation"`
	ContentVerdict             string                        `json:"content_verdict"`
	CoverageStatus             string                        `json:"coverage_status"`
	StructuredExtractionStatus string                        `json:"structured_extraction_status"`
	PublicationStatus          string                        `json:"publication_status"`
	CIDecision                 string                        `json:"ci_decision"`
	CIReasonCodes              []string                      `json:"ci_reason_codes"`
	SeverityThreshold          severityThresholdDTO          `json:"severity_threshold"`
	RoleOutcomes               []finalRoleDTO                `json:"role_outcomes"`
	Findings                   []finalFindingDTO             `json:"findings"`
	Limitations                []string                      `json:"limitations"`
	Provenance                 provenanceDTO                 `json:"provenance"`
}

type followupOutcomeDTO struct {
	Resolution string             `json:"resolution"`
	Rationale  string             `json:"rationale"`
	Evidence   []finalEvidenceDTO `json:"evidence"`
}

type finalMulgaeDTO = artifactwire.BuildMetadata

type lineageDTO = artifactwire.ImmutableLineage

type finalTargetDTO struct {
	LiveSource    *evidence.LiveSourceMetadata `json:"live_source,omitempty"`
	ContentSHA256 string                       `json:"content_sha256"`
	ManifestPath  string                       `json:"manifest_path"`
	BaseOID       *string                      `json:"base_oid"`
	HeadOID       *string                      `json:"head_oid"`
}

type finalValidationDTO = artifactwire.Validation

type severityThresholdDTO = artifactwire.SeverityThreshold

type finalRoleDTO = artifactwire.RoleOutcome

type finalFindingDTO struct {
	ID               string             `json:"id"`
	Fingerprint      string             `json:"fingerprint"`
	Role             string             `json:"role"`
	ProviderInstance string             `json:"provider_instance"`
	Severity         string             `json:"severity"`
	Title            string             `json:"title"`
	Description      string             `json:"description"`
	Evidence         []finalEvidenceDTO `json:"evidence"`
	Recommendation   string             `json:"recommendation"`
	Confidence       string             `json:"confidence"`
	Lifecycle        string             `json:"lifecycle"`
}

type finalEvidenceDTO struct {
	Source  sourceEvidenceDTO  `json:"source"`
	Current currentEvidenceDTO `json:"current"`
	Visual  *visualEvidenceDTO `json:"visual,omitempty"`
}

type visualEvidenceDTO = artifactwire.VisualEvidence

type visualBBoxDTO = artifactwire.VisualBoundingBox

type sourceEvidenceDTO struct {
	SourceIdentitySHA256 string `json:"source_identity_sha256,omitempty"`
	SessionID            string `json:"session_id"`
	RunID                string `json:"run_id"`
	ReviewID             string `json:"review_id"`
	FindingID            string `json:"finding_id"`
	SourceTargetSHA256   string `json:"source_target_sha256"`
	SourceExcerptSHA256  string `json:"source_excerpt_sha256"`
}

type currentEvidenceDTO struct {
	SourceIdentitySHA256 string `json:"source_identity_sha256,omitempty"`
	TargetSHA256         string `json:"target_sha256"`
	Side                 string `json:"side"`
	Path                 string `json:"path"`
	LineStart            int    `json:"line_start"`
	LineEnd              int    `json:"line_end"`
	Quote                string `json:"quote"`
	CurrentExcerptSHA256 string `json:"current_excerpt_sha256"`
	Verification         string `json:"verification"`
}

type provenanceDTO struct {
	RecoverySourceComparison json.RawMessage              `json:"recovery_source_comparison,omitempty"`
	LiveProduction           *liveProductionProvenanceDTO `json:"live_production,omitempty"`
	AggregationPath          string                       `json:"aggregation_path"`
	FinalValidationPath      string                       `json:"final_validation_path"`
	ManifestPath             string                       `json:"manifest_path"`
	Production               *productionProvenanceDTO     `json:"production,omitempty"`
}

type liveProductionProvenanceDTO = artifactwire.LiveProductionProvenance

type productionProvenanceDTO = artifactwire.ProductionProvenance

type productionProviderDTO = artifactwire.ProductionProvider

type manifestDTO struct {
	// ContextRefs is present exactly in run manifest v7 and composite run
	// manifest v4.
	ContextRefs                *[]string                          `json:"context_refs,omitempty"`
	LiveComposition            *artifactwire.LiveComposition      `json:"live_composition,omitempty"`
	RecoverySupport            json.RawMessage                    `json:"recovery_support,omitempty"`
	QualificationBlocks        *[]artifactwire.QualificationBlock `json:"qualification_blocks,omitempty"`
	RequirementsSupport        json.RawMessage                    `json:"requirements_support,omitempty"`
	SchemaVersion              string                             `json:"schema_version"`
	SessionID                  string                             `json:"session_id"`
	RunID                      string                             `json:"run_id"`
	RunType                    string                             `json:"run_type"`
	State                      string                             `json:"state"`
	Sealed                     bool                               `json:"sealed"`
	CreatedAt                  string                             `json:"created_at"`
	StartedAt                  *string                            `json:"started_at"`
	CompletedAt                *string                            `json:"completed_at"`
	MulgaeVersion              string                             `json:"mulgae_version"`
	ImmutableLineage           lineageDTO                         `json:"immutable_lineage"`
	FollowupOutcome            *followupOutcomeDTO                `json:"followup_outcome"`
	Target                     manifestTargetDTO                  `json:"target"`
	SelectedRoles              []string                           `json:"selected_roles"`
	RequiredRoles              []string                           `json:"required_roles"`
	Attempts                   []manifestAttemptDTO               `json:"attempts"`
	ContentVerdict             string                             `json:"content_verdict"`
	CoverageStatus             string                             `json:"coverage_status"`
	StructuredExtractionStatus string                             `json:"structured_extraction_status"`
	PublicationStatus          string                             `json:"publication_status"`
	CIDecision                 string                             `json:"ci_decision"`
	CIReasonCodes              []string                           `json:"ci_reason_codes"`
	PersistedJournalState      string                             `json:"persisted_journal_state"`
	DurableObservationClass    string                             `json:"durable_observation_class"`
	DerivedPublicationStatus   string                             `json:"derived_publication_status"`
	PublicationAuthority       string                             `json:"publication_authority"`
	RecoveryJournal            recoveryJournalDTO                 `json:"recovery_journal"`
	CompositeIdentity          compositeIdentityDTO               `json:"composite_identity"`
	RecoveryAction             string                             `json:"recovery_action"`
	FinalReview                *finalReviewDTO                    `json:"final_review"`
	RoleReports                []manifestRoleReportDTO            `json:"role_reports"`
	Failures                   []manifestFailureDTO               `json:"failures"`
	Warnings                   []string                           `json:"warnings"`
	ExitCode                   int                                `json:"exit_code"`
}

type manifestRoleReportDTO = artifactwire.ManifestRoleReport

type manifestTargetDTO struct {
	SourceIdentitySHA256 string `json:"source_identity_sha256,omitempty"`
	ManifestPath         string `json:"manifest_path"`
	ContentSHA256        string `json:"content_sha256"`
}

type manifestAttemptDTO = artifactwire.ManifestAttempt

type recoveryJournalDTO struct {
	ExpectedStaged           *artifactIdentityDTO `json:"expected_staged"`
	ExpectedFinal            *artifactIdentityDTO `json:"expected_final"`
	ValidatedCandidateSHA256 *string              `json:"validated_candidate_sha256"`
}

type artifactIdentityDTO = artifactwire.ArtifactIdentity

type compositeIdentityDTO struct {
	Manifest     *pathPointerDTO      `json:"manifest"`
	LineageEdge  *artifactIdentityDTO `json:"lineage_edge"`
	Epoch        *pathPointerDTO      `json:"epoch"`
	SupportIndex *artifactIdentityDTO `json:"support_index"`
}

type pathPointerDTO = artifactwire.PathPointer

type finalReviewDTO = artifactwire.FinalReviewIdentity

type manifestFailureDTO = artifactwire.ManifestFailure

func decodeFinalDTO(raw []byte) (finalDTO, error) {
	var value finalDTO
	if err := decodeStrictDTO(raw, &value); err != nil {
		return finalDTO{}, fmt.Errorf("final review JSON: %w", err)
	}
	return value, nil
}

func decodeManifestDTO(raw []byte) (manifestDTO, error) {
	var value manifestDTO
	if err := decodeStrictDTO(raw, &value); err != nil {
		return manifestDTO{}, fmt.Errorf("run manifest JSON: %w", err)
	}
	return value, nil
}

func decodeStrictDTO(raw []byte, destination any) error {
	return strictjson.DecodeObject(raw, destination)
}

func cloneRoles(source []Role) []Role {
	if source == nil {
		return nil
	}
	result := make([]Role, len(source))
	for index, role := range source {
		result[index] = Role{
			role: role.role, required: role.required, outcome: role.outcome, attemptID: role.attemptID,
			providerInstance: role.providerInstance, selectedVia: role.selectedVia,
			findingIDs: append([]string(nil), role.findingIDs...), failureReason: role.failureReason,
			limitations: append([]string(nil), role.limitations...), reportsOnly: role.reportsOnly,
		}
	}
	return result
}

func cloneFindings(source []Finding) []Finding {
	if source == nil {
		return nil
	}
	result := make([]Finding, len(source))
	for index, finding := range source {
		result[index] = Finding{
			id: finding.id, fingerprint: finding.fingerprint, role: finding.role,
			providerInstance: finding.providerInstance, severity: finding.severity, title: finding.title,
			description: finding.description, recommendation: finding.recommendation,
			confidence: finding.confidence, lifecycle: finding.lifecycle, evidence: cloneEvidence(finding.evidence),
		}
	}
	return result
}

func cloneEvidence(source []Evidence) []Evidence {
	if source == nil {
		return nil
	}
	return append([]Evidence(nil), source...)
}
func cloneFollowupOutcome(source FollowupOutcome) FollowupOutcome {
	return FollowupOutcome{
		resolution: source.resolution,
		rationale:  source.rationale,
		evidence:   cloneFollowupEvidence(source.evidence),
	}
}

func cloneFollowupEvidence(source []FollowupEvidence) []FollowupEvidence {
	return append([]FollowupEvidence(nil), source...)
}

func cloneBytes(source []byte) []byte {
	if source == nil {
		return nil
	}
	return append([]byte(nil), source...)
}

func (status RunStatus) RoleFailures() []domain.RoleFailure {
	return append([]domain.RoleFailure(nil), status.roleFailures...)
}

func (status RunStatus) SelectedRoles() []domain.Role {
	return append([]domain.Role(nil), status.selectedRoles...)
}
