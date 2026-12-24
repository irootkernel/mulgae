package ports

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/irootkernel/mulgae/internal/domain"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type LiveSourceRead struct {
	side    domain.LiveSourceSide
	path    SafeRelativePath
	command string
}

func (read LiveSourceRead) Side() domain.LiveSourceSide { return read.side }
func (read LiveSourceRead) Path() SafeRelativePath      { return read.path }
func (read LiveSourceRead) GitCommand() string          { return read.command }

type LiveReviewExecution struct {
	source                                               LiveSourceReader
	home                                                 ReviewerHome
	binding                                              ProjectBindingObservation
	neutral                                              AnchoredRoot
	target                                               LiveSourceTarget
	credentials, controlPlaneRoots, controlPlaneLiterals []AnchoredRoot
	reads                                                []LiveSourceRead
}

func NewLiveReviewExecution(ctx context.Context, source LiveSourceReader, home ReviewerHome, credentials []AnchoredRoot) (LiveReviewExecution, error) {
	if ctx == nil || source == nil || home == nil || !home.Root().Valid() || len(credentials) == 0 {
		return LiveReviewExecution{}, fmt.Errorf("live review execution: missing authority")
	}
	binding, err := source.RevalidateExecution(ctx)
	if err != nil {
		return LiveReviewExecution{}, err
	}
	if !binding.Root.Valid() || binding.Root != source.Root() || binding.RootIdentity.Inode == 0 {
		return LiveReviewExecution{}, fmt.Errorf("live review execution: invalid source binding")
	}
	for _, root := range []AnchoredRoot{binding.Root, home.Root(), binding.GitDirectory, binding.CommonDirectory} {
		if root.Valid() && !validLivePolicyRoot(root) {
			return LiveReviewExecution{}, fmt.Errorf("live review execution: invalid policy root")
		}
	}
	for _, root := range credentials {
		if !validLivePolicyRoot(root) || binding.Root == root || strings.HasPrefix(binding.Root.String(), root.String()+"/") || home.Root() == root || strings.HasPrefix(home.Root().String(), root.String()+"/") {
			return LiveReviewExecution{}, fmt.Errorf("live review execution: invalid credential boundary")
		}
	}
	if err := home.Revalidate(); err != nil {
		return LiveReviewExecution{}, err
	}
	reads, err := LiveSourceReadPlan(ctx, source)
	if err != nil {
		return LiveReviewExecution{}, err
	}
	execution := LiveReviewExecution{source: source, home: home, binding: binding, neutral: home.Root(), target: source.Target(), credentials: append([]AnchoredRoot(nil), credentials...), reads: reads}
	if err := execution.Revalidate(ctx); err != nil {
		return LiveReviewExecution{}, err
	}
	return execution, nil
}
func LiveSourceReadPlan(ctx context.Context, source LiveSourceReader) ([]LiveSourceRead, error) {
	if ctx == nil || source == nil {
		return nil, fmt.Errorf("live source read plan: missing authority")
	}
	target := source.Target()
	reads := make([]LiveSourceRead, 0)
	afterSide := domain.LiveSourceAfter
	switch target.Selector().Scope() {
	case domain.LiveSourceWorkspace:
		afterSide = domain.LiveSourceWorktree
	case domain.LiveSourceStage:
		afterSide = domain.LiveSourceIndex
	}
	for _, side := range []domain.LiveSourceSide{domain.LiveSourceBefore, afterSide} {
		object := target.Head().String()
		workspace := target.Selector().Scope() == domain.LiveSourceWorkspace
		if side == domain.LiveSourceBefore {
			if workspace || target.EmptyBase() || !target.Base().Valid() {
				continue
			}
			object = target.Base().String()
		} else if target.Selector().Scope() == domain.LiveSourceStage {
			object = ""
		}
		paths, err := source.List(ctx, side)
		if err != nil {
			return nil, err
		}
		for _, path := range paths {
			command := ""
			if !workspace {
				operand := object + ":" + path.String()
				command = "git --no-pager show '" + strings.ReplaceAll(operand, "'", "'\"'\"'") + "'"
			}
			reads = append(reads, LiveSourceRead{side: side, path: path, command: command})
		}
	}
	return reads, nil
}
func (execution LiveReviewExecution) Valid() bool {
	return execution.source != nil && execution.home != nil && execution.binding.Root.Valid() && execution.neutral.Valid() && len(execution.credentials) != 0
}
func (execution LiveReviewExecution) Binding() ProjectBindingObservation { return execution.binding }
func (execution LiveReviewExecution) ReviewerHome() ReviewerHome         { return execution.home }
func (execution LiveReviewExecution) Target() LiveSourceTarget           { return execution.target }
func (execution LiveReviewExecution) CredentialRoots() []AnchoredRoot {
	return append([]AnchoredRoot(nil), execution.credentials...)
}
func (execution LiveReviewExecution) ControlPlaneRoots() []AnchoredRoot {
	return append([]AnchoredRoot(nil), execution.controlPlaneRoots...)
}
func (execution LiveReviewExecution) ControlPlaneLiterals() []AnchoredRoot {
	return append([]AnchoredRoot(nil), execution.controlPlaneLiterals...)
}
func NewLiveReviewExecutionWithControlPlane(execution LiveReviewExecution, controlPlaneRoots, controlPlaneLiterals []AnchoredRoot) (LiveReviewExecution, error) {
	if !execution.Valid() {
		return LiveReviewExecution{}, fmt.Errorf("live review execution: invalid authority")
	}
	mergedRoots, err := appendUniqueLivePolicyRoots(execution.controlPlaneRoots, controlPlaneRoots)
	if err != nil {
		return LiveReviewExecution{}, fmt.Errorf("live review execution: control-plane roots: %w", err)
	}
	mergedLiterals, err := appendUniqueLivePolicyRoots(execution.controlPlaneLiterals, controlPlaneLiterals)
	if err != nil {
		return LiveReviewExecution{}, fmt.Errorf("live review execution: control-plane literals: %w", err)
	}
	execution.controlPlaneRoots = mergedRoots
	execution.controlPlaneLiterals = mergedLiterals
	return execution, nil
}
func (execution LiveReviewExecution) SourceReader() LiveSourceReader { return execution.source }
func (execution LiveReviewExecution) Reads() []LiveSourceRead {
	return append([]LiveSourceRead(nil), execution.reads...)
}
func (execution LiveReviewExecution) Revalidate(ctx context.Context) error {
	if !execution.Valid() {
		return fmt.Errorf("live review execution: invalid authority")
	}
	binding, err := execution.source.RevalidateExecution(ctx)
	if err != nil {
		return err
	}
	if binding != execution.binding || execution.home.Root() != execution.neutral {
		return fmt.Errorf("live review execution: replaced binding")
	}
	return execution.home.Revalidate()
}
func NewProviderInvocationInLiveSource(invocation ProviderInvocation, execution LiveReviewExecution) (ProviderInvocation, error) {
	if !execution.Valid() || invocation.hasWorkspace || invocation.hasStagedOutput || invocation.hasLiveExecution {
		return ProviderInvocation{}, fmt.Errorf("live provider invocation: incompatible execution authority")
	}
	canonical, err := canonicalProviderInvocation(invocation)
	if err != nil {
		return ProviderInvocation{}, err
	}
	canonical.liveExecution = execution
	canonical.hasLiveExecution = true
	return canonical, nil
}
func (invocation ProviderInvocation) LiveExecution() (LiveReviewExecution, bool) {
	return invocation.liveExecution, invocation.hasLiveExecution
}

type LiveSourceSelector struct {
	scope domain.LiveSourceScope
	value string
}

func NewLiveSourceSelector(scope domain.LiveSourceScope, value string) (LiveSourceSelector, error) {
	if !scope.Valid() || len(value) > 4096 {
		return LiveSourceSelector{}, fmt.Errorf("live source selector: invalid selector")
	}
	switch scope {
	case domain.LiveSourceWorkspace, domain.LiveSourceStage, domain.LiveSourceHead:
		if value != "" {
			return LiveSourceSelector{}, fmt.Errorf("live source selector: unexpected operand")
		}
	case domain.LiveSourceCommit:
		if validateGitReference(value) != nil || !utf8.ValidString(value) {
			return LiveSourceSelector{}, fmt.Errorf("live source selector: invalid revision")
		}
	case domain.LiveSourceDiff:
		left, right, _ := liveRangeOperands(value)
		if validateGitReference(left) != nil || validateGitReference(right) != nil || !utf8.ValidString(value) {
			return LiveSourceSelector{}, fmt.Errorf("live source selector: invalid range")
		}
	}
	return LiveSourceSelector{scope: scope, value: value}, nil
}
func (selector LiveSourceSelector) Scope() domain.LiveSourceScope { return selector.scope }
func (selector LiveSourceSelector) Value() string                 { return selector.value }
func (selector LiveSourceSelector) RangeOperands() (string, string, string) {
	return liveRangeOperands(selector.value)
}
func (selector LiveSourceSelector) Valid() bool {
	_, err := NewLiveSourceSelector(selector.scope, selector.value)
	return err == nil
}
func liveRangeOperands(value string) (string, string, string) {
	operator := ".."
	if strings.Contains(value, "...") {
		operator = "..."
	}
	left, right, ok := strings.Cut(value, operator)
	if !ok || strings.Contains(left, "..") || strings.Contains(right, "..") || strings.HasSuffix(left, ".") || strings.HasPrefix(right, ".") {
		return "", "", ""
	}
	return left, right, operator
}

type LiveSourceChange struct {
	Kind          string
	Before, After SafeRelativePath
}

func (change LiveSourceChange) Valid() bool {
	switch change.Kind {
	case "included", "added":
		return !change.Before.Valid() && change.After.Valid()
	case "deleted":
		return change.Before.Valid() && !change.After.Valid()
	case "modified":
		return change.Before.Valid() && change.After == change.Before
	case "renamed":
		return change.Before.Valid() && change.After.Valid() && change.Before != change.After
	default:
		return false
	}
}

type LiveSourceTarget struct {
	selector   LiveSourceSelector
	base, head GitObjectID
	emptyBase  bool
	changes    []LiveSourceChange
}

func NewLiveSourceTarget(selector LiveSourceSelector, base, head GitObjectID, emptyBase bool, changes []LiveSourceChange) (LiveSourceTarget, error) {
	if !selector.Valid() {
		return LiveSourceTarget{}, fmt.Errorf("live source target: invalid selector")
	}
	switch selector.Scope() {
	case domain.LiveSourceWorkspace:
		if base.Valid() || head.Valid() || emptyBase {
			return LiveSourceTarget{}, fmt.Errorf("live source target: unexpected Git operands")
		}
	case domain.LiveSourceHead:
		if !head.Valid() || base.Valid() || emptyBase {
			return LiveSourceTarget{}, fmt.Errorf("live source target: invalid head operand")
		}
	case domain.LiveSourceStage:
		if head.Valid() || base.Valid() == emptyBase {
			return LiveSourceTarget{}, fmt.Errorf("live source target: invalid index base")
		}
	case domain.LiveSourceCommit, domain.LiveSourceDiff:
		if !head.Valid() || base.Valid() == emptyBase || selector.Scope() == domain.LiveSourceDiff && emptyBase {
			return LiveSourceTarget{}, fmt.Errorf("live source target: invalid transition operands")
		}
	}
	for _, change := range changes {
		wholeTree := selector.Scope() == domain.LiveSourceWorkspace || selector.Scope() == domain.LiveSourceHead
		if !change.Valid() || (change.Kind == "included") != wholeTree {
			return LiveSourceTarget{}, fmt.Errorf("live source target: invalid candidate change")
		}
	}
	return LiveSourceTarget{selector: selector, base: base, head: head, emptyBase: emptyBase, changes: append([]LiveSourceChange(nil), changes...)}, nil
}
func (target LiveSourceTarget) Selector() LiveSourceSelector { return target.selector }
func (target LiveSourceTarget) Base() GitObjectID            { return target.base }
func (target LiveSourceTarget) Head() GitObjectID            { return target.head }
func (target LiveSourceTarget) EmptyBase() bool              { return target.emptyBase }
func (target LiveSourceTarget) Changes() []LiveSourceChange {
	return append([]LiveSourceChange(nil), target.changes...)
}
func (target LiveSourceTarget) NoChange() bool { return len(target.changes) == 0 }

type LiveSourceFile struct {
	path              SafeRelativePath
	bytes             []byte
	mediaType, sha256 string
}

func NewLiveSourceFile(path SafeRelativePath, data []byte, mediaType string) (LiveSourceFile, error) {
	if !path.Valid() || mediaType != "text/plain" && mediaType != "application/octet-stream" && !validRasterBytes(data, mediaType) || mediaType == "text/plain" && (!utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0) {
		return LiveSourceFile{}, fmt.Errorf("live source file: invalid path or content")
	}
	digest := sha256.Sum256(data)
	return LiveSourceFile{path: path, bytes: append([]byte(nil), data...), mediaType: mediaType, sha256: "sha256:" + hex.EncodeToString(digest[:])}, nil
}
func (file LiveSourceFile) Path() SafeRelativePath { return file.path }
func (file LiveSourceFile) Bytes() []byte          { return append([]byte(nil), file.bytes...) }
func (file LiveSourceFile) MediaType() string      { return file.mediaType }
func (file LiveSourceFile) SHA256() string         { return file.sha256 }
func (file LiveSourceFile) IsText() bool           { return file.mediaType == "text/plain" }

type LiveSourceErrorCode string

const (
	LiveSourceInvalid     LiveSourceErrorCode = "invalid_source"
	LiveSourceUnsafe      LiveSourceErrorCode = "unsafe_source"
	LiveSourceConflict    LiveSourceErrorCode = "conflicted_index"
	LiveSourceRevision    LiveSourceErrorCode = "revision_unavailable"
	LiveSourceNoMergeBase LiveSourceErrorCode = "merge_base_unavailable"
	LiveSourceUnavailable LiveSourceErrorCode = "source_unavailable"
	LiveSourceUnsupported LiveSourceErrorCode = "unsupported_content"
)

type LiveSourceError struct {
	code          LiveSourceErrorCode
	cause         error
	citationFault bool
}

func NewLiveSourceError(code LiveSourceErrorCode, cause error) *LiveSourceError {
	return &LiveSourceError{code: code, cause: cause}
}
func NewLiveSourceCitationError(code LiveSourceErrorCode, cause error) *LiveSourceError {
	return &LiveSourceError{code: code, cause: cause, citationFault: true}
}
func (err *LiveSourceError) Error() string             { return "live source: " + string(err.code) }
func (err *LiveSourceError) Code() LiveSourceErrorCode { return err.code }
func (err *LiveSourceError) Unwrap() error             { return err.cause }
func (err *LiveSourceError) ProviderCitation() bool    { return err != nil && err.citationFault }
func IsLiveSourceCitationError(err error) bool {
	var typed *LiveSourceError
	return errors.As(err, &typed) && typed.ProviderCitation()
}

type LiveSourceReader interface {
	Root() AnchoredRoot
	Target() LiveSourceTarget
	RevalidateExecution(context.Context) (ProjectBindingObservation, error)
	List(context.Context, domain.LiveSourceSide) ([]SafeRelativePath, error)
	Read(context.Context, domain.LiveSourceSide, SafeRelativePath) (LiveSourceFile, error)
	AdmitPath(context.Context, domain.LiveSourceSide, SafeRelativePath) error
	Close() error
}
type LiveSourceOpener interface {
	OpenLiveSource(context.Context, AnchoredRoot, LiveSourceSelector) (LiveSourceReader, error)
}
type RecoverySourceObservation struct {
	selector         LiveSourceSelector
	base, head, left GitObjectID
	count            uint64
	inventory        string
	git, emptyBase   bool
}

func NewWorkspaceRecoveryObservation(git bool, count uint64) RecoverySourceObservation {
	return RecoverySourceObservation{selector: LiveSourceSelector{scope: domain.LiveSourceWorkspace}, git: git, count: count}
}
func NewStageRecoveryObservation(head GitObjectID, inventory string) (RecoverySourceObservation, error) {
	if err := validateSHA256(inventory); err != nil {
		return RecoverySourceObservation{}, fmt.Errorf("invalid stage inventory: %w", err)
	}
	return RecoverySourceObservation{selector: LiveSourceSelector{scope: domain.LiveSourceStage}, head: head, inventory: inventory, git: true, emptyBase: !head.Valid()}, nil
}
func NewGitRecoveryObservation(target LiveSourceTarget, left GitObjectID) (RecoverySourceObservation, error) {
	switch target.Selector().Scope() {
	case domain.LiveSourceHead, domain.LiveSourceCommit:
		if left.Valid() {
			return RecoverySourceObservation{}, fmt.Errorf("unexpected range operand")
		}
	case domain.LiveSourceDiff:
		_, _, operator := target.Selector().RangeOperands()
		if !left.Valid() || (operator == ".." && left != target.Base()) {
			return RecoverySourceObservation{}, fmt.Errorf("invalid range operand")
		}
	default:
		return RecoverySourceObservation{}, fmt.Errorf("expected resolved Git target")
	}
	return RecoverySourceObservation{selector: target.Selector(), base: target.Base(), head: target.Head(), left: left, git: true, emptyBase: target.EmptyBase()}, nil
}
func (value RecoverySourceObservation) Selector() LiveSourceSelector { return value.selector }
func (value RecoverySourceObservation) Base() GitObjectID            { return value.base }
func (value RecoverySourceObservation) Head() GitObjectID            { return value.head }
func (value RecoverySourceObservation) Left() GitObjectID            { return value.left }
func (value RecoverySourceObservation) EmptyBase() bool              { return value.emptyBase }
func (value RecoverySourceObservation) Git() bool                    { return value.git }
func (value RecoverySourceObservation) InventorySHA256() string      { return value.inventory }
func (value RecoverySourceObservation) WorkspaceCount() uint64       { return value.count }

type RecoverySourceReader interface {
	LiveSourceReader
	ObserveRecoverySource(context.Context) (RecoverySourceObservation, error)
}
type RecoveryProjectLease interface {
	Observation() ProjectBindingObservation
	OpenRecoverySource(context.Context, RecoverySourceObservation) (RecoverySourceReader, error)
	Close() error
}
type RecoverySourceOpener interface {
	OpenRecoveryProject(context.Context, AnchoredRoot) (RecoveryProjectLease, error)
}
type ReviewInputChannel string

const (
	ReviewInputTarget    ReviewInputChannel = "review_target"
	ReviewInputReference ReviewInputChannel = "reference_snapshot"
	ReviewInputObjective ReviewInputChannel = "objective"
	ReviewInputPacket    ReviewInputChannel = "provider_packet"
)

func (channel ReviewInputChannel) Valid() bool {
	switch channel {
	case ReviewInputTarget, ReviewInputReference, ReviewInputObjective, ReviewInputPacket:
		return true
	default:
		return false
	}
}

type ReviewInputVerdict string

const (
	ReviewInputClean   ReviewInputVerdict = "clean"
	ReviewInputBlocked ReviewInputVerdict = "blocked"
)

type ReviewInputDetection struct {
	verdict      ReviewInputVerdict
	detectorCode string
	count        int
}

func NewReviewInputDetection(verdict ReviewInputVerdict, detectorCode string, count int) (ReviewInputDetection, error) {
	switch verdict {
	case ReviewInputClean:
		if detectorCode != "" || count != 0 {
			return ReviewInputDetection{}, fmt.Errorf("review input detection: clean result carries findings")
		}
	case ReviewInputBlocked:
		if detectorCode == "" || count < 1 || len(detectorCode) > 128 || strings.ContainsAny(detectorCode, "\x00\r\n") {
			return ReviewInputDetection{}, fmt.Errorf("review input detection: invalid blocked result")
		}
	default:
		return ReviewInputDetection{}, fmt.Errorf("review input detection: invalid verdict")
	}
	return ReviewInputDetection{verdict: verdict, detectorCode: detectorCode, count: count}, nil
}
func (detection ReviewInputDetection) Verdict() ReviewInputVerdict { return detection.verdict }
func (detection ReviewInputDetection) DetectorCode() string        { return detection.detectorCode }
func (detection ReviewInputDetection) Count() int                  { return detection.count }
func (detection ReviewInputDetection) Valid() bool {
	_, err := NewReviewInputDetection(detection.verdict, detection.detectorCode, detection.count)
	return err == nil
}

type ReviewInputContentDetector interface {
	DetectReviewInput(context.Context, ReviewInputChannel, string, []byte) (ReviewInputDetection, error)
}
type ArtistReviewInputs struct {
	briefPath       string
	designSpecGlobs []string
	automatic       bool
}

func NewArtistReviewInputs(briefPath string, designSpecGlobs []string) (ArtistReviewInputs, error) {
	if briefPath == "" || len(designSpecGlobs) == 0 || len(designSpecGlobs) > 16 {
		return ArtistReviewInputs{}, fmt.Errorf("artist review inputs: brief and visual references are required")
	}
	return ArtistReviewInputs{briefPath: briefPath, designSpecGlobs: append([]string(nil), designSpecGlobs...)}, nil
}
func NewAutomaticArtistReviewInputs(briefPath string, designSpecGlobs []string) (ArtistReviewInputs, error) {
	inputs, err := NewArtistReviewInputs(briefPath, designSpecGlobs)
	if err != nil {
		return ArtistReviewInputs{}, err
	}
	inputs.automatic = true
	return inputs, nil
}
func (inputs ArtistReviewInputs) BriefPath() string { return inputs.briefPath }
func (inputs ArtistReviewInputs) DesignSpecGlobs() []string {
	return append([]string(nil), inputs.designSpecGlobs...)
}
func (inputs ArtistReviewInputs) Automatic() bool { return inputs.automatic }
func (inputs ArtistReviewInputs) Valid() bool {
	validated, err := NewArtistReviewInputs(inputs.briefPath, inputs.designSpecGlobs)
	_ = validated
	return err == nil
}

type WorkspaceRootLease interface {
	Revalidate(context.Context) error
	Close() error
}
type WorkspaceSnapshotFile struct {
	path              SafeRelativePath
	bytes             []byte
	sha256, mediaType string
}

func NewWorkspaceSnapshotFile(path SafeRelativePath, bytes []byte, expectedSHA256 string) (WorkspaceSnapshotFile, error) {
	if !path.Valid() || workspaceReservedPath(path.String()) || !utf8.Valid(bytes) || strings.IndexByte(string(bytes), 0) >= 0 {
		return WorkspaceSnapshotFile{}, fmt.Errorf("workspace snapshot file: path and bytes must be canonical UTF-8 without NUL")
	}
	if !workspaceSHA256(expectedSHA256) {
		return WorkspaceSnapshotFile{}, fmt.Errorf("workspace snapshot file: invalid SHA-256 identity")
	}
	actual := sha256.Sum256(bytes)
	if expectedSHA256 != "sha256:"+hex.EncodeToString(actual[:]) {
		return WorkspaceSnapshotFile{}, fmt.Errorf("workspace snapshot file: expected SHA-256 does not match bytes")
	}
	return WorkspaceSnapshotFile{path: path, bytes: append([]byte(nil), bytes...), sha256: expectedSHA256, mediaType: "text/plain"}, nil
}
func (file WorkspaceSnapshotFile) Path() SafeRelativePath { return file.path }
func (file WorkspaceSnapshotFile) Bytes() []byte          { return append([]byte(nil), file.bytes...) }
func (file WorkspaceSnapshotFile) SHA256() string         { return file.sha256 }
func (file WorkspaceSnapshotFile) MediaType() string {
	if file.mediaType == "" {
		return "text/plain"
	}
	return file.mediaType
}
func (file WorkspaceSnapshotFile) IsText() bool { return file.MediaType() == "text/plain" }

type WorkspaceSnapshotRequest struct {
	files          []WorkspaceSnapshotFile
	policyIdentity string
}

func NewWorkspaceSnapshotRequest(files []WorkspaceSnapshotFile, policyIdentity string) (WorkspaceSnapshotRequest, error) {
	if policyIdentity == "" || !utf8.ValidString(policyIdentity) || strings.IndexByte(policyIdentity, 0) >= 0 {
		return WorkspaceSnapshotRequest{}, fmt.Errorf("workspace snapshot request: invalid policy identity")
	}
	copied := append([]WorkspaceSnapshotFile(nil), files...)
	previous := ""
	foldedPaths := make(map[string]struct {
	}, len(copied))
	for i, file := range copied {
		if file.path.String() == "" || !file.path.Valid() || workspaceReservedPath(file.path.String()) || !validWorkspaceFileBytes(file) || !workspaceSHA256(file.sha256) {
			return WorkspaceSnapshotRequest{}, fmt.Errorf("workspace snapshot request: invalid file %d", i)
		}
		actual := sha256.Sum256(file.bytes)
		if file.sha256 != "sha256:"+hex.EncodeToString(actual[:]) {
			return WorkspaceSnapshotRequest{}, fmt.Errorf("workspace snapshot request: file %q identity mismatch", file.path.String())
		}
		current := file.path.String()
		if i > 0 && (previous >= current || strings.HasPrefix(current, previous+"/")) {
			return WorkspaceSnapshotRequest{}, fmt.Errorf("workspace snapshot request: paths must be strictly lexicographic, unique, and non-colliding")
		}
		folded := strings.ToLower(current)
		if _, exists := foldedPaths[folded]; exists {
			return WorkspaceSnapshotRequest{}, fmt.Errorf("workspace snapshot request: case-fold path collision")
		}
		foldedPaths[folded] = struct {
		}{}
		previous = current
		copied[i].bytes = append([]byte(nil), file.bytes...)
	}
	return WorkspaceSnapshotRequest{files: copied, policyIdentity: policyIdentity}, nil
}
func validWorkspaceFileBytes(file WorkspaceSnapshotFile) bool {
	if file.IsText() {
		return utf8.Valid(file.bytes) && strings.IndexByte(string(file.bytes), 0) < 0
	}
	if file.MediaType() == "application/octet-stream" {
		return true
	}
	return validRasterBytes(file.bytes, file.MediaType())
}
func validRasterBytes(bytes []byte, mediaType string) bool {
	if len(bytes) == 0 {
		return false
	}
	switch mediaType {
	case "image/png":
		return len(bytes) >= 8 && string(bytes[:8]) == "\x89PNG\r\n\x1a\n"
	case "image/jpeg":
		return len(bytes) >= 3 && bytes[0] == 0xff && bytes[1] == 0xd8 && bytes[2] == 0xff
	case "image/webp":
		return len(bytes) >= 12 && string(bytes[:4]) == "RIFF" && string(bytes[8:12]) == "WEBP"
	default:
		return false
	}
}
func (request WorkspaceSnapshotRequest) Files() []WorkspaceSnapshotFile {
	files := append([]WorkspaceSnapshotFile(nil), request.files...)
	for i := range files {
		files[i].bytes = append([]byte(nil), files[i].bytes...)
	}
	return files
}
func (request WorkspaceSnapshotRequest) PolicyIdentity() string { return request.policyIdentity }
func (request WorkspaceSnapshotRequest) Valid() bool {
	_, err := NewWorkspaceSnapshotRequest(request.files, request.policyIdentity)
	return err == nil
}

type WorkspaceContentVerdict string

const (
	WorkspaceContentClean                        WorkspaceContentVerdict = "clean"
	WorkspaceContentDangerousProviderInstruction WorkspaceContentVerdict = "dangerous_provider_instruction"
)

type WorkspaceContentDetector interface {
	DetectWorkspaceContent(context.Context, SafeRelativePath, []byte) (WorkspaceContentVerdict, error)
}

func workspaceReservedPath(value string) bool {
	for _, part := range strings.Split(value, "/") {
		if strings.EqualFold(part, ".git") || strings.EqualFold(part, ".mulgae") || strings.EqualFold(part, ".gitignore") || strings.EqualFold(part, ".mulgaeignore") {
			return true
		}
	}
	return false
}
func workspaceSnapshotName(value string) bool {
	if !strings.HasPrefix(value, "snapshot-") || len(value) != len("snapshot-")+32 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "snapshot-"))
	return err == nil
}
func workspaceSHA256(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+64 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil && value == strings.ToLower(value)
}
func SortWorkspaceSnapshotFiles(files []WorkspaceSnapshotFile) {
	sort.Slice(files, func(i, j int) bool {
		return files[i].Path().String() < files[j].Path().String()
	})
}

var (
	ErrWorkspaceSnapshotDrift = errors.New("workspace snapshot drift")
	ErrProviderPacketSecurity = errors.New("provider packet security rejection")
)

type WorkspaceSnapshotIdentity struct {
	snapshotPath, snapshotName, manifestSHA256, policyIdentity string
	rootDevice, rootInode, snapshotDevice, snapshotInode       uint64
}

func NewWorkspaceSnapshotIdentity(snapshotPath, snapshotName, manifestSHA256, policyIdentity string, rootDevice, rootInode, snapshotDevice, snapshotInode uint64) (WorkspaceSnapshotIdentity, error) {
	if snapshotPath == "" || !workspaceSnapshotName(snapshotName) || !workspaceSHA256(manifestSHA256) || policyIdentity == "" || rootDevice == 0 || rootInode == 0 || snapshotDevice == 0 || snapshotInode == 0 {
		return WorkspaceSnapshotIdentity{}, fmt.Errorf("workspace snapshot identity: invalid identity")
	}
	return WorkspaceSnapshotIdentity{snapshotPath: snapshotPath, snapshotName: snapshotName, manifestSHA256: manifestSHA256, policyIdentity: policyIdentity, rootDevice: rootDevice, rootInode: rootInode, snapshotDevice: snapshotDevice, snapshotInode: snapshotInode}, nil
}
func (identity WorkspaceSnapshotIdentity) SnapshotPath() string   { return identity.snapshotPath }
func (identity WorkspaceSnapshotIdentity) SnapshotName() string   { return identity.snapshotName }
func (identity WorkspaceSnapshotIdentity) ManifestSHA256() string { return identity.manifestSHA256 }
func (identity WorkspaceSnapshotIdentity) PolicyIdentity() string { return identity.policyIdentity }
func (identity WorkspaceSnapshotIdentity) RootIdentity() (uint64, uint64) {
	return identity.rootDevice, identity.rootInode
}
func (identity WorkspaceSnapshotIdentity) SnapshotFSIdentity() (uint64, uint64) {
	return identity.snapshotDevice, identity.snapshotInode
}
func (identity WorkspaceSnapshotIdentity) Valid() bool {
	_, err := NewWorkspaceSnapshotIdentity(identity.snapshotPath, identity.snapshotName, identity.manifestSHA256, identity.policyIdentity, identity.rootDevice, identity.rootInode, identity.snapshotDevice, identity.snapshotInode)
	return err == nil
}

type ValidatedWorkspaceRoot struct {
	path     string
	identity WorkspaceSnapshotIdentity
}

func NewValidatedWorkspaceRoot(path string, identity WorkspaceSnapshotIdentity) (ValidatedWorkspaceRoot, error) {
	if path == "" || !identity.Valid() || path != identity.SnapshotPath() {
		return ValidatedWorkspaceRoot{}, fmt.Errorf("validated workspace root: invalid root or identity")
	}
	return ValidatedWorkspaceRoot{path: path, identity: identity}, nil
}
func (root ValidatedWorkspaceRoot) Path() string                                { return root.path }
func (root ValidatedWorkspaceRoot) SnapshotIdentity() WorkspaceSnapshotIdentity { return root.identity }
func (root ValidatedWorkspaceRoot) Valid() bool {
	_, err := NewValidatedWorkspaceRoot(root.path, root.identity)
	return err == nil
}

type WorkspaceExecutionAuthority interface {
	WorkspaceSnapshotIdentity() WorkspaceSnapshotIdentity
	RevalidateForExecution() (WorkspaceExecutionGuard, error)
}
type WorkspaceExecutionGuard interface {
	WorkspaceRoot() ValidatedWorkspaceRoot
	WorkspaceSnapshotIdentity() WorkspaceSnapshotIdentity
	DuplicateLaunchDirectory() (*os.File, error)
	RevalidateAfterExecution() error
	Close() error
}
type QualificationWorkspaceLeaseFactory interface {
	MaterializeQualificationLease(context.Context, WorkspaceSnapshotRequest) (QualificationWorkspaceLease, error)
}
type QualificationWorkspaceLease interface {
	WorkspaceExecutionAuthority
	DrainTerminal(context.Context) (QualificationWorkspaceTerminalReceipt, error)
}
type QualificationWorkspaceTerminalReceipt struct {
	workspace WorkspaceSnapshotIdentity
}
type QualificationWorkspaceTerminalDrain func(context.Context) (QualificationWorkspaceTerminalReceipt, error)
type qualificationWorkspaceTerminalBindingState struct {
	drainMu               sync.Mutex
	effects               func(context.Context) error
	mu                    sync.Mutex
	open, bound, acquired bool
	workspace             WorkspaceSnapshotIdentity
	drained               bool
	terminal              QualificationWorkspaceTerminalReceipt
}
type QualificationWorkspaceTerminalBinding struct {
	state *qualificationWorkspaceTerminalBindingState
}
type QualificationWorkspaceAcquisition func(context.Context, QualificationWorkspaceTerminalBinding) (QualificationWorkspaceLease, error)

func AcquireQualificationWorkspaceLease(ctx context.Context, acquire QualificationWorkspaceAcquisition) (QualificationWorkspaceLease, error) {
	if ctx == nil || acquire == nil {
		return nil, NewQualificationNoAcquisition(fmt.Errorf("qualification workspace acquisition: invalid context or callback"))
	}
	if err := ctx.Err(); err != nil {
		return nil, NewQualificationNoAcquisition(err)
	}
	state := &qualificationWorkspaceTerminalBindingState{open: true}
	lease, err := acquire(ctx, QualificationWorkspaceTerminalBinding{state: state})
	state.mu.Lock()
	state.open = false
	bound := state.bound
	matched := lease != nil && bound && lease.WorkspaceSnapshotIdentity() == state.workspace
	state.acquired = err == nil && matched
	state.mu.Unlock()
	if err == nil && matched {
		return lease, nil
	}
	if err == nil {
		err = fmt.Errorf("qualification workspace acquisition: lease is not bound to terminal cleanup")
	}
	if !bound && lease == nil {
		if _, known := QualificationAcquisitionFromError(err); known {
			return nil, err
		}
		return nil, NewUnverifiedQualificationAcquisition(err)
	}
	verify := func(ctx context.Context) (QualificationWorkspaceTerminalReceipt, error) {
		var returned QualificationWorkspaceTerminalReceipt
		var returnedErr error
		if !matched && lease != nil {
			identity := lease.WorkspaceSnapshotIdentity()
			returned, returnedErr = lease.DrainTerminal(ctx)
			if returnedErr == nil && (!returned.Valid() || returned.WorkspaceSnapshotIdentity() != identity) {
				returnedErr = errors.New("qualification workspace: invalid returned rollback receipt")
			}
		}
		if !bound {
			return returned, returnedErr
		}
		receipt, err := state.drain(ctx, true)
		if err == nil && (!receipt.Valid() || receipt.WorkspaceSnapshotIdentity() != state.workspace) {
			err = errors.New("qualification workspace: invalid bound rollback receipt")
		}
		return receipt, errors.Join(err, returnedErr)
	}
	drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	receipt, rollbackErr := verify(drainCtx)
	if rollbackErr != nil {
		return nil, NewRetainedQualificationAcquisition(err, rollbackErr, func(ctx context.Context) (ProviderNamespaceTerminalReceipt, error) {
			_, retryErr := verify(ctx)
			return ProviderNamespaceTerminalReceipt{}, retryErr
		})
	}
	return nil, NewQualificationWorkspaceRollback(err, receipt)
}
func (binding QualificationWorkspaceTerminalBinding) Bind(workspace WorkspaceSnapshotIdentity, drainAndVerify func(context.Context) error) (QualificationWorkspaceTerminalDrain, error) {
	if !workspace.Valid() || drainAndVerify == nil || binding.state == nil {
		return nil, fmt.Errorf("qualification workspace terminal binding: invalid workspace or drain")
	}
	state := binding.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if !state.open || state.bound {
		return nil, fmt.Errorf("qualification workspace terminal binding: unavailable")
	}
	state.bound = true
	state.workspace = workspace
	state.effects = drainAndVerify
	return func(ctx context.Context) (QualificationWorkspaceTerminalReceipt, error) {
		return state.drain(ctx, false)
	}, nil
}
func (state *qualificationWorkspaceTerminalBindingState) drain(ctx context.Context, rollback bool) (QualificationWorkspaceTerminalReceipt, error) {
	if ctx == nil {
		return QualificationWorkspaceTerminalReceipt{}, fmt.Errorf("qualification workspace drain: invalid context")
	}
	state.drainMu.Lock()
	defer state.drainMu.Unlock()
	state.mu.Lock()
	allowed := state.bound && (state.acquired || rollback && !state.open)
	drained, receipt := state.drained, state.terminal
	state.mu.Unlock()
	if !allowed {
		return QualificationWorkspaceTerminalReceipt{}, fmt.Errorf("qualification workspace drain: unavailable")
	}
	if drained {
		return receipt, nil
	}
	if err := state.effects(ctx); err != nil {
		return QualificationWorkspaceTerminalReceipt{}, err
	}
	receipt = QualificationWorkspaceTerminalReceipt{workspace: state.workspace}
	state.mu.Lock()
	state.drained, state.terminal = true, receipt
	state.mu.Unlock()
	return receipt, nil
}
func (receipt QualificationWorkspaceTerminalReceipt) WorkspaceSnapshotIdentity() WorkspaceSnapshotIdentity {
	return receipt.workspace
}
func (receipt QualificationWorkspaceTerminalReceipt) Valid() bool { return receipt.workspace.Valid() }
