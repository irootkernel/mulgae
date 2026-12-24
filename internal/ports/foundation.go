package ports

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/irootkernel/mulgae/internal/domain"
	"io"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type AssetID struct {
	value string
}

func ParseAssetID(value string) (AssetID, error) {
	if err := validateAssetID(value); err != nil {
		return AssetID{}, fmt.Errorf("asset ID: %w", err)
	}
	return AssetID{value: value}, nil
}
func (id AssetID) String() string { return id.value }
func (id AssetID) Valid() bool    { return validateAssetID(id.value) == nil }

type AssetKind string

const (
	AssetKindSOT      AssetKind = "sot"
	AssetKindSchema   AssetKind = "schema"
	AssetKindExample  AssetKind = "example"
	AssetKindHelp     AssetKind = "help"
	AssetKindDefaults AssetKind = "defaults"
)

func (kind AssetKind) Valid() bool {
	switch kind {
	case AssetKindSOT, AssetKindSchema, AssetKindExample, AssetKindHelp, AssetKindDefaults:
		return true
	default:
		return false
	}
}

type AssetMetadata struct {
	id                AssetID
	kind              AssetKind
	source            SafeRelativePath
	mediaType, sha256 string
	byteLength        int64
}

func NewAssetMetadata(id AssetID, kind AssetKind, source SafeRelativePath, mediaType, sha256 string, byteLength int64) (AssetMetadata, error) {
	if !id.Valid() {
		return AssetMetadata{}, fmt.Errorf("asset metadata: invalid asset ID")
	}
	if !kind.Valid() {
		return AssetMetadata{}, fmt.Errorf("asset metadata: unknown asset kind %q", kind)
	}
	if !source.Valid() {
		return AssetMetadata{}, fmt.Errorf("asset metadata: invalid source")
	}
	if err := validateMediaType(mediaType); err != nil {
		return AssetMetadata{}, fmt.Errorf("asset metadata: media type: %w", err)
	}
	if err := validateSHA256(sha256); err != nil {
		return AssetMetadata{}, fmt.Errorf("asset metadata: %w", err)
	}
	if byteLength < 0 {
		return AssetMetadata{}, fmt.Errorf("asset metadata: byte length must not be negative")
	}
	return AssetMetadata{id: id, kind: kind, source: source, mediaType: mediaType, sha256: sha256, byteLength: byteLength}, nil
}
func (metadata AssetMetadata) ID() AssetID              { return metadata.id }
func (metadata AssetMetadata) Kind() AssetKind          { return metadata.kind }
func (metadata AssetMetadata) Source() SafeRelativePath { return metadata.source }
func (metadata AssetMetadata) MediaType() string        { return metadata.mediaType }
func (metadata AssetMetadata) SHA256() string           { return metadata.sha256 }
func (metadata AssetMetadata) ByteLength() int64        { return metadata.byteLength }

type ContractCatalog interface {
	Read(context.Context, AssetID) (AssetMetadata, []byte, error)
	List(context.Context) ([]AssetMetadata, error)
}
type AnchoredRoot struct {
	value string
}

func NewAnchoredRoot(value string) (AnchoredRoot, error) {
	if err := validateAnchoredRoot(value); err != nil {
		return AnchoredRoot{}, fmt.Errorf("anchored root: %w", err)
	}
	return AnchoredRoot{value: value}, nil
}
func (root AnchoredRoot) String() string { return root.value }
func (root AnchoredRoot) Valid() bool    { return validateAnchoredRoot(root.value) == nil }

type SafeRelativePath struct {
	value string
}

func NewSafeRelativePath(value string) (SafeRelativePath, error) {
	if err := validateSafeRelativePath(value); err != nil {
		return SafeRelativePath{}, fmt.Errorf("safe relative path: %w", err)
	}
	return SafeRelativePath{value: value}, nil
}
func (relative SafeRelativePath) String() string { return relative.value }
func (relative SafeRelativePath) Valid() bool    { return validateSafeRelativePath(relative.value) == nil }

type SecureWriteRequest struct {
	root        AnchoredRoot
	destination SafeRelativePath
	channel     string
	source      io.Reader
	maxBytes    int64
	sourceIDs   []string
	abort       func(error)
}

func NewSecureWriteRequest(root AnchoredRoot, destination SafeRelativePath, channel string, source io.Reader, maxBytes int64, sourceIDs []string, abort func(error)) (SecureWriteRequest, error) {
	if !root.Valid() {
		return SecureWriteRequest{}, fmt.Errorf("secure write request: invalid root")
	}
	if !destination.Valid() {
		return SecureWriteRequest{}, fmt.Errorf("secure write request: invalid destination")
	}
	if err := validateAuditToken(channel, 128); err != nil {
		return SecureWriteRequest{}, fmt.Errorf("secure write request: channel must be non-empty and safe")
	}
	if isNilReader(source) {
		return SecureWriteRequest{}, fmt.Errorf("secure write request: source must be non-nil")
	}
	if maxBytes <= 0 {
		return SecureWriteRequest{}, fmt.Errorf("secure write request: max bytes must be positive")
	}
	if err := validateSourceIDs(sourceIDs); err != nil {
		return SecureWriteRequest{}, fmt.Errorf("secure write request: %w", err)
	}
	if abort == nil {
		return SecureWriteRequest{}, fmt.Errorf("secure write request: abort must be non-nil")
	}
	return SecureWriteRequest{root: root, destination: destination, channel: channel, source: source, maxBytes: maxBytes, sourceIDs: cloneStrings(sourceIDs), abort: abort}, nil
}
func (request SecureWriteRequest) Root() AnchoredRoot            { return request.root }
func (request SecureWriteRequest) Destination() SafeRelativePath { return request.destination }
func (request SecureWriteRequest) Channel() string               { return request.channel }
func (request SecureWriteRequest) Source() io.Reader             { return request.source }
func (request SecureWriteRequest) MaxBytes() int64               { return request.maxBytes }
func (request SecureWriteRequest) SourceIDs() []string           { return cloneStrings(request.sourceIDs) }
func (request SecureWriteRequest) Abort() func(error)            { return request.abort }

type SecureWriteReceipt struct {
	root        AnchoredRoot
	destination SafeRelativePath
	sha256      string
	byteLength  int64
	channel     string
	sourceIDs   []string
}

func NewSecureWriteReceipt(root AnchoredRoot, destination SafeRelativePath, sha256 string, byteLength int64, channel string, sourceIDs []string) (SecureWriteReceipt, error) {
	if !root.Valid() {
		return SecureWriteReceipt{}, fmt.Errorf("secure write receipt: invalid root")
	}
	if !destination.Valid() {
		return SecureWriteReceipt{}, fmt.Errorf("secure write receipt: invalid destination")
	}
	if err := validateSHA256(sha256); err != nil {
		return SecureWriteReceipt{}, fmt.Errorf("secure write receipt: %w", err)
	}
	if byteLength < 0 {
		return SecureWriteReceipt{}, fmt.Errorf("secure write receipt: byte length must not be negative")
	}
	if err := validateAuditToken(channel, 128); err != nil {
		return SecureWriteReceipt{}, fmt.Errorf("secure write receipt: channel must be non-empty and safe")
	}
	if err := validateSourceIDs(sourceIDs); err != nil {
		return SecureWriteReceipt{}, fmt.Errorf("secure write receipt: %w", err)
	}
	return SecureWriteReceipt{root: root, destination: destination, sha256: sha256, byteLength: byteLength, channel: channel, sourceIDs: cloneStrings(sourceIDs)}, nil
}
func (receipt SecureWriteReceipt) Root() AnchoredRoot            { return receipt.root }
func (receipt SecureWriteReceipt) Destination() SafeRelativePath { return receipt.destination }
func (receipt SecureWriteReceipt) SHA256() string                { return receipt.sha256 }
func (receipt SecureWriteReceipt) ByteLength() int64             { return receipt.byteLength }
func (receipt SecureWriteReceipt) Channel() string               { return receipt.channel }
func (receipt SecureWriteReceipt) SourceIDs() []string           { return cloneStrings(receipt.sourceIDs) }

type DropMetadata struct {
	channel, detector string
	count             int
	sourceIDs         []string
}

func NewDropMetadata(channel, detector string, count int, sourceIDs []string) (DropMetadata, error) {
	if err := validateAuditToken(channel, 128); err != nil {
		return DropMetadata{}, fmt.Errorf("drop metadata: channel must be non-empty and safe")
	}
	if err := validateAuditToken(detector, 128); err != nil {
		return DropMetadata{}, fmt.Errorf("drop metadata: detector must be non-empty and safe")
	}
	if count <= 0 {
		return DropMetadata{}, fmt.Errorf("drop metadata: count must be positive")
	}
	if err := validateSourceIDs(sourceIDs); err != nil {
		return DropMetadata{}, fmt.Errorf("drop metadata: %w", err)
	}
	return DropMetadata{channel: channel, detector: detector, count: count, sourceIDs: cloneStrings(sourceIDs)}, nil
}
func (metadata DropMetadata) Channel() string     { return metadata.channel }
func (metadata DropMetadata) Detector() string    { return metadata.detector }
func (metadata DropMetadata) Count() int          { return metadata.count }
func (metadata DropMetadata) SourceIDs() []string { return cloneStrings(metadata.sourceIDs) }

type SecureFileWriter interface {
	EnsurePrivateDir(AnchoredRoot, SafeRelativePath) error
	Write(context.Context, SecureWriteRequest) (SecureWriteReceipt, *DropMetadata, error)
}
type GitObjectID struct {
	value string
}

func ParseGitObjectID(value string) (GitObjectID, error) {
	if err := validateGitObjectID(value); err != nil {
		return GitObjectID{}, fmt.Errorf("Git object ID: %w", err)
	}
	return GitObjectID{value: value}, nil
}
func (id GitObjectID) String() string { return id.value }
func (id GitObjectID) Valid() bool    { return validateGitObjectID(id.value) == nil }

type TrustedProjectReader interface {
	ResolveCommit(context.Context, AnchoredRoot, string) (GitObjectID, error)
	ReadFileAtCommit(context.Context, AnchoredRoot, GitObjectID, SafeRelativePath) ([]byte, error)
}
type PlatformObservation struct {
	operatingSystem, architecture string
}

func NewPlatformObservation(operatingSystem, architecture string) (PlatformObservation, error) {
	if err := validateRedactedText(operatingSystem, 128); err != nil || operatingSystem == "" {
		return PlatformObservation{}, fmt.Errorf("platform observation: operating system must be non-empty and safe")
	}
	if err := validateRedactedText(architecture, 128); err != nil || architecture == "" {
		return PlatformObservation{}, fmt.Errorf("platform observation: architecture must be non-empty and safe")
	}
	return PlatformObservation{operatingSystem: operatingSystem, architecture: architecture}, nil
}
func (observation PlatformObservation) OperatingSystem() string { return observation.operatingSystem }
func (observation PlatformObservation) Architecture() string    { return observation.architecture }

type ExecutableObservation struct {
	name                          string
	found                         bool
	resolvedPath, version, sha256 string
}

func NewExecutableObservation(name string, found bool, resolvedPath, version, sha256 string) (ExecutableObservation, error) {
	if err := validateRedactedText(name, 256); err != nil || name == "" {
		return ExecutableObservation{}, fmt.Errorf("executable observation: name must be non-empty and safe")
	}
	if !found {
		if resolvedPath != "" || version != "" || sha256 != "" {
			return ExecutableObservation{}, fmt.Errorf("executable observation: absent executable has provenance")
		}
		return ExecutableObservation{name: name}, nil
	}
	if err := validateAnchoredRoot(resolvedPath); err != nil {
		return ExecutableObservation{}, fmt.Errorf("executable observation: resolved path: %w", err)
	}
	if err := validateRedactedText(version, 1024); err != nil {
		return ExecutableObservation{}, fmt.Errorf("executable observation: version: %w", err)
	}
	if sha256 != "" {
		if err := validateSHA256(sha256); err != nil {
			return ExecutableObservation{}, fmt.Errorf("executable observation: %w", err)
		}
	}
	return ExecutableObservation{name: name, found: true, resolvedPath: resolvedPath, version: version, sha256: sha256}, nil
}
func (observation ExecutableObservation) Name() string         { return observation.name }
func (observation ExecutableObservation) Found() bool          { return observation.found }
func (observation ExecutableObservation) ResolvedPath() string { return observation.resolvedPath }
func (observation ExecutableObservation) Version() string      { return observation.version }
func (observation ExecutableObservation) SHA256() string       { return observation.sha256 }

type FileIdentityObservation struct {
	name                 string
	found                bool
	resolvedPath, sha256 string
}

func NewFileIdentityObservation(name string, found bool, resolvedPath, sha256 string) (FileIdentityObservation, error) {
	if err := validateRedactedText(name, 256); err != nil || name == "" {
		return FileIdentityObservation{}, fmt.Errorf("file identity observation: name must be non-empty and safe")
	}
	if !found {
		if resolvedPath != "" || sha256 != "" {
			return FileIdentityObservation{}, fmt.Errorf("file identity observation: absent file has provenance")
		}
		return FileIdentityObservation{name: name}, nil
	}
	if err := validateAnchoredRoot(resolvedPath); err != nil {
		return FileIdentityObservation{}, fmt.Errorf("file identity observation: resolved path: %w", err)
	}
	if sha256 != "" {
		if err := validateSHA256(sha256); err != nil {
			return FileIdentityObservation{}, fmt.Errorf("file identity observation: %w", err)
		}
	}
	return FileIdentityObservation{name: name, found: true, resolvedPath: resolvedPath, sha256: sha256}, nil
}
func (observation FileIdentityObservation) Name() string         { return observation.name }
func (observation FileIdentityObservation) Found() bool          { return observation.found }
func (observation FileIdentityObservation) ResolvedPath() string { return observation.resolvedPath }
func (observation FileIdentityObservation) SHA256() string       { return observation.sha256 }

var ErrProviderDiscoveryDrainUnverified = errors.New("provider discovery process termination is unverified")

type IdentityObservationFailureKind string

const (
	IdentityObservationUnavailable IdentityObservationFailureKind = "unavailable"
	IdentityObservationSecurity    IdentityObservationFailureKind = "security"
)

type IdentityObservationError struct {
	kind   IdentityObservationFailureKind
	reason IdentityObservationFailureReason
	text   string
}
type IdentityObservationFailureReason string

const (
	IdentityObservationReasonObservationFailed IdentityObservationFailureReason = "observation_failed"
	IdentityObservationReasonNonExecutable     IdentityObservationFailureReason = "non_executable"
	IdentityObservationReasonUnreadable        IdentityObservationFailureReason = "unreadable"
	IdentityObservationReasonMalformed         IdentityObservationFailureReason = "malformed"
)

func NewIdentityObservationError(kind IdentityObservationFailureKind, text string) error {
	return NewIdentityObservationErrorWithReason(kind, IdentityObservationReasonObservationFailed, text)
}
func NewIdentityObservationErrorWithReason(kind IdentityObservationFailureKind, reason IdentityObservationFailureReason, text string) error {
	if kind != IdentityObservationUnavailable && kind != IdentityObservationSecurity {
		return fmt.Errorf("identity observation: invalid failure kind")
	}
	if reason != IdentityObservationReasonObservationFailed && reason != IdentityObservationReasonNonExecutable && reason != IdentityObservationReasonUnreadable && reason != IdentityObservationReasonMalformed {
		return fmt.Errorf("identity observation: invalid failure reason")
	}
	if err := validateRedactedText(text, 256); err != nil || text == "" {
		return fmt.Errorf("identity observation: invalid failure text")
	}
	return &IdentityObservationError{kind: kind, reason: reason, text: text}
}
func IdentityObservationReason(err error) (IdentityObservationFailureReason, bool) {
	var failure *IdentityObservationError
	if !errors.As(err, &failure) || failure == nil {
		return "", false
	}
	return failure.reason, true
}
func (failure *IdentityObservationError) Error() string {
	if failure == nil {
		return "identity observation failed"
	}
	return failure.text
}
func IdentityObservationFailure(err error) (IdentityObservationFailureKind, bool) {
	var failure *IdentityObservationError
	if !errors.As(err, &failure) || failure == nil {
		return "", false
	}
	return failure.kind, true
}

type PermissionObservation struct {
	path                           SafeRelativePath
	readable, writable, executable bool
}

func NewPermissionObservation(path SafeRelativePath, readable, writable, executable bool) (PermissionObservation, error) {
	if !path.Valid() {
		return PermissionObservation{}, fmt.Errorf("permission observation: invalid path")
	}
	return PermissionObservation{path: path, readable: readable, writable: writable, executable: executable}, nil
}
func (observation PermissionObservation) Path() SafeRelativePath { return observation.path }
func (observation PermissionObservation) Readable() bool         { return observation.readable }
func (observation PermissionObservation) Writable() bool         { return observation.writable }
func (observation PermissionObservation) Executable() bool       { return observation.executable }

type EnvironmentInspector interface {
	ObservePlatform(context.Context) (PlatformObservation, error)
	ObserveExecutable(context.Context, string) (ExecutableObservation, error)
	ObserveExecutableIdentity(context.Context, string) (ExecutableObservation, error)
	ObserveReadableFileIdentity(context.Context, string) (FileIdentityObservation, error)
	ObserveNativeHomeIdentity(context.Context, string) (NativeHomeLaunchAuthority, error)
	ObservePermission(context.Context, AnchoredRoot, SafeRelativePath) (PermissionObservation, error)
}
type ProviderVersionState string

const (
	ProviderVersionObserved        ProviderVersionState = "observed"
	ProviderVersionTimedOut        ProviderVersionState = "timed_out"
	ProviderVersionExecutionFailed ProviderVersionState = "execution_failed"
	ProviderVersionMalformed       ProviderVersionState = "malformed"
	ProviderVersionUnsafeIdentity  ProviderVersionState = "unsafe_identity"
)

type ProviderVersionObservation struct {
	state   ProviderVersionState
	version string
}

func NewProviderVersionObservation(state ProviderVersionState, version string) (ProviderVersionObservation, error) {
	switch state {
	case ProviderVersionObserved:
		if version == "" || validateRedactedText(version, 256) != nil {
			return ProviderVersionObservation{}, fmt.Errorf("provider version observation: invalid version")
		}
	case ProviderVersionTimedOut, ProviderVersionExecutionFailed, ProviderVersionMalformed, ProviderVersionUnsafeIdentity:
		if version != "" {
			return ProviderVersionObservation{}, fmt.Errorf("provider version observation: failed observation has version")
		}
	default:
		return ProviderVersionObservation{}, fmt.Errorf("provider version observation: invalid state")
	}
	return ProviderVersionObservation{state: state, version: version}, nil
}
func (observation ProviderVersionObservation) State() ProviderVersionState { return observation.state }
func (observation ProviderVersionObservation) Version() string             { return observation.version }

type ProviderVersionIdentity struct {
	ExecutableSHA256, LauncherSHA256, ZCodeProviderConfig, ZCodeProviderConfigSHA256, ApplicationMetadata, ApplicationMetadataSHA256 string
}
type ProviderVersionObserver interface {
	ObserveProviderVersion(context.Context, string, []string, ProviderVersionIdentity) (ProviderVersionObservation, error)
}

func validateAssetID(value string) error {
	if err := validateRedactedText(value, 512); err != nil {
		return err
	}
	if value == "" {
		return fmt.Errorf("must be non-empty")
	}
	if strings.TrimSpace(value) != value {
		return fmt.Errorf("must not have surrounding whitespace")
	}
	if strings.Contains(value, "\\") {
		return fmt.Errorf("must not contain a backslash")
	}
	return nil
}
func validateAnchoredRoot(value string) error {
	if value == "" {
		return fmt.Errorf("must be non-empty")
	}
	if strings.ContainsRune(value, 0) {
		return fmt.Errorf("must not contain NUL")
	}
	if strings.Contains(value, "\\") {
		return fmt.Errorf("must not contain a backslash")
	}
	if !filepath.IsAbs(value) {
		return fmt.Errorf("must be absolute")
	}
	if filepath.Clean(value) != value {
		return fmt.Errorf("must be canonical")
	}
	return nil
}
func validateSafeRelativePath(value string) error {
	if value == "" {
		return fmt.Errorf("must be non-empty")
	}
	if strings.ContainsRune(value, 0) {
		return fmt.Errorf("must not contain NUL")
	}
	if strings.Contains(value, "\\") {
		return fmt.Errorf("must not contain a backslash")
	}
	if path.IsAbs(value) || filepath.IsAbs(value) {
		return fmt.Errorf("must be relative")
	}
	if value == "." || value == ".." {
		return fmt.Errorf("must not be dot or dotdot")
	}
	if path.Clean(value) != value {
		return fmt.Errorf("must be canonical")
	}
	for _, component := range strings.Split(value, "/") {
		if component == "." || component == ".." {
			return fmt.Errorf("must not contain dot or dotdot components")
		}
	}
	return nil
}
func validateMediaType(value string) error {
	if value == "" || strings.Count(value, "/") != 1 {
		return fmt.Errorf("must contain one type/subtype separator")
	}
	typeAndSubtype := strings.SplitN(value, "/", 2)
	if !validMediaToken(typeAndSubtype[0]) || !validMediaToken(typeAndSubtype[1]) {
		return fmt.Errorf("must contain canonical media type tokens")
	}
	return nil
}
func validMediaToken(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || strings.ContainsRune("!#$&^_.+-", character) {
			continue
		}
		return false
	}
	return true
}
func validateSHA256(value string) error {
	const prefix = "sha256:"
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+sha256.Size*2 {
		return fmt.Errorf("must be sha256: followed by 64 lowercase hexadecimal characters")
	}
	for _, character := range value[len(prefix):] {
		if !isLowerHex(character) {
			return fmt.Errorf("must be sha256: followed by 64 lowercase hexadecimal characters")
		}
	}
	return nil
}
func validateGitObjectID(value string) error {
	if len(value) != 40 && len(value) != 64 {
		return fmt.Errorf("must contain 40 or 64 lowercase hexadecimal characters")
	}
	for _, character := range value {
		if !isLowerHex(character) {
			return fmt.Errorf("must contain 40 or 64 lowercase hexadecimal characters")
		}
	}
	return nil
}
func validateGitReference(value string) error {
	if err := validateRedactedText(value, 4096); err != nil {
		return err
	}
	if value == "" {
		return fmt.Errorf("must be non-empty")
	}
	if strings.TrimSpace(value) != value || strings.Contains(value, "\\") {
		return fmt.Errorf("must be canonical and must not contain a backslash")
	}
	return nil
}
func validateRedactedText(value string, maximumLength int) error {
	if len(value) > maximumLength {
		return fmt.Errorf("must contain at most %d bytes", maximumLength)
	}
	if strings.ContainsAny(value, "\x00\r\n") {
		return fmt.Errorf("must not contain NUL or line breaks")
	}
	return nil
}
func validateAuditToken(value string, maximumLength int) error {
	if err := validateRedactedText(value, maximumLength); err != nil {
		return err
	}
	if !utf8.ValidString(value) || value == "" || strings.TrimSpace(value) != value {
		return fmt.Errorf("must be a non-empty canonical token")
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return fmt.Errorf("must not contain control characters")
		}
	}
	return nil
}
func validateSourceIDs(sourceIDs []string) error {
	if len(sourceIDs) == 0 {
		return fmt.Errorf("source IDs must be non-empty")
	}
	seen := make(map[string]struct {
	}, len(sourceIDs))
	for _, sourceID := range sourceIDs {
		if err := validateAuditToken(sourceID, 256); err != nil {
			return fmt.Errorf("source ID must be non-empty and safe")
		}
		if _, duplicate := seen[sourceID]; duplicate {
			return fmt.Errorf("duplicate source ID %q", sourceID)
		}
		seen[sourceID] = struct {
		}{}
	}
	return nil
}
func isNilReader(source io.Reader) bool {
	if source == nil {
		return true
	}
	value := reflect.ValueOf(source)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
func isLowerHex(character rune) bool {
	return character >= '0' && character <= '9' || character >= 'a' && character <= 'f'
}
func sha256Identifier(bytes []byte) string {
	sum := sha256.Sum256(bytes)
	return "sha256:" + hex.EncodeToString(sum[:])
}
func cloneBytes(value []byte) []byte {
	if value == nil {
		return nil
	}
	copyValue := make([]byte, len(value))
	copy(copyValue, value)
	return copyValue
}
func cloneStrings(value []string) []string {
	if value == nil {
		return nil
	}
	copyValue := make([]string, len(value))
	copy(copyValue, value)
	return copyValue
}

const (
	PublicationStructuredMemberMaxBytes int64 = 8 << 20
	PublicationStoreMaxReadBytes        int64 = 32 << 20
)

func ValidateResourceLimits() error {
	if PublicationStructuredMemberMaxBytes <= 0 || PublicationStoreMaxReadBytes < PublicationStructuredMemberMaxBytes {
		return fmt.Errorf("resource limits are incompatible")
	}
	return nil
}

type Clock interface {
	Now() time.Time
}
type IDGenerator interface {
	NewSessionID(now time.Time) (domain.SessionID, error)
	NewRunID(now time.Time) (domain.RunID, error)
	NewAttemptID(now time.Time) (domain.AttemptID, error)
	NewReviewID(now time.Time) (domain.ReviewID, error)
}
type InvocationIdentityGenerator interface {
	NewRoleTaskID(now time.Time) (string, error)
	NewSourceInvocationID(now time.Time) (string, error)
	NewExecutionInvocationID(now time.Time) (string, error)
}
type SequenceGenerator interface {
	Next() (uint64, error)
}
