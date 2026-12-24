package ports

import (
	"context"

	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

type ConfigDestinationState string

const (
	ConfigDestinationPresent     ConfigDestinationState = "present"
	ConfigDestinationAbsent      ConfigDestinationState = "absent"
	ConfigDestinationNotObserved ConfigDestinationState = "not_observed"
)

type ConfigInstallStage string

const (
	ConfigInstallStagePrivateDirRace     ConfigInstallStage = "private_dir_race"
	ConfigInstallStageRootSync           ConfigInstallStage = "root_sync"
	ConfigInstallStageRootReattestation  ConfigInstallStage = "root_reattestation"
	ConfigInstallStagePreparedIdentity   ConfigInstallStage = "prepared_identity"
	ConfigInstallStagePreinstall         ConfigInstallStage = "preinstall"
	ConfigInstallStageCollision          ConfigInstallStage = "collision"
	ConfigInstallStageDirectorySync      ConfigInstallStage = "directory_sync"
	ConfigInstallStageFinalReattestation ConfigInstallStage = "final_reattestation"
	ConfigInstallStageBundlePartial      ConfigInstallStage = "bundle_partial"
)

type ConfigDirectoryIdentity struct {
	rootDevice, rootInode       uint64
	rootUID, rootMode           uint32
	privateDevice, privateInode uint64
	privateUID, privateMode     uint32
}

func NewConfigDirectoryIdentity(rootDevice, rootInode uint64, rootUID, rootMode uint32, privateDevice, privateInode uint64, privateUID, privateMode uint32) (ConfigDirectoryIdentity, error) {
	rootModeAllowed := rootMode == 0o700 || rootMode == 0o750 || rootMode == 0o755
	if rootDevice == 0 || rootInode == 0 || !rootModeAllowed || privateDevice == 0 || privateInode == 0 || privateUID != rootUID || privateMode != 0o700 {
		return ConfigDirectoryIdentity{}, fmt.Errorf("config directory identity: invalid")
	}
	return ConfigDirectoryIdentity{rootDevice: rootDevice, rootInode: rootInode, rootUID: rootUID, rootMode: rootMode, privateDevice: privateDevice, privateInode: privateInode, privateUID: privateUID, privateMode: privateMode}, nil
}
func (identity ConfigDirectoryIdentity) Valid() bool {
	_, err := NewConfigDirectoryIdentity(identity.rootDevice, identity.rootInode, identity.rootUID, identity.rootMode, identity.privateDevice, identity.privateInode, identity.privateUID, identity.privateMode)
	return err == nil
}
func (identity ConfigDirectoryIdentity) Equal(other ConfigDirectoryIdentity) bool {
	return identity == other
}
func (identity ConfigDirectoryIdentity) Root() (uint64, uint64, uint32, uint32) {
	return identity.rootDevice, identity.rootInode, identity.rootUID, identity.rootMode
}
func (identity ConfigDirectoryIdentity) PrivateDirectory() (uint64, uint64, uint32, uint32) {
	return identity.privateDevice, identity.privateInode, identity.privateUID, identity.privateMode
}

type ConfigDirectoryReceipt struct {
	created  bool
	identity ConfigDirectoryIdentity
}

func (receipt ConfigDirectoryReceipt) CreatedByInvocation() bool { return receipt.created }
func NewVerifiedConfigDirectoryReceipt(created bool, identity ConfigDirectoryIdentity) (ConfigDirectoryReceipt, error) {
	if !identity.Valid() {
		return ConfigDirectoryReceipt{}, fmt.Errorf("config directory receipt: invalid identity")
	}
	return ConfigDirectoryReceipt{created: created, identity: identity}, nil
}
func (receipt ConfigDirectoryReceipt) Identity() (ConfigDirectoryIdentity, bool) {
	return receipt.identity, receipt.identity.Valid()
}

type ConfigFileIdentity struct {
	device, inode uint64
	uid, mode     uint32
	links         uint64
	byteLength    int64
	sha256        string
}

func NewConfigFileIdentity(device, inode uint64, uid, mode uint32, links uint64, byteLength int64, sha256 string) (ConfigFileIdentity, error) {
	digest, digestErr := hex.DecodeString(strings.TrimPrefix(sha256, "sha256:"))
	if device == 0 || inode == 0 || mode != 0o600 || links != 1 || byteLength < 1 || !strings.HasPrefix(sha256, "sha256:") || len(digest) != 32 || digestErr != nil {
		return ConfigFileIdentity{}, fmt.Errorf("config file identity: invalid")
	}
	return ConfigFileIdentity{device: device, inode: inode, uid: uid, mode: mode, links: links, byteLength: byteLength, sha256: sha256}, nil
}
func (identity ConfigFileIdentity) Valid() bool {
	_, err := NewConfigFileIdentity(identity.device, identity.inode, identity.uid, identity.mode, identity.links, identity.byteLength, identity.sha256)
	return err == nil
}
func (identity ConfigFileIdentity) Equal(other ConfigFileIdentity) bool { return identity == other }
func (identity ConfigFileIdentity) Descriptor() (uint64, uint64, uint32, uint32, uint64) {
	return identity.device, identity.inode, identity.uid, identity.mode, identity.links
}
func (identity ConfigFileIdentity) ByteLength() int64 { return identity.byteLength }
func (identity ConfigFileIdentity) SHA256() string    { return identity.sha256 }

type ConfigInstallReceipt struct {
	installed  bool
	sha256     string
	byteLength int64
	directory  ConfigDirectoryIdentity
	config     ConfigFileIdentity
}

func NewVerifiedConfigInstallReceipt(directory ConfigDirectoryIdentity, config ConfigFileIdentity) (ConfigInstallReceipt, error) {
	if !directory.Valid() || !config.Valid() {
		return ConfigInstallReceipt{}, fmt.Errorf("config install receipt: invalid identity")
	}
	_, _, privateUID, _ := directory.PrivateDirectory()
	_, _, configUID, _, _ := config.Descriptor()
	if privateUID != configUID {
		return ConfigInstallReceipt{}, fmt.Errorf("config install receipt: ownership mismatch")
	}
	return ConfigInstallReceipt{installed: true, sha256: config.SHA256(), byteLength: config.ByteLength(), directory: directory, config: config}, nil
}
func (receipt ConfigInstallReceipt) Installed() bool   { return receipt.installed }
func (receipt ConfigInstallReceipt) SHA256() string    { return receipt.sha256 }
func (receipt ConfigInstallReceipt) ByteLength() int64 { return receipt.byteLength }
func (receipt ConfigInstallReceipt) DirectoryIdentity() (ConfigDirectoryIdentity, bool) {
	return receipt.directory, receipt.directory.Valid()
}
func (receipt ConfigInstallReceipt) ConfigIdentity() (ConfigFileIdentity, bool) {
	return receipt.config, receipt.config.Valid()
}

type ConfigInstallError struct {
	stage       ConfigInstallStage
	destination ConfigDestinationState
	cause       error
}

func NewConfigInstallError(stage ConfigInstallStage, destination ConfigDestinationState, cause error) *ConfigInstallError {
	return &ConfigInstallError{stage: stage, destination: destination, cause: cause}
}
func (err *ConfigInstallError) Error() string {
	if err == nil {
		return "config install failed"
	}
	return fmt.Sprintf("config install failed at %s: %v", err.stage, err.cause)
}
func (err *ConfigInstallError) Unwrap() error {
	if err == nil {
		return nil
	}
	return err.cause
}
func (err *ConfigInstallError) Stage() ConfigInstallStage {
	if err == nil {
		return ""
	}
	return err.stage
}
func (err *ConfigInstallError) DestinationState() ConfigDestinationState {
	if err == nil {
		return ConfigDestinationNotObserved
	}
	return err.destination
}

type ConfigInstaller interface {
	PrepareConfigDirectory(context.Context, AnchoredRoot) (ConfigDirectoryReceipt, error)
	InstallConfig(context.Context, AnchoredRoot, ConfigDirectoryReceipt, []byte) (ConfigInstallReceipt, error)
}
type ConfigSource interface {
	Present() bool
	Read() ([]byte, ConfigFileIdentity, error)
	Proof() (ConfigFileProof, error)
	DirectoryIdentity() (ConfigDirectoryIdentity, error)
	Revalidate() error
}
type ConfigSourceFactory interface {
	OpenConfigSource(AnchoredRoot, bool) (ConfigSource, error)
}
type SplitConfigSource interface {
	ConfigSource
	ProjectPresent() bool
	ProjectBytes() []byte
	LocalBytes() []byte
}
type SplitConfigInstaller interface {
	ConfigInstaller
	InstallConfigBundle(context.Context, AnchoredRoot, ConfigDirectoryReceipt, []byte, []byte) (ConfigInstallReceipt, error)
	InstallLocalConfig(context.Context, AnchoredRoot, ConfigDirectoryReceipt, []byte) (ConfigInstallReceipt, error)
	RefreshLocalConfig(context.Context, AnchoredRoot, ConfigDirectoryReceipt, []byte) (ConfigInstallReceipt, error)
}
type ConfigLocalityReason string

const (
	ConfigLocalityTargetPrivateConfigForbidden    ConfigLocalityReason = "target_private_config_forbidden"
	ConfigLocalityTargetPrivateNamespaceForbidden ConfigLocalityReason = "target_private_namespace_forbidden"
)

func (reason ConfigLocalityReason) Valid() bool {
	return reason == ConfigLocalityTargetPrivateConfigForbidden || reason == ConfigLocalityTargetPrivateNamespaceForbidden
}

type ConfigLocalityViolation struct {
	reason ConfigLocalityReason
	cause  error
}

func NewConfigLocalityViolation(reason ConfigLocalityReason, cause error) error {
	if !reason.Valid() {
		return fmt.Errorf("config locality violation: invalid reason")
	}
	return &ConfigLocalityViolation{reason: reason, cause: cause}
}
func (violation *ConfigLocalityViolation) Error() string {
	if violation == nil {
		return "config locality violation"
	}
	return "config locality violation: " + string(violation.reason)
}
func (violation *ConfigLocalityViolation) Unwrap() error {
	if violation == nil {
		return nil
	}
	return violation.cause
}
func (violation *ConfigLocalityViolation) Reason() ConfigLocalityReason {
	if violation == nil {
		return ""
	}
	return violation.reason
}
func ConfigLocalityReasonFromError(err error) (ConfigLocalityReason, bool) {
	var violation *ConfigLocalityViolation
	if !errors.As(err, &violation) || violation == nil || !violation.reason.Valid() {
		return "", false
	}
	return violation.reason, true
}

type ConfigFileProof struct {
	present                     bool
	rootDevice, rootInode       uint64
	rootUID, rootMode           uint32
	privateDevice, privateInode uint64
	privateUID, privateMode     uint32
	configDevice, configInode   uint64
	configUID, configMode       uint32
	configLinks                 uint64
	configSize                  int64
	configSHA256                string
}

func NewConfigFileProof(present bool, rootDevice, rootInode uint64, rootUID, rootMode uint32, privateDevice, privateInode uint64, privateUID, privateMode uint32, configDevice, configInode uint64, configUID, configMode uint32, configLinks uint64, configSize int64, configSHA256 string) (ConfigFileProof, error) {
	rootModeAllowed := rootMode == 0o700 || rootMode == 0o750 || rootMode == 0o755
	if rootDevice == 0 || rootInode == 0 || !rootModeAllowed {
		return ConfigFileProof{}, fmt.Errorf("config file proof: missing root identity")
	}
	privatePresent := privateDevice != 0 || privateInode != 0 || privateUID != 0 || privateMode != 0
	privateModeAllowed := privateMode == 0o700 || !present && privateMode == 0o755
	if privatePresent && (privateDevice == 0 || privateInode == 0 || privateUID != rootUID || !privateModeAllowed) {
		return ConfigFileProof{}, fmt.Errorf("config file proof: incomplete private directory identity")
	}
	if present && (!privatePresent || configDevice == 0 || configInode == 0 || configUID != rootUID || configMode != 0o600 || configLinks != 1 || configSize < 1 || configSHA256 == "") {
		return ConfigFileProof{}, fmt.Errorf("config file proof: incomplete config identity")
	}
	if !present && (configDevice != 0 || configInode != 0 || configUID != 0 || configMode != 0 || configLinks != 0 || configSize != 0 || configSHA256 != "") {
		return ConfigFileProof{}, fmt.Errorf("config file proof: contradictory absence")
	}
	return ConfigFileProof{present: present, rootDevice: rootDevice, rootInode: rootInode, rootUID: rootUID, rootMode: rootMode, privateDevice: privateDevice, privateInode: privateInode, privateUID: privateUID, privateMode: privateMode, configDevice: configDevice, configInode: configInode, configUID: configUID, configMode: configMode, configLinks: configLinks, configSize: configSize, configSHA256: configSHA256}, nil
}
func (proof ConfigFileProof) Present() bool { return proof.present }
func (proof ConfigFileProof) RootIdentity() (uint64, uint64, uint32, uint32) {
	return proof.rootDevice, proof.rootInode, proof.rootUID, proof.rootMode
}
func (proof ConfigFileProof) ConfigIdentity() (uint64, uint64, uint32, uint32, uint64, int64, string) {
	return proof.configDevice, proof.configInode, proof.configUID, proof.configMode, proof.configLinks, proof.configSize, proof.configSHA256
}
func (proof ConfigFileProof) Equal(other ConfigFileProof) bool { return proof == other }

type ParsedTargetProof struct {
	SHA256                  string
	Parsed, PrivatePathFree bool
}
type ConfigLocalityRequest struct {
	root       AnchoredRoot
	config     ConfigFileProof
	applicable []GitObjectID
	target     []byte
}

func NewConfigLocalityRequest(root AnchoredRoot, config ConfigFileProof, applicable []GitObjectID, target []byte) (ConfigLocalityRequest, error) {
	if !root.Valid() {
		return ConfigLocalityRequest{}, fmt.Errorf("config locality request: invalid root")
	}
	for _, oid := range applicable {
		if !oid.Valid() {
			return ConfigLocalityRequest{}, fmt.Errorf("config locality request: invalid commit")
		}
	}
	return ConfigLocalityRequest{root: root, config: config, applicable: append([]GitObjectID(nil), applicable...), target: append([]byte(nil), target...)}, nil
}
func (request ConfigLocalityRequest) Root() AnchoredRoot      { return request.root }
func (request ConfigLocalityRequest) Config() ConfigFileProof { return request.config }
func (request ConfigLocalityRequest) ApplicableCommits() []GitObjectID {
	return append([]GitObjectID(nil), request.applicable...)
}
func (request ConfigLocalityRequest) TargetBytes() []byte {
	return append([]byte(nil), request.target...)
}

type ConfigLocalityContext struct {
	kind, repositoryID                string
	rootDevice, rootInode             uint64
	rootUID, rootMode                 uint32
	headCommit, headTree, indexSHA256 string
	indexEntryCount                   int
	hasUnmerged                       bool
	applicable                        []string
	config                            ConfigFileProof
	target                            ParsedTargetProof
}

func NewConfigLocalityContext(repositoryID string, rootDevice, rootInode uint64, rootUID, rootMode uint32, headCommit, headTree, indexSHA256 string, indexEntryCount int, hasUnmerged bool, applicable []string, config ConfigFileProof, target ParsedTargetProof) (ConfigLocalityContext, error) {
	if repositoryID == "" || rootDevice == 0 || rootInode == 0 || (headCommit == "") != (headTree == "") || (headCommit == "" && len(applicable) != 0) || indexSHA256 == "" || indexEntryCount < 0 || target.SHA256 == "" {
		return ConfigLocalityContext{}, fmt.Errorf("config locality context: incomplete")
	}
	if !target.PrivatePathFree {
		return ConfigLocalityContext{}, fmt.Errorf("config locality context: unsafe")
	}
	return ConfigLocalityContext{kind: "git", repositoryID: repositoryID, rootDevice: rootDevice, rootInode: rootInode, rootUID: rootUID, rootMode: rootMode, headCommit: headCommit, headTree: headTree, indexSHA256: indexSHA256, indexEntryCount: indexEntryCount, hasUnmerged: hasUnmerged, applicable: append([]string(nil), applicable...), config: config, target: target}, nil
}
func NewFilesystemConfigLocalityContext(config ConfigFileProof, target ParsedTargetProof) (ConfigLocalityContext, error) {
	rootDevice, rootInode, rootUID, rootMode := config.RootIdentity()
	if rootDevice == 0 || rootInode == 0 || target.SHA256 == "" || !target.PrivatePathFree {
		return ConfigLocalityContext{}, fmt.Errorf("filesystem config locality context: incomplete or unsafe")
	}
	return ConfigLocalityContext{kind: "filesystem", repositoryID: fmt.Sprintf("filesystem:%d:%d", rootDevice, rootInode), rootDevice: rootDevice, rootInode: rootInode, rootUID: rootUID, rootMode: rootMode, indexSHA256: "sha256:filesystem", config: config, target: target}, nil
}
func (context ConfigLocalityContext) Kind() string         { return context.kind }
func (context ConfigLocalityContext) RepositoryID() string { return context.repositoryID }
func (context ConfigLocalityContext) Checkout() (string, string) {
	return context.headCommit, context.headTree
}
func (context ConfigLocalityContext) Index() (string, int, bool) {
	return context.indexSHA256, context.indexEntryCount, context.hasUnmerged
}
func (context ConfigLocalityContext) ApplicableCommitOIDs() []string {
	return append([]string(nil), context.applicable...)
}
func (context ConfigLocalityContext) Config() ConfigFileProof   { return context.config }
func (context ConfigLocalityContext) Target() ParsedTargetProof { return context.target }
func (context ConfigLocalityContext) Equal(other ConfigLocalityContext) bool {
	if context.kind != other.kind || context.repositoryID != other.repositoryID || context.rootDevice != other.rootDevice || context.rootInode != other.rootInode || context.rootUID != other.rootUID || context.rootMode != other.rootMode || context.headCommit != other.headCommit || context.headTree != other.headTree || context.indexSHA256 != other.indexSHA256 || context.indexEntryCount != other.indexEntryCount || context.hasUnmerged != other.hasUnmerged || context.config != other.config || context.target != other.target || len(context.applicable) != len(other.applicable) {
		return false
	}
	for index := range context.applicable {
		if context.applicable[index] != other.applicable[index] {
			return false
		}
	}
	return true
}
func (context ConfigLocalityContext) SameRepositoryEnvironment(other ConfigLocalityContext) bool {
	if context.kind != other.kind || context.repositoryID != other.repositoryID || context.rootDevice != other.rootDevice || context.rootInode != other.rootInode || context.rootUID != other.rootUID || context.rootMode != other.rootMode || context.headCommit != other.headCommit || context.headTree != other.headTree || context.indexSHA256 != other.indexSHA256 || context.indexEntryCount != other.indexEntryCount || context.hasUnmerged != other.hasUnmerged || context.target != other.target || len(context.applicable) != len(other.applicable) {
		return false
	}
	for index := range context.applicable {
		if context.applicable[index] != other.applicable[index] {
			return false
		}
	}
	return true
}

type ConfigLocalityAttestor interface {
	Attest(context.Context, ConfigLocalityRequest) (ConfigLocalityContext, error)
	Revalidate(context.Context, ConfigLocalityRequest, ConfigLocalityContext) error
}
type ProjectBindingLease interface {
	Observation() ProjectBindingObservation
	Revalidate(context.Context) error
	Close() error
}
type ProjectBindingObserver interface {
	ObserveProjectBinding(context.Context, AnchoredRoot) (ProjectBindingLease, error)
}
type ProjectDirectoryIdentity struct {
	Device           uint64 `json:"device"`
	Inode            uint64 `json:"inode"`
	BirthSeconds     int64  `json:"birth_seconds"`
	BirthNanoseconds int64  `json:"birth_nanoseconds"`
}
type ProjectBindingObservation struct {
	Root, GitDirectory, CommonDirectory       AnchoredRoot
	RootIdentity, GitIdentity, CommonIdentity ProjectDirectoryIdentity
}
type ProjectIdentityObserver interface {
	ProjectBindingObserver
	ObserveEnclosingCommonDirectory(context.Context, AnchoredRoot) (AnchoredRoot, bool, error)
}
type RequirementsInputReader interface {
	ReadRequirementsInput(context.Context, SafeRelativePath) ([]byte, error)
}
type ReviewerHome interface {
	Root() AnchoredRoot
	Guide() []byte
	Revalidate() error
	DuplicateLaunchDirectory() (*os.File, error)
	Close() error
}
