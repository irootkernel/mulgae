package ports

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/irootkernel/mulgae/internal/domain"
	"os"

	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const defaultBashGateMDNSResponderSocket = "/private/var/run/mDNSResponder"

type LiveReadOnlyBoundary struct {
	managedNamespaces, managedRuntimeTempParent                                                                 AnchoredRoot
	readOnly, credentials, controlPlaneRoots, controlPlaneLiterals, terminalSecretRoots, terminalDeniedLiterals []AnchoredRoot
	writable, runtimeTemp                                                                                       AnchoredRoot
	paneTTY, bashGate                                                                                           bool
	bashGateAllowedUnixSockets                                                                                  []AnchoredRoot
	present                                                                                                     bool
}

func NewLiveReadOnlyBoundaryWithManagedNamespaces(boundary LiveReadOnlyBoundary, parent AnchoredRoot) (LiveReadOnlyBoundary, error) {
	boundary.managedNamespaces = parent
	if !parent.Valid() || !boundary.Valid() {
		return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: invalid managed namespace parent")
	}
	return boundary, nil
}
func (boundary LiveReadOnlyBoundary) ManagedNamespaceRoot() (AnchoredRoot, bool) {
	return boundary.managedNamespaces, boundary.managedNamespaces.Valid()
}
func NewLiveReadOnlyBoundaryWithManagedRuntimeTemps(boundary LiveReadOnlyBoundary, parent AnchoredRoot) (LiveReadOnlyBoundary, error) {
	boundary.managedRuntimeTempParent = parent
	if !parent.Valid() || !boundary.Valid() {
		return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: invalid managed runtime temp parent")
	}
	return boundary, nil
}
func (boundary LiveReadOnlyBoundary) ManagedRuntimeTempParent() (AnchoredRoot, bool) {
	return boundary.managedRuntimeTempParent, boundary.managedRuntimeTempParent.Valid()
}
func NewLiveReadOnlyBoundaryWithRuntimeTemp(readOnly, credentials []AnchoredRoot, writable, runtimeTemp AnchoredRoot) (LiveReadOnlyBoundary, error) {
	boundary, err := NewLiveReadOnlyBoundary(readOnly, credentials, writable)
	if err != nil {
		return LiveReadOnlyBoundary{}, err
	}
	if !validLivePolicyRoot(runtimeTemp) {
		return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: invalid runtime directory")
	}
	boundary.runtimeTemp = runtimeTemp
	return boundary, nil
}
func NewLiveReadOnlyBoundary(readOnly, credentials []AnchoredRoot, writable AnchoredRoot) (LiveReadOnlyBoundary, error) {
	boundary := LiveReadOnlyBoundary{readOnly: append([]AnchoredRoot(nil), readOnly...), credentials: append([]AnchoredRoot(nil), credentials...), writable: writable, present: true}
	if !boundary.Valid() {
		return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: invalid protected roots")
	}
	return boundary, nil
}
func NewLiveReadOnlyBoundaryWithControlPlane(boundary LiveReadOnlyBoundary, roots, literals []AnchoredRoot) (LiveReadOnlyBoundary, error) {
	if !boundary.Valid() {
		return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: invalid protected roots")
	}
	next := cloneLiveReadOnlyBoundary(boundary)
	var err error
	if next.controlPlaneRoots, err = appendUniqueLivePolicyRoots(next.controlPlaneRoots, roots); err != nil {
		return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: invalid control-plane root")
	}
	if next.controlPlaneLiterals, err = appendUniqueLivePolicyRoots(next.controlPlaneLiterals, literals); err != nil {
		return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: invalid control-plane literal")
	}
	if !next.Valid() {
		return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: invalid control-plane boundary")
	}
	return next, nil
}
func DefaultControlPlaneRoots(nativeHome AnchoredRoot, uid uint32, extraRoots ...AnchoredRoot) ([]AnchoredRoot, error) {
	if !validLivePolicyRoot(nativeHome) {
		return nil, fmt.Errorf("control-plane roots: invalid native home")
	}
	raw := []string{fmt.Sprintf("/private/tmp/mgh-%d", uid), filepath.Join(nativeHome.String(), ".local", "state", "herdr-core"), filepath.Join(nativeHome.String(), ".config", "herdr-core")}
	roots := make([]AnchoredRoot, 0, len(raw)+len(extraRoots))
	for _, path := range raw {
		root, err := NewAnchoredRoot(path)
		if err != nil || !validLivePolicyRoot(root) {
			return nil, fmt.Errorf("control-plane roots: invalid root %q", path)
		}
		roots = append(roots, root)
	}
	roots, err := appendUniqueLivePolicyRoots(roots, extraRoots)
	if err != nil {
		return nil, fmt.Errorf("control-plane roots: invalid extra root")
	}
	return roots, nil
}
func ControlPlanePathsForSocket(socketPath string, nativeHome AnchoredRoot) (roots []AnchoredRoot, literals []AnchoredRoot, err error) {
	if !validLivePolicyRoot(nativeHome) {
		return nil, nil, fmt.Errorf("control-plane socket: invalid native home")
	}
	literal, err := NewAnchoredRoot(socketPath)
	if err != nil || !validLivePolicyRoot(literal) {
		return nil, nil, fmt.Errorf("control-plane socket: invalid path")
	}
	literals = []AnchoredRoot{literal}
	parent := filepath.Dir(literal.String())
	if !isDedicatedControlPlaneParent(parent, nativeHome) {
		return nil, literals, nil
	}
	parentRoot, err := NewAnchoredRoot(parent)
	if err != nil || !validLivePolicyRoot(parentRoot) {
		return nil, literals, nil
	}
	return []AnchoredRoot{parentRoot}, literals, nil
}
func isDedicatedControlPlaneParent(parent string, nativeHome AnchoredRoot) bool {
	clean := filepath.Clean(parent)
	if clean == "/" || clean == "." {
		return false
	}
	switch clean {
	case "/tmp", "/private", "/private/tmp", "/var", "/private/var", "/var/tmp", "/private/var/tmp", "/var/run", "/private/var/run", "/var/folders", "/private/var/folders", "/Users", "/Volumes", "/System", "/Library", "/Applications", "/dev", "/usr", "/usr/local", "/opt", "/opt/homebrew", "/etc", "/private/etc":
		return false
	}
	for _, prefix := range []string{"/private/var/folders/", "/var/folders/"} {
		if strings.HasPrefix(clean, prefix) {
			rel := strings.TrimPrefix(clean, prefix)
			if len(strings.Split(rel, "/")) <= 3 {
				return false
			}
		}
	}
	if nativeHome.Valid() {
		home := filepath.Clean(nativeHome.String())
		if clean == home || strings.HasPrefix(home, clean+"/") {
			return false
		}
		for _, shared := range []string{filepath.Join(home, ".config"), filepath.Join(home, ".cache"), filepath.Join(home, ".local"), filepath.Join(home, ".local", "state"), filepath.Join(home, ".local", "share"), filepath.Join(home, "Library"), filepath.Join(home, "Library", "Caches"), filepath.Join(home, "Library", "Application Support")} {
			if clean == shared {
				return false
			}
		}
	}
	return true
}

var (
	terminalSecretRootRelatives    = []string{".ssh", ".gnupg", ".aws", filepath.Join(".config", "gh"), ".docker", ".kube", ".netrc", ".git-credentials", ".npmrc", ".pypirc", filepath.Join("Library", "Keychains"), ".claude", filepath.Join(".config", "herdr"), filepath.Join(".local", "state")}
	terminalDeniedLiteralRelatives = []string{"AGENTS.md", "CLAUDE.md", ".mcp.json"}
)

func NewLiveReadOnlyBoundaryWithPaneTTY(boundary LiveReadOnlyBoundary, nativeHome AnchoredRoot) (LiveReadOnlyBoundary, error) {
	if !boundary.Valid() {
		return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: invalid protected roots")
	}
	if !validLivePolicyRoot(nativeHome) {
		return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: invalid native home")
	}
	next := cloneLiveReadOnlyBoundary(boundary)
	secrets := make([]AnchoredRoot, 0, len(terminalSecretRootRelatives))
	for _, relative := range terminalSecretRootRelatives {
		root, err := NewAnchoredRoot(filepath.Join(nativeHome.String(), relative))
		if err != nil || !validLivePolicyRoot(root) {
			return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: invalid terminal secret root")
		}
		secrets = append(secrets, root)
	}
	literals := make([]AnchoredRoot, 0, len(terminalDeniedLiteralRelatives))
	for _, relative := range terminalDeniedLiteralRelatives {
		root, err := NewAnchoredRoot(filepath.Join(nativeHome.String(), relative))
		if err != nil || !validLivePolicyRoot(root) {
			return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: invalid terminal literal denial")
		}
		literals = append(literals, root)
	}
	next.paneTTY = true
	next.terminalSecretRoots = secrets
	next.terminalDeniedLiterals = literals
	if !next.Valid() {
		return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: invalid pane TTY boundary")
	}
	return next, nil
}
func DefaultBashGateAllowedUnixSockets() []AnchoredRoot {
	root, err := NewAnchoredRoot(defaultBashGateMDNSResponderSocket)
	if err != nil {
		return nil
	}
	return []AnchoredRoot{root}
}
func NewLiveReadOnlyBoundaryWithBashGate(boundary LiveReadOnlyBoundary, allowedUnixSockets ...AnchoredRoot) (LiveReadOnlyBoundary, error) {
	if !boundary.Valid() || !boundary.PaneTTY() {
		return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: bash gate requires a valid pane TTY boundary")
	}
	next := cloneLiveReadOnlyBoundary(boundary)
	if len(allowedUnixSockets) == 0 {
		allowedUnixSockets = DefaultBashGateAllowedUnixSockets()
	}
	allowed, err := appendUniqueLivePolicyRoots(nil, allowedUnixSockets)
	if err != nil {
		return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: invalid bash-gate unix socket allowlist")
	}
	next.bashGate = true
	next.bashGateAllowedUnixSockets = allowed
	if !next.Valid() {
		return LiveReadOnlyBoundary{}, fmt.Errorf("live read-only boundary: invalid bash-gate boundary")
	}
	return next, nil
}
func (boundary LiveReadOnlyBoundary) Valid() bool {
	if !boundary.present || len(boundary.readOnly) == 0 || len(boundary.credentials) == 0 || !validLivePolicyRoot(boundary.writable) {
		return false
	}
	for _, roots := range [][]AnchoredRoot{boundary.readOnly, boundary.credentials, boundary.controlPlaneRoots, boundary.controlPlaneLiterals, boundary.terminalSecretRoots, boundary.terminalDeniedLiterals, boundary.bashGateAllowedUnixSockets} {
		for _, root := range roots {
			if !validLivePolicyRoot(root) {
				return false
			}
		}
	}
	if boundary.runtimeTemp.Valid() && !validLivePolicyRoot(boundary.runtimeTemp) {
		return false
	}
	if parent := boundary.managedRuntimeTempParent; parent.Valid() {
		if !validLivePolicyRoot(parent) || boundary.runtimeTemp.Valid() && filepath.Dir(boundary.runtimeTemp.String()) != parent.String() {
			return false
		}
	}
	if parent := boundary.managedNamespaces; parent.Valid() {
		if !validLivePolicyRoot(parent) || !strings.HasPrefix(boundary.writable.String(), parent.String()+"/") {
			return false
		}
		for _, root := range boundary.readOnly {
			readOnly := root.String()
			if readOnly == parent.String() || strings.HasPrefix(parent.String(), readOnly+"/") || strings.HasPrefix(readOnly, parent.String()+"/") && !strings.HasPrefix(readOnly, boundary.writable.String()+"/") {
				return false
			}
		}
	}
	if !boundary.paneTTY {
		if len(boundary.terminalSecretRoots) != 0 || len(boundary.terminalDeniedLiterals) != 0 || boundary.bashGate || len(boundary.bashGateAllowedUnixSockets) != 0 {
			return false
		}
	} else if len(boundary.terminalSecretRoots) == 0 || len(boundary.terminalDeniedLiterals) == 0 {
		return false
	}
	if !boundary.bashGate && len(boundary.bashGateAllowedUnixSockets) != 0 {
		return false
	}
	return true
}
func cloneLiveReadOnlyBoundary(boundary LiveReadOnlyBoundary) LiveReadOnlyBoundary {
	boundary.readOnly = append([]AnchoredRoot(nil), boundary.readOnly...)
	boundary.credentials = append([]AnchoredRoot(nil), boundary.credentials...)
	boundary.controlPlaneRoots = append([]AnchoredRoot(nil), boundary.controlPlaneRoots...)
	boundary.controlPlaneLiterals = append([]AnchoredRoot(nil), boundary.controlPlaneLiterals...)
	boundary.terminalSecretRoots = append([]AnchoredRoot(nil), boundary.terminalSecretRoots...)
	boundary.terminalDeniedLiterals = append([]AnchoredRoot(nil), boundary.terminalDeniedLiterals...)
	boundary.bashGateAllowedUnixSockets = append([]AnchoredRoot(nil), boundary.bashGateAllowedUnixSockets...)
	return boundary
}
func appendUniqueLivePolicyRoots(existing, additions []AnchoredRoot) ([]AnchoredRoot, error) {
	seen := make(map[string]struct {
	}, len(existing)+len(additions))
	result := make([]AnchoredRoot, 0, len(existing)+len(additions))
	for _, root := range existing {
		if !validLivePolicyRoot(root) {
			return nil, fmt.Errorf("invalid policy root")
		}
		if _, exists := seen[root.String()]; exists {
			continue
		}
		seen[root.String()] = struct {
		}{}
		result = append(result, root)
	}
	for _, root := range additions {
		if !validLivePolicyRoot(root) {
			return nil, fmt.Errorf("invalid policy root")
		}
		if _, exists := seen[root.String()]; exists {
			continue
		}
		seen[root.String()] = struct {
		}{}
		result = append(result, root)
	}
	return result, nil
}
func validLivePolicyRoot(root AnchoredRoot) bool {
	if !root.Valid() || root.String() == "/" || !utf8.ValidString(root.String()) {
		return false
	}
	for _, character := range root.String() {
		if !unicode.IsPrint(character) {
			return false
		}
	}
	return true
}
func (boundary LiveReadOnlyBoundary) ReadOnlyRoots() []AnchoredRoot {
	return append([]AnchoredRoot(nil), boundary.readOnly...)
}
func (boundary LiveReadOnlyBoundary) CredentialRoots() []AnchoredRoot {
	return append([]AnchoredRoot(nil), boundary.credentials...)
}
func (boundary LiveReadOnlyBoundary) ControlPlaneRoots() []AnchoredRoot {
	return append([]AnchoredRoot(nil), boundary.controlPlaneRoots...)
}
func (boundary LiveReadOnlyBoundary) ControlPlaneLiterals() []AnchoredRoot {
	return append([]AnchoredRoot(nil), boundary.controlPlaneLiterals...)
}
func (boundary LiveReadOnlyBoundary) TerminalSecretRoots() []AnchoredRoot {
	return append([]AnchoredRoot(nil), boundary.terminalSecretRoots...)
}
func (boundary LiveReadOnlyBoundary) TerminalDeniedLiterals() []AnchoredRoot {
	return append([]AnchoredRoot(nil), boundary.terminalDeniedLiterals...)
}
func (boundary LiveReadOnlyBoundary) WritableRoot() AnchoredRoot { return boundary.writable }
func (boundary LiveReadOnlyBoundary) RuntimeTempRoot() (AnchoredRoot, bool) {
	return boundary.runtimeTemp, boundary.runtimeTemp.Valid()
}
func (boundary LiveReadOnlyBoundary) PaneTTY() bool { return boundary.present && boundary.paneTTY }
func (boundary LiveReadOnlyBoundary) BashGate() bool {
	return boundary.present && boundary.paneTTY && boundary.bashGate
}
func (boundary LiveReadOnlyBoundary) BashGateAllowedUnixSockets() []AnchoredRoot {
	return append([]AnchoredRoot(nil), boundary.bashGateAllowedUnixSockets...)
}
func NewLiveReadOnlyProcessRequest(request ProcessRequest, boundary LiveReadOnlyBoundary) (ProcessRequest, error) {
	if !request.Valid() || !boundary.Valid() || request.liveReadOnlyBoundary.present {
		return ProcessRequest{}, fmt.Errorf("live read-only process request: invalid request or boundary")
	}
	request.liveReadOnlyBoundary = boundary
	if err := validateProcessRequest(request); err != nil {
		return ProcessRequest{}, fmt.Errorf("live read-only process request: %w", err)
	}
	return request, nil
}
func WithProcessRequestControlPlane(request ProcessRequest, roots, literals []AnchoredRoot) (ProcessRequest, error) {
	if !request.Valid() || !request.liveReadOnlyBoundary.present {
		return ProcessRequest{}, fmt.Errorf("live read-only process request: control-plane overlay requires a guarded request")
	}
	updatedBoundary, err := NewLiveReadOnlyBoundaryWithControlPlane(request.liveReadOnlyBoundary, roots, literals)
	if err != nil {
		return ProcessRequest{}, fmt.Errorf("live read-only process request: %w", err)
	}
	request.liveReadOnlyBoundary = updatedBoundary
	if err := validateProcessRequest(request); err != nil {
		return ProcessRequest{}, fmt.Errorf("live read-only process request: %w", err)
	}
	return request, nil
}
func (request ProcessRequest) LiveReadOnlyBoundary() (LiveReadOnlyBoundary, bool) {
	return request.liveReadOnlyBoundary, request.liveReadOnlyBoundary.present
}
func NewNeutralBoundProcessRequest(request ProcessRequest, root AnchoredRoot, directory *os.File) (ProcessRequest, error) {
	if !request.Valid() || request.hasBoundLaunchDirectory || !root.Valid() || root.String() != request.WorkingDirectory() || directory == nil || directory.Fd() == ^uintptr(0) {
		return ProcessRequest{}, fmt.Errorf("neutral bound process request: invalid launch authority")
	}
	request.boundLaunchDirectory = directory
	request.boundNeutralRoot = root
	request.hasBoundLaunchDirectory = true
	if err := validateProcessRequest(request); err != nil {
		return ProcessRequest{}, err
	}
	return request, nil
}
func (request ProcessRequest) LaunchDirectory() (*os.File, AnchoredRoot, bool) {
	if !request.hasBoundLaunchDirectory {
		return nil, AnchoredRoot{}, false
	}
	if request.boundNeutralRoot.Valid() {
		return request.boundLaunchDirectory, request.boundNeutralRoot, true
	}
	root, _ := NewAnchoredRoot(request.boundWorkspaceRoot.Path())
	return request.boundLaunchDirectory, root, true
}

type ProviderRoute struct {
	providerInstance string
}

func NewProviderRoute(providerInstance string) (ProviderRoute, error) {
	if !validProviderInstanceID(providerInstance) {
		return ProviderRoute{}, fmt.Errorf("provider route: invalid provider instance %q", providerInstance)
	}
	return ProviderRoute{providerInstance: providerInstance}, nil
}
func (route ProviderRoute) ProviderInstance() string { return route.providerInstance }
func (route ProviderRoute) Valid() bool              { return validProviderInstanceID(route.providerInstance) }

type EnvironmentVariable struct {
	name, value string
}

func NewEnvironmentVariable(name, value string) (EnvironmentVariable, error) {
	if err := validateEnvironmentVariable(name, value); err != nil {
		return EnvironmentVariable{}, fmt.Errorf("environment variable: %w", err)
	}
	return EnvironmentVariable{name: name, value: value}, nil
}
func (variable EnvironmentVariable) Name() string  { return variable.name }
func (variable EnvironmentVariable) Value() string { return variable.value }
func (variable EnvironmentVariable) Valid() bool {
	return validateEnvironmentVariable(variable.name, variable.value) == nil
}

type ProviderNamespaceFactory interface {
	AcquireProviderNamespace(context.Context, string, string) (ProviderNamespaceLease, error)
}
type CredentialProjectionDestination string

const CredentialProjectionGrokAuth CredentialProjectionDestination = "grok_auth"

func (destination CredentialProjectionDestination) Valid() bool {
	return destination == CredentialProjectionGrokAuth
}

type CredentialSourceAuthority interface {
	ValidateCredentialSource(size int64, mode os.FileMode, sha256 string) error
}
type CredentialProjectionRequest struct {
	providerInstance, generation, sourcePath string
	source                                   *os.File
	sha256                                   string
	size                                     int64
	mode                                     os.FileMode
	destination                              CredentialProjectionDestination
	authority                                CredentialSourceAuthority
}

func NewCredentialProjectionRequest(providerInstance, generation, sourcePath string, source *os.File, sha256 string, size int64, mode os.FileMode, destination CredentialProjectionDestination) (CredentialProjectionRequest, error) {
	if !validProviderInstanceID(providerInstance) || generation == "" || !filepath.IsAbs(sourcePath) || filepath.Clean(sourcePath) != sourcePath || source == nil || validateRawSHA256(sha256) != nil || size < 0 || mode&os.ModeType != 0 || !destination.Valid() {
		return CredentialProjectionRequest{}, fmt.Errorf("credential projection: invalid request")
	}
	return newCredentialProjectionRequest(providerInstance, generation, sourcePath, source, sha256, size, mode, destination, nil)
}
func NewCredentialProjectionRequestWithAuthority(providerInstance, generation, sourcePath string, source *os.File, sha256 string, size int64, mode os.FileMode, destination CredentialProjectionDestination, authority CredentialSourceAuthority) (CredentialProjectionRequest, error) {
	if authority == nil {
		return CredentialProjectionRequest{}, fmt.Errorf("credential projection: invalid authority")
	}
	return newCredentialProjectionRequest(providerInstance, generation, sourcePath, source, sha256, size, mode, destination, authority)
}
func newCredentialProjectionRequest(providerInstance, generation, sourcePath string, source *os.File, sha256 string, size int64, mode os.FileMode, destination CredentialProjectionDestination, authority CredentialSourceAuthority) (CredentialProjectionRequest, error) {
	if !validProviderInstanceID(providerInstance) || generation == "" || !filepath.IsAbs(sourcePath) || filepath.Clean(sourcePath) != sourcePath || source == nil || validateRawSHA256(sha256) != nil || size < 0 || mode&os.ModeType != 0 || !destination.Valid() {
		return CredentialProjectionRequest{}, fmt.Errorf("credential projection: invalid request")
	}
	return CredentialProjectionRequest{providerInstance: providerInstance, generation: generation, sourcePath: sourcePath, source: source, sha256: sha256, size: size, mode: mode, destination: destination, authority: authority}, nil
}
func (request CredentialProjectionRequest) ProviderInstance() string { return request.providerInstance }
func (request CredentialProjectionRequest) Generation() string       { return request.generation }
func (request CredentialProjectionRequest) SourcePath() string       { return request.sourcePath }
func (request CredentialProjectionRequest) SHA256() string           { return request.sha256 }
func (request CredentialProjectionRequest) Size() int64              { return request.size }
func (request CredentialProjectionRequest) Mode() os.FileMode        { return request.mode }
func (request CredentialProjectionRequest) Source() *os.File         { return request.source }
func (request CredentialProjectionRequest) Destination() CredentialProjectionDestination {
	return request.destination
}
func (request CredentialProjectionRequest) SourceAuthority() CredentialSourceAuthority {
	return request.authority
}

type CredentialProjectionReceipt struct {
	destination CredentialProjectionDestination
}

func NewCredentialProjectionReceipt(destination CredentialProjectionDestination) (CredentialProjectionReceipt, error) {
	if !destination.Valid() {
		return CredentialProjectionReceipt{}, fmt.Errorf("credential projection: invalid receipt")
	}
	return CredentialProjectionReceipt{destination: destination}, nil
}
func (receipt CredentialProjectionReceipt) Destination() CredentialProjectionDestination {
	return receipt.destination
}

type ProviderNamespaceLease interface {
	ProviderInstance() string
	Generation() string
	Environment() []EnvironmentVariable
	ProjectCredential(context.Context, CredentialProjectionRequest) (CredentialProjectionReceipt, error)
	ValidateForSpawn() error
	DrainTerminal(context.Context) (ProviderNamespaceTerminalReceipt, error)
}
type ProviderNamespaceTerminalReceipt struct {
	providerInstance, generation                   string
	drained, credentialsZeroed, unlinked, tornDown bool
}
type ProviderNamespaceTerminalDrain func(context.Context) (ProviderNamespaceTerminalReceipt, error)
type ProviderNamespaceTerminalBinding struct {
	state *providerNamespaceTerminalBindingState
}
type providerNamespaceTerminalBindingState struct {
	drainMu                      sync.Mutex
	effects                      func(context.Context) error
	mu                           sync.Mutex
	open, bound, acquired        bool
	providerInstance, generation string
	drained                      bool
	receipt                      ProviderNamespaceTerminalReceipt
}
type ProviderNamespaceAcquisition func(context.Context, string, ProviderNamespaceTerminalBinding) (ProviderNamespaceLease, error)

func AcquireProviderNamespaceLease(ctx context.Context, providerInstance string, acquire ProviderNamespaceAcquisition) (ProviderNamespaceLease, error) {
	if ctx == nil {
		return nil, NewQualificationNoAcquisition(fmt.Errorf("provider namespace acquisition: nil context"))
	}
	if err := ctx.Err(); err != nil {
		return nil, NewQualificationNoAcquisition(err)
	}
	if !validProviderInstanceID(providerInstance) || acquire == nil {
		return nil, NewQualificationNoAcquisition(fmt.Errorf("provider namespace acquisition: invalid request"))
	}
	state := &providerNamespaceTerminalBindingState{open: true, providerInstance: providerInstance}
	lease, err := acquire(ctx, providerInstance, ProviderNamespaceTerminalBinding{state: state})
	state.mu.Lock()
	state.open = false
	bound := state.bound
	matched := !isNilProviderNamespaceLease(lease) && bound && lease.ProviderInstance() == providerInstance && lease.Generation() == state.generation
	state.acquired = err == nil && matched
	state.mu.Unlock()
	if err == nil && matched {
		return lease, nil
	}
	if err == nil {
		err = fmt.Errorf("provider namespace acquisition: terminal binding mismatch")
	}
	if _, known := QualificationAcquisitionFromError(err); known && !bound && isNilProviderNamespaceLease(lease) {
		return nil, err
	}
	if !bound {
		if isNilProviderNamespaceLease(lease) {
			return nil, NewUnverifiedQualificationAcquisition(err)
		}
		return nil, NewRetainedQualificationAcquisition(err, fmt.Errorf("unbound namespace lease"), func(ctx context.Context) (ProviderNamespaceTerminalReceipt, error) {
			return VerifyProviderNamespaceDrain(ctx, lease, lease.ProviderInstance(), lease.Generation())
		})
	}
	rollback := func(ctx context.Context) (ProviderNamespaceTerminalReceipt, error) {
		var mismatchedErr error
		if !matched && !isNilProviderNamespaceLease(lease) {
			_, mismatchedErr = VerifyProviderNamespaceDrain(ctx, lease, lease.ProviderInstance(), lease.Generation())
		}
		receipt, boundErr := state.drain(ctx, true)
		return receipt, errors.Join(mismatchedErr, boundErr)
	}
	drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	receipt, drainErr := rollback(drainCtx)
	if drainErr != nil {
		return nil, NewRetainedQualificationAcquisition(err, drainErr, rollback)
	}
	return nil, NewQualificationAcquisitionRollback(err, receipt)
}
func VerifyProviderNamespaceDrain(ctx context.Context, lease ProviderNamespaceLease, instance, generation string) (ProviderNamespaceTerminalReceipt, error) {
	receipt, err := lease.DrainTerminal(ctx)
	if err != nil {
		return ProviderNamespaceTerminalReceipt{}, err
	}
	if !receipt.Valid() || instance == "" || generation == "" || receipt.ProviderInstance() != instance || receipt.Generation() != generation {
		return ProviderNamespaceTerminalReceipt{}, fmt.Errorf("provider namespace rollback receipt does not match acquisition")
	}
	return receipt, nil
}
func (binding ProviderNamespaceTerminalBinding) Bind(generation string, drainAndVerify func(context.Context) error) (ProviderNamespaceTerminalDrain, error) {
	if binding.state == nil || generation == "" || strings.IndexByte(generation, 0) >= 0 || drainAndVerify == nil {
		return nil, fmt.Errorf("provider namespace terminal binding: invalid request")
	}
	state := binding.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if !state.open || state.bound || !validProviderInstanceID(state.providerInstance) {
		return nil, fmt.Errorf("provider namespace terminal binding: unavailable")
	}
	state.generation = generation
	state.bound = true
	state.effects = drainAndVerify
	return func(ctx context.Context) (ProviderNamespaceTerminalReceipt, error) {
		return state.drain(ctx, false)
	}, nil
}
func (state *providerNamespaceTerminalBindingState) drain(ctx context.Context, rollback bool) (ProviderNamespaceTerminalReceipt, error) {
	if ctx == nil {
		return ProviderNamespaceTerminalReceipt{}, fmt.Errorf("provider namespace terminal drain: nil context")
	}
	state.drainMu.Lock()
	defer state.drainMu.Unlock()
	state.mu.Lock()
	allowed := state.bound && (state.acquired || rollback && !state.open)
	drained, receipt := state.drained, state.receipt
	state.mu.Unlock()
	if !allowed {
		return ProviderNamespaceTerminalReceipt{}, fmt.Errorf("provider namespace terminal drain: unavailable")
	}
	if drained {
		return receipt, nil
	}
	if err := state.effects(ctx); err != nil {
		return ProviderNamespaceTerminalReceipt{}, err
	}
	receipt = newProviderNamespaceTerminalReceipt(state.providerInstance, state.generation)
	state.mu.Lock()
	state.drained, state.receipt = true, receipt
	state.mu.Unlock()
	return receipt, nil
}
func newProviderNamespaceTerminalReceipt(providerInstance, generation string) ProviderNamespaceTerminalReceipt {
	return ProviderNamespaceTerminalReceipt{providerInstance: providerInstance, generation: generation, drained: true, credentialsZeroed: true, unlinked: true, tornDown: true}
}
func isNilProviderNamespaceLease(lease ProviderNamespaceLease) bool {
	if lease == nil {
		return true
	}
	value := reflect.ValueOf(lease)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
func (receipt ProviderNamespaceTerminalReceipt) ProviderInstance() string {
	return receipt.providerInstance
}
func (receipt ProviderNamespaceTerminalReceipt) Generation() string { return receipt.generation }
func (receipt ProviderNamespaceTerminalReceipt) Drained() bool      { return receipt.drained }
func (receipt ProviderNamespaceTerminalReceipt) CredentialsZeroed() bool {
	return receipt.credentialsZeroed
}
func (receipt ProviderNamespaceTerminalReceipt) Unlinked() bool { return receipt.unlinked }
func (receipt ProviderNamespaceTerminalReceipt) TornDown() bool { return receipt.tornDown }
func (receipt ProviderNamespaceTerminalReceipt) ReceiptID() string {
	if !receipt.Valid() {
		return ""
	}
	sum := sha256.Sum256([]byte("mulgae-provider-namespace-terminal-v1\x00" + receipt.providerInstance + "\x00" + receipt.generation + "\x00drained\x00credentials-zeroed\x00unlinked\x00torn-down"))
	return "provider-namespace-terminal:v1:sha256:" + hex.EncodeToString(sum[:])
}
func (receipt ProviderNamespaceTerminalReceipt) Valid() bool {
	return validProviderInstanceID(receipt.providerInstance) && receipt.generation != "" && strings.IndexByte(receipt.generation, 0) < 0 && receipt.drained && receipt.credentialsZeroed && receipt.unlinked && receipt.tornDown
}

type ProviderRunTerminalReceipt struct {
	receipts     []ProviderNamespaceTerminalReceipt
	noNamespaces bool
}

func NewEmptyProviderRunTerminalReceipt() ProviderRunTerminalReceipt {
	return ProviderRunTerminalReceipt{noNamespaces: true}
}
func NewProviderRunTerminalReceipt(receipts []ProviderNamespaceTerminalReceipt) (ProviderRunTerminalReceipt, error) {
	if len(receipts) == 0 {
		return ProviderRunTerminalReceipt{}, fmt.Errorf("provider run terminal receipt: no namespace receipts")
	}
	copied := append([]ProviderNamespaceTerminalReceipt(nil), receipts...)
	sort.Slice(copied, func(left, right int) bool {
		a, b := copied[left], copied[right]
		if a.ProviderInstance() == b.ProviderInstance() {
			return a.Generation() < b.Generation()
		}
		return a.ProviderInstance() < b.ProviderInstance()
	})
	for index, receipt := range copied {
		if !receipt.Valid() {
			return ProviderRunTerminalReceipt{}, fmt.Errorf("provider run terminal receipt: invalid namespace receipt")
		}
		if index > 0 && copied[index-1].ProviderInstance() == receipt.ProviderInstance() && copied[index-1].Generation() == receipt.Generation() {
			return ProviderRunTerminalReceipt{}, fmt.Errorf("provider run terminal receipt: duplicate namespace generation for %q", receipt.ProviderInstance())
		}
	}
	return ProviderRunTerminalReceipt{receipts: copied}, nil
}
func (receipt ProviderRunTerminalReceipt) NamespaceReceipts() []ProviderNamespaceTerminalReceipt {
	return append([]ProviderNamespaceTerminalReceipt(nil), receipt.receipts...)
}
func (receipt ProviderRunTerminalReceipt) NoNamespaces() bool {
	return receipt.noNamespaces && len(receipt.receipts) == 0
}
func (receipt ProviderRunTerminalReceipt) Valid() bool {
	if receipt.NoNamespaces() {
		return true
	}
	if receipt.noNamespaces {
		return false
	}
	rebuilt, err := NewProviderRunTerminalReceipt(receipt.receipts)
	if err != nil || len(receipt.receipts) != len(rebuilt.receipts) {
		return false
	}
	for index := range receipt.receipts {
		if receipt.receipts[index] != rebuilt.receipts[index] {
			return false
		}
	}
	return true
}
func (receipt ProviderRunTerminalReceipt) Equal(other ProviderRunTerminalReceipt) bool {
	if !receipt.Valid() || !other.Valid() || receipt.noNamespaces != other.noNamespaces || len(receipt.receipts) != len(other.receipts) {
		return false
	}
	for index := range receipt.receipts {
		if receipt.receipts[index] != other.receipts[index] {
			return false
		}
	}
	return true
}

type ProviderPacketChannel string

const (
	ProviderPacketChannelArgvLiteral ProviderPacketChannel = "argv_literal"
	ProviderPacketChannelStdin       ProviderPacketChannel = "stdin"
	ProviderPacketChannelPromptFile  ProviderPacketChannel = "prompt_file"
	ProviderPacketChannelTerminal    ProviderPacketChannel = "terminal"
)

func (channel ProviderPacketChannel) Valid() bool {
	return channel == ProviderPacketChannelArgvLiteral || channel == ProviderPacketChannelStdin || channel == ProviderPacketChannelPromptFile || channel == ProviderPacketChannelTerminal
}

type ProviderPacketBinding struct {
	channel                 ProviderPacketChannel
	packet                  ProviderPacket
	argvIndex               int
	promptFile, snapshotCWD string
}

func NewArgvLiteralProviderPacketBinding(packet ProviderPacket, argvIndex int) (ProviderPacketBinding, error) {
	if !packet.Valid() || argvIndex < 0 {
		return ProviderPacketBinding{}, fmt.Errorf("provider packet binding: invalid packet or argv index")
	}
	if strings.ContainsRune(string(packet.Bytes()), 0) {
		return ProviderPacketBinding{}, fmt.Errorf("provider packet binding: argv packet must not contain NUL")
	}
	return ProviderPacketBinding{channel: ProviderPacketChannelArgvLiteral, packet: packet, argvIndex: argvIndex}, nil
}
func NewStdinProviderPacketBinding(packet ProviderPacket) (ProviderPacketBinding, error) {
	if !packet.Valid() {
		return ProviderPacketBinding{}, fmt.Errorf("provider packet binding: invalid packet")
	}
	return ProviderPacketBinding{channel: ProviderPacketChannelStdin, packet: packet, argvIndex: -1}, nil
}
func NewPromptFileProviderPacketBinding(packet ProviderPacket, argvIndex int, reference, snapshotCWD string) (ProviderPacketBinding, error) {
	if !packet.Valid() || argvIndex < 0 || !validPromptFileReference(reference) || !validCanonicalSnapshotCWD(snapshotCWD) {
		return ProviderPacketBinding{}, fmt.Errorf("provider packet binding: invalid packet, prompt file reference, snapshot CWD, or argv index")
	}
	return ProviderPacketBinding{channel: ProviderPacketChannelPromptFile, packet: packet, argvIndex: argvIndex, promptFile: reference, snapshotCWD: snapshotCWD}, nil
}
func NewTerminalProviderPacketBinding(packet ProviderPacket) (ProviderPacketBinding, error) {
	if !packet.Valid() {
		return ProviderPacketBinding{}, fmt.Errorf("provider packet binding: invalid packet")
	}
	return ProviderPacketBinding{channel: ProviderPacketChannelTerminal, packet: packet, argvIndex: -1}, nil
}
func (binding ProviderPacketBinding) Channel() ProviderPacketChannel { return binding.channel }
func (binding ProviderPacketBinding) Packet() ProviderPacket         { return binding.packet }
func (binding ProviderPacketBinding) ArgvIndex() int                 { return binding.argvIndex }
func (binding ProviderPacketBinding) PromptFileReference() string    { return binding.promptFile }
func (binding ProviderPacketBinding) SnapshotCWD() string            { return binding.snapshotCWD }
func (binding ProviderPacketBinding) Valid() bool {
	switch binding.channel {
	case ProviderPacketChannelArgvLiteral:
		_, err := NewArgvLiteralProviderPacketBinding(binding.packet, binding.argvIndex)
		return err == nil
	case ProviderPacketChannelStdin:
		_, err := NewStdinProviderPacketBinding(binding.packet)
		return err == nil
	case ProviderPacketChannelPromptFile:
		_, err := NewPromptFileProviderPacketBinding(binding.packet, binding.argvIndex, binding.promptFile, binding.snapshotCWD)
		return err == nil
	case ProviderPacketChannelTerminal:
		_, err := NewTerminalProviderPacketBinding(binding.packet)
		return err == nil
	default:
		return false
	}
}

type ProcessRequest struct {
	executable                   string
	argv                         []string
	environment                  []EnvironmentVariable
	workingDirectory             string
	boundLaunchDirectory         *os.File
	boundWorkspaceRoot           ValidatedWorkspaceRoot
	boundNeutralRoot             AnchoredRoot
	hasBoundLaunchDirectory      bool
	nativeHomeLaunchAuthority    NativeHomeLaunchAuthority
	hasNativeHomeLaunchAuthority bool
	stdin                        []byte
	timeout                      time.Duration
	providerPacketBinding        ProviderPacketBinding
	hasProviderPacketBinding     bool
	liveReadOnlyBoundary         LiveReadOnlyBoundary
}

func NewProcessRequest(executable string, argv []string, environment []EnvironmentVariable, workingDirectory string, stdin []byte, timeout time.Duration) (ProcessRequest, error) {
	if err := validateAbsoluteWorkingDirectory(workingDirectory); err != nil {
		return ProcessRequest{}, fmt.Errorf("process request: working directory: %w", err)
	}
	canonicalEnvironment := cloneEnvironmentVariables(environment)
	hasPWD := false
	for _, variable := range canonicalEnvironment {
		if variable.name != "PWD" {
			continue
		}
		if variable.value != workingDirectory {
			return ProcessRequest{}, fmt.Errorf("process request: environment: PWD must exactly equal working directory")
		}
		hasPWD = true
	}
	if !hasPWD {
		canonicalEnvironment = append(canonicalEnvironment, EnvironmentVariable{name: "PWD", value: workingDirectory})
	}
	sort.Slice(canonicalEnvironment, func(left, right int) bool {
		return canonicalEnvironment[left].name < canonicalEnvironment[right].name
	})
	request := ProcessRequest{executable: executable, argv: cloneStrings(argv), environment: canonicalEnvironment, workingDirectory: workingDirectory, stdin: cloneBytes(stdin), timeout: timeout}
	if err := validateProcessRequest(request); err != nil {
		return ProcessRequest{}, fmt.Errorf("process request: %w", err)
	}
	return request, nil
}
func NewProviderProcessRequest(executable string, argv []string, environment []EnvironmentVariable, workingDirectory string, binding ProviderPacketBinding, timeout time.Duration) (ProcessRequest, error) {
	var stdin []byte
	if binding.Channel() == ProviderPacketChannelStdin {
		stdin = binding.packet.bytes
	}
	request, err := NewProcessRequest(executable, argv, environment, workingDirectory, stdin, timeout)
	if err != nil {
		return ProcessRequest{}, err
	}
	if err := validateProviderPacketRequestBinding(request, binding); err != nil {
		return ProcessRequest{}, fmt.Errorf("provider process request: %w", err)
	}
	request.providerPacketBinding = binding
	request.hasProviderPacketBinding = true
	return request, nil
}
func NewProviderTerminalProcessRequest(executable string, argv []string, environment []EnvironmentVariable, workingDirectory string, binding ProviderPacketBinding, timeout time.Duration) (ProcessRequest, error) {
	if binding.Channel() != ProviderPacketChannelTerminal {
		return ProcessRequest{}, fmt.Errorf("provider terminal process request: terminal packet binding is required")
	}
	request, err := NewProcessRequest(executable, argv, environment, workingDirectory, nil, timeout)
	if err != nil {
		return ProcessRequest{}, err
	}
	if err := validateProviderPacketRequestBinding(request, binding); err != nil {
		return ProcessRequest{}, fmt.Errorf("provider terminal process request: %w", err)
	}
	request.providerPacketBinding = binding
	request.hasProviderPacketBinding = true
	return request, nil
}
func NewBoundProcessRequest(request ProcessRequest, root ValidatedWorkspaceRoot, launchDirectory *os.File) (ProcessRequest, error) {
	if !request.Valid() || !root.Valid() || request.WorkingDirectory() != root.Path() || launchDirectory == nil || launchDirectory.Fd() == ^uintptr(0) {
		return ProcessRequest{}, fmt.Errorf("bound process request: invalid request, workspace root, or launch directory")
	}
	request.boundLaunchDirectory = launchDirectory
	request.boundWorkspaceRoot = root
	request.hasBoundLaunchDirectory = true
	if err := validateProcessRequest(request); err != nil {
		return ProcessRequest{}, fmt.Errorf("bound process request: %w", err)
	}
	return request, nil
}
func validateProviderPacketRequestBinding(request ProcessRequest, binding ProviderPacketBinding) error {
	if !binding.Valid() {
		return fmt.Errorf("invalid packet binding")
	}
	packetBytes := binding.packet.bytes
	packet := string(packetBytes)
	packetOccurrences := 0
	for _, argument := range request.argv {
		if argument == packet {
			packetOccurrences++
		}
	}
	switch binding.Channel() {
	case ProviderPacketChannelArgvLiteral:
		if len(request.stdin) != 0 {
			return fmt.Errorf("argv packet transport must have empty stdin")
		}
		if binding.ArgvIndex() >= len(request.argv) || request.argv[binding.ArgvIndex()] != packet || packetOccurrences != 1 {
			return fmt.Errorf("packet must occur exactly once at argv binding index")
		}
	case ProviderPacketChannelStdin:
		if packetOccurrences != 0 || !bytes.Equal(request.stdin, packetBytes) {
			return fmt.Errorf("stdin packet must occur exactly once on stdin")
		}
	case ProviderPacketChannelTerminal:
		if len(request.stdin) != 0 {
			return fmt.Errorf("terminal packet transport must start with empty stdin")
		}
		if packetOccurrences != 0 {
			return fmt.Errorf("terminal packet must not occur in argv")
		}
	case ProviderPacketChannelPromptFile:
		if len(request.stdin) != 0 {
			return fmt.Errorf("prompt-file packet transport must have empty stdin")
		}
		if request.workingDirectory != binding.SnapshotCWD() {
			return fmt.Errorf("prompt-file working directory must equal snapshot CWD")
		}
		if binding.ArgvIndex() >= len(request.argv) || request.argv[binding.ArgvIndex()] != binding.PromptFileReference() {
			return fmt.Errorf("prompt-file reference must occur at argv binding index")
		}
		references := 0
		for _, argument := range request.argv {
			if argument == binding.PromptFileReference() {
				references++
			}
		}
		if references != 1 || packetOccurrences != 0 {
			return fmt.Errorf("prompt-file packet binding is duplicated or has literal packet")
		}
	default:
		return fmt.Errorf("unsupported packet channel")
	}
	return nil
}
func (request ProcessRequest) Executable() string { return request.executable }
func (request ProcessRequest) Argv() []string     { return cloneStrings(request.argv) }
func (request ProcessRequest) Environment() []EnvironmentVariable {
	return cloneEnvironmentVariables(request.environment)
}
func (request ProcessRequest) WorkingDirectory() string { return request.workingDirectory }
func (request ProcessRequest) BoundLaunchDirectory() (*os.File, ValidatedWorkspaceRoot, bool) {
	if !request.hasBoundLaunchDirectory || request.boundNeutralRoot.Valid() {
		return nil, ValidatedWorkspaceRoot{}, false
	}
	return request.boundLaunchDirectory, request.boundWorkspaceRoot, true
}
func (request ProcessRequest) NativeHomeLaunchAuthority() (NativeHomeLaunchAuthority, bool) {
	if !request.hasNativeHomeLaunchAuthority {
		return NativeHomeLaunchAuthority{}, false
	}
	return request.nativeHomeLaunchAuthority, true
}
func (request ProcessRequest) Stdin() []byte          { return cloneBytes(request.stdin) }
func (request ProcessRequest) Timeout() time.Duration { return request.timeout }
func (request ProcessRequest) ProviderPacketBinding() (ProviderPacketBinding, bool) {
	if !request.hasProviderPacketBinding {
		return ProviderPacketBinding{}, false
	}
	return request.providerPacketBinding, true
}
func (request ProcessRequest) Valid() bool { return validateProcessRequest(request) == nil }

type ProcessTermination string

const (
	ProcessTerminationExited               ProcessTermination = "exited"
	ProcessTerminationSignaled             ProcessTermination = "signaled"
	ProcessTerminationStartFailed          ProcessTermination = "start_failed"
	ProcessTerminationStartUnavailable     ProcessTermination = "start_unavailable"
	ProcessTerminationStartConfiguration   ProcessTermination = "start_configuration"
	ProcessTerminationStartSecurity        ProcessTermination = "start_security"
	ProcessTerminationTimedOut             ProcessTermination = "timed_out"
	ProcessTerminationCancelled            ProcessTermination = "cancelled"
	ProcessTerminationStdinIncomplete      ProcessTermination = "stdin_incomplete"
	ProcessTerminationResidualProcessGroup ProcessTermination = "residual_process_group"
)

func (termination ProcessTermination) Valid() bool {
	switch termination {
	case ProcessTerminationExited, ProcessTerminationSignaled, ProcessTerminationStartFailed, ProcessTerminationStartUnavailable, ProcessTerminationStartConfiguration, ProcessTerminationStartSecurity, ProcessTerminationTimedOut, ProcessTerminationCancelled, ProcessTerminationStdinIncomplete, ProcessTerminationResidualProcessGroup:
		return true
	default:
		return false
	}
}

type ProcessSignal struct {
	number int
	name   string
}

func NewProcessSignal(number int, name string) (ProcessSignal, error) {
	signal := ProcessSignal{number: number, name: name}
	if err := validateProcessSignal(signal); err != nil {
		return ProcessSignal{}, fmt.Errorf("process signal: %w", err)
	}
	return signal, nil
}

type ProcessFinalTerminationKind string

const (
	ProcessFinalTerminationExited   ProcessFinalTerminationKind = "exited"
	ProcessFinalTerminationSignaled ProcessFinalTerminationKind = "signaled"
)

type ProcessFinalTermination struct {
	kind        ProcessFinalTerminationKind
	exitCode    int
	hasExitCode bool
	signal      ProcessSignal
	hasSignal   bool
}

func NewExitedProcessFinalTermination(exitCode int) (ProcessFinalTermination, error) {
	f := ProcessFinalTermination{kind: ProcessFinalTerminationExited, exitCode: exitCode, hasExitCode: true}
	if !f.Valid() {
		return ProcessFinalTermination{}, fmt.Errorf("final termination: invalid exit code")
	}
	return f, nil
}
func NewSignaledProcessFinalTermination(signal ProcessSignal) (ProcessFinalTermination, error) {
	f := ProcessFinalTermination{kind: ProcessFinalTerminationSignaled, signal: signal, hasSignal: true}
	if !f.Valid() {
		return ProcessFinalTermination{}, fmt.Errorf("final termination: invalid signal")
	}
	return f, nil
}
func (f ProcessFinalTermination) Kind() ProcessFinalTerminationKind { return f.kind }
func (f ProcessFinalTermination) ExitCode() (int, bool)             { return f.exitCode, f.hasExitCode }
func (f ProcessFinalTermination) Signal() (ProcessSignal, bool)     { return f.signal, f.hasSignal }
func (f ProcessFinalTermination) Valid() bool {
	return (f.kind == ProcessFinalTerminationExited && f.hasExitCode && f.exitCode >= 0 && !f.hasSignal) || (f.kind == ProcessFinalTerminationSignaled && !f.hasExitCode && f.hasSignal && f.signal.Valid())
}

type ProcessGroupSignalRequestReason string

const (
	ProcessGroupSignalRequestPostOutput                 ProcessGroupSignalRequestReason = "post_output"
	ProcessGroupSignalRequestPostOutputEscalation       ProcessGroupSignalRequestReason = "post_output_escalation"
	ProcessGroupSignalRequestCancellation               ProcessGroupSignalRequestReason = "cancellation"
	ProcessGroupSignalRequestTimeout                    ProcessGroupSignalRequestReason = "timeout"
	ProcessGroupSignalRequestStdinIncomplete            ProcessGroupSignalRequestReason = "stdin_incomplete"
	ProcessGroupSignalRequestResidualGroup              ProcessGroupSignalRequestReason = "residual_process_group"
	ProcessGroupSignalRequestInternalTeardown           ProcessGroupSignalRequestReason = "internal_teardown"
	ProcessGroupSignalRequestTerminalTeardown           ProcessGroupSignalRequestReason = "terminal_teardown"
	ProcessGroupSignalRequestTerminalTeardownEscalation ProcessGroupSignalRequestReason = "terminal_teardown_escalation"
)

func (reason ProcessGroupSignalRequestReason) Valid() bool {
	return reason == ProcessGroupSignalRequestPostOutput || reason == ProcessGroupSignalRequestPostOutputEscalation || isNonPostOutputProcessGroupSignalRequestReason(reason)
}

type ProcessGroupSignalRequestReceipt struct {
	reason ProcessGroupSignalRequestReason
	signal ProcessSignal
}

func NewAcceptedProcessGroupSignalRequestReceipt(reason ProcessGroupSignalRequestReason, signal ProcessSignal) (ProcessGroupSignalRequestReceipt, error) {
	if !isNonPostOutputProcessGroupSignalRequestReason(reason) {
		return ProcessGroupSignalRequestReceipt{}, fmt.Errorf("signal request receipt: invalid non-post-output request")
	}
	r := ProcessGroupSignalRequestReceipt{reason: reason, signal: signal}
	if !r.Valid() {
		return ProcessGroupSignalRequestReceipt{}, fmt.Errorf("signal request receipt: invalid request")
	}
	return r, nil
}
func isNonPostOutputProcessGroupSignalRequestReason(reason ProcessGroupSignalRequestReason) bool {
	switch reason {
	case ProcessGroupSignalRequestCancellation, ProcessGroupSignalRequestTimeout, ProcessGroupSignalRequestStdinIncomplete, ProcessGroupSignalRequestResidualGroup, ProcessGroupSignalRequestInternalTeardown, ProcessGroupSignalRequestTerminalTeardown, ProcessGroupSignalRequestTerminalTeardownEscalation:
		return true
	default:
		return false
	}
}
func (r ProcessGroupSignalRequestReceipt) Reason() ProcessGroupSignalRequestReason { return r.reason }
func (r ProcessGroupSignalRequestReceipt) Signal() ProcessSignal                   { return r.signal }
func (r ProcessGroupSignalRequestReceipt) Valid() bool {
	return r.signal.Valid() && isNonPostOutputProcessGroupSignalRequestReason(r.reason)
}

type ProcessLifecycleReceipt struct {
	finalTermination   ProcessFinalTermination
	processGroupAbsent bool
	requests           []ProcessGroupSignalRequestReceipt
}

func NewProcessLifecycleReceipt(final ProcessFinalTermination, absent bool, requests []ProcessGroupSignalRequestReceipt) (ProcessLifecycleReceipt, error) {
	r := ProcessLifecycleReceipt{finalTermination: final, processGroupAbsent: absent, requests: append([]ProcessGroupSignalRequestReceipt(nil), requests...)}
	if !r.Valid() {
		return ProcessLifecycleReceipt{}, fmt.Errorf("lifecycle receipt: invalid evidence")
	}
	return r, nil
}
func (r ProcessLifecycleReceipt) FinalTermination() ProcessFinalTermination {
	return r.finalTermination
}
func (r ProcessLifecycleReceipt) ProcessGroupAbsent() bool { return r.processGroupAbsent }
func (r ProcessLifecycleReceipt) SignalRequests() []ProcessGroupSignalRequestReceipt {
	return append([]ProcessGroupSignalRequestReceipt(nil), r.requests...)
}
func (r ProcessLifecycleReceipt) Valid() bool {
	if !r.finalTermination.Valid() || !r.processGroupAbsent {
		return false
	}
	for _, request := range r.requests {
		if !request.Valid() {
			return false
		}
	}
	return true
}
func (signal ProcessSignal) Number() int  { return signal.number }
func (signal ProcessSignal) Name() string { return signal.name }
func (signal ProcessSignal) Valid() bool  { return validateProcessSignal(signal) == nil }

type StdinWriteReceipt struct {
	intendedByteLength, writtenByteCount int64
	sha256                               string
	complete                             bool
}

func NewStdinWriteReceipt(intendedByteLength, writtenByteCount int64, sha256 string, complete bool) (StdinWriteReceipt, error) {
	receipt := StdinWriteReceipt{intendedByteLength: intendedByteLength, writtenByteCount: writtenByteCount, sha256: sha256, complete: complete}
	if err := validateStdinWriteReceipt(receipt); err != nil {
		return StdinWriteReceipt{}, fmt.Errorf("stdin write receipt: %w", err)
	}
	return receipt, nil
}
func (receipt StdinWriteReceipt) IntendedByteLength() int64 { return receipt.intendedByteLength }
func (receipt StdinWriteReceipt) WrittenByteCount() int64   { return receipt.writtenByteCount }
func (receipt StdinWriteReceipt) SHA256() string            { return receipt.sha256 }
func (receipt StdinWriteReceipt) Complete() bool            { return receipt.complete }
func (receipt StdinWriteReceipt) Valid() bool               { return validateStdinWriteReceipt(receipt) == nil }

type ProviderPacketTransportReceipt struct {
	channel                                   ProviderPacketChannel
	packetIdentity                            ProviderPacketIdentity
	promptFileReference, snapshotCWD          string
	preStartIdentity, postTerminationIdentity ProviderPacketIdentity
}

func NewProviderPacketTransportReceipt(channel ProviderPacketChannel, packetIdentity ProviderPacketIdentity, promptFileReference, snapshotCWD string, preStartIdentity, postTerminationIdentity ProviderPacketIdentity) (ProviderPacketTransportReceipt, error) {
	receipt := ProviderPacketTransportReceipt{channel: channel, packetIdentity: packetIdentity, promptFileReference: promptFileReference, snapshotCWD: snapshotCWD, preStartIdentity: preStartIdentity, postTerminationIdentity: postTerminationIdentity}
	if !receipt.Valid() {
		return ProviderPacketTransportReceipt{}, fmt.Errorf("provider packet transport receipt: invalid channel evidence")
	}
	return receipt, nil
}
func NewTerminalProviderPacketTransportReceipt(packetIdentity, preStartIdentity, postTerminationIdentity ProviderPacketIdentity) (ProviderPacketTransportReceipt, error) {
	return NewProviderPacketTransportReceipt(ProviderPacketChannelTerminal, packetIdentity, "", "", preStartIdentity, postTerminationIdentity)
}
func (receipt ProviderPacketTransportReceipt) Channel() ProviderPacketChannel { return receipt.channel }
func (receipt ProviderPacketTransportReceipt) PromptFileReference() string {
	return receipt.promptFileReference
}
func (receipt ProviderPacketTransportReceipt) SnapshotCWD() string { return receipt.snapshotCWD }
func (receipt ProviderPacketTransportReceipt) PreStartIdentity() ProviderPacketIdentity {
	return receipt.preStartIdentity
}
func (receipt ProviderPacketTransportReceipt) PostTerminationIdentity() ProviderPacketIdentity {
	return receipt.postTerminationIdentity
}
func (receipt ProviderPacketTransportReceipt) Valid() bool {
	if !receipt.channel.Valid() || !receipt.packetIdentity.Valid() {
		return false
	}
	switch receipt.channel {
	case ProviderPacketChannelArgvLiteral, ProviderPacketChannelStdin:
		return receipt.promptFileReference == "" && receipt.snapshotCWD == "" && !receipt.preStartIdentity.Valid() && !receipt.postTerminationIdentity.Valid()
	case ProviderPacketChannelPromptFile:
		return validPromptFileReference(receipt.promptFileReference) && validCanonicalSnapshotCWD(receipt.snapshotCWD) && receipt.preStartIdentity == receipt.packetIdentity && receipt.postTerminationIdentity == receipt.packetIdentity
	case ProviderPacketChannelTerminal:
		return receipt.promptFileReference == "" && receipt.snapshotCWD == "" && receipt.preStartIdentity.Valid() && receipt.postTerminationIdentity.Valid() && receipt.preStartIdentity == receipt.postTerminationIdentity && (receipt.preStartIdentity == receipt.packetIdentity || receipt.preStartIdentity.ByteLength() > receipt.packetIdentity.ByteLength())
	default:
		return false
	}
}

type ProcessObservation struct {
	stdout, stderr            []byte
	exitCode                  int
	hasExitCode               bool
	signal                    ProcessSignal
	hasSignal                 bool
	termination               ProcessTermination
	stdinWriteReceipt         StdinWriteReceipt
	packetTransportReceipt    ProviderPacketTransportReceipt
	hasPacketTransportReceipt bool
	startedAt, endedAt        time.Time
	lifecycleReceipt          ProcessLifecycleReceipt
	hasLifecycleReceipt       bool
}

func NewProcessObservation(stdout, stderr []byte, exitCode *int, termination ProcessTermination, stdinWriteReceipt StdinWriteReceipt, startedAt, endedAt time.Time, signals ...ProcessSignal) (ProcessObservation, error) {
	signal, err := optionalProcessSignal(signals)
	if err != nil {
		return ProcessObservation{}, fmt.Errorf("process observation: %w", err)
	}
	if err := validateProcessObservation(exitCode, signal, termination, stdinWriteReceipt, startedAt, endedAt); err != nil {
		return ProcessObservation{}, fmt.Errorf("process observation: %w", err)
	}
	observation := ProcessObservation{stdout: cloneBytes(stdout), stderr: cloneBytes(stderr), termination: termination, stdinWriteReceipt: stdinWriteReceipt, startedAt: startedAt, endedAt: endedAt}
	if exitCode != nil {
		observation.exitCode = *exitCode
		observation.hasExitCode = true
	}
	if signal != nil {
		observation.signal = *signal
		observation.hasSignal = true
	}
	return observation, nil
}
func NewProviderProcessObservation(stdout, stderr []byte, exitCode *int, termination ProcessTermination, stdinWriteReceipt StdinWriteReceipt, transportReceipt ProviderPacketTransportReceipt, startedAt, endedAt time.Time, signals ...ProcessSignal) (ProcessObservation, error) {
	observation, err := NewProcessObservation(stdout, stderr, exitCode, termination, stdinWriteReceipt, startedAt, endedAt, signals...)
	if err != nil {
		return ProcessObservation{}, err
	}
	if err := validateProviderPacketTransportReceipt(termination, stdinWriteReceipt, transportReceipt); err != nil {
		return ProcessObservation{}, fmt.Errorf("provider process observation: %w", err)
	}
	observation.packetTransportReceipt = transportReceipt
	observation.hasPacketTransportReceipt = true
	return observation, nil
}
func NewStartedProcessObservation(stdout, stderr []byte, disposition ProcessTermination, stdin StdinWriteReceipt, lifecycle ProcessLifecycleReceipt, startedAt, endedAt time.Time) (ProcessObservation, error) {
	if !lifecycle.Valid() {
		return ProcessObservation{}, fmt.Errorf("started process observation: invalid lifecycle receipt")
	}
	final := lifecycle.FinalTermination()
	if startedAt.IsZero() || endedAt.IsZero() || startedAt.Location() != time.UTC || endedAt.Location() != time.UTC || endedAt.Before(startedAt) || !disposition.Valid() || !stdin.Valid() {
		return ProcessObservation{}, fmt.Errorf("started process observation: invalid process facts")
	}
	observation := ProcessObservation{stdout: cloneBytes(stdout), stderr: cloneBytes(stderr), termination: disposition, stdinWriteReceipt: stdin, startedAt: startedAt, endedAt: endedAt, lifecycleReceipt: lifecycle, hasLifecycleReceipt: true}
	if code, ok := final.ExitCode(); ok {
		observation.exitCode, observation.hasExitCode = code, true
	} else {
		signal, _ := final.Signal()
		observation.signal, observation.hasSignal = signal, true
	}
	return observation, nil
}
func NewStartedProviderProcessObservation(stdout, stderr []byte, disposition ProcessTermination, stdin StdinWriteReceipt, transport ProviderPacketTransportReceipt, lifecycle ProcessLifecycleReceipt, startedAt, endedAt time.Time) (ProcessObservation, error) {
	observation, err := NewStartedProcessObservation(stdout, stderr, disposition, stdin, lifecycle, startedAt, endedAt)
	if err != nil {
		return ProcessObservation{}, err
	}
	if err := validateProviderPacketTransportReceipt(disposition, stdin, transport); err != nil {
		return ProcessObservation{}, fmt.Errorf("started provider process observation: %w", err)
	}
	observation.packetTransportReceipt = transport
	observation.hasPacketTransportReceipt = true
	return observation, nil
}
func (observation ProcessObservation) Stdout() []byte { return cloneBytes(observation.stdout) }
func (observation ProcessObservation) Stderr() []byte { return cloneBytes(observation.stderr) }
func (observation ProcessObservation) ExitCode() (int, bool) {
	return observation.exitCode, observation.hasExitCode
}
func (observation ProcessObservation) Signal() (number int, name string, ok bool) {
	return observation.signal.Number(), observation.signal.Name(), observation.hasSignal
}
func (observation ProcessObservation) Termination() ProcessTermination {
	return observation.termination
}
func (observation ProcessObservation) StartedAt() time.Time { return observation.startedAt }
func (observation ProcessObservation) EndedAt() time.Time   { return observation.endedAt }
func (observation ProcessObservation) StdinWriteReceipt() StdinWriteReceipt {
	return observation.stdinWriteReceipt
}
func (observation ProcessObservation) ProviderPacketTransportReceipt() (ProviderPacketTransportReceipt, bool) {
	return observation.packetTransportReceipt, observation.hasPacketTransportReceipt
}
func (observation ProcessObservation) LifecycleReceipt() (ProcessLifecycleReceipt, bool) {
	return observation.lifecycleReceipt, observation.hasLifecycleReceipt
}
func (observation ProcessObservation) FinalTermination() (ProcessFinalTermination, bool) {
	if !observation.hasLifecycleReceipt {
		return ProcessFinalTermination{}, false
	}
	return observation.lifecycleReceipt.FinalTermination(), true
}
func (observation ProcessObservation) SignalRequests() []ProcessGroupSignalRequestReceipt {
	if !observation.hasLifecycleReceipt {
		return nil
	}
	return observation.lifecycleReceipt.SignalRequests()
}
func (observation ProcessObservation) ProcessGroupAbsent() bool {
	return observation.hasLifecycleReceipt && observation.lifecycleReceipt.ProcessGroupAbsent()
}
func (observation ProcessObservation) Succeeded() bool {
	if !observation.stdinWriteReceipt.Valid() || !observation.stdinWriteReceipt.Complete() {
		return false
	}
	if !observation.hasLifecycleReceipt {
		return observation.termination == ProcessTerminationExited && observation.hasExitCode && observation.exitCode == 0
	}
	lifecycle := observation.lifecycleReceipt
	if !lifecycle.Valid() || !lifecycle.ProcessGroupAbsent() || observation.termination != ProcessTerminationExited {
		return false
	}
	exitCode, ok := lifecycle.FinalTermination().ExitCode()
	return ok && observation.hasExitCode && observation.exitCode == exitCode && exitCode == 0
}
func (observation ProcessObservation) Valid() bool {
	if observation.hasLifecycleReceipt && !observation.lifecycleReceipt.Valid() {
		return false
	}
	var exitCode *int
	if observation.hasExitCode {
		exitCode = &observation.exitCode
	}
	var signal *ProcessSignal
	if observation.hasSignal {
		signal = &observation.signal
	}
	return validateProcessObservation(exitCode, signal, observation.termination, observation.stdinWriteReceipt, observation.startedAt, observation.endedAt) == nil
}

type ProcessRunner interface {
	Run(context.Context, ProcessRequest) (ProcessObservation, error)
}
type ProcessExecutionError struct {
	primaryCause, cleanupCause domain.RuntimeDiagnosticCause
	stdout, stderr             []byte
	err                        error
}

func NewProcessExecutionError(primaryCause, cleanupCause domain.RuntimeDiagnosticCause, stdout, stderr []byte, err error) (*ProcessExecutionError, error) {
	if !primaryCause.Valid() || cleanupCause != "" && cleanupCause != domain.DiagnosticCauseProcessGroupCleanupFailed {
		return nil, fmt.Errorf("process execution error: invalid cause")
	}
	return &ProcessExecutionError{primaryCause: primaryCause, cleanupCause: cleanupCause, stdout: cloneBytes(stdout), stderr: cloneBytes(stderr), err: err}, nil
}
func (failure *ProcessExecutionError) Error() string {
	if failure == nil || !failure.primaryCause.Valid() {
		return "process execution failed"
	}
	return "process execution failed: " + string(failure.primaryCause)
}
func (failure *ProcessExecutionError) Unwrap() error {
	if failure == nil {
		return nil
	}
	return failure.err
}
func (failure *ProcessExecutionError) PrimaryCause() domain.RuntimeDiagnosticCause {
	if failure == nil {
		return ""
	}
	return failure.primaryCause
}
func (failure *ProcessExecutionError) CleanupCause() (domain.RuntimeDiagnosticCause, bool) {
	if failure == nil || failure.cleanupCause == "" {
		return "", false
	}
	return failure.cleanupCause, true
}
func (failure *ProcessExecutionError) Stdout() []byte {
	if failure == nil {
		return nil
	}
	return cloneBytes(failure.stdout)
}
func (failure *ProcessExecutionError) Stderr() []byte {
	if failure == nil {
		return nil
	}
	return cloneBytes(failure.stderr)
}
func validateEnvironmentVariable(name, value string) error {
	if name == "" {
		return fmt.Errorf("name must be non-empty")
	}
	if !asciiEnvironmentNameStart(name[0]) {
		return fmt.Errorf("name must start with an ASCII letter or underscore")
	}
	for index := 1; index < len(name); index++ {
		if !asciiEnvironmentNamePart(name[index]) {
			return fmt.Errorf("name must contain only ASCII letters, digits, or underscores")
		}
	}
	if strings.ContainsRune(value, 0) {
		return fmt.Errorf("value must not contain NUL")
	}
	return nil
}
func asciiEnvironmentNameStart(character byte) bool {
	return character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' || character == '_'
}
func asciiEnvironmentNamePart(character byte) bool {
	return asciiEnvironmentNameStart(character) || character >= '0' && character <= '9'
}
func cloneEnvironmentVariables(value []EnvironmentVariable) []EnvironmentVariable {
	copyValue := make([]EnvironmentVariable, len(value))
	copy(copyValue, value)
	return copyValue
}
func validateAbsoluteWorkingDirectory(value string) error {
	if value == "" {
		return fmt.Errorf("must be non-empty")
	}
	if strings.ContainsRune(value, 0) {
		return fmt.Errorf("must not contain NUL")
	}
	if !filepath.IsAbs(value) {
		return fmt.Errorf("must be absolute")
	}
	return nil
}
func validPromptFileReference(reference string) bool {
	if len(reference) <= 1 || reference[0] != '@' || strings.ContainsRune(reference, 0) {
		return false
	}
	path := reference[1:]
	return !filepath.IsAbs(path) && filepath.Clean(path) == path && path != "." && path != ".." && !strings.HasPrefix(path, ".."+string(filepath.Separator))
}
func validCanonicalSnapshotCWD(value string) bool {
	return validateAbsoluteWorkingDirectory(value) == nil && filepath.Clean(value) == value
}
func validateProcessRequest(request ProcessRequest) error {
	if err := validateAnchoredRoot(request.executable); err != nil {
		return fmt.Errorf("executable: %w", err)
	}
	if len(request.argv) == 0 {
		return fmt.Errorf("argv must be non-empty")
	}
	if request.argv[0] != request.executable {
		return fmt.Errorf("argv[0] must exactly equal executable")
	}
	for index, argument := range request.argv {
		if strings.ContainsRune(argument, 0) {
			return fmt.Errorf("argv[%d] must not contain NUL", index)
		}
	}
	if err := validateProcessEnvironment(request.environment, request.workingDirectory); err != nil {
		return fmt.Errorf("environment: %w", err)
	}
	if err := validateAbsoluteWorkingDirectory(request.workingDirectory); err != nil {
		return fmt.Errorf("working directory: %w", err)
	}
	if request.liveReadOnlyBoundary.present {
		if !request.liveReadOnlyBoundary.Valid() {
			return fmt.Errorf("live read-only boundary requires a valid boundary")
		}
		isTerminal := request.hasProviderPacketBinding && request.providerPacketBinding.Channel() == ProviderPacketChannelTerminal
		if request.liveReadOnlyBoundary.PaneTTY() && !isTerminal {
			return fmt.Errorf("live read-only boundary pane TTY mode requires a terminal request")
		}
		if isTerminal && !request.liveReadOnlyBoundary.PaneTTY() {
			return fmt.Errorf("terminal request requires a pane TTY live read-only boundary")
		}
	}
	if request.hasBoundLaunchDirectory {
		workspace := request.boundWorkspaceRoot.Valid() && request.boundWorkspaceRoot.Path() == request.workingDirectory && !request.boundNeutralRoot.Valid()
		neutral := request.boundNeutralRoot.Valid() && request.boundNeutralRoot.String() == request.workingDirectory && !request.boundWorkspaceRoot.Valid()
		if request.boundLaunchDirectory == nil || request.boundLaunchDirectory.Fd() == ^uintptr(0) || !workspace && !neutral {
			return fmt.Errorf("invalid bound launch directory or workspace root")
		}
	} else if request.boundLaunchDirectory != nil || request.boundWorkspaceRoot.Valid() || request.boundNeutralRoot.Valid() {
		return fmt.Errorf("bound launch directory present without marker")
	}
	if request.hasNativeHomeLaunchAuthority {
		if !request.hasBoundLaunchDirectory || request.boundNeutralRoot.Valid() || !request.nativeHomeLaunchAuthority.Valid() {
			return fmt.Errorf("invalid native home launch authority")
		}
		hasHome := false
		for _, variable := range request.environment {
			if variable.name == "HOME" {
				hasHome = variable.value == request.nativeHomeLaunchAuthority.Path()
				break
			}
		}
		if !hasHome {
			return fmt.Errorf("native home launch authority does not match HOME")
		}
	} else if request.nativeHomeLaunchAuthority != (NativeHomeLaunchAuthority{}) {
		return fmt.Errorf("native home launch authority present without marker")
	}
	if request.timeout <= 0 {
		return fmt.Errorf("timeout must be positive")
	}
	if request.hasProviderPacketBinding {
		if err := validateProviderPacketRequestBinding(request, request.providerPacketBinding); err != nil {
			return fmt.Errorf("provider packet binding: %w", err)
		}
	} else if request.providerPacketBinding.Valid() {
		return fmt.Errorf("provider packet binding present without marker")
	}
	return nil
}
func validateCanonicalEnvironment(environment []EnvironmentVariable) error {
	for index, variable := range environment {
		if !variable.Valid() {
			return fmt.Errorf("entry %d is invalid", index)
		}
		if index > 0 && environment[index-1].name >= variable.name {
			return fmt.Errorf("entries must be sorted by unique name")
		}
	}
	return nil
}
func validateProcessEnvironment(environment []EnvironmentVariable, workingDirectory string) error {
	if err := validateCanonicalEnvironment(environment); err != nil {
		return err
	}
	for _, variable := range environment {
		if variable.name == "PWD" {
			if variable.value != workingDirectory {
				return fmt.Errorf("PWD must exactly equal working directory")
			}
			return nil
		}
	}
	return fmt.Errorf("PWD is required")
}
func validateStdinWriteReceipt(receipt StdinWriteReceipt) error {
	if receipt.intendedByteLength < 0 {
		return fmt.Errorf("intended byte length must not be negative")
	}
	if receipt.writtenByteCount < 0 || receipt.writtenByteCount > receipt.intendedByteLength {
		return fmt.Errorf("written byte count must be within intended byte length")
	}
	if err := validateRawSHA256(receipt.sha256); err != nil {
		return fmt.Errorf("invalid SHA-256: %w", err)
	}
	if receipt.complete != (receipt.writtenByteCount == receipt.intendedByteLength) {
		return fmt.Errorf("complete must exactly match written and intended byte counts")
	}
	return nil
}
func validateProviderPacketTransportReceipt(termination ProcessTermination, stdin StdinWriteReceipt, receipt ProviderPacketTransportReceipt) error {
	if !receipt.Valid() {
		return fmt.Errorf("invalid transport receipt")
	}
	if receipt.Channel() == ProviderPacketChannelStdin {
		return nil
	}
	if stdin.IntendedByteLength() != 0 || stdin.WrittenByteCount() != 0 || !stdin.Complete() || stdin.SHA256() != providerPacketDigest(nil) {
		return fmt.Errorf("argv, prompt-file, or terminal transport requires complete zero-byte stdin receipt")
	}
	switch termination {
	case ProcessTerminationStartFailed, ProcessTerminationStartUnavailable, ProcessTerminationStartConfiguration, ProcessTerminationStartSecurity:
		return fmt.Errorf("start failure cannot claim argv, prompt-file, or terminal delivery")
	}
	return nil
}
func optionalProcessSignal(signals []ProcessSignal) (*ProcessSignal, error) {
	switch len(signals) {
	case 0:
		return nil, nil
	case 1:
		return &signals[0], nil
	default:
		return nil, fmt.Errorf("at most one signal fact is allowed")
	}
}
func validateProcessSignal(signal ProcessSignal) error {
	if signal.number <= 0 {
		return fmt.Errorf("signal number must be positive")
	}
	if len(signal.name) <= len("SIG") || !strings.HasPrefix(signal.name, "SIG") {
		return fmt.Errorf("signal name must use the SIG prefix")
	}
	for index := len("SIG"); index < len(signal.name); index++ {
		character := signal.name[index]
		if character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '+' || character == '-' {
			continue
		}
		return fmt.Errorf("signal name contains invalid character %q", character)
	}
	return nil
}
func validateProcessObservation(exitCode *int, signal *ProcessSignal, termination ProcessTermination, stdinWriteReceipt StdinWriteReceipt, startedAt, endedAt time.Time) error {
	if !termination.Valid() {
		return fmt.Errorf("invalid termination %q", termination)
	}
	if signal != nil && !signal.Valid() {
		return fmt.Errorf("invalid signal")
	}
	if !stdinWriteReceipt.Valid() {
		return fmt.Errorf("invalid stdin write receipt")
	}
	if startedAt.IsZero() || endedAt.IsZero() {
		return fmt.Errorf("start and end times must be non-zero")
	}
	if startedAt.Location() != time.UTC || endedAt.Location() != time.UTC {
		return fmt.Errorf("start and end times must use time.UTC")
	}
	if endedAt.Before(startedAt) {
		return fmt.Errorf("end time must not precede start time")
	}
	switch termination {
	case ProcessTerminationExited:
		if exitCode == nil {
			return fmt.Errorf("exited process must have an exit code")
		}
		if *exitCode < 0 {
			return fmt.Errorf("exit code must not be negative")
		}
		if signal != nil {
			return fmt.Errorf("exited process must not have a signal")
		}
		if !stdinWriteReceipt.Complete() {
			return fmt.Errorf("exited process must have a complete stdin write receipt")
		}
	case ProcessTerminationSignaled:
		if exitCode != nil {
			return fmt.Errorf("signaled process must not have an exit code")
		}
		if signal == nil {
			return fmt.Errorf("signaled process must have a signal")
		}
	default:
		if exitCode != nil {
			return fmt.Errorf("non-exited process must not have an exit code")
		}
		if signal != nil {
			return fmt.Errorf("non-signaled process must not have a signal")
		}
	}
	return nil
}

const (
	TerminalPaneIDEnvName                 = "HC_TERMINAL_ID"
	TerminalPaneIDPassthroughDomainMarker = "Mulgae-TERMINAL-ENV-PASSTHROUGH/1:HC_TERMINAL_ID"
	terminalInitialInputMaxBytes          = 64 * 1024
	terminalScreenCaptureMaxBytes         = 4 * 1024 * 1024
	terminalMaxLabelCount                 = 32
	terminalMaxDimension                  = 1000
)

var (
	terminalPaneIDRegexp = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	terminalLabelKeyRe   = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	terminalLabelValRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

func ValidTerminalPaneID(value string) bool { return terminalPaneIDRegexp.MatchString(value) }
func TerminalEnvironmentWithPassthroughMarker(environment []EnvironmentVariable) ([]EnvironmentVariable, error) {
	result := make([]EnvironmentVariable, 0, len(environment)+1)
	seen := make(map[string]struct {
	}, len(environment)+1)
	for _, variable := range environment {
		if !variable.Valid() {
			return nil, fmt.Errorf("terminal environment: invalid variable")
		}
		if variable.Name() == TerminalPaneIDEnvName {
			return nil, fmt.Errorf("terminal environment: %s is reserved for trampoline pass-through", TerminalPaneIDEnvName)
		}
		if _, exists := seen[variable.Name()]; exists {
			return nil, fmt.Errorf("terminal environment: duplicate variable %q", variable.Name())
		}
		seen[variable.Name()] = struct {
		}{}
		result = append(result, variable)
	}
	marker, err := NewEnvironmentVariable(TerminalPaneIDEnvName, TerminalPaneIDPassthroughDomainMarker)
	if err != nil {
		return nil, err
	}
	result = append(result, marker)
	sort.Slice(result, func(left, right int) bool {
		return result[left].Name() < result[right].Name()
	})
	return result, nil
}

type TerminalProgramStatus string

const (
	TerminalProgramStatusIdle    TerminalProgramStatus = "idle"
	TerminalProgramStatusWorking TerminalProgramStatus = "working"
	TerminalProgramStatusDone    TerminalProgramStatus = "done"
	TerminalProgramStatusBlocked TerminalProgramStatus = "blocked"
	TerminalProgramStatusError   TerminalProgramStatus = "error"
)

func (status TerminalProgramStatus) Valid() bool {
	switch status {
	case TerminalProgramStatusIdle, TerminalProgramStatusWorking, TerminalProgramStatusDone, TerminalProgramStatusBlocked, TerminalProgramStatusError:
		return true
	default:
		return false
	}
}

type TerminalBlockedKind string

const (
	TerminalBlockedKindAuth       TerminalBlockedKind = "auth"
	TerminalBlockedKindQuota      TerminalBlockedKind = "quota"
	TerminalBlockedKindRateLimit  TerminalBlockedKind = "rate_limit"
	TerminalBlockedKindApproval   TerminalBlockedKind = "approval"
	TerminalBlockedKindPermission TerminalBlockedKind = "permission"
	TerminalBlockedKindInput      TerminalBlockedKind = "input"
	TerminalBlockedKindUnknown    TerminalBlockedKind = "unknown"
)

func (kind TerminalBlockedKind) Valid() bool {
	switch kind {
	case TerminalBlockedKindAuth, TerminalBlockedKindQuota, TerminalBlockedKindRateLimit, TerminalBlockedKindApproval, TerminalBlockedKindPermission, TerminalBlockedKindInput, TerminalBlockedKindUnknown:
		return true
	default:
		return false
	}
}

type TerminalRuntimeIdentity struct {
	executable, executableSHA256, version string
	generation                            int
}

func NewTerminalRuntimeIdentity(executable, executableSHA256, version string, generation int) (TerminalRuntimeIdentity, error) {
	root, err := NewAnchoredRoot(executable)
	if err != nil || !validLivePolicyRoot(root) {
		return TerminalRuntimeIdentity{}, fmt.Errorf("terminal runtime identity: invalid executable path")
	}
	if err := validateSHA256(executableSHA256); err != nil {
		return TerminalRuntimeIdentity{}, fmt.Errorf("terminal runtime identity: invalid executable sha256: %w", err)
	}
	if err := validateAuditToken(version, 128); err != nil {
		return TerminalRuntimeIdentity{}, fmt.Errorf("terminal runtime identity: invalid version")
	}
	if generation < 1 {
		return TerminalRuntimeIdentity{}, fmt.Errorf("terminal runtime identity: generation must be positive")
	}
	return TerminalRuntimeIdentity{executable: executable, executableSHA256: executableSHA256, version: version, generation: generation}, nil
}
func (identity TerminalRuntimeIdentity) Executable() string       { return identity.executable }
func (identity TerminalRuntimeIdentity) ExecutableSHA256() string { return identity.executableSHA256 }
func (identity TerminalRuntimeIdentity) Version() string          { return identity.version }
func (identity TerminalRuntimeIdentity) Generation() int          { return identity.generation }
func (identity TerminalRuntimeIdentity) Valid() bool {
	_, err := NewTerminalRuntimeIdentity(identity.executable, identity.executableSHA256, identity.version, identity.generation)
	return err == nil
}

type PaneLaunchRequest struct {
	process          ProcessRequest
	controlDirectory AnchoredRoot
}

func NewPaneLaunchRequest(process ProcessRequest, controlDirectory AnchoredRoot) (PaneLaunchRequest, error) {
	if !process.Valid() {
		return PaneLaunchRequest{}, fmt.Errorf("pane launch request: invalid process request")
	}
	binding, hasBinding := process.ProviderPacketBinding()
	if !hasBinding || binding.Channel() != ProviderPacketChannelTerminal {
		return PaneLaunchRequest{}, fmt.Errorf("pane launch request: terminal packet binding is required")
	}
	boundary, guarded := process.LiveReadOnlyBoundary()
	if !guarded || !boundary.Valid() || !boundary.PaneTTY() {
		return PaneLaunchRequest{}, fmt.Errorf("pane launch request: pane TTY live read-only boundary is required")
	}
	if !validLivePolicyRoot(controlDirectory) {
		return PaneLaunchRequest{}, fmt.Errorf("pane launch request: invalid control directory")
	}
	if !pathCoveredByRoots(controlDirectory.String(), boundary.ControlPlaneRoots()) {
		return PaneLaunchRequest{}, fmt.Errorf("pane launch request: control directory must be covered by ControlPlaneRoots")
	}
	for _, variable := range process.Environment() {
		if variable.Name() == TerminalPaneIDEnvName {
			return PaneLaunchRequest{}, fmt.Errorf("pane launch request: %s must not be supplied explicitly", TerminalPaneIDEnvName)
		}
	}
	return PaneLaunchRequest{process: process, controlDirectory: controlDirectory}, nil
}
func (request PaneLaunchRequest) Process() ProcessRequest        { return request.process }
func (request PaneLaunchRequest) ControlDirectory() AnchoredRoot { return request.controlDirectory }
func (request PaneLaunchRequest) Valid() bool {
	_, err := NewPaneLaunchRequest(request.process, request.controlDirectory)
	return err == nil
}

type PaneLaunchSpec struct {
	executable                                                     string
	argv                                                           []string
	envFilePath, envFileSHA256, profileFilePath, profileFileSHA256 string
}

func NewPaneLaunchSpec(executable string, argv []string, envFilePath, envFileSHA256, profileFilePath, profileFileSHA256 string) (PaneLaunchSpec, error) {
	execRoot, err := NewAnchoredRoot(executable)
	if err != nil || !validLivePolicyRoot(execRoot) {
		return PaneLaunchSpec{}, fmt.Errorf("pane launch spec: invalid executable")
	}
	if len(argv) < 2 || argv[0] != executable || argv[1] == "" {
		return PaneLaunchSpec{}, fmt.Errorf("pane launch spec: argv must start with executable and trampoline mode")
	}
	for index, argument := range argv {
		if strings.ContainsRune(argument, 0) {
			return PaneLaunchSpec{}, fmt.Errorf("pane launch spec: argv[%d] contains NUL", index)
		}
	}
	envRoot, err := NewAnchoredRoot(envFilePath)
	if err != nil || !validLivePolicyRoot(envRoot) {
		return PaneLaunchSpec{}, fmt.Errorf("pane launch spec: invalid env file path")
	}
	if err := validateSHA256(envFileSHA256); err != nil {
		return PaneLaunchSpec{}, fmt.Errorf("pane launch spec: invalid env file sha256: %w", err)
	}
	profileRoot, err := NewAnchoredRoot(profileFilePath)
	if err != nil || !validLivePolicyRoot(profileRoot) {
		return PaneLaunchSpec{}, fmt.Errorf("pane launch spec: invalid profile file path")
	}
	if err := validateSHA256(profileFileSHA256); err != nil {
		return PaneLaunchSpec{}, fmt.Errorf("pane launch spec: invalid profile file sha256: %w", err)
	}
	if envFilePath == profileFilePath {
		return PaneLaunchSpec{}, fmt.Errorf("pane launch spec: env and profile paths must be distinct")
	}
	return PaneLaunchSpec{executable: executable, argv: cloneStrings(argv), envFilePath: envFilePath, envFileSHA256: envFileSHA256, profileFilePath: profileFilePath, profileFileSHA256: profileFileSHA256}, nil
}
func (spec PaneLaunchSpec) Executable() string      { return spec.executable }
func (spec PaneLaunchSpec) Argv() []string          { return cloneStrings(spec.argv) }
func (spec PaneLaunchSpec) EnvFilePath() string     { return spec.envFilePath }
func (spec PaneLaunchSpec) ProfileFilePath() string { return spec.profileFilePath }
func (spec PaneLaunchSpec) Valid() bool {
	_, err := NewPaneLaunchSpec(spec.executable, spec.argv, spec.envFilePath, spec.envFileSHA256, spec.profileFilePath, spec.profileFileSHA256)
	return err == nil
}

type PaneLaunchBuilder interface {
	BuildPaneLaunch(ctx context.Context, request PaneLaunchRequest) (PaneLaunchSpec, error)
}
type TerminalExecutionRequestInput struct {
	Process             ProcessRequest
	StartupTimeout      time.Duration
	PromptFilePath      AnchoredRoot
	InitialInput        string
	RequireOSCReporting bool
	CheckInInterval     time.Duration
	Columns, Rows       int
	Labels              map[string]string
}
type TerminalExecutionRequest struct {
	process             ProcessRequest
	startupTimeout      time.Duration
	promptFilePath      AnchoredRoot
	initialInput        string
	requireOSCReporting bool
	checkInInterval     time.Duration
	columns, rows       int
	labels              map[string]string
}

func NewTerminalExecutionRequest(input TerminalExecutionRequestInput) (TerminalExecutionRequest, error) {
	if !input.Process.Valid() {
		return TerminalExecutionRequest{}, fmt.Errorf("terminal execution request: invalid process request")
	}
	binding, hasBinding := input.Process.ProviderPacketBinding()
	if !hasBinding || binding.Channel() != ProviderPacketChannelTerminal {
		return TerminalExecutionRequest{}, fmt.Errorf("terminal execution request: terminal packet binding is required")
	}
	boundary, guarded := input.Process.LiveReadOnlyBoundary()
	if !guarded || !boundary.Valid() || !boundary.PaneTTY() {
		return TerminalExecutionRequest{}, fmt.Errorf("terminal execution request: pane TTY live read-only boundary is required")
	}
	if input.StartupTimeout <= 0 || input.StartupTimeout >= input.Process.Timeout() {
		return TerminalExecutionRequest{}, fmt.Errorf("terminal execution request: startup timeout must be positive and less than process timeout")
	}
	if !validLivePolicyRoot(input.PromptFilePath) {
		return TerminalExecutionRequest{}, fmt.Errorf("terminal execution request: invalid prompt file path")
	}
	if !pathCoveredByRoots(filepath.Dir(input.PromptFilePath.String()), boundary.ReadOnlyRoots()) {
		return TerminalExecutionRequest{}, fmt.Errorf("terminal execution request: prompt file directory must be covered by ReadOnlyRoots")
	}
	if len(input.InitialInput) > terminalInitialInputMaxBytes || strings.ContainsRune(input.InitialInput, 0) || !utf8.ValidString(input.InitialInput) {
		return TerminalExecutionRequest{}, fmt.Errorf("terminal execution request: invalid initial input")
	}
	if input.CheckInInterval < 0 || input.CheckInInterval >= input.Process.Timeout() {
		return TerminalExecutionRequest{}, fmt.Errorf("terminal execution request: invalid check-in interval")
	}
	if input.Columns < 0 || input.Columns > terminalMaxDimension || input.Rows < 0 || input.Rows > terminalMaxDimension || (input.Columns == 0) != (input.Rows == 0) {
		return TerminalExecutionRequest{}, fmt.Errorf("terminal execution request: invalid terminal dimensions")
	}
	labels, err := cloneValidatedTerminalLabels(input.Labels)
	if err != nil {
		return TerminalExecutionRequest{}, fmt.Errorf("terminal execution request: %w", err)
	}
	for _, variable := range input.Process.Environment() {
		if variable.Name() == TerminalPaneIDEnvName {
			return TerminalExecutionRequest{}, fmt.Errorf("terminal execution request: %s is reserved for trampoline pass-through", TerminalPaneIDEnvName)
		}
	}
	return TerminalExecutionRequest{process: input.Process, startupTimeout: input.StartupTimeout, promptFilePath: input.PromptFilePath, initialInput: input.InitialInput, requireOSCReporting: input.RequireOSCReporting, checkInInterval: input.CheckInInterval, columns: input.Columns, rows: input.Rows, labels: labels}, nil
}
func (request TerminalExecutionRequest) Process() ProcessRequest       { return request.process }
func (request TerminalExecutionRequest) StartupTimeout() time.Duration { return request.startupTimeout }
func (request TerminalExecutionRequest) PromptFilePath() AnchoredRoot  { return request.promptFilePath }
func (request TerminalExecutionRequest) InitialInput() string          { return request.initialInput }
func (request TerminalExecutionRequest) RequireOSCReporting() bool {
	return request.requireOSCReporting
}
func (request TerminalExecutionRequest) CheckInInterval() time.Duration {
	return request.checkInInterval
}
func (request TerminalExecutionRequest) Columns() int { return request.columns }
func (request TerminalExecutionRequest) Rows() int    { return request.rows }
func (request TerminalExecutionRequest) Labels() map[string]string {
	if len(request.labels) == 0 {
		return nil
	}
	copied := make(map[string]string, len(request.labels))
	for key, value := range request.labels {
		copied[key] = value
	}
	return copied
}
func (request TerminalExecutionRequest) Valid() bool {
	_, err := NewTerminalExecutionRequest(TerminalExecutionRequestInput{Process: request.process, StartupTimeout: request.startupTimeout, PromptFilePath: request.promptFilePath, InitialInput: request.initialInput, RequireOSCReporting: request.requireOSCReporting, CheckInInterval: request.checkInInterval, Columns: request.columns, Rows: request.rows, Labels: request.labels})
	return err == nil
}

type TerminalExecutionObservationInput struct {
	Process                      ProcessObservation
	RuntimeIdentity              TerminalRuntimeIdentity
	LaunchNotDispatched          bool
	ProgramStatus                TerminalProgramStatus
	BlockedKind                  TerminalBlockedKind
	Reported, ExitedBeforeReport bool
	TurnCount                    int
	ScreenCapture                []byte
	PaneID                       string
}
type TerminalExecutionObservation struct {
	process                      ProcessObservation
	runtimeIdentity              TerminalRuntimeIdentity
	launchNotDispatched          bool
	programStatus                TerminalProgramStatus
	blockedKind                  TerminalBlockedKind
	reported, exitedBeforeReport bool
	turnCount                    int
	screenCapture                []byte
	paneID                       string
}

func NewTerminalExecutionObservation(input TerminalExecutionObservationInput) (TerminalExecutionObservation, error) {
	canonicalProcess, err := canonicalProcessObservation(input.Process)
	if err != nil {
		return TerminalExecutionObservation{}, fmt.Errorf("terminal execution observation: invalid process observation: %w", err)
	}
	transport, hasTransport := canonicalProcess.ProviderPacketTransportReceipt()
	if hasTransport && transport.Channel() != ProviderPacketChannelTerminal {
		return TerminalExecutionObservation{}, fmt.Errorf("terminal execution observation: process observation must use terminal transport channel")
	}
	if !input.RuntimeIdentity.Valid() {
		return TerminalExecutionObservation{}, fmt.Errorf("terminal execution observation: invalid runtime identity")
	}
	if input.ProgramStatus != "" && !input.ProgramStatus.Valid() {
		return TerminalExecutionObservation{}, fmt.Errorf("terminal execution observation: invalid program status")
	}
	if input.ProgramStatus != "" && !input.Reported {
		return TerminalExecutionObservation{}, fmt.Errorf("terminal execution observation: program status requires reported == true")
	}
	if input.BlockedKind != "" {
		if !input.BlockedKind.Valid() || input.ProgramStatus != TerminalProgramStatusBlocked {
			return TerminalExecutionObservation{}, fmt.Errorf("terminal execution observation: blocked kind requires blocked program status")
		}
	}
	if input.Reported && input.ExitedBeforeReport {
		return TerminalExecutionObservation{}, fmt.Errorf("terminal execution observation: cannot be both reported and exited before report")
	}
	if input.TurnCount < 0 {
		return TerminalExecutionObservation{}, fmt.Errorf("terminal execution observation: negative turn count")
	}
	if input.TurnCount > 0 && !input.Reported {
		return TerminalExecutionObservation{}, fmt.Errorf("terminal execution observation: turn count requires reported == true")
	}
	if (input.Reported || input.ProgramStatus != "" || input.TurnCount > 0) && (!hasTransport || transport.Channel() != ProviderPacketChannelTerminal) {
		return TerminalExecutionObservation{}, fmt.Errorf("terminal execution observation: reported terminal progress requires a terminal transport receipt")
	}
	if len(input.ScreenCapture) > terminalScreenCaptureMaxBytes {
		return TerminalExecutionObservation{}, fmt.Errorf("terminal execution observation: screen capture exceeds bound")
	}
	if input.PaneID != "" && !ValidTerminalPaneID(input.PaneID) {
		return TerminalExecutionObservation{}, fmt.Errorf("terminal execution observation: invalid pane ID")
	}
	if input.LaunchNotDispatched {
		_, hasLifecycle := canonicalProcess.LifecycleReceipt()
		termination := canonicalProcess.Termination()
		if input.PaneID != "" || hasLifecycle || input.Reported || input.ExitedBeforeReport || (termination != ProcessTerminationTimedOut && termination != ProcessTerminationCancelled) {
			return TerminalExecutionObservation{}, fmt.Errorf("terminal execution observation: invalid undispatched launch evidence")
		}
	}
	return TerminalExecutionObservation{process: canonicalProcess, runtimeIdentity: input.RuntimeIdentity, launchNotDispatched: input.LaunchNotDispatched, programStatus: input.ProgramStatus, blockedKind: input.BlockedKind, reported: input.Reported, exitedBeforeReport: input.ExitedBeforeReport, turnCount: input.TurnCount, screenCapture: cloneBytes(input.ScreenCapture), paneID: input.PaneID}, nil
}
func (observation TerminalExecutionObservation) ProcessObservation() ProcessObservation {
	return cloneProcessObservation(observation.process)
}
func (observation TerminalExecutionObservation) RuntimeIdentity() TerminalRuntimeIdentity {
	return observation.runtimeIdentity
}
func (observation TerminalExecutionObservation) ProgramStatus() (TerminalProgramStatus, bool) {
	return observation.programStatus, observation.programStatus != ""
}
func (observation TerminalExecutionObservation) BlockedKind() (TerminalBlockedKind, bool) {
	return observation.blockedKind, observation.blockedKind != ""
}
func (observation TerminalExecutionObservation) Reported() bool { return observation.reported }
func (observation TerminalExecutionObservation) ExitedBeforeReport() bool {
	return observation.exitedBeforeReport
}
func (observation TerminalExecutionObservation) TurnCount() int { return observation.turnCount }
func (observation TerminalExecutionObservation) ScreenCapture() []byte {
	return cloneBytes(observation.screenCapture)
}
func (observation TerminalExecutionObservation) PaneID() string { return observation.paneID }
func (observation TerminalExecutionObservation) LaunchNotDispatched() bool {
	return observation.launchNotDispatched
}
func (observation TerminalExecutionObservation) Valid() bool {
	_, err := NewTerminalExecutionObservation(TerminalExecutionObservationInput{Process: observation.process, RuntimeIdentity: observation.runtimeIdentity, LaunchNotDispatched: observation.launchNotDispatched, ProgramStatus: observation.programStatus, BlockedKind: observation.blockedKind, Reported: observation.reported, ExitedBeforeReport: observation.exitedBeforeReport, TurnCount: observation.turnCount, ScreenCapture: observation.screenCapture, PaneID: observation.paneID})
	return err == nil
}

type TerminalSessionRunner interface {
	RunTerminal(ctx context.Context, request TerminalExecutionRequest) (TerminalExecutionObservation, error)
	DrainLabeledPanes(ctx context.Context, labelKey, labelValue string) error
	RuntimeIdentity(ctx context.Context) (TerminalRuntimeIdentity, error)
	Close(ctx context.Context) error
}
type TerminalRuntimeAvailabilityState string

const (
	TerminalRuntimeAvailable      TerminalRuntimeAvailabilityState = "available"
	TerminalRuntimeMissing        TerminalRuntimeAvailabilityState = "missing"
	TerminalRuntimeUnsafeIdentity TerminalRuntimeAvailabilityState = "unsafe_identity"
)

func (state TerminalRuntimeAvailabilityState) Valid() bool {
	switch state {
	case TerminalRuntimeAvailable, TerminalRuntimeMissing, TerminalRuntimeUnsafeIdentity:
		return true
	default:
		return false
	}
}

type TerminalRuntimeExecutableObservation struct {
	state              TerminalRuntimeAvailabilityState
	executable, sha256 string
}

func NewTerminalRuntimeExecutableObservation(state TerminalRuntimeAvailabilityState, executable, digest string) (TerminalRuntimeExecutableObservation, error) {
	if !state.Valid() {
		return TerminalRuntimeExecutableObservation{}, fmt.Errorf("terminal runtime observation: invalid state %q", state)
	}
	if state == TerminalRuntimeAvailable {
		root, rootErr := NewAnchoredRoot(executable)
		if rootErr != nil || !validLivePolicyRoot(root) || validateSHA256(digest) != nil {
			return TerminalRuntimeExecutableObservation{}, fmt.Errorf("terminal runtime observation: available state requires canonical path and sha256")
		}
	} else if executable != "" || digest != "" {
		return TerminalRuntimeExecutableObservation{}, fmt.Errorf("terminal runtime observation: unavailable state must omit executable identity")
	}
	return TerminalRuntimeExecutableObservation{state: state, executable: executable, sha256: digest}, nil
}
func (obs TerminalRuntimeExecutableObservation) State() TerminalRuntimeAvailabilityState {
	return obs.state
}
func (obs TerminalRuntimeExecutableObservation) Executable() string       { return obs.executable }
func (obs TerminalRuntimeExecutableObservation) ExecutableSHA256() string { return obs.sha256 }
func (obs TerminalRuntimeExecutableObservation) Valid() bool {
	_, err := NewTerminalRuntimeExecutableObservation(obs.state, obs.executable, obs.sha256)
	return err == nil
}

type TerminalRuntimeObserver interface {
	ObserveTerminalRuntime(ctx context.Context, nativeHome string, excludedRoots ...string) (TerminalRuntimeExecutableObservation, error)
}

func ValidTerminalLabel(key, value string) bool {
	return terminalLabelKeyRe.MatchString(key) && terminalLabelValRe.MatchString(value)
}
func cloneValidatedTerminalLabels(labels map[string]string) (map[string]string, error) {
	if len(labels) == 0 {
		return nil, nil
	}
	if len(labels) > terminalMaxLabelCount {
		return nil, fmt.Errorf("too many labels")
	}
	copied := make(map[string]string, len(labels))
	for key, value := range labels {
		if !ValidTerminalLabel(key, value) {
			return nil, fmt.Errorf("invalid label %q", key)
		}
		copied[key] = value
	}
	return copied, nil
}
func pathCoveredByRoots(path string, roots []AnchoredRoot) bool {
	cleanPath := filepath.Clean(path)
	for _, root := range roots {
		if !root.Valid() {
			continue
		}
		cleanRoot := filepath.Clean(root.String())
		if cleanPath == cleanRoot || strings.HasPrefix(cleanPath, cleanRoot+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func (r ProviderPacketTransportReceipt) PacketIdentity() ProviderPacketIdentity {
	return r.packetIdentity
}

func (b ProviderPacketBinding) PacketIdentity() ProviderPacketIdentity { return b.packet.Identity() }
