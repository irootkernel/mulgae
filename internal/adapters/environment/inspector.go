//go:build darwin && arm64

// Package environment provides Darwin environment-observation adapters for ports.
package environment

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

// Inspector observes local platform, executable, and permission state. Identity
// observation never executes files; legacy version diagnostics remain separate.
type Inspector struct {
	lookup        func(string) (string, error)
	evaluateLinks func(string) (string, error)
	executable    func(string) (executableDescriptor, error)
	version       func(context.Context, string) ([]byte, error)
	permission    func(ports.AnchoredRoot, ports.SafeRelativePath) (bool, bool, bool, error)
	platform      func() (string, string)
}

var _ ports.EnvironmentInspector = (*Inspector)(nil)

// NewInspector returns an inspector using the current process's configured
// PATH only for executable lookup.
func NewInspector() *Inspector {
	return newInspector(inspectorDependencies{})
}

type inspectorDependencies struct {
	lookup        func(string) (string, error)
	evaluateLinks func(string) (string, error)
	executable    func(string) (executableDescriptor, error)
	version       func(context.Context, string) ([]byte, error)
	permission    func(ports.AnchoredRoot, ports.SafeRelativePath) (bool, bool, bool, error)
	platform      func() (string, string)
}

func newInspector(dependencies inspectorDependencies) *Inspector {
	inspector := &Inspector{
		lookup:        exec.LookPath,
		evaluateLinks: filepath.EvalSymlinks,
		executable:    openCanonicalExecutable,
		version:       observeExecutableVersion,
		permission:    observePermissionDescriptor,
		platform:      func() (string, string) { return runtime.GOOS, runtime.GOARCH },
	}
	if dependencies.lookup != nil {
		inspector.lookup = dependencies.lookup
	}
	if dependencies.evaluateLinks != nil {
		inspector.evaluateLinks = dependencies.evaluateLinks
	}
	if dependencies.executable != nil {
		inspector.executable = dependencies.executable
	}
	if dependencies.version != nil {
		inspector.version = dependencies.version
	}
	if dependencies.permission != nil {
		inspector.permission = dependencies.permission
	}
	if dependencies.platform != nil {
		inspector.platform = dependencies.platform
	}
	return inspector
}

// ObservePlatform returns the runtime operating system and architecture.
func (inspector *Inspector) ObservePlatform(ctx context.Context) (ports.PlatformObservation, error) {
	if err := observationContext(ctx, "platform observation"); err != nil {
		return ports.PlatformObservation{}, err
	}
	if inspector == nil || inspector.platform == nil {
		return ports.PlatformObservation{}, errors.New("platform observation unavailable")
	}
	operatingSystem, architecture := inspector.platform()
	observation, err := ports.NewPlatformObservation(operatingSystem, architecture)
	if err != nil {
		return ports.PlatformObservation{}, errors.New("platform observation failed")
	}
	return observation, nil
}

// ObservePermission reports effective access for a regular file or directory
// beneath root without following symlinks. It never changes ownership or modes.
func (inspector *Inspector) ObservePermission(ctx context.Context, root ports.AnchoredRoot, relative ports.SafeRelativePath) (ports.PermissionObservation, error) {
	if err := observationContext(ctx, "permission observation"); err != nil {
		return ports.PermissionObservation{}, err
	}
	if inspector == nil || inspector.permission == nil {
		return ports.PermissionObservation{}, errors.New("permission observation unavailable")
	}
	if !root.Valid() || !relative.Valid() {
		return ports.PermissionObservation{}, errors.New("permission observation invalid root or path")
	}

	readable, writable, executable, err := inspector.permission(root, relative)
	if err != nil {
		return ports.PermissionObservation{}, err
	}
	if err := observationContext(ctx, "permission observation"); err != nil {
		return ports.PermissionObservation{}, err
	}
	observation, err := ports.NewPermissionObservation(relative, readable, writable, executable)
	if err != nil {
		return ports.PermissionObservation{}, errors.New("permission observation failed")
	}
	return observation, nil
}

func observePermissionDescriptor(root ports.AnchoredRoot, relative ports.SafeRelativePath) (bool, bool, bool, error) {
	if _, err := canonicalDirectoryIdentity(root.String()); err != nil {
		return false, false, false, errors.New("permission observation invalid root")
	}
	current := root.String()
	components := strings.Split(relative.String(), "/")
	for i, component := range components {
		current = filepath.Join(current, component)
		var stat unix.Stat_t
		if err := unix.Lstat(current, &stat); err != nil {
			return false, false, false, errors.New("permission observation unsafe path")
		}
		kind := stat.Mode & unix.S_IFMT
		if i < len(components)-1 {
			if kind != unix.S_IFDIR {
				return false, false, false, errors.New("permission observation unsafe path")
			}
			continue
		}
		if kind != unix.S_IFREG && kind != unix.S_IFDIR {
			return false, false, false, errors.New("permission observation unsafe path")
		}
	}
	readable, err := effectiveAccessPath(current, unix.R_OK)
	if err != nil {
		return false, false, false, err
	}
	writable, err := effectiveAccessPath(current, unix.W_OK)
	if err != nil {
		return false, false, false, err
	}
	executable, err := effectiveAccessPath(current, unix.X_OK)
	if err != nil {
		return false, false, false, err
	}
	return readable, writable, executable, nil
}

func effectiveAccessPath(path string, mode uint32) (bool, error) {
	err := unix.Faccessat(unix.AT_FDCWD, path, mode, unix.AT_EACCESS|unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		return true, nil
	}
	if accessDenied(err) {
		return false, nil
	}
	return false, errors.New("permission observation access failed")
}

func observationContext(ctx context.Context, operation string) error {
	if ctx == nil {
		return fmt.Errorf("%s: nil context", operation)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%s: %w", operation, err)
	}
	return nil
}

// BootstrapEnvironment freezes production environment authority at startup.
type BootstrapEnvironment struct {
	home, xdgConfigHome, path, tempRoot string
	pathEntries                         []frozenPathEntry
	locales                             map[string]string
	digest                              string
	pathErr                             error
	project                             startupProjectRoot
}

var allowedLocaleNames = map[string]struct{}{
	"LANG": {}, "LC_ALL": {}, "LC_COLLATE": {}, "LC_CTYPE": {},
	"LC_MESSAGES": {}, "LC_MONETARY": {}, "LC_NUMERIC": {}, "LC_TIME": {},
}

// NewBootstrapEnvironment captures explicit startup values. At most one project
// root is accepted; PATH directories beneath it are rejected.
func NewBootstrapEnvironment(home, xdgConfigHome, path, tempRoot string, locales map[string]string, projectRoots ...ports.AnchoredRoot) (*BootstrapEnvironment, error) {
	for _, value := range []struct{ name, path string }{{"HOME", home}, {"temp root", tempRoot}} {
		if _, err := canonicalDirectoryIdentity(value.path); err != nil {
			return nil, fmt.Errorf("environment bootstrap: invalid %s", value.name)
		}
	}
	if xdgConfigHome != "" {
		if _, err := canonicalDirectoryIdentity(xdgConfigHome); err != nil {
			return nil, errors.New("environment bootstrap: invalid XDG_CONFIG_HOME")
		}
	}
	project, frozen, err := freezeStartupPath(path, projectRoots)
	if err != nil {
		return nil, err
	}
	frozenLocales := make(map[string]string, len(locales))
	for name, value := range locales {
		if _, allowed := allowedLocaleNames[name]; !allowed || strings.ContainsRune(value, 0) {
			return nil, errors.New("environment bootstrap: invalid locale")
		}
		frozenLocales[name] = value
	}
	environment := &BootstrapEnvironment{
		home: home, xdgConfigHome: xdgConfigHome, path: path, tempRoot: tempRoot,
		pathEntries: frozen, locales: frozenLocales, project: project,
	}
	environment.digest = environmentDigest(home, xdgConfigHome, path, tempRoot, frozenLocales)
	return environment, nil
}

// NewStartupDiscoveryInspector captures PATH once for init discovery. Invalid
// startup values are retained as deferred discovery errors so commands such as
// help do not become unavailable merely because discovery state is malformed.
func NewStartupDiscoveryInspector(pathValue string, projectRoots ...ports.AnchoredRoot) *FrozenInspector {
	project, frozen, err := freezeStartupPath(pathValue, projectRoots)
	environment := &BootstrapEnvironment{
		path: pathValue, locales: map[string]string{}, project: project, pathEntries: frozen, pathErr: err,
		digest: environmentDigest("", "", pathValue, "", nil),
	}
	return &FrozenInspector{environment: environment}
}

func (environment *BootstrapEnvironment) Home() string {
	if environment == nil {
		return ""
	}
	return environment.home
}
func (environment *BootstrapEnvironment) XDGConfigHome() string {
	if environment == nil {
		return ""
	}
	return environment.xdgConfigHome
}
func (environment *BootstrapEnvironment) Path() string {
	if environment == nil {
		return ""
	}
	return environment.path
}
func (environment *BootstrapEnvironment) TempRoot() string {
	if environment == nil {
		return ""
	}
	return environment.tempRoot
}
func (environment *BootstrapEnvironment) Digest() string {
	if environment == nil {
		return ""
	}
	return environment.digest
}

// Locales returns a caller-owned copy.
func (environment *BootstrapEnvironment) Locales() map[string]string {
	if environment == nil {
		return nil
	}
	values := make(map[string]string, len(environment.locales))
	for name, value := range environment.locales {
		values[name] = value
	}
	return values
}

func environmentDigest(home, xdgConfigHome, path, tempRoot string, locales map[string]string) string {
	hash := sha256.New()
	for _, value := range []string{"HOME", home, "XDG_CONFIG_HOME", xdgConfigHome, "PATH", path, "TEMP_ROOT", tempRoot} {
		_, _ = hash.Write([]byte(value))
		_, _ = hash.Write([]byte{0})
	}
	names := make([]string, 0, len(locales))
	for name := range locales {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		_, _ = hash.Write([]byte(name))
		_, _ = hash.Write([]byte{0})
		_, _ = hash.Write([]byte(locales[name]))
		_, _ = hash.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil))
}

func pathWithin(path, root string) bool {
	relative, err := filepath.Rel(root, path)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, "../") && !filepath.IsAbs(relative)
}

func canonicalDirectoryIdentity(path string) (executableSnapshot, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return executableSnapshot{}, errors.New("not a canonical absolute directory")
	}
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil {
		return executableSnapshot{}, err
	}
	switch stat.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		return executableSnapshot{}, errUnsafeDirectoryComponent
	case unix.S_IFDIR:
	default:
		return executableSnapshot{}, unix.ENOTDIR
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return executableSnapshot{}, err
	}
	if resolved != path {
		return executableSnapshot{}, errUnsafeDirectoryComponent
	}
	return snapshotFromStat(stat), nil
}

func observeNativeHomeIdentity(ctx context.Context, path string) (ports.NativeHomeLaunchAuthority, error) {
	if err := observationContext(ctx, "native home observation"); err != nil {
		return ports.NativeHomeLaunchAuthority{}, err
	}
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return ports.NativeHomeLaunchAuthority{}, identitySecurity("native home path is not canonical")
	}
	if _, err := canonicalDirectoryIdentity(path); err != nil {
		return ports.NativeHomeLaunchAuthority{}, identitySecurity("native home descriptor traversal failed")
	}
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(os.Geteuid()) {
		return ports.NativeHomeLaunchAuthority{}, identitySecurity("native home identity is unsafe")
	}
	if err := observationContext(ctx, "native home observation"); err != nil {
		return ports.NativeHomeLaunchAuthority{}, err
	}
	authority, err := ports.NewNativeHomeLaunchAuthority(path, uint64(stat.Dev), uint64(stat.Ino), stat.Uid)
	if err != nil {
		return ports.NativeHomeLaunchAuthority{}, identitySecurity("native home identity is invalid")
	}
	return authority, nil
}

func (environment *BootstrapEnvironment) revalidatePathEntry(entry frozenPathEntry) error {
	if err := environment.project.verify(); err != nil {
		return err
	}
	identity, err := canonicalDirectoryIdentity(entry.path)
	if err != nil || !entry.identity.stableSince(identity) {
		return identitySecurity("frozen PATH directory changed")
	}
	return nil
}

// FrozenInspector resolves executables through an immutable BootstrapEnvironment.
type FrozenInspector struct {
	environment       *BootstrapEnvironment
	verifyZCodeBundle func(string, ...string) error
}

var _ ports.EnvironmentInspector = (*FrozenInspector)(nil)

func NewFrozenInspector(environment *BootstrapEnvironment) (*FrozenInspector, error) {
	if environment == nil {
		return nil, errors.New("frozen inspector: environment unavailable")
	}
	return &FrozenInspector{environment: environment}, nil
}

func (environment *BootstrapEnvironment) Inspector() *FrozenInspector {
	inspector, _ := NewFrozenInspector(environment)
	return inspector
}

func (inspector *FrozenInspector) ObservePlatform(ctx context.Context) (ports.PlatformObservation, error) {
	if err := observationContext(ctx, "platform observation"); err != nil {
		return ports.PlatformObservation{}, err
	}
	return ports.NewPlatformObservation(runtime.GOOS, runtime.GOARCH)
}

func (inspector *FrozenInspector) ObservePermission(ctx context.Context, root ports.AnchoredRoot, relative ports.SafeRelativePath) (ports.PermissionObservation, error) {
	return NewInspector().ObservePermission(ctx, root, relative)
}

// ObserveNativeHomeIdentity captures one native-home identity without
// consulting ambient HOME state.
func (inspector *FrozenInspector) ObserveNativeHomeIdentity(ctx context.Context, path string) (ports.NativeHomeLaunchAuthority, error) {
	if inspector == nil || inspector.environment == nil {
		return ports.NativeHomeLaunchAuthority{}, errors.New("frozen native home observation unavailable")
	}
	return observeNativeHomeIdentity(ctx, path)
}

// ObserveExecutable never executes --version or consults ambient PATH.
func (inspector *FrozenInspector) ObserveExecutable(ctx context.Context, name string) (ports.ExecutableObservation, error) {
	return inspector.ObserveExecutableIdentity(ctx, name)
}

// ObserveReadableFileIdentity observes only an exact canonical absolute file;
// readable launchers never consult startup or ambient PATH.
func (inspector *FrozenInspector) ObserveReadableFileIdentity(ctx context.Context, name string) (ports.FileIdentityObservation, error) {
	if inspector == nil || inspector.environment == nil {
		return ports.FileIdentityObservation{}, errors.New("frozen readable file observation unavailable")
	}
	return observeReadableFileIdentity(ctx, name)
}

func (inspector *FrozenInspector) ObserveExecutableIdentity(ctx context.Context, name string) (ports.ExecutableObservation, error) {
	if err := observationContext(ctx, "executable observation"); err != nil {
		return ports.ExecutableObservation{}, err
	}
	if inspector == nil || inspector.environment == nil {
		return ports.ExecutableObservation{}, errors.New("frozen executable observation unavailable")
	}
	absent, err := ports.NewExecutableObservation(name, false, "", "", "")
	if err != nil {
		return ports.ExecutableObservation{}, errors.New("executable observation invalid name")
	}
	if filepath.IsAbs(name) {
		if filepath.Clean(name) != name || name == "/" {
			return ports.ExecutableObservation{}, identitySecurity("executable path is not canonical")
		}
		observation, observeErr := inspector.observeFrozenExecutable(ctx, name, name, nil)
		if errors.Is(observeErr, fs.ErrNotExist) {
			return absent, nil
		}
		return observation, observeErr
	}
	if name == "" || strings.Contains(name, "/") || name == "." || name == ".." {
		return ports.ExecutableObservation{}, errors.New("executable observation invalid name")
	}
	if inspector.environment.pathErr != nil {
		return ports.ExecutableObservation{}, inspector.environment.pathErr
	}
	for _, entry := range inspector.environment.pathEntries {
		if err := inspector.environment.revalidatePathEntry(entry); err != nil {
			return ports.ExecutableObservation{}, err
		}
		candidate := filepath.Join(entry.path, name)
		resolved, err := resolveStartupPath(candidate, inspector.environment.project, false, startupPathLookup{parent: &entry})
		if err != nil {
			return ports.ExecutableObservation{}, err
		}
		if resolved.absence == unix.ENOENT {
			if err := inspector.environment.revalidatePathEntry(entry); err != nil {
				return ports.ExecutableObservation{}, err
			}
			continue
		}
		observation, err := inspector.observeFrozenExecutable(ctx, name, resolved.path, &resolved.identity)
		if err != nil {
			return ports.ExecutableObservation{}, err
		}
		if err := resolved.verify(candidate, inspector.environment.project, false); err != nil {
			return ports.ExecutableObservation{}, err
		}
		if err := inspector.environment.revalidatePathEntry(entry); err != nil {
			return ports.ExecutableObservation{}, err
		}
		return observation, nil
	}
	return absent, nil
}

func (inspector *FrozenInspector) observeFrozenExecutable(ctx context.Context, name, path string, expected *executableSnapshot) (ports.ExecutableObservation, error) {
	if _, err := canonicalDirectoryIdentity(filepath.Dir(path)); err != nil {
		return ports.ExecutableObservation{}, identitySecurity("executable parent directory is unsafe")
	}
	var leafStat unix.Stat_t
	if err := unix.Lstat(path, &leafStat); err != nil {
		if expected == nil && errors.Is(err, unix.ENOENT) {
			return ports.ExecutableObservation{}, fs.ErrNotExist
		}
		return ports.ExecutableObservation{}, identitySecurity("observed executable changed before open")
	}
	observedLeaf := snapshotFromStat(leafStat)
	if expected != nil && !expected.stableSince(observedLeaf) {
		return ports.ExecutableObservation{}, identitySecurity("observed executable changed before open")
	}
	if expected == nil && leafStat.Mode&unix.S_IFMT == unix.S_IFDIR {
		return ports.ExecutableObservation{}, identityUnavailable("executable is not a bounded regular file")
	}
	if !observedLeaf.isRegular() {
		return ports.ExecutableObservation{}, identitySecurity("executable target is unsafe")
	}
	file, err := openCanonicalExecutable(path)
	if err != nil {
		if expected == nil && (errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM)) {
			return ports.ExecutableObservation{}, identityUnavailable("executable is unavailable")
		}
		return ports.ExecutableObservation{}, identitySecurity("executable descriptor open failed")
	}
	defer func() { _ = file.Close() }()
	before, err := file.Stat()
	if err != nil || !before.isRegular() || before.size < 0 || before.size > maximumExecutableSize {
		return ports.ExecutableObservation{}, identityUnavailable("executable is not a bounded regular file")
	}
	if expected != nil && !expected.stableSince(before) {
		return ports.ExecutableObservation{}, identitySecurity("observed executable changed before hash")
	}
	executable, err := file.EffectiveExecutable(before)
	if errors.Is(err, ports.ErrProviderSpawnEnvironmentDrift) {
		return ports.ExecutableObservation{}, identitySecurity("observed executable changed during permission check")
	}
	if err != nil || !executable {
		return ports.ExecutableObservation{}, identityUnavailable("executable permission is unavailable")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, before.size+1)); err != nil {
		return ports.ExecutableObservation{}, identitySecurity("executable identity hash failed")
	}
	after, err := file.Stat()
	if err != nil || !before.stableSince(after) {
		return ports.ExecutableObservation{}, identitySecurity("executable identity changed during hash")
	}
	if err := observationContext(ctx, "executable observation"); err != nil {
		return ports.ExecutableObservation{}, err
	}
	return ports.NewExecutableObservation(name, true, path, "", "sha256:"+hex.EncodeToString(hash.Sum(nil)))
}
