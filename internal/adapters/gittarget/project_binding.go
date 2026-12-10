//go:build darwin && arm64

package gittarget

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/irootkernel/mulgae/internal/ports"
)

// ProjectBindingObserver observes local Git anchors without executing Git or
// reading its configuration. It owns no mutable configuration or provider state.
type ProjectBindingObserver struct{}

func (ProjectBindingObserver) ObserveProjectBinding(ctx context.Context, root ports.AnchoredRoot) (ports.ProjectBindingLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !root.Valid() {
		return nil, fmt.Errorf("project binding: invalid root")
	}
	lease, err := openProjectBinding(root.String())
	if err != nil {
		return nil, err
	}
	if err := lease.Revalidate(ctx); err != nil {
		_ = lease.Close()
		return nil, err
	}
	return lease, nil
}

// ObserveEnclosingCommonDirectory serves a root that has no Git entry of its
// own, such as a directory nested in a worktree. It pins the root as a non-Git
// directory, then walks the root's ancestors in process. The walk runs no Git
// process and reads no Git configuration or environment. At each ancestor it
// checks for a .git entry without following links, and it stops at the first
// one, at "/", or where the device changes, as Git's default discovery does.
// The canonical opener then validates that ancestor exactly as a bound root.
// A root inside a .git directory, a missing repository, and an unsafe or
// invalid one all report false: unknown, never a wrong repository.
func (ProjectBindingObserver) ObserveEnclosingCommonDirectory(ctx context.Context, root ports.AnchoredRoot) (ports.AnchoredRoot, bool, error) {
	if ctx == nil || !root.Valid() {
		return ports.AnchoredRoot{}, false, fmt.Errorf("project identity: invalid request")
	}
	if err := ctx.Err(); err != nil {
		return ports.AnchoredRoot{}, false, err
	}
	lease, err := OpenUnboundWorkspaceRoot(ctx, root)
	if err != nil {
		return ports.AnchoredRoot{}, false, err
	}
	common, found, walkErr := enclosingCommonDirectory(ctx, root.String())
	if err := errors.Join(walkErr, lease.Revalidate(ctx), lease.Close()); err != nil {
		return ports.AnchoredRoot{}, false, err
	}
	return common, found, nil
}

func enclosingCommonDirectory(ctx context.Context, root string) (ports.AnchoredRoot, bool, error) {
	var rootStat unix.Stat_t
	if err := unix.Lstat(root, &rootStat); err != nil {
		return ports.AnchoredRoot{}, false, nil
	}
	// A root with its own .git entry is a worktree root whose binding
	// failed validation: that is unsafe metadata, never a nested root.
	var own unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, filepath.Join(root, ".git"), &own, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return ports.AnchoredRoot{}, false, fmt.Errorf("project identity: root Git metadata is unsafe")
	} else if !errors.Is(err, unix.ENOENT) {
		return ports.AnchoredRoot{}, false, fmt.Errorf("project identity: root Git metadata: %w", err)
	}
	for current := root; current != "/"; {
		if err := ctx.Err(); err != nil {
			return ports.AnchoredRoot{}, false, err
		}
		ancestor := filepath.Dir(current)
		var stat unix.Stat_t
		if err := unix.Lstat(ancestor, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Dev != rootStat.Dev {
			return ports.AnchoredRoot{}, false, nil
		}
		var entry unix.Stat_t
		err := unix.Fstatat(unix.AT_FDCWD, filepath.Join(ancestor, ".git"), &entry, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			current = ancestor
			continue
		}
		if err != nil {
			return ports.AnchoredRoot{}, false, nil
		}
		return enclosingRepositoryAt(ancestor, root, stat)
	}
	return ports.AnchoredRoot{}, false, nil
}

func enclosingRepositoryAt(ancestor, root string, expected unix.Stat_t) (ports.AnchoredRoot, bool, error) {
	relative, err := filepath.Rel(ancestor, root)
	if err != nil {
		return ports.AnchoredRoot{}, false, nil
	}
	for _, component := range strings.Split(relative, string(filepath.Separator)) {
		if strings.EqualFold(component, ".git") {
			return ports.AnchoredRoot{}, false, nil
		}
	}
	lease, err := openProjectBinding(ancestor)
	if err != nil {
		return ports.AnchoredRoot{}, false, nil
	}
	observation := lease.observation
	if err := lease.Close(); err != nil {
		return ports.AnchoredRoot{}, false, nil
	}
	if observation.RootIdentity.Device != uint64(expected.Dev) || observation.RootIdentity.Inode != expected.Ino {
		return ports.AnchoredRoot{}, false, nil
	}
	return observation.CommonDirectory, true, nil
}

type projectBindingLease struct {
	mu          sync.Mutex
	requested   string
	directories canonicalGitDirectorySet
	observation ports.ProjectBindingObservation
	closed      bool
}

func openProjectBinding(requested string) (*projectBindingLease, error) {
	canonical, err := filepath.EvalSymlinks(requested)
	if err != nil {
		return nil, err
	}
	directories, err := openCanonicalGitDirectorySet(canonical)
	if err != nil {
		return nil, err
	}
	if err := validateBindingPointers(directories); err != nil {
		return nil, joinCanonicalConstructionCleanup(err, "close binding descriptors", directories.source.close)
	}
	observation, err := observeBindingDirectories(directories)
	if err == nil {
		err = directories.source.verify()
	}
	if err != nil {
		return nil, joinCanonicalConstructionCleanup(err, "close binding descriptors", directories.source.close)
	}
	return &projectBindingLease{requested: requested, directories: directories, observation: observation}, nil
}

func observeBindingDirectories(directories canonicalGitDirectorySet) (ports.ProjectBindingObservation, error) {
	var observation ports.ProjectBindingObservation
	anchors := []*canonicalMetadataDirectory{directories.source.directories[0], directories.worktree, directories.common}
	roots := []*ports.AnchoredRoot{&observation.Root, &observation.GitDirectory, &observation.CommonDirectory}
	identities := []*ports.ProjectDirectoryIdentity{&observation.RootIdentity, &observation.GitIdentity, &observation.CommonIdentity}
	for i, anchor := range anchors {
		var stat unix.Stat_t
		if err := unix.Fstat(int(anchor.file.Fd()), &stat); err != nil {
			return observation, err
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0022 != 0 {
			return observation, fmt.Errorf("project binding: unsafe directory")
		}
		root, err := bindingDescriptorRoot(anchor.file, stat)
		if err != nil {
			return observation, err
		}
		*roots[i] = root
		*identities[i] = ports.ProjectDirectoryIdentity{Device: uint64(stat.Dev), Inode: stat.Ino, BirthSeconds: stat.Btim.Sec, BirthNanoseconds: stat.Btim.Nsec}
	}
	return observation, nil
}

func (lease *projectBindingLease) Observation() ports.ProjectBindingObservation {
	return lease.observation
}

func (lease *projectBindingLease) Revalidate(ctx context.Context) error {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if lease.closed {
		return fmt.Errorf("project binding: closed lease")
	}
	held, err := observeBindingDirectories(lease.directories)
	if err != nil {
		return err
	}
	if held != lease.observation {
		return fmt.Errorf("project binding: descriptor changed")
	}
	current, err := openProjectBinding(lease.requested)
	if err != nil {
		return err
	}
	closeErr := current.Close()
	if current.observation != lease.observation {
		return fmt.Errorf("project binding: directory changed")
	}
	if closeErr != nil {
		return closeErr
	}
	return ctx.Err()
}

func (lease *projectBindingLease) Close() error {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.closed {
		return nil
	}
	lease.closed = true
	return lease.directories.source.close()
}

func validateBindingPointers(directories canonicalGitDirectorySet) error {
	for _, entry := range []struct {
		directory *canonicalMetadataDirectory
		name      string
	}{
		{directories.source.directories[0], ".git"}, {directories.worktree, "commondir"},
	} {
		var stat unix.Stat_t
		err := unix.Fstatat(int(entry.directory.file.Fd()), entry.name, &stat, unix.AT_SYMLINK_NOFOLLOW)
		if entry.name == "commondir" && err == unix.ENOENT {
			continue
		}
		if err != nil {
			return err
		}
		if stat.Uid != uint32(os.Geteuid()) || stat.Mode&0022 != 0 {
			return fmt.Errorf("project binding: unsafe Git metadata")
		}
		if entry.name == ".git" && stat.Mode&unix.S_IFMT == unix.S_IFDIR {
			continue
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 {
			return fmt.Errorf("project binding: unsafe Git pointer")
		}
	}
	return nil
}

// F_GETPATH supplies the filesystem spelling, including case and Unicode aliases.
// EvalSymlinks alone preserves the caller's spelling on case-insensitive APFS.
func bindingDescriptorRoot(file *os.File, expected unix.Stat_t) (ports.AnchoredRoot, error) {
	buffer := make([]byte, 4096)
	_, _, errno := unix.Syscall(
		unix.SYS_FCNTL, //nolint:staticcheck // Darwin exposes F_GETPATH only through fcntl(2).
		file.Fd(), uintptr(unix.F_GETPATH), uintptr(unsafe.Pointer(&buffer[0])),
	)
	if errno != 0 {
		return ports.AnchoredRoot{}, errno
	}
	end := 0
	for end < len(buffer) && buffer[end] != 0 {
		end++
	}
	if end == 0 || end == len(buffer) {
		return ports.AnchoredRoot{}, fmt.Errorf("project binding: invalid descriptor path")
	}
	root, err := ports.NewAnchoredRoot(string(buffer[:end]))
	if err != nil {
		return ports.AnchoredRoot{}, err
	}
	var named unix.Stat_t
	if err := unix.Lstat(root.String(), &named); err != nil {
		return ports.AnchoredRoot{}, err
	}
	if named.Mode&unix.S_IFMT != unix.S_IFDIR || named.Dev != expected.Dev || named.Ino != expected.Ino || named.Btim != expected.Btim {
		return ports.AnchoredRoot{}, fmt.Errorf("project binding: descriptor path changed")
	}
	return root, nil
}
