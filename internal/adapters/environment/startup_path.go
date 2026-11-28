//go:build darwin && arm64

package environment

import (
	"bytes"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"unsafe"

	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

const (
	maxStartupPathHops  = 40
	maxStartupPathSteps = 4096
)

type startupProjectRoot struct {
	path     string
	identity executableSnapshot
}

type frozenPathEntry struct {
	path     string
	identity executableSnapshot
}

func freezeStartupPath(value string, roots []ports.AnchoredRoot) (startupProjectRoot, []frozenPathEntry, error) {
	var project startupProjectRoot
	switch len(roots) {
	case 0:
	case 1:
		identity, err := canonicalDirectoryIdentity(roots[0].String())
		if !roots[0].Valid() || err != nil {
			return project, nil, identitySecurity("environment bootstrap: invalid project root")
		}
		project = startupProjectRoot{path: roots[0].String(), identity: identity}
	default:
		return project, nil, identitySecurity("environment bootstrap: multiple project roots")
	}

	type directoryKey struct {
		device int32
		inode  uint64
	}
	var frozen []frozenPathEntry
	seen := make(map[directoryKey]executableSnapshot)
	for _, entry := range filepath.SplitList(value) {
		if !filepath.IsAbs(entry) {
			continue
		}
		resolved, err := resolveStartupPath(entry, project, true, startupPathLookup{})
		if err != nil {
			return project, nil, err
		}
		if resolved.absence != 0 {
			continue
		}
		key := directoryKey{resolved.identity.device, resolved.identity.inode}
		if prior, exists := seen[key]; exists {
			if !prior.stableSince(resolved.identity) {
				return project, nil, identitySecurity("startup PATH directory changed")
			}
			continue
		}
		seen[key] = resolved.identity
		frozen = append(frozen, frozenPathEntry{path: resolved.path, identity: resolved.identity})
	}
	if err := project.verify(); err != nil {
		return project, nil, err
	}
	if len(frozen) == 0 {
		return project, nil, errors.New("environment bootstrap: no usable PATH directories")
	}
	return project, frozen, nil
}

func (project startupProjectRoot) verify() error {
	if project.path == "" {
		return nil
	}
	current, err := canonicalDirectoryIdentity(project.path)
	if err != nil || !sameStartupDirectory(project.identity, current) {
		return identitySecurity("startup project root changed")
	}
	return nil
}

func (project startupProjectRoot) contains(path string, identity executableSnapshot) bool {
	return project.path != "" && (pathWithin(path, project.path) || project.identity.sameFile(identity))
}

type startupPathStep struct {
	parent executableSnapshot
	name   string
	node   executableSnapshot
	target string
}

type startupPathLookup struct {
	parent   *frozenPathEntry
	openLeaf executableLeafOpener
}

type startupPathWalk struct {
	lookup   startupPathLookup
	steps    []startupPathStep
	path     string
	identity executableSnapshot
	absence  unix.Errno
}

func resolveStartupPath(path string, project startupProjectRoot, directory bool, lookup startupPathLookup) (startupPathWalk, error) {
	walk, err := walkStartupPath(path, project, directory, lookup)
	if err != nil {
		return startupPathWalk{}, err
	}
	if err := walk.verify(path, project, directory); err != nil {
		return startupPathWalk{}, err
	}
	return walk, nil
}

func (walk startupPathWalk) verify(path string, project startupProjectRoot, directory bool) error {
	current, err := walkStartupPath(path, project, directory, walk.lookup)
	if err != nil {
		return err
	}
	if !walk.matches(current) {
		return identitySecurity("startup path changed during resolution")
	}
	return project.verify()
}

func (walk startupPathWalk) matches(other startupPathWalk) bool {
	if walk.path != other.path || walk.absence != other.absence ||
		!walk.identity.stableSince(other.identity) || len(walk.steps) != len(other.steps) {
		return false
	}
	for i, step := range walk.steps {
		current := other.steps[i]
		if step.name != current.name || !sameStartupDirectory(step.parent, current.parent) || step.target != current.target {
			return false
		}
		if uint32(step.node.mode)&unix.S_IFMT == unix.S_IFDIR {
			if !sameStartupDirectory(step.node, current.node) {
				return false
			}
		} else if !step.node.stableSince(current.node) {
			return false
		}
	}
	return true
}

func sameStartupDirectory(first, second executableSnapshot) bool {
	return first.sameFile(second) && first.mode == second.mode
}

type startupDirectory struct {
	path     string
	identity executableSnapshot
}

func walkStartupPath(path string, project startupProjectRoot, directory bool, lookup startupPathLookup) (startupPathWalk, error) {
	unsafePath := identitySecurity("unsafe startup path resolution")
	if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return startupPathWalk{}, unsafePath
	}
	if err := project.verify(); err != nil {
		return startupPathWalk{}, err
	}
	fd, err := unix.Open("/", unix.O_EVTONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return startupPathWalk{}, unsafePath
	}
	defer func() { _ = unix.Close(fd) }()
	rootIdentity, err := startupDirectorySnapshot(fd)
	if err != nil {
		return startupPathWalk{}, unsafePath
	}
	root := startupDirectory{path: "/", identity: rootIdentity}
	dirs := []startupDirectory{root}
	pending := strings.Split(path[1:], "/")
	walk := startupPathWalk{lookup: lookup}
	// The frozen parent applies to the original executable name. Link targets
	// can legitimately have a different parent and are checked by the replay.
	parentPending := lookup.parent != nil
	hops := 0
	for steps := 0; len(pending) != 0; steps++ {
		if steps >= maxStartupPathSteps || len(pending) > maxStartupPathSteps-steps {
			return startupPathWalk{}, unsafePath
		}
		component := pending[0]
		pending = pending[1:]
		current := dirs[len(dirs)-1]
		if project.contains(current.path, current.identity) {
			return startupPathWalk{}, identitySecurity("startup path enters project root")
		}
		switch component {
		case "", ".":
			continue
		case "..":
			parentIndex := max(0, len(dirs)-2)
			parent := dirs[parentIndex]
			next, err := advanceStartupDirectory(fd, "..", parent.identity)
			if err != nil {
				return startupPathWalk{}, unsafePath
			}
			_ = unix.Close(fd)
			fd = next
			walk.steps = append(walk.steps, startupPathStep{parent: current.identity, name: "..", node: parent.identity})
			dirs = dirs[:parentIndex+1]
			continue
		}

		child := filepath.Join(current.path, component)
		if project.path != "" && pathWithin(child, project.path) {
			return startupPathWalk{}, identitySecurity("startup path enters project root")
		}
		bindParent := parentPending && len(pending) == 0
		if bindParent {
			if err := lookup.parent.verifyFD(fd); err != nil {
				return startupPathWalk{}, err
			}
			parentPending = false
		}
		step := startupPathStep{parent: current.identity, name: component}
		step.node, err = startupSnapshotAt(fd, component)
		if bindParent {
			if verifyErr := lookup.parent.verifyFD(fd); verifyErr != nil {
				return startupPathWalk{}, verifyErr
			}
		}
		if errors.Is(err, unix.ENOENT) && !parentPending {
			walk.steps = append(walk.steps, step)
			walk.absence = unix.ENOENT
			return walk, nil
		}
		if err != nil {
			return startupPathWalk{}, unsafePath
		}

		switch uint32(step.node.mode) & unix.S_IFMT {
		case unix.S_IFDIR:
			if project.contains(child, step.node) {
				return startupPathWalk{}, identitySecurity("startup path enters project root")
			}
			next, err := advanceStartupDirectory(fd, component, step.node)
			if err != nil {
				return startupPathWalk{}, unsafePath
			}
			_ = unix.Close(fd)
			fd = next
			dirs = append(dirs, startupDirectory{path: child, identity: step.node})
		case unix.S_IFLNK:
			hops++
			if hops > maxStartupPathHops {
				return startupPathWalk{}, unsafePath
			}
			step.target, err = startupReadlink(fd, component, step.node)
			if err != nil {
				return startupPathWalk{}, unsafePath
			}
			if filepath.IsAbs(step.target) {
				next, err := unix.Open("/", unix.O_EVTONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if err != nil {
					return startupPathWalk{}, unsafePath
				}
				_ = unix.Close(fd)
				fd = next
				actual, err := startupDirectorySnapshot(fd)
				if err != nil || !sameStartupDirectory(root.identity, actual) {
					return startupPathWalk{}, unsafePath
				}
				dirs = dirs[:1]
			}
			pending = slices.Concat(strings.Split(strings.TrimPrefix(step.target, "/"), "/"), pending)
		case unix.S_IFREG:
			walk.steps = append(walk.steps, step)
			if directory {
				walk.absence = unix.ENOTDIR
				return walk, nil
			}
			if len(pending) != 0 {
				return startupPathWalk{}, unsafePath
			}
			fileFD, err := lookup.openLeaf.openObserved(fd, component, step.node)
			if err != nil {
				return startupPathWalk{}, unsafePath
			}
			physical, err := startupDescriptorPath(fileFD)
			_ = unix.Close(fileFD)
			if err != nil || project.contains(physical, step.node) {
				return startupPathWalk{}, unsafePath
			}
			walk.path, walk.identity = physical, step.node
			return walk, nil
		default:
			return startupPathWalk{}, unsafePath
		}
		walk.steps = append(walk.steps, step)
	}
	if !directory {
		return startupPathWalk{}, unsafePath
	}
	physical, err := startupDescriptorPath(fd)
	if err != nil {
		return startupPathWalk{}, unsafePath
	}
	identity, err := startupDirectorySnapshot(fd)
	if err != nil || !dirs[len(dirs)-1].identity.stableSince(identity) {
		return startupPathWalk{}, unsafePath
	}
	if project.contains(physical, identity) {
		return startupPathWalk{}, identitySecurity("startup path enters project root")
	}
	reopened, err := canonicalDirectoryIdentity(physical)
	if err != nil || !identity.stableSince(reopened) {
		return startupPathWalk{}, unsafePath
	}
	walk.path, walk.identity = physical, identity
	return walk, nil
}

func (entry frozenPathEntry) verifyFD(fd int) error {
	current, err := startupDirectorySnapshot(fd)
	if err != nil || !entry.identity.stableSince(current) {
		return identitySecurity("frozen lookup parent changed")
	}
	physical, err := startupDescriptorPath(fd)
	if err != nil || physical != entry.path {
		return identitySecurity("frozen lookup parent changed")
	}
	return nil
}

func advanceStartupDirectory(fd int, component string, expected executableSnapshot) (int, error) {
	next, err := openCanonicalDirectoryComponent(fd, component)
	if err != nil {
		return -1, err
	}
	observed, err := startupDirectorySnapshot(next)
	if err != nil || !sameStartupDirectory(expected, observed) {
		_ = unix.Close(next)
		return -1, errors.New("startup directory relation changed")
	}
	return next, nil
}

func startupDirectorySnapshot(fd int) (executableSnapshot, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return executableSnapshot{}, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return executableSnapshot{}, errors.New("startup descriptor is not a directory")
	}
	if err := unix.Faccessat(fd, ".", unix.X_OK, unix.AT_EACCESS|unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return executableSnapshot{}, err
	}
	return snapshotFromStat(stat), nil
}

func startupSnapshotAt(fd int, component string) (executableSnapshot, error) {
	var stat unix.Stat_t
	if err := unix.Fstatat(fd, component, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return executableSnapshot{}, err
	}
	return snapshotFromStat(stat), nil
}

func startupReadlink(fd int, component string, expected executableSnapshot) (string, error) {
	var buffer [unix.PathMax]byte
	n, err := unix.Readlinkat(fd, component, buffer[:])
	if err != nil {
		return "", err
	}
	if n <= 0 || n >= len(buffer) || bytes.IndexByte(buffer[:n], 0) >= 0 {
		return "", errors.New("invalid startup symlink target")
	}
	current, err := startupSnapshotAt(fd, component)
	if err != nil || !expected.stableSince(current) {
		return "", errors.New("startup symlink changed")
	}
	return string(buffer[:n]), nil
}

func startupDescriptorPath(fd int) (string, error) {
	var buffer [unix.PathMax]byte
	_, _, errno := unix.Syscall(
		unix.SYS_FCNTL, //nolint:staticcheck // Darwin exposes F_GETPATH through fcntl(2).
		uintptr(fd), uintptr(unix.F_GETPATH), uintptr(unsafe.Pointer(&buffer[0])),
	)
	if errno != 0 {
		return "", errno
	}
	end := bytes.IndexByte(buffer[:], 0)
	if end <= 0 {
		return "", errors.New("invalid startup descriptor path")
	}
	path := string(buffer[:end])
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("invalid startup descriptor path")
	}
	return path, nil
}
