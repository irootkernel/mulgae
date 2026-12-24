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
			if !prior.sameFile(resolved.identity) {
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

type startupPathLookup struct {
	parent *frozenPathEntry
}

type startupPathWalk struct {
	lookup   startupPathLookup
	targets  []string
	path     string
	identity executableSnapshot
	absence  unix.Errno
}

func resolveStartupPath(path string, project startupProjectRoot, directory bool, lookup startupPathLookup) (startupPathWalk, error) {
	unsafePath := identitySecurity("unsafe startup path resolution")
	if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return startupPathWalk{}, unsafePath
	}
	if err := project.verify(); err != nil {
		return startupPathWalk{}, err
	}
	current := "/"
	pending := strings.Split(path[1:], "/")
	walk := startupPathWalk{lookup: lookup}
	parentPending := lookup.parent != nil
	hops := 0
	for steps := 0; len(pending) != 0; steps++ {
		if steps >= maxStartupPathSteps || len(pending) > maxStartupPathSteps-steps {
			return startupPathWalk{}, unsafePath
		}
		if project.path != "" && pathWithin(current, project.path) {
			return startupPathWalk{}, identitySecurity("startup path enters project root")
		}
		component := pending[0]
		pending = pending[1:]
		switch component {
		case "", ".":
			continue
		case "..":
			if current != "/" {
				var stat unix.Stat_t
				if err := unix.Lstat(current, &stat); err != nil {
					if (errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR)) && directory && !parentPending {
						walk.absence = unix.ENOENT
						return walk, nil
					}
					return startupPathWalk{}, unsafePath
				}
				if stat.Mode&unix.S_IFMT == unix.S_IFREG && directory {
					walk.absence = unix.ENOTDIR
					return walk, nil
				}
				if stat.Mode&unix.S_IFMT != unix.S_IFDIR || unix.Access(current, unix.X_OK) != nil {
					return startupPathWalk{}, unsafePath
				}
				current = filepath.Dir(current)
			}
			continue
		}

		child := filepath.Join(current, component)
		if project.path != "" && pathWithin(child, project.path) {
			return startupPathWalk{}, identitySecurity("startup path enters project root")
		}
		if parentPending && len(pending) == 0 {
			parentIdentity, err := canonicalDirectoryIdentity(current)
			if err != nil || current != lookup.parent.path || !lookup.parent.identity.stableSince(parentIdentity) {
				return startupPathWalk{}, identitySecurity("frozen lookup parent changed")
			}
			parentPending = false
		}
		var stat unix.Stat_t
		err := unix.Lstat(child, &stat)
		if errors.Is(err, unix.ENOENT) && !parentPending {
			walk.absence = unix.ENOENT
			return walk, nil
		}
		if err != nil {
			return startupPathWalk{}, unsafePath
		}
		node := snapshotFromStat(stat)
		switch uint32(node.mode) & unix.S_IFMT {
		case unix.S_IFDIR:
			if project.contains(child, node) {
				return startupPathWalk{}, identitySecurity("startup path enters project root")
			}
			current = child
		case unix.S_IFLNK:
			hops++
			if hops > maxStartupPathHops {
				return startupPathWalk{}, unsafePath
			}
			target, readErr := startupReadlinkPath(child)
			if readErr != nil {
				return startupPathWalk{}, unsafePath
			}
			walk.targets = append(walk.targets, target)
			if filepath.IsAbs(target) {
				current = "/"
			}
			pending = slices.Concat(strings.Split(strings.TrimPrefix(target, "/"), "/"), pending)
		case unix.S_IFREG:
			if directory {
				walk.absence = unix.ENOTDIR
				return walk, nil
			}
			if len(pending) != 0 {
				return startupPathWalk{}, unsafePath
			}
			physical, leafIdentity, leafErr := physicalRegularFileIdentity(child, node)
			if leafErr != nil || project.contains(physical, leafIdentity) {
				return startupPathWalk{}, unsafePath
			}
			walk.path, walk.identity = physical, leafIdentity
			return walk, nil
		default:
			return startupPathWalk{}, unsafePath
		}
	}
	if !directory {
		return startupPathWalk{}, unsafePath
	}
	physical, identity, err := physicalDirectoryIdentity(current)
	if err != nil {
		return startupPathWalk{}, unsafePath
	}
	if project.contains(physical, identity) {
		return startupPathWalk{}, identitySecurity("startup path enters project root")
	}
	walk.path, walk.identity = physical, identity
	return walk, nil
}

func (walk startupPathWalk) verify(path string, project startupProjectRoot, directory bool) error {
	current, err := resolveStartupPath(path, project, directory, walk.lookup)
	if err != nil {
		return err
	}
	if walk.path != current.path || walk.absence != current.absence ||
		!walk.identity.stableSince(current.identity) || !slices.Equal(walk.targets, current.targets) {
		return identitySecurity("startup path changed during resolution")
	}
	return project.verify()
}

func sameStartupDirectory(first, second executableSnapshot) bool {
	return first.sameFile(second) && first.mode == second.mode
}

func startupReadlinkPath(path string) (string, error) {
	var buffer [unix.PathMax]byte
	n, err := unix.Readlink(path, buffer[:])
	if err != nil {
		return "", err
	}
	if n <= 0 || n >= len(buffer) || bytes.IndexByte(buffer[:n], 0) >= 0 {
		return "", errors.New("invalid startup symlink target")
	}
	return string(buffer[:n]), nil
}

func physicalDirectoryIdentity(path string) (string, executableSnapshot, error) {
	fd, err := unix.Open(path, unix.O_EVTONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", executableSnapshot{}, err
	}
	defer func() { _ = unix.Close(fd) }()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return "", executableSnapshot{}, errors.New("startup target is not a directory")
	}
	if err := unix.Faccessat(fd, ".", unix.X_OK, unix.AT_EACCESS|unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return "", executableSnapshot{}, err
	}
	physical, err := descriptorPhysicalPath(fd)
	if err != nil {
		return "", executableSnapshot{}, err
	}
	return physical, snapshotFromStat(stat), nil
}

func physicalRegularFileIdentity(path string, expected executableSnapshot) (string, executableSnapshot, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", executableSnapshot{}, err
	}
	defer func() { _ = unix.Close(fd) }()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", executableSnapshot{}, errors.New("startup target is not a regular file")
	}
	observed := snapshotFromStat(stat)
	if !expected.stableSince(observed) {
		return "", executableSnapshot{}, errors.New("startup target changed")
	}
	physical, err := descriptorPhysicalPath(fd)
	if err != nil {
		return "", executableSnapshot{}, err
	}
	return physical, observed, nil
}

func descriptorPhysicalPath(fd int) (string, error) {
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
		return "", errors.New("invalid descriptor path")
	}
	path := string(buffer[:end])
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("invalid descriptor path")
	}
	return path, nil
}
