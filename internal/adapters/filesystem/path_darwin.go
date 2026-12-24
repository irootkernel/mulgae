//go:build darwin && arm64

package filesystem

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

const (
	privateDirectoryMode = 0o700
	privateFileMode      = 0o600
)

type privateDirectoryIdentity struct {
	device uint64
	inode  uint64
	uid    uint32
	mode   uint32
}

type secureFileIdentity struct {
	device uint64
	inode  uint64
}

func privateDirectoryIdentityForFD(fd int) (privateDirectoryIdentity, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return privateDirectoryIdentity{}, fmt.Errorf("stat private directory identity: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return privateDirectoryIdentity{}, fmt.Errorf("private directory identity is not a directory")
	}
	return privateDirectoryIdentity{
		device: uint64(stat.Dev),
		inode:  uint64(stat.Ino),
		uid:    stat.Uid,
		mode:   uint32(stat.Mode & 0o7777),
	}, nil
}

func revalidatePrivateDirectoryPath(root ports.AnchoredRoot, components []string, expected privateDirectoryIdentity) error {
	fd, err := walkPrivateDirectory(root, components, false)
	if err != nil {
		return err
	}
	defer closeFD(fd)
	actual, err := privateDirectoryIdentityForFD(fd)
	if err != nil {
		return err
	}
	if actual != expected {
		return errors.New("private directory identity changed")
	}
	return nil
}

func secureFileIdentityForFD(fd int) (secureFileIdentity, error) {
	if err := verifyPrivateRegularFile(fd); err != nil {
		return secureFileIdentity{}, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return secureFileIdentity{}, fmt.Errorf("stat private file: %w", err)
	}
	return secureFileIdentity{device: uint64(stat.Dev), inode: uint64(stat.Ino)}, nil
}

func validateSecureFileAt(directoryFD int, name string, expected secureFileIdentity) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(directoryFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("stat installed file: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("installed file is not regular")
	}
	if stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o7777 != privateFileMode {
		return errors.New("installed file owner or mode changed")
	}
	if actual := (secureFileIdentity{device: uint64(stat.Dev), inode: uint64(stat.Ino)}); actual != expected {
		return errors.New("installed file identity changed")
	}
	return nil
}

func openAnchoredRoot(root ports.AnchoredRoot) (int, error) {
	if !root.Valid() {
		return -1, fmt.Errorf("open anchored root: invalid root")
	}
	fd, err := unix.Open(root.String(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open anchored root: %w", err)
	}
	if err := verifyAnchoredDirectory(fd); err != nil {
		closeFD(fd)
		return -1, fmt.Errorf("open anchored root: %w", err)
	}
	return fd, nil
}

func walkPrivateDirectory(root ports.AnchoredRoot, components []string, create bool) (int, error) {
	fd, err := openAnchoredRoot(root)
	if err != nil {
		return -1, err
	}
	for _, component := range components {
		if component == "" || component == "." || component == ".." || strings.ContainsRune(component, 0) {
			closeFD(fd)
			return -1, fmt.Errorf("walk private directory: invalid component")
		}
		next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(openErr, unix.ENOENT) && create {
			mkdirErr := unix.Mkdirat(fd, component, privateDirectoryMode)
			if mkdirErr != nil && !errors.Is(mkdirErr, unix.EEXIST) {
				closeFD(fd)
				return -1, fmt.Errorf("create private directory: %w", mkdirErr)
			}
			if mkdirErr == nil {
				if syncErr := unix.Fsync(fd); syncErr != nil {
					closeFD(fd)
					return -1, fmt.Errorf("sync private directory parent: %w", syncErr)
				}
			}
			next, openErr = unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		if openErr != nil {
			closeFD(fd)
			return -1, fmt.Errorf("open private directory component: %w", openErr)
		}
		if verifyErr := verifyPrivateDirectory(next); verifyErr != nil {
			closeFD(next)
			closeFD(fd)
			return -1, fmt.Errorf("open private directory component: %w", verifyErr)
		}
		closeFD(fd)
		fd = next
	}
	return fd, nil
}

func verifyAnchoredDirectory(fd int) error {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return fmt.Errorf("stat anchored directory: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("anchor is not a directory")
	}
	if stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("anchored directory is not owned by the current user")
	}
	mode := stat.Mode & 0o7777
	if mode != 0o700 && mode != 0o750 && mode != 0o755 {
		return fmt.Errorf("anchored directory mode is not allowed")
	}
	return nil
}

func verifyPrivateDirectory(fd int) error {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return fmt.Errorf("stat directory: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("not a directory")
	}
	if stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("directory is not owned by the current user")
	}
	if stat.Mode&0o7777 != privateDirectoryMode {
		return fmt.Errorf("directory mode is not 0700")
	}
	return nil
}

func verifyPrivateRegularFile(fd int) error {
	return verifyPrivateRegularFileWithUID(fd, uint32(os.Geteuid()))
}

func verifyPrivateRegularFileWithUID(fd int, expectedUID uint32) error {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return fmt.Errorf("stat temporary file: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("temporary node is not a regular file")
	}
	if stat.Uid != expectedUID {
		return fmt.Errorf("temporary file is not owned by the current user")
	}
	if stat.Mode&0o7777 != privateFileMode {
		return fmt.Errorf("temporary file mode is not 0600")
	}
	return nil
}

func createPrivateTempFile(directoryFD int) (int, string, error) {
	var random [16]byte
	defer zeroBytes(random[:])
	for attempts := 0; attempts < 128; attempts++ {
		if _, err := rand.Read(random[:]); err != nil {
			return -1, "", fmt.Errorf("temporary file name: %w", err)
		}
		name := ".mulgae-" + hex.EncodeToString(random[:]) + ".tmp"
		fd, err := unix.Openat(directoryFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, privateFileMode)
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return -1, "", fmt.Errorf("create temporary file: %w", err)
		}
		if err := verifyPrivateRegularFile(fd); err != nil {
			_ = unix.Unlinkat(directoryFD, name, 0)
			closeFD(fd)
			return -1, "", fmt.Errorf("verify temporary file: %w", err)
		}
		return fd, name, nil
	}
	return -1, "", errors.New("create temporary file: exhausted random names")
}

func cleanupPrivateTempFile(directoryFD int, tempFD *int, tempName *string) {
	if *tempName != "" {
		_ = unix.Unlinkat(directoryFD, *tempName, 0)
		*tempName = ""
	}
	if *tempFD >= 0 {
		closeFD(*tempFD)
		*tempFD = -1
	}
}

func writeAll(fd int, data []byte) error {
	for len(data) > 0 {
		count, err := unix.Write(fd, data)
		if errors.Is(err, unix.EINTR) {
			if count > 0 {
				data = data[count:]
			}
			continue
		}
		if count < 0 || count > len(data) {
			return fmt.Errorf("invalid write count")
		}
		if count > 0 {
			data = data[count:]
		}
		if err != nil {
			return err
		}
		if count == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func atomicWritePrivateFile(directoryFD int, name string, data []byte, allowReplace bool) (secureFileIdentity, error) {
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") || strings.ContainsRune(name, 0) {
		return secureFileIdentity{}, fmt.Errorf("atomic write: invalid file name %q", name)
	}
	tempFD, tempName, err := createPrivateTempFile(directoryFD)
	if err != nil {
		return secureFileIdentity{}, err
	}
	defer cleanupPrivateTempFile(directoryFD, &tempFD, &tempName)

	if err := writeAll(tempFD, data); err != nil {
		return secureFileIdentity{}, fmt.Errorf("write temporary file: %w", err)
	}
	if err := unix.Fsync(tempFD); err != nil {
		return secureFileIdentity{}, fmt.Errorf("sync temporary file: %w", err)
	}
	identity, err := secureFileIdentityForFD(tempFD)
	if err != nil {
		return secureFileIdentity{}, err
	}
	if err := unix.Close(tempFD); err != nil {
		tempFD = -1
		return secureFileIdentity{}, fmt.Errorf("close temporary file: %w", err)
	}
	tempFD = -1

	if !allowReplace {
		if err := unix.RenameatxNp(directoryFD, tempName, directoryFD, name, unix.RENAME_EXCL); err != nil {
			return secureFileIdentity{}, err
		}
		tempName = ""
	} else {
		err := unix.RenameatxNp(directoryFD, tempName, directoryFD, name, unix.RENAME_EXCL)
		if err == nil {
			tempName = ""
		} else if errors.Is(err, unix.EEXIST) {
			var existing unix.Stat_t
			if statErr := unix.Fstatat(directoryFD, name, &existing, unix.AT_SYMLINK_NOFOLLOW); statErr != nil {
				return secureFileIdentity{}, fmt.Errorf("stat existing target: %w", statErr)
			}
			if existing.Mode&unix.S_IFMT != unix.S_IFREG || existing.Uid != uint32(os.Geteuid()) || existing.Mode&0o7777 != privateFileMode {
				return secureFileIdentity{}, errors.New("existing target is not a private 0600 regular file")
			}
			if swapErr := unix.RenameatxNp(directoryFD, tempName, directoryFD, name, unix.RENAME_SWAP); swapErr != nil {
				return secureFileIdentity{}, fmt.Errorf("swap target: %w", swapErr)
			}
			if unlinkErr := unix.Unlinkat(directoryFD, tempName, 0); unlinkErr != nil {
				tempName = ""
				return secureFileIdentity{}, fmt.Errorf("unlink displaced target: %w", unlinkErr)
			}
			tempName = ""
		} else {
			return secureFileIdentity{}, err
		}
	}

	if err := unix.Fsync(directoryFD); err != nil {
		return secureFileIdentity{}, fmt.Errorf("sync target directory: %w", err)
	}
	return identity, nil
}

func closeFD(fd int) {
	if fd >= 0 {
		_ = unix.Close(fd)
	}
}
