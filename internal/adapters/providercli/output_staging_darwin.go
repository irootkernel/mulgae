//go:build darwin

package providercli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const (
	stagedOutputFilename           = "role-report.md"
	stagedExtractionOutputFilename = "extraction.json"
	stagedProbeOutputFilename      = "probe.json"
)

const defaultStagedStabilityWindow = 25 * time.Millisecond

type stagedOutputValidateOptions struct {
	requireStabilityCheck bool
	stabilityWindow       time.Duration
	profileSentinel       string
	survivorCheck         func(sentinel string) error
	afterFirstStatHook    func()
}

const maxStagedOutputDirectoryName = 96

type stagedOutputIdentity struct {
	device int32
	inode  uint64
	mode   uint16
	uid    uint32
}

type stagedOutputLease struct {
	parentDirectory *os.File
	directory       *os.File
	identity        stagedOutputIdentity

	ownerUID        uint32
	path            string
	name            string
	filename        string
	writeAuthorized bool

	released bool

	pendingDescriptors []*os.File
}

func createStagedOutputDirectoryWithFilename(parent string, invocationDir string, filename string) (*stagedOutputLease, error) {
	if !validCanonicalAbsolute(parent) || parent == string(filepath.Separator) {
		return nil, stagedOutputViolation("invalid staging parent")
	}
	if !validStagedOutputDirectoryName(invocationDir) {
		return nil, stagedOutputViolation("invalid staging directory name")
	}
	if _, err := ports.NewStagedOutputDestination(filepath.Join(parent, invocationDir), filename); err != nil {
		return nil, stagedOutputViolation("invalid staging filename: %w", err)
	}
	if err := os.MkdirAll(parent, 0700); err != nil {
		return nil, stagedOutputViolation("create staging parent: %w", err)
	}
	parentFD, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, stagedOutputViolation("open staging parent: %w", err)
	}
	parentDirectory := os.NewFile(uintptr(parentFD), "provider staged output parent")
	if err := unix.Mkdirat(parentFD, invocationDir, 0700); err != nil {
		return nil, stagedOutputCreationFailure(
			parentDirectory, nil, "", stagedOutputViolation("create staging directory: %w", err),
		)
	}
	directoryFD, err := unix.Openat(parentFD, invocationDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, stagedOutputCreationFailure(
			parentDirectory, nil, invocationDir, stagedOutputViolation("open staging directory: %w", err),
		)
	}
	lease := &stagedOutputLease{
		parentDirectory: parentDirectory,
		directory:       os.NewFile(uintptr(directoryFD), "provider staged output directory"),
		ownerUID:        uint32(unix.Geteuid()),
		path:            filepath.Join(parent, invocationDir),
		name:            invocationDir,
		filename:        filename,
	}
	if err := lease.recordIdentity(); err != nil {
		return nil, stagedOutputCreationFailure(parentDirectory, lease.directory, invocationDir, err)
	}
	return lease, nil
}

func (lease *stagedOutputLease) recordIdentity() error {
	var identity unix.Stat_t
	if err := unix.Fstat(int(lease.directory.Fd()), &identity); err != nil {
		return stagedOutputViolation("inspect staging directory: %w", err)
	}
	if identity.Mode&unix.S_IFMT != unix.S_IFDIR {
		return stagedOutputViolation("staging directory is not a directory")
	}
	if identity.Mode&0077 != 0 {
		return stagedOutputViolation("staging directory permits non-owner access")
	}
	if identity.Uid != lease.ownerUID {
		return stagedOutputViolation("staging directory is owned by another user")
	}
	names, err := lease.entryNames()
	if err != nil {
		return err
	}
	if len(names) != 0 {
		return stagedOutputViolation("fresh staging directory is not empty")
	}
	lease.identity = stagedOutputIdentity{
		device: identity.Dev, inode: identity.Ino, mode: identity.Mode, uid: identity.Uid,
	}
	return nil
}

func (lease *stagedOutputLease) Destination() (ports.StagedOutputDestination, error) {
	if lease == nil || lease.directory == nil || lease.released {
		return ports.StagedOutputDestination{}, stagedOutputViolation("staged output lease is not open")
	}
	destination, err := ports.NewStagedOutputDestination(lease.path, lease.filename)
	if err != nil {
		return ports.StagedOutputDestination{}, stagedOutputViolation("staged output destination: %w", err)
	}
	return destination, nil
}

func (lease *stagedOutputLease) Validate() ([]byte, ports.StagedOutputReceipt, error) {
	return lease.ValidateWithOptions(stagedOutputValidateOptions{})
}

func (lease *stagedOutputLease) ValidateWithOptions(opts stagedOutputValidateOptions) ([]byte, ports.StagedOutputReceipt, error) {
	if lease == nil || lease.directory == nil || lease.released {
		return nil, ports.StagedOutputReceipt{}, stagedOutputViolation("staged output lease is not open")
	}
	directoryFD := int(lease.directory.Fd())
	if err := lease.verifyDirectoryIdentity(directoryFD); err != nil {
		return nil, ports.StagedOutputReceipt{}, err
	}
	if err := lease.verifyStagedEntries(); err != nil {
		return nil, ports.StagedOutputReceipt{}, err
	}

	fileFD, err := unix.Openat(
		directoryFD, lease.filename, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		switch {
		case errors.Is(err, unix.ENOENT):
			return nil, ports.StagedOutputReceipt{}, stagedOutputFileMissing("open staged file: %w", err)
		case errors.Is(err, unix.ELOOP):
			return nil, ports.StagedOutputReceipt{}, stagedOutputViolation("staged file is a symbolic link: %w", err)
		default:
			return nil, ports.StagedOutputReceipt{}, stagedOutputViolation("open staged file: %w", err)
		}
	}
	content, receipt, err := lease.readStagedFileWithOptions(fileFD, opts)
	if closeErr := unix.Close(fileFD); closeErr != nil && err == nil {
		return nil, ports.StagedOutputReceipt{}, stagedOutputViolation("close staged file: %w", closeErr)
	}
	if err != nil {
		return nil, ports.StagedOutputReceipt{}, err
	}
	return content, receipt, nil
}

func (lease *stagedOutputLease) verifyDirectoryIdentity(directoryFD int) error {
	var identity unix.Stat_t
	if err := unix.Fstat(directoryFD, &identity); err != nil {
		return stagedOutputViolation("inspect staging directory: %w", err)
	}
	if identity.Dev != lease.identity.device || identity.Ino != lease.identity.inode ||
		identity.Mode != lease.identity.mode || identity.Uid != lease.identity.uid {
		return stagedOutputViolation("staging directory identity drift")
	}
	if identity.Mode&0077 != 0 {
		return stagedOutputViolation("staging directory permits non-owner access")
	}
	return nil
}

func (lease *stagedOutputLease) verifyStagedEntries() error {
	names, err := lease.entryNames()
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return stagedOutputFileMissing("provider staged no output file")
	}
	if len(names) > 1 {
		return stagedOutputViolation("staging directory holds %d entries", len(names))
	}

	if names[0] != lease.filename {
		return stagedOutputViolation("staging directory holds an unexpected entry")
	}
	return nil
}

func (lease *stagedOutputLease) verifyOptionalStagedFile() (bool, error) {
	directoryFD := int(lease.directory.Fd())
	if err := lease.verifyDirectoryIdentity(directoryFD); err != nil {
		return false, err
	}
	if err := lease.verifyStagedEntries(); err != nil {
		if stagedOutputCause(err) == domain.DiagnosticCauseProviderOutputFileMissing {
			return false, nil
		}
		return false, err
	}
	var staged unix.Stat_t
	if err := unix.Fstatat(directoryFD, lease.filename, &staged, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false, stagedOutputViolation("inspect staged file: %w", err)
	}
	return true, lease.verifyStagedFileIdentity(&staged)
}

func (lease *stagedOutputLease) verifyStagedFileIdentity(staged *unix.Stat_t) error {
	switch {
	case staged.Mode&unix.S_IFMT != unix.S_IFREG:
		return stagedOutputViolation("staged file is not a regular file")
	case staged.Nlink != 1:

		return stagedOutputViolation("staged file has %d links", staged.Nlink)
	case staged.Dev != lease.identity.device:
		return stagedOutputViolation("staged file is on another device")
	case staged.Uid != lease.ownerUID:
		return stagedOutputViolation("staged file is owned by another user")
	case staged.Mode&0022 != 0:
		return stagedOutputViolation("staged file permits non-owner writes")
	}
	return nil
}

func (lease *stagedOutputLease) readStagedFileWithOptions(fileFD int, opts stagedOutputValidateOptions) ([]byte, ports.StagedOutputReceipt, error) {
	var staged unix.Stat_t
	if err := unix.Fstat(fileFD, &staged); err != nil {
		return nil, ports.StagedOutputReceipt{}, stagedOutputViolation("inspect staged file: %w", err)
	}
	if err := lease.verifyStagedFileIdentity(&staged); err != nil {
		return nil, ports.StagedOutputReceipt{}, err
	}
	if staged.Size == 0 {
		return nil, ports.StagedOutputReceipt{}, stagedOutputFileInvalid(ports.StagedOutputEmpty, "staged file is empty")
	}

	if opts.requireStabilityCheck {
		if err := lease.checkProfileSurvivors(opts.profileSentinel, opts.survivorCheck); err != nil {
			return nil, ports.StagedOutputReceipt{}, stagedOutputViolation("B-1 survivor check failed: %w", err)
		}
		window := opts.stabilityWindow
		if window <= 0 {
			window = defaultStagedStabilityWindow
		}
		if opts.afterFirstStatHook != nil {
			opts.afterFirstStatHook()
		}
		time.Sleep(window)
		var settled unix.Stat_t
		if err := unix.Fstat(fileFD, &settled); err != nil {
			return nil, ports.StagedOutputReceipt{}, stagedOutputViolation("re-inspect staged file stability: %w", err)
		}
		if settled.Dev != staged.Dev || settled.Ino != staged.Ino || settled.Size != staged.Size ||
			settled.Nlink != 1 || settled.Mode != staged.Mode || settled.Uid != lease.ownerUID ||
			settled.Mtim != staged.Mtim || settled.Ctim != staged.Ctim {
			return nil, ports.StagedOutputReceipt{}, stagedOutputViolation("staged file metadata or mtime/ctime drifted after teardown")
		}
	}

	content := make([]byte, staged.Size)
	if err := readStagedOutputBytes(fileFD, content); err != nil {
		return nil, ports.StagedOutputReceipt{}, err
	}
	var current unix.Stat_t
	if err := unix.Fstat(fileFD, &current); err != nil {
		return nil, ports.StagedOutputReceipt{}, stagedOutputViolation("re-inspect staged file: %w", err)
	}
	if current.Dev != staged.Dev || current.Ino != staged.Ino || current.Size != staged.Size ||
		current.Nlink != 1 || current.Mode != staged.Mode || current.Uid != lease.ownerUID ||
		(opts.requireStabilityCheck && (current.Mtim != staged.Mtim || current.Ctim != staged.Ctim)) {
		return nil, ports.StagedOutputReceipt{}, stagedOutputViolation("staged file changed while it was read")
	}
	if opts.requireStabilityCheck {
		if err := lease.verifyStagedEntries(); err != nil {
			return nil, ports.StagedOutputReceipt{}, err
		}
		if err := lease.checkProfileSurvivors(opts.profileSentinel, opts.survivorCheck); err != nil {
			return nil, ports.StagedOutputReceipt{}, stagedOutputViolation("B-1 post-read survivor check failed: %w", err)
		}
	}
	if err := validateStagedOutputContent(content); err != nil {
		return nil, ports.StagedOutputReceipt{}, err
	}
	digest := sha256.Sum256(content)
	receipt, err := ports.NewStagedOutputReceipt("sha256:"+hex.EncodeToString(digest[:]), int64(len(content)))
	if err != nil {
		return nil, ports.StagedOutputReceipt{}, stagedOutputFileInvalid(ports.StagedOutputInvalidReceipt, "staged output receipt: %w", err)
	}
	return content, receipt, nil
}

func (lease *stagedOutputLease) checkProfileSurvivors(sentinel string, check func(string) error) error {
	if sentinel == "" {
		return fmt.Errorf("missing B-1 profile sentinel")
	}
	if check != nil {
		return check(sentinel)
	}
	return checkSameUIDProfileSentinelSurvivors(sentinel, lease.path)
}

func checkSameUIDProfileSentinelSurvivors(sentinel string, extraNeedles ...string) error {
	if sentinel == "" {
		return fmt.Errorf("empty profile sentinel")
	}
	euid := unix.Geteuid()
	selfPID := os.Getpid()
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.uid", euid)
	if err != nil {
		return fmt.Errorf("enumerate same-UID processes: %w", err)
	}
	needles := make([][]byte, 0, 1+len(extraNeedles))
	needles = append(needles, []byte(sentinel))
	for _, extra := range extraNeedles {
		if extra != "" {
			needles = append(needles, []byte(extra))
		}
	}
	for _, proc := range procs {
		pid := int(proc.Proc.P_pid)
		if pid <= 1 || pid == selfPID {
			continue
		}
		raw, err := unix.SysctlRaw("kern.procargs2", pid)
		if err != nil {
			continue
		}
		for _, needle := range needles {
			if bytes.Contains(raw, needle) {
				return fmt.Errorf("surviving same-UID process pid=%d matches invocation sentinel", pid)
			}
		}
	}
	return nil
}

func readStagedOutputBytes(fileFD int, content []byte) error {
	for offset := 0; offset < len(content); {
		read, err := unix.Pread(fileFD, content[offset:], int64(offset))
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return stagedOutputViolation("read staged file: %w", err)
		}
		if read == 0 {
			return stagedOutputViolation("staged file is shorter than its recorded size")
		}
		offset += read
	}
	var extra [1]byte
	read, err := unix.Pread(fileFD, extra[:], int64(len(content)))
	if err != nil {
		return stagedOutputViolation("read staged file: %w", err)
	}
	if read != 0 {
		return stagedOutputViolation("staged file grew while it was read")
	}
	return nil
}

func validateStagedOutputContent(content []byte) error {
	if bytes.IndexByte(content, 0) >= 0 {
		return stagedOutputFileInvalid(ports.StagedOutputInvalidText, "staged file contains a NUL byte")
	}
	if !utf8.Valid(content) {
		return stagedOutputFileInvalid(ports.StagedOutputInvalidText, "staged file is not valid UTF-8")
	}
	if len(bytes.TrimSpace(content)) == 0 {
		return stagedOutputFileInvalid(ports.StagedOutputEmpty, "staged file contains only whitespace")
	}
	return nil
}

func (lease *stagedOutputLease) Cleanup() error {
	if lease == nil {
		return stagedOutputCleanupFailure("invalid staged output lease")
	}
	if lease.released {
		return nil
	}
	if lease.directory == nil || lease.parentDirectory == nil {
		return stagedOutputCleanupFailure("staged output lease retains no descriptors")
	}
	directoryFD, parentFD := int(lease.directory.Fd()), int(lease.parentDirectory.Fd())
	if err := lease.verifyDirectoryIdentity(directoryFD); err != nil {
		return stagedOutputCleanupFailure("refuse to remove a drifted staging directory: %w", err)
	}
	names, err := lease.entryNames()
	if err != nil {
		return stagedOutputCleanupFailure("list staging directory: %w", err)
	}
	for _, name := range names {

		if err := unix.Unlinkat(directoryFD, name, 0); err != nil {
			return stagedOutputCleanupFailure("remove staged entry: %w", err)
		}
	}
	if err := namespaceEntryMatches(parentFD, lease.name, lease.identity.device, lease.identity.inode); err != nil {
		return stagedOutputCleanupFailure("staging directory identity drift: %w", err)
	}
	if err := unix.Unlinkat(parentFD, lease.name, unix.AT_REMOVEDIR); err != nil {
		return stagedOutputCleanupFailure("remove staging directory: %w", err)
	}
	if err := verifyDescriptorDetached(directoryFD, lease.identity.device, lease.identity.inode); err != nil {
		return stagedOutputCleanupFailure("staging directory remains linked: %w", err)
	}
	if err := lease.closeDescriptors(); err != nil {
		return err
	}
	lease.released = true
	return nil
}

func (lease *stagedOutputLease) entryNames() ([]string, error) {
	names, pending, err := namespaceDirectoryNames(int(lease.directory.Fd()))
	if pending != nil {
		lease.pendingDescriptors = append(lease.pendingDescriptors, pending)
	}
	if err != nil {
		return nil, stagedOutputViolation("list staging directory: %w", err)
	}
	entries := make([]string, 0, len(names))
	for _, name := range names {
		if name == "." || name == ".." {
			continue
		}
		entries = append(entries, name)
	}
	return entries, nil
}

func (lease *stagedOutputLease) closeDescriptors() error {
	var errs []error
	for index := len(lease.pendingDescriptors) - 1; index >= 0; index-- {
		if err := lease.pendingDescriptors[index].Close(); err != nil {
			errs = append(errs, fmt.Errorf("close staging scan descriptor: %w", err))
			continue
		}
		lease.pendingDescriptors = append(lease.pendingDescriptors[:index], lease.pendingDescriptors[index+1:]...)
	}
	if lease.directory != nil {
		if err := lease.directory.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close staging directory descriptor: %w", err))
		} else {
			lease.directory = nil
		}
	}
	if lease.parentDirectory != nil {
		if err := lease.parentDirectory.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close staging parent descriptor: %w", err))
		} else {
			lease.parentDirectory = nil
		}
	}
	if len(errs) != 0 {
		return stagedOutputCleanupFailure("release staging descriptors: %w", errors.Join(errs...))
	}
	return nil
}

func stagedOutputCreationFailure(parent, directory *os.File, name string, cause error) error {
	var errs []error
	if directory != nil {
		if err := directory.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close staging directory descriptor: %w", err))
		}
	}
	if parent != nil {
		if name != "" {
			if err := unix.Unlinkat(int(parent.Fd()), name, unix.AT_REMOVEDIR); err != nil {
				errs = append(errs, fmt.Errorf("remove staging directory: %w", err))
			}
		}
		if err := parent.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close staging parent descriptor: %w", err))
		}
	}
	if len(errs) == 0 {
		return cause
	}
	return errors.Join(cause, errors.Join(errs...))
}

func validStagedOutputDirectoryName(value string) bool {
	if value == "" || len(value) > maxStagedOutputDirectoryName || value[0] == '.' {
		return false
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '.' || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}

func stagedOutputViolation(format string, args ...any) error {
	return newProviderOutputFailure(
		domain.DiagnosticCauseProviderOutputStagingViolation, fmt.Errorf("provider staged output: "+format, args...),
	)
}

func stagedOutputFileMissing(format string, args ...any) error {
	return &providerOutputFailure{
		cause: domain.DiagnosticCauseProviderOutputFileMissing, stagedRejection: ports.StagedOutputMissing,
		err: fmt.Errorf("provider staged output: "+format, args...),
	}
}

func stagedOutputFileInvalid(reason ports.StagedOutputRejection, format string, args ...any) error {
	return &providerOutputFailure{
		cause: domain.DiagnosticCauseProviderOutputFileInvalid, stagedRejection: reason,
		err: fmt.Errorf("provider staged output: "+format, args...),
	}
}

func stagedOutputCleanupFailure(format string, args ...any) error {
	return newProviderOutputFailure(
		domain.DiagnosticCauseProviderOutputStagingCleanupFailed,
		fmt.Errorf("provider staged output: "+format, args...),
	)
}
