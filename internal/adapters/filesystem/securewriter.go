//go:build darwin && arm64

// Package filesystem provides Darwin filesystem adapters for ports.
package filesystem

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

const streamBufferSize = 32 * 1024

var (
	// ErrSecretDetected reports that the scanner rejected the stream before install.
	ErrSecretDetected = errors.New("secure write rejected detected secret")
	// ErrMaxBytesExceeded reports that the source exceeded the request cap.
	ErrMaxBytesExceeded = errors.New("secure write exceeded maximum bytes")
	// ErrSourceRead reports a source read that cannot safely be persisted.
	ErrSourceRead = errors.New("secure write source read failed")
	// ErrContentIdentityMismatch reports content that drifted from its declared
	// immutable identity while it was being installed.
	ErrContentIdentityMismatch = errors.New("content artifact identity mismatch")
	// ErrContextCancelled aliases the standard cancellation sentinel so reducers
	// do not mistake this compatibility marker for an independent artifact error.
	ErrContextCancelled = context.Canceled

	errAbortCallbackPanicked = errors.New("secure write abort callback panicked")
)

// SecureWriter installs only clean bounded streams beneath an approved root.
type SecureWriter struct{}

var _ ports.SecureFileWriter = (*SecureWriter)(nil)

// NewSecureWriter returns a writer with the Darwin secure-write policy.
func NewSecureWriter() *SecureWriter {
	return &SecureWriter{}
}

// EnsurePrivateDir creates a 0700 directory path beneath root without following
// symlinks.
func (writer *SecureWriter) EnsurePrivateDir(root ports.AnchoredRoot, directory ports.SafeRelativePath) error {
	if !root.Valid() || !directory.Valid() {
		return fmt.Errorf("ensure private directory: invalid root or directory")
	}
	fd, err := walkPrivateDirectory(root, strings.Split(directory.String(), "/"), true)
	if err != nil {
		return fmt.Errorf("ensure private directory: %w", err)
	}
	closeFD(fd)
	return nil
}

// Write scans a bounded source stream before atomically creating it once without
// replacing an existing destination.
func (writer *SecureWriter) Write(ctx context.Context, request ports.SecureWriteRequest) (ports.SecureWriteReceipt, *ports.DropMetadata, error) {
	return writer.write(ctx, request, true)
}

// writeValidatedFinal is package-private: PublicationStore uses it only after
// final-review schema, identity, and run bindings have been validated.
func (writer *SecureWriter) writeValidatedFinal(ctx context.Context, request ports.SecureWriteRequest) (ports.SecureWriteReceipt, *ports.DropMetadata, error) {
	return writer.write(ctx, request, false)
}

// writeAuthorizedRunSupport is package-private and reachable only after
// PublicationStore admits the closed run-support path and artifact contract.
func (writer *SecureWriter) writeAuthorizedRunSupport(ctx context.Context, request ports.SecureWriteRequest) (ports.SecureWriteReceipt, *ports.DropMetadata, error) {
	return writer.write(ctx, request, false)
}

func (writer *SecureWriter) write(ctx context.Context, request ports.SecureWriteRequest, scanCredentials bool) (ports.SecureWriteReceipt, *ports.DropMetadata, error) {
	if ctx == nil {
		return ports.SecureWriteReceipt{}, nil, fmt.Errorf("secure write: nil context")
	}
	if !request.Root().Valid() || !request.Destination().Valid() || request.Source() == nil || request.MaxBytes() <= 0 || request.Channel() == "" || len(request.SourceIDs()) == 0 || request.Abort() == nil {
		return ports.SecureWriteReceipt{}, nil, fmt.Errorf("secure write: invalid request")
	}

	buffer := make([]byte, streamBufferSize)
	var scanner credentialScanner
	defer func() {
		zeroBytes(buffer)
		scanner.Reset()
	}()

	parents, name, err := splitDestination(request.Destination())
	if err != nil {
		return ports.SecureWriteReceipt{}, nil, err
	}
	directoryFD, err := walkPrivateDirectory(request.Root(), parents, true)
	if err != nil {
		return ports.SecureWriteReceipt{}, nil, fmt.Errorf("secure write destination directory: %w", err)
	}
	defer closeFD(directoryFD)

	temporaryFD, temporaryName, err := createPrivateTempFile(directoryFD)
	if err != nil {
		return ports.SecureWriteReceipt{}, nil, fmt.Errorf("secure write create temporary file: %w", err)
	}
	defer cleanupPrivateTempFile(directoryFD, &temporaryFD, &temporaryName)

	drop := func(detector string) (*ports.DropMetadata, error) {
		metadata, metadataErr := ports.NewDropMetadata(request.Channel(), detector, 1, request.SourceIDs())
		if metadataErr != nil {
			return nil, fmt.Errorf("secure write drop metadata: %w", metadataErr)
		}
		return &metadata, nil
	}
	reject := func(detector string, cause error) (ports.SecureWriteReceipt, *ports.DropMetadata, error) {
		cleanupPrivateTempFile(directoryFD, &temporaryFD, &temporaryName)
		metadata, metadataErr := drop(detector)
		abortErr := invokeAbort(request.Abort(), cause)
		if metadataErr != nil {
			return ports.SecureWriteReceipt{}, nil, errors.Join(cause, metadataErr, abortErr)
		}
		return ports.SecureWriteReceipt{}, metadata, errors.Join(cause, abortErr)
	}
	cancel := func(cause error) (ports.SecureWriteReceipt, *ports.DropMetadata, error) {
		cleanupPrivateTempFile(directoryFD, &temporaryFD, &temporaryName)
		abortErr := invokeAbort(request.Abort(), cause)
		return ports.SecureWriteReceipt{}, nil, errors.Join(cause, ErrContextCancelled, abortErr)
	}

	hash := sha256.New()
	var size int64
	for {
		if err := ctx.Err(); err != nil {
			return cancel(err)
		}
		readSize := int64(len(buffer))
		remaining := request.MaxBytes() - size
		if remaining < readSize {
			readSize = remaining + 1
		}
		readN, readErr := request.Source().Read(buffer[:readSize])
		if readN < 0 || readN > int(readSize) {
			return reject("source_read_error", ErrSourceRead)
		}
		if err := ctx.Err(); err != nil {
			zeroBytes(buffer[:readN])
			return cancel(err)
		}
		if int64(readN) > remaining {
			zeroBytes(buffer[:readN])
			return reject("maximum_bytes_exceeded", ErrMaxBytesExceeded)
		}
		if readN > 0 {
			if scanCredentials {
				match, found := scanner.Scan(buffer[:readN])
				if found {
					zeroBytes(buffer[:readN])
					return reject(match.detector, ErrSecretDetected)
				}
			}
			hash.Write(buffer[:readN])
			if writeErr := writeAll(temporaryFD, buffer[:readN]); writeErr != nil {
				zeroBytes(buffer[:readN])
				return ports.SecureWriteReceipt{}, nil, fmt.Errorf("secure write temporary file: %w", writeErr)
			}
			size += int64(readN)
			zeroBytes(buffer[:readN])
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return reject("source_read_error", ErrSourceRead)
		}
		if readN == 0 {
			return reject("source_read_error", ErrSourceRead)
		}
	}
	if err := ctx.Err(); err != nil {
		return cancel(err)
	}

	sum := hash.Sum(nil)
	defer zeroBytes(sum)
	digest := "sha256:" + hex.EncodeToString(sum)
	receipt, err := ports.NewSecureWriteReceipt(
		request.Root(),
		request.Destination(),
		digest,
		size,
		request.Channel(),
		request.SourceIDs(),
	)
	if err != nil {
		return ports.SecureWriteReceipt{}, nil, fmt.Errorf("secure write receipt: %w", err)
	}
	if err := unix.Fsync(temporaryFD); err != nil {
		return ports.SecureWriteReceipt{}, nil, fmt.Errorf("secure write sync temporary file: %w", err)
	}
	if err := unix.Close(temporaryFD); err != nil {
		temporaryFD = -1
		return ports.SecureWriteReceipt{}, nil, fmt.Errorf("secure write close temporary file: %w", err)
	}
	temporaryFD = -1
	if err := ctx.Err(); err != nil {
		return cancel(err)
	}
	if err := unix.RenameatxNp(directoryFD, temporaryName, directoryFD, name, unix.RENAME_EXCL); err != nil {
		return ports.SecureWriteReceipt{}, nil, fmt.Errorf("secure write install: %w", err)
	}
	temporaryName = ""
	if err := unix.Fsync(directoryFD); err != nil {
		return ports.SecureWriteReceipt{}, nil, fmt.Errorf("secure write sync directory: %w", err)
	}
	return receipt, nil, nil
}

func invokeAbort(abort func(error), cause error) (callbackErr error) {
	defer func() {
		if recover() != nil {
			callbackErr = errAbortCallbackPanicked
		}
	}()
	abort(cause)
	return nil
}

func splitDestination(destination ports.SafeRelativePath) ([]string, string, error) {
	if !destination.Valid() {
		return nil, "", fmt.Errorf("secure write destination: invalid path")
	}
	components := strings.Split(destination.String(), "/")
	if len(components) == 0 || components[len(components)-1] == "" {
		return nil, "", fmt.Errorf("secure write destination: invalid final component")
	}
	return components[:len(components)-1], components[len(components)-1], nil
}
