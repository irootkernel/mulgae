//go:build darwin && arm64

package filesystem

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

var _ ports.RunListingEnumerator = (*RunListing)(nil)

// RunListing enumerates the publication and diagnostics namespaces for the
// runs listing. Only s_ session and r_ run names count. Every other name, such
// as config.yaml, local.yaml, store, exports, or diagnostics in the root, is
// ignored, as the store's own run resolution ignores it. RunSelector stays the
// MCP enumerator and is unchanged.
type RunListing struct{}

// NewRunListing constructs the stateless listing enumerator.
func NewRunListing() *RunListing { return &RunListing{} }

// EnumerateRuns never creates or follows anything. A missing artifact root is
// an absent enumeration. An unsafe artifact root or diagnostics namespace is an
// error. A malformed s_ or r_ name, or a session namespace that cannot be
// listed safely, is one positionless unreadable entry; a session that vanished
// after the root was listed is dropped. A parsed r_ name stays a candidate
// whatever its file type, so the reads that follow judge it.
func (*RunListing) EnumerateRuns(ctx context.Context, root ports.AnchoredRoot) (ports.RunEnumeration, error) {
	if ctx == nil || !root.Valid() {
		return ports.RunEnumeration{}, errors.New("run listing: invalid request")
	}
	if err := ctx.Err(); err != nil {
		return ports.RunEnumeration{}, err
	}
	var stat unix.Stat_t
	if err := unix.Lstat(root.String(), &stat); errors.Is(err, unix.ENOENT) {
		return ports.AbsentRunEnumeration(), nil
	} else if err != nil {
		return ports.RunEnumeration{}, fmt.Errorf("run listing: artifact root: %w", err)
	}
	names, err := listPublicationRoot(root)
	if err != nil {
		return ports.RunEnumeration{}, fmt.Errorf("run listing: scan artifact root: %w", err)
	}
	var candidates []ports.RunCandidate
	unreadable := 0
	collect := func(namespace ports.RunNamespace, prefix []string, sessionNames []string) error {
		for _, sessionName := range sessionNames {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !strings.HasPrefix(sessionName, "s_") {
				continue
			}
			sessionID, err := domain.ParseSessionID(sessionName)
			if err != nil {
				unreadable++
				continue
			}
			path := strings.Join(append(append([]string(nil), prefix...), sessionName), "/")
			runNames, present, err := listPublicationDirectory(root, mustPublicationSafePath(path))
			if err != nil {
				unreadable++
				continue
			}
			if !present {
				continue
			}
			for _, runName := range runNames {
				if !strings.HasPrefix(runName, "r_") {
					continue
				}
				runID, err := domain.ParseRunID(runName)
				if err != nil {
					unreadable++
					continue
				}
				candidate, err := ports.NewRunCandidate(namespace, sessionID, runID)
				if err != nil {
					return err
				}
				candidates = append(candidates, candidate)
			}
		}
		return nil
	}
	if err := collect(ports.RunNamespacePublication, nil, names); err != nil {
		return ports.RunEnumeration{}, err
	}
	diagnosticSessions, present, err := listPublicationDirectory(root, mustPublicationSafePath("diagnostics"))
	if err != nil {
		return ports.RunEnumeration{}, fmt.Errorf("run listing: scan diagnostics namespace: %w", err)
	}
	if present {
		if err := collect(ports.RunNamespaceDiagnostic, []string{"diagnostics"}, diagnosticSessions); err != nil {
			return ports.RunEnumeration{}, err
		}
	}
	return ports.NewRunEnumeration(candidates, unreadable)
}

// CandidatePresent reports whether the candidate's run entry still exists.
// A parent that exists but cannot be walked safely counts as present.
func (*RunListing) CandidatePresent(ctx context.Context, root ports.AnchoredRoot, candidate ports.RunCandidate) (bool, error) {
	if ctx == nil || !root.Valid() || !candidate.Namespace().Valid() {
		return false, errors.New("run listing: invalid presence request")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	parents := []string{candidate.SessionID().String()}
	if candidate.Namespace() == ports.RunNamespaceDiagnostic {
		parents = []string{"diagnostics", candidate.SessionID().String()}
	}
	directory, err := walkPrivateDirectory(root, parents, false)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return true, nil
	}
	defer closeFD(directory)
	var entry unix.Stat_t
	if err := unix.Fstatat(directory, candidate.RunID().String(), &entry, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	return true, nil
}
