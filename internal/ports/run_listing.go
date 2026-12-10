package ports

import (
	"context"
	"errors"
	"sort"

	"github.com/irootkernel/mulgae/internal/domain"
)

// RunNamespace names the artifact namespace that holds one run directory name.
type RunNamespace uint8

const (
	// RunNamespacePublication is <artifact-root>/s_*/r_*.
	RunNamespacePublication RunNamespace = iota + 1
	// RunNamespaceDiagnostic is <artifact-root>/diagnostics/s_*/r_*.
	RunNamespaceDiagnostic
)

// Valid reports whether namespace is one of the two listed namespaces.
func (namespace RunNamespace) Valid() bool {
	return namespace == RunNamespacePublication || namespace == RunNamespaceDiagnostic
}

// RunCandidate is one canonical run directory name inside one listable session
// namespace. A candidate is a name, not a verified record: its type and
// contents are judged only by the reads that follow.
type RunCandidate struct {
	namespace RunNamespace
	sessionID domain.SessionID
	runID     domain.RunID
}

// NewRunCandidate validates one enumerated name pair.
func NewRunCandidate(namespace RunNamespace, sessionID domain.SessionID, runID domain.RunID) (RunCandidate, error) {
	if !namespace.Valid() || !validSessionID(sessionID) || !validRunID(runID) {
		return RunCandidate{}, errors.New("run candidate: invalid namespace or identity")
	}
	return RunCandidate{namespace: namespace, sessionID: sessionID, runID: runID}, nil
}

func (candidate RunCandidate) Namespace() RunNamespace     { return candidate.namespace }
func (candidate RunCandidate) SessionID() domain.SessionID { return candidate.sessionID }
func (candidate RunCandidate) RunID() domain.RunID         { return candidate.runID }

// RunEnumeration is one request's complete enumeration of both namespaces. It
// holds every run name of every listable session, whatever the caller's
// cursor, limit, or filter. Unreadable counts positionless entries: malformed
// or unsafe s_/r_ names and session namespaces that cannot be listed.
type RunEnumeration struct {
	candidates         []RunCandidate
	unreadable         int
	artifactRootAbsent bool
	publication        map[string][]domain.SessionID
}

// NewRunEnumeration indexes candidates by run ID. Publication sessions of one
// run are kept in ascending session-name order, the order of the store's own
// run resolution.
func NewRunEnumeration(candidates []RunCandidate, unreadable int) (RunEnumeration, error) {
	if unreadable < 0 {
		return RunEnumeration{}, errors.New("run enumeration: negative unreadable count")
	}
	enumeration := RunEnumeration{
		candidates:  append([]RunCandidate(nil), candidates...),
		unreadable:  unreadable,
		publication: make(map[string][]domain.SessionID),
	}
	seen := make(map[RunCandidate]struct{}, len(candidates))
	for _, candidate := range candidates {
		if !candidate.namespace.Valid() || !validSessionID(candidate.sessionID) || !validRunID(candidate.runID) {
			return RunEnumeration{}, errors.New("run enumeration: invalid candidate")
		}
		if _, duplicate := seen[candidate]; duplicate {
			return RunEnumeration{}, errors.New("run enumeration: duplicate candidate")
		}
		seen[candidate] = struct{}{}
		if candidate.namespace == RunNamespacePublication {
			key := candidate.runID.String()
			enumeration.publication[key] = append(enumeration.publication[key], candidate.sessionID)
		}
	}
	for _, sessions := range enumeration.publication {
		sort.Slice(sessions, func(i, j int) bool { return sessions[i].String() < sessions[j].String() })
	}
	return enumeration, nil
}

// AbsentRunEnumeration describes a project whose artifact root does not exist.
func AbsentRunEnumeration() RunEnumeration {
	return RunEnumeration{artifactRootAbsent: true, publication: map[string][]domain.SessionID{}}
}

func (enumeration RunEnumeration) Candidates() []RunCandidate {
	return append([]RunCandidate(nil), enumeration.candidates...)
}
func (enumeration RunEnumeration) Unreadable() int          { return enumeration.unreadable }
func (enumeration RunEnumeration) ArtifactRootAbsent() bool { return enumeration.artifactRootAbsent }

// PublicationSessions returns the listable publication sessions that hold a
// run directory named runID, in ascending session-name order.
func (enumeration RunEnumeration) PublicationSessions(runID domain.RunID) []domain.SessionID {
	return append([]domain.SessionID(nil), enumeration.publication[runID.String()]...)
}

// RunListingEnumerator lists run names under an artifact root without
// creating, locking, or following anything. A missing artifact root is an
// absent enumeration, never an error and never a creation.
type RunListingEnumerator interface {
	EnumerateRuns(context.Context, AnchoredRoot) (RunEnumeration, error)
	// CandidatePresent reports whether the candidate's run directory entry
	// still exists, without following links. It separates a record removed
	// after enumeration from one that exists but cannot be read.
	CandidatePresent(context.Context, AnchoredRoot, RunCandidate) (bool, error)
}

// PublicationRunView is a read-only publication store scoped to one hold. Every
// method is a read; none creates a lock file or repairs publication state.
// ResolveRun classifies a run ID over the enumeration the hold received.
type PublicationRunView interface {
	ResolveRun(context.Context, ResolvePublicationRunRequest) (PublicationRun, error)
	ObserveRun(context.Context, ObserveRunRequest) (PublicationObservation, error)
	ReadCommittedSnapshot(context.Context, ReadCommittedSnapshotRequest) (CommittedPublicationSnapshot, error)
	ReadAuxiliaryArtifact(context.Context, ReadAuxiliaryArtifactRequest) (ImmutablePublicationArtifact, error)
}

// ReadOnlyPublicationReader runs read under a shared lock on an existing store
// lock file, or locklessly with revalidation when no lock file exists. The
// enumeration must be the request's complete enumeration, never one trimmed by
// a cursor, a limit, or a filter, so lineage sources resolve on every page.
type ReadOnlyPublicationReader interface {
	WithRunView(context.Context, AnchoredRoot, RunEnumeration, func(PublicationRunView) error) error
}
