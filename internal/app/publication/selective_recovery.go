package publication

import (
	"encoding/json"
	"fmt"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// WithSelectiveRecovery attaches selective recovery support to the ordinary
// publication candidate.
func WithSelectiveRecovery(candidate PreparedLiveCandidate, doc *artifactwire.SelectiveRecovery) (PreparedLiveCandidate, error) {
	if (doc == nil) != candidate.candidate.noChange || candidate.candidate.target.live == nil || candidate.candidate.recoveryFormat || candidate.candidate.contextRefFormat {
		return PreparedLiveCandidate{}, fmt.Errorf("invalid selective recovery attachment")
	}
	candidate.candidate.recoveryFormat = true
	candidate.candidate.recoverySummary = json.RawMessage("null")
	if doc == nil {
		return candidate, nil
	}
	if doc.SessionID != candidate.SessionID().String() || doc.RunID != candidate.RunID().String() {
		return PreparedLiveCandidate{}, fmt.Errorf("selective recovery attachment has a different run identity")
	}
	raw, err := coreapp.EncodeSelectiveRecovery(*doc)
	if err != nil {
		return PreparedLiveCandidate{}, err
	}
	if _, err := coreapp.DecodeSelectiveRecovery(raw); err != nil {
		return PreparedLiveCandidate{}, err
	}
	candidate.candidate.recoverySupport = raw
	summary, err := json.Marshal(artifactwire.RecoverySourceSummary{
		Basis: doc.Source.Basis, WorkspaceChangeCount: doc.Source.Count,
	})
	if err != nil {
		return PreparedLiveCandidate{}, err
	}
	candidate.candidate.recoverySummary = summary
	return candidate, nil
}

// WithContextRefs records the caller refs in the current ordinary
// publication format: run manifest v7. It requires the selective recovery
// format and applies once, with at most 16 unique refs.
func WithContextRefs(candidate PreparedLiveCandidate, refs domain.ConstrainedContextRefs) (PreparedLiveCandidate, error) {
	if !candidate.candidate.recoveryFormat || candidate.candidate.contextRefFormat || refs.Len() > domain.ContextRefRecordLimit {
		return PreparedLiveCandidate{}, fmt.Errorf("invalid context ref attachment")
	}
	candidate.candidate.contextRefFormat = true
	candidate.candidate.contextRefs = refs
	return candidate, nil
}

func (candidate PreparedCandidate) recoveryBinding() json.RawMessage {
	if len(candidate.recoverySupport) == 0 {
		return json.RawMessage("null")
	}
	value, _ := json.Marshal(artifactwire.ArtifactIdentity{
		Path: artifactwire.SelectiveRecoveryPath, SHA256: coreapp.RecoveryDigest(candidate.recoverySupport),
	})
	return value
}

func (candidate PreparedCandidate) recoveryComparison() json.RawMessage {
	if len(candidate.recoverySummary) == 0 {
		return json.RawMessage("null")
	}
	return candidate.recoverySummary
}

func (candidate PreparedCandidate) recoveryArtifact() (ports.ImmutablePublicationArtifact, error) {
	path := mustPublicationPath(artifactwire.RunPath(candidate.sessionID.String(), candidate.runID.String(), artifactwire.SelectiveRecoveryPath))
	return immutableArtifact(path, candidate.recoverySupport)
}
