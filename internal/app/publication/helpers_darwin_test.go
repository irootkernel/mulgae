//go:build darwin && arm64

package publication

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/prompt"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type compositeTestIDs struct{ reviewID domain.ReviewID }

func (ids compositeTestIDs) NewReviewID(time.Time) (domain.ReviewID, error) { return ids.reviewID, nil }

func retainedLiveNoChange(t *testing.T) PreparedLiveCandidate {
	t.Helper()
	session, err := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	if err != nil {
		t.Fatal(err)
	}
	run, err := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	if err != nil {
		t.Fatal(err)
	}
	target := livePublicationEmptyTarget(t)
	identity, err := evidence.NewLiveSourceIdentity(target)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := PrepareLiveNoChangeCandidate(session, run, target, []domain.Role{domain.RoleLogic, domain.RoleSecurity}, domain.SeverityHigh, LiveProductionProvenance{BuildProduct: "mulgae", BuildVersion: "test", BuildCommit: "0123456789abcdef", SourceIdentitySHA256: identity.SHA256(), SourceTerminalReceipt: "source-terminal:v1:sha256:" + strings.Repeat("b", 64)})
	if err != nil {
		t.Fatal(err)
	}
	return candidate
}

type failedRecoveryIDs struct{ next int }

func (ids *failedRecoveryIDs) uuid() string {
	ids.next++
	return fmt.Sprintf("019f5a09-5eec-7001-8001-%012d", ids.next)
}
func (ids *failedRecoveryIDs) NewSessionID(time.Time) (domain.SessionID, error) {
	return domain.ParseSessionID("s_" + ids.uuid())
}
func (ids *failedRecoveryIDs) NewRunID(time.Time) (domain.RunID, error) {
	return domain.ParseRunID("r_" + ids.uuid())
}
func (ids *failedRecoveryIDs) NewAttemptID(time.Time) (domain.AttemptID, error) {
	return domain.ParseAttemptID("a_" + ids.uuid())
}
func (ids *failedRecoveryIDs) NewSourceInvocationID() (prompt.SourceInvocationID, error) {
	return prompt.ParseSourceInvocationID("i_" + ids.uuid())
}
func (ids *failedRecoveryIDs) NewExecutionInvocationID() (prompt.ExecutionInvocationID, error) {
	return prompt.ParseExecutionInvocationID(ids.uuid())
}

type compositeInterruptedStore struct {
	*filesystem.PublicationStore
	after  int
	writes int
}

func (store *compositeInterruptedStore) ReplaceMutable(ctx context.Context, request ports.MutableReplaceRequest) (ports.MutableReplaceResult, error) {
	result, err := store.PublicationStore.ReplaceMutable(ctx, request)
	if err == nil && store.after == -1 && request.Document() == ports.MutablePublicationJournal {
		os.Exit(73)
	}
	return result, err
}

func (store *compositeInterruptedStore) InstallFinal(ctx context.Context, request ports.InstallFinalRequest) (ports.InstallFinalResult, error) {
	result, err := store.PublicationStore.InstallFinal(ctx, request)
	if err == nil && store.after == -2 {
		os.Exit(73)
	}
	return result, err
}

func (store *compositeInterruptedStore) PersistValidatedCandidate(ctx context.Context, request ports.PersistValidatedCandidateRequest) (ports.PersistValidatedCandidateResult, error) {
	result, err := store.PublicationStore.PersistValidatedCandidate(ctx, request)
	if err == nil && store.after == 0 {
		return ports.PersistValidatedCandidateResult{}, errors.New("interrupted after candidate installation")
	}
	return result, err
}

func (store *compositeInterruptedStore) PersistAuxiliaryArtifact(ctx context.Context, request ports.PersistAuxiliaryArtifactRequest) (ports.PersistAuxiliaryArtifactResult, error) {
	result, err := store.PublicationStore.PersistAuxiliaryArtifact(ctx, request)
	store.writes++
	if err == nil && store.writes == store.after {
		return ports.PersistAuxiliaryArtifactResult{}, errors.New("interrupted after support installation")
	}
	return result, err
}
