//go:build darwin && arm64

package composition

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	adapterruntime "github.com/irootkernel/mulgae/internal/adapters/runtime"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/preflightfixture"
)

type resumeNoRunCall struct{ calls int }

func (inner *resumeNoRunCall) StartReviewRun(context.Context, reviewrun.Request, ports.AnchoredRoot) (reviewrun.RunResult, error) {
	inner.calls++
	return reviewrun.RunResult{}, errors.New("fixture dispatch")
}

func TestRootCleaningReviewRunServiceRejectsResumeBeforeCleanup(t *testing.T) {
	root, _ := ports.NewAnchoredRoot(canonicalTestTempDir(t))
	scratch, _ := ports.NewAnchoredRoot(canonicalTestTempDir(t))
	sentinel := filepath.Join(scratch.String(), "still-here")
	if err := os.WriteFile(sentinel, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	inner := &resumeNoRunCall{}
	wrapper := &rootCleaningReviewRunService{inner: inner, graph: &productionRuntimeGraph{workspaceRoot: scratch}}
	resume, err := reviewrun.NewResumeRequest(reviewrun.ResumeRequestInput{ParentRunID: "r_019f596a-cfe4-7c9c-b82e-7149158243ba"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrapper.StartReviewRun(t.Context(), resume, root); err == nil || !strings.Contains(err.Error(), "resume_execution_unavailable") || inner.calls != 0 {
		t.Fatalf("wrapper ignored dispatch boundary: %v", err)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("cleanup ran before rejection: %v", err)
	}
	_, _ = wrapper.StartReviewRun(t.Context(), reviewrun.NewRequest(reviewrun.RequestInput{}), root)
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) || inner.calls != 1 {
		t.Fatalf("positive control did not clean its root or call the service: %v", err)
	}
}

func TestResumeReviewPreflightParity(t *testing.T) {
	preflightfixture.CheckResumeMappings(t, reviewrun.NewResumeRequest)
	root, _ := ports.NewAnchoredRoot(canonicalTestTempDir(t))
	catalog, validator := mustSharedCompositionTestAssets(t)
	store, err := filesystem.NewPublicationStore(validator, mcpTestClock{}, adapterruntime.NewUUIDv7Generator(), filesystem.NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	git, err := gittarget.New(gittarget.NewExecRunner())
	if err != nil {
		t.Fatal(err)
	}
	service, err := composeResumeAdmission(store, validator, catalog, git)
	if err != nil {
		t.Fatal(err)
	}
	resume, err := reviewrun.NewResumeRequest(reviewrun.ResumeRequestInput{ParentRunID: "r_019f596a-cfe4-7c9c-b82e-7149158243ba", Preflight: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.PreflightResume(t.Context(), resume, root); err == nil {
		t.Fatal("missing parent admitted")
	}
	if _, err := os.Stat(filepath.Join(root.String(), ".mulgae")); !os.IsNotExist(err) {
		t.Fatalf("preflight materialized store on a missing parent: %v", err)
	}
}
