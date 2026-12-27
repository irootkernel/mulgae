//go:build darwin && arm64

package composition

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	adapterruntime "github.com/irootkernel/mulgae/internal/adapters/runtime"
	"github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/preflightfixture"
)

type resumeNoRunCall struct{ calls int }

func (inner *resumeNoRunCall) StartReviewRun(context.Context, reviewrun.Request, ports.AnchoredRoot) (reviewrun.RunResult, error) {
	inner.calls++
	return reviewrun.RunResult{}, errors.New("fixture dispatch")
}

func TestRootCleaningReviewRunServiceDispatchesResumeAndCleans(t *testing.T) {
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
	if _, err := wrapper.StartReviewRun(t.Context(), resume, root); err == nil || !strings.Contains(err.Error(), "fixture dispatch") || inner.calls != 1 {
		t.Fatalf("wrapper ignored dispatch boundary: %v", err)
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("resume did not clean the execution root: %v", err)
	}
}

func TestResumeReviewPreflightParity(t *testing.T) {
	preflightfixture.CheckResumeMappings(t, "keep exact bytes ", reviewrun.NewResumeRequest)
	t.Run("inherited requirements across CLI and MCP", testResumeRequirementsTransportParity)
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
	_, err = service.PreflightResume(t.Context(), resume, root)
	var failure *domain.Failure
	if err == nil || !errors.Is(err, ports.ErrPublicationRunNotFound) || !errors.As(err, &failure) || failure.Class() != domain.FailureArtifact {
		t.Fatalf("missing parent error = %v, want artifact failure wrapping ErrPublicationRunNotFound", err)
	}
	if _, err := os.Stat(filepath.Join(root.String(), ".mulgae")); !os.IsNotExist(err) {
		t.Fatalf("preflight materialized store on a missing parent: %v", err)
	}
}

func TestMCPResumePreflightMissingArtifactRootReturnsArtifactUnavailable(t *testing.T) {
	root := mustMCPRoot(t, canonicalTestTempDir(t))
	artifact := mustMCPRoot(t, filepath.Join(root.String(), ".mulgae"))
	catalog, validator := mustSharedCompositionTestAssets(t)
	store, err := filesystem.NewPublicationStore(validator, mcpTestClock{}, adapterruntime.NewUUIDv7Generator(), filesystem.NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	git, err := gittarget.New(gittarget.NewExecRunner())
	if err != nil {
		t.Fatal(err)
	}
	admission, err := composeResumeAdmission(store, validator, catalog, git)
	if err != nil {
		t.Fatal(err)
	}
	unexpectedCalls := 0
	runs := reviewrun.NewDeferredRunServiceWithPreflight(
		func(context.Context, ports.AnchoredRoot) (reviewrun.RunService, error) {
			unexpectedCalls++
			return nil, errors.New("resume preflight acquired provider preparation")
		},
		func(context.Context, ports.AnchoredRoot) (reviewrun.PreflightService, error) {
			unexpectedCalls++
			return nil, errors.New("resume reached ordinary preflight")
		},
		admission,
	)
	backend, err := newMCPBoundTestBackend(root, artifact, runs, &mcpQueryFake{}, &mcpDiagnosticQueryFake{}, &mcpReportFake{}, filesystem.NewRunSelector())
	if err != nil {
		t.Fatal(err)
	}
	withReviewToolClient(t, backend, func(call reviewToolCall) {
		raw := call("preflight_review", map[string]any{
			"resume_run_id": preflightfixture.ResumeRunID,
		})
		got := reviewWireObject(t, raw)
		if got["outcome"] != "error" || got["data"] != nil {
			t.Fatalf("preflight_review envelope = %s, want error with null data", raw)
		}
		failure, ok := got["error"].(map[string]any)
		if !ok {
			t.Fatalf("preflight_review error = %#v, want object", got["error"])
		}
		sessionID, hasSession := failure["session_id"]
		runID, hasRun := failure["run_id"]
		if failure["class"] != "artifact" || failure["code"] != "artifact_unavailable" ||
			failure["stage"] != "query" || failure["retryable"] != false ||
			!hasSession || sessionID != nil || !hasRun || runID != nil {
			t.Fatalf("preflight_review error = %#v, want artifact_unavailable at query with nil run identity", failure)
		}
	})
	if unexpectedCalls != 0 {
		t.Fatalf("resume preflight reached %d unexpected factories", unexpectedCalls)
	}
	if _, err := os.Stat(artifact.String()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("resume preflight materialized artifact root: %v", err)
	}
}

func testResumeRequirementsTransportParity(t *testing.T) {
	root := mustMCPRoot(t, canonicalTestTempDir(t))
	artifact := mustMCPRoot(t, filepath.Join(root.String(), ".mulgae"))
	admission, persisted := preflightfixture.ResumeWithRequirements(t, inspectionContextLease{root}.Observation())
	unexpectedCalls := 0
	runs := reviewrun.NewDeferredRunServiceWithPreflight(
		func(context.Context, ports.AnchoredRoot) (reviewrun.RunService, error) {
			unexpectedCalls++
			return nil, errors.New("resume preflight acquired provider preparation")
		},
		func(context.Context, ports.AnchoredRoot) (reviewrun.PreflightService, error) {
			unexpectedCalls++
			return nil, errors.New("resume reached ordinary preflight")
		},
		admission,
	)
	queries := &mcpQueryFake{}
	application := newMCPTestApplicationWithReviewRuns(t, queries, runs)
	backend, err := newMCPBoundTestBackend(root, artifact, runs, queries, &mcpDiagnosticQueryFake{}, &mcpReportFake{}, filesystem.NewRunSelector())
	if err != nil {
		t.Fatal(err)
	}
	project, err := backend.GetContext(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	binding := project["project_binding"].(string)
	want := map[string]any{"selected_count": float64(1), "input_sha256": fmt.Sprintf("sha256:%x", sha256.Sum256(persisted))}
	assertProviderFree := func() {
		t.Helper()
		if unexpectedCalls != 0 {
			t.Fatalf("resume preflight reached %d unexpected factories", unexpectedCalls)
		}
		if _, err := os.Stat(artifact.String()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("resume preflight materialized run state: %v", err)
		}
	}
	cli := application.Run(t.Context(), []string{"review", "--resume-run", preflightfixture.ResumeRunID,
		"--expected-project-binding", binding, "--preflight", "--output", "json"}, root.String())
	if cli.ExitCode() != app.ExitCodeSuccess || len(cli.Stderr()) != 0 {
		t.Fatalf("CLI resume preflight exit %d: %s / %s", cli.ExitCode(), cli.Stdout(), cli.Stderr())
	}
	result := reviewWireObject(t, cli.Stdout())["result"].(map[string]any)
	preview := result["preflight"].(map[string]any)
	if result["kind"] != "review_preflight" || preview["parent_run_id"] != preflightfixture.ResumeRunID ||
		preview["qualification"] != "not_run" || !reflect.DeepEqual(preview["requirements"], want) {
		t.Fatalf("CLI inherited requirements = %#v, want %#v", preview, want)
	}
	assertProviderFree()

	withReviewToolClient(t, backend, func(call reviewToolCall) {
		raw := call("preflight_review", map[string]any{
			"resume_run_id": preflightfixture.ResumeRunID, "expected_project_binding": binding,
		})
		assertMCPReviewWire(t, raw, "preflight_review", "success", preview, nil)
	})
	assertProviderFree()
}
