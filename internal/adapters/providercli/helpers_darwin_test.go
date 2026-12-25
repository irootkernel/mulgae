//go:build darwin && arm64

package providercli

import (
	"context"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"os"
	"path/filepath"
	"testing"
)

type countingLiveSource struct {
	ports.LiveSourceReader
	reads, admits int
}

func (source *countingLiveSource) Read(ctx context.Context, side domain.LiveSourceSide, path ports.SafeRelativePath) (ports.LiveSourceFile, error) {
	source.reads++
	return source.LiveSourceReader.Read(ctx, side, path)
}

func (source *countingLiveSource) AdmitPath(ctx context.Context, side domain.LiveSourceSide, path ports.SafeRelativePath) error {
	source.admits++
	return source.LiveSourceReader.AdmitPath(ctx, side, path)
}

type managedTerminalCall struct {
	root     string
	complete chan struct{}
}

type managedTerminalBarrier struct {
	fakeTerminalSessionRunner
	t       *testing.T
	started chan managedTerminalCall
}

func (runner *managedTerminalBarrier) RunTerminal(ctx context.Context, req ports.TerminalExecutionRequest) (ports.TerminalExecutionObservation, error) {
	if directory, _, ok := req.Process().LaunchDirectory(); ok {
		defer directory.Close()
	}
	boundary, _ := req.Process().LiveReadOnlyBoundary()
	call := managedTerminalCall{root: boundary.WritableRoot().String(), complete: make(chan struct{})}
	select {
	case runner.started <- call:
	case <-ctx.Done():
		return ports.TerminalExecutionObservation{}, ctx.Err()
	}
	select {
	case <-call.complete:
	case <-ctx.Done():
		return ports.TerminalExecutionObservation{}, ctx.Err()
	}
	t := runner.t
	path := findStagedOutputPath(t, call.root, stagedOutputFilename)
	nonce := extractPromptNonce(t, req.PromptFilePath().String())
	if err := os.WriteFile(path, []byte("fixture report\n"+terminalCompletionNoncePrefix+nonce+"\n"), 0o600); err != nil {
		return ports.TerminalExecutionObservation{}, err
	}
	return makeTerminalSessionObservation(t, &runner.fakeTerminalSessionRunner, req, ports.TerminalExecutionObservationInput{
		ProgramStatus: ports.TerminalProgramStatusDone, TurnCount: 1,
	}, ports.ProcessTerminationExited, 0, true, nil, nil), nil
}

func reviewerHomeTestRoot(t *testing.T) ports.AnchoredRoot {
	t.Helper()
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := ports.NewAnchoredRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	return root
}
