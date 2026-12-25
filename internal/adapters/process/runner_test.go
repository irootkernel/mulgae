//go:build darwin && arm64

package process

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"os"
	"os/exec"

	"path/filepath"
	"strconv"

	"syscall"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const processTestExecutionTimeout = 5 * time.Second

func TestProcessExecutionFailureKeepsInitiatingCauseAheadOfCleanup(t *testing.T) {
	_, err := processExecutionFailure(
		domain.DiagnosticCauseProviderProcessWaitFailed,
		domain.DiagnosticCauseProcessGroupCleanupFailed,
		[]byte("captured stdout"),
		[]byte("captured stderr"),
		errors.Join(errors.New("wait detail"), errors.New("cleanup detail")),
	)
	var failure *ports.ProcessExecutionError
	if !errors.As(err, &failure) {
		t.Fatalf("failure type = %T", err)
	}
	if failure.PrimaryCause() != domain.DiagnosticCauseProviderProcessWaitFailed {
		t.Fatalf("primary cause = %q", failure.PrimaryCause())
	}
	if cleanup, ok := failure.CleanupCause(); !ok || cleanup != domain.DiagnosticCauseProcessGroupCleanupFailed {
		t.Fatalf("cleanup cause = %q, %t", cleanup, ok)
	}
	if string(failure.Stdout()) != "captured stdout" || string(failure.Stderr()) != "captured stderr" {
		t.Fatal("captured streams were lost")
	}
}

type runnerTestClock struct {
	times []time.Time
	calls int
}

func (clock *runnerTestClock) Now() time.Time {
	index := clock.calls
	clock.calls++
	if index >= len(clock.times) {
		index = len(clock.times) - 1
	}
	return clock.times[index]
}

type nilRunnerTestClock struct{}

func (*nilRunnerTestClock) Now() time.Time { return time.Time{} }
func TestMain(m *testing.M) {
	handled, err := ExecInheritedDirectory(os.Args)
	if handled {
		if err != nil {
			os.Exit(125)
		}
		os.Exit(126)
	}
	os.Exit(m.Run())
}

func TestExecInheritedDirectoryNativeHomeTrampoline(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err = filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	statHome := func(t *testing.T) syscall.Stat_t {
		t.Helper()
		var stat syscall.Stat_t
		if err := syscall.Stat(home, &stat); err != nil {
			t.Fatal(err)
		}
		return stat
	}
	authority := func(t *testing.T) []string {
		t.Helper()
		stat := statHome(t)
		return []string{home, strconv.FormatUint(uint64(stat.Dev), 10), strconv.FormatUint(stat.Ino, 10), strconv.FormatUint(uint64(stat.Uid), 10)}
	}
	run := func(t *testing.T, directoryPath string, nativeHome []string, marker string) *exec.Cmd {
		t.Helper()
		directory, err := os.Open(directoryPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = directory.Close() })
		argv := append([]string{
			fdExecNativeHomeHiddenArgument,
			"3",
			binary,
		}, nativeHome...)
		argv = append(argv, "-test.run=^TestRunnerHelperProcess$", "--", "native-home-provider", marker)
		command := exec.Command(binary, argv...)
		command.ExtraFiles = []*os.File{directory}
		command.Env = append(os.Environ(), "MULGAE_PROCESS_RUNNER_HELPER=1")
		return command
	}

	t.Run("exact identity executes provider", func(t *testing.T) {
		marker := filepath.Join(root, "executed")
		if output, err := run(t, home, authority(t), marker).CombinedOutput(); err != nil {
			t.Fatalf("native-home trampoline failed: %v: %q", err, output)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("provider did not execute: %v", err)
		}
	})

	for _, test := range []struct {
		name       string
		nativeHome func(*testing.T) []string
		mutate     func(*testing.T)
	}{
		{
			name: "malformed authority",
			nativeHome: func(t *testing.T) []string {
				value := authority(t)
				value[1] = "not-a-device"
				return value
			},
		},
		{
			name:       "symlink",
			nativeHome: authority,
			mutate: func(t *testing.T) {
				target := filepath.Join(root, "target")
				if err := os.Mkdir(target, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(home); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, home); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:       "inode replacement",
			nativeHome: authority,
			mutate: func(t *testing.T) {
				if err := os.Remove(home); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(home, 0o700); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "wrong uid",
			nativeHome: func(t *testing.T) []string {
				value := authority(t)
				value[3] = strconv.FormatUint(uint64(os.Geteuid()+1), 10)
				return value
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := os.RemoveAll(home); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(home, 0o700); err != nil {
				t.Fatal(err)
			}
			nativeHome := test.nativeHome(t)
			marker := filepath.Join(root, "must-not-execute-"+test.name)
			command := run(t, home, nativeHome, marker)
			if test.mutate != nil {
				test.mutate(t)
			}
			output, err := command.CombinedOutput()
			if err == nil {
				t.Fatal("native-home trampoline accepted invalid authority")
			}
			if code := command.ProcessState.ExitCode(); code != 125 {
				t.Fatalf("native-home trampoline exit code = %d, want 125; output = %q", code, output)
			}
			if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("provider executed after native-home verification failure: %v", err)
			}
			if bytes.Contains(output, []byte(home)) {
				t.Fatalf("native-home failure exposed authority path: %q", output)
			}
		})
	}
	t.Run("opened directory owner differs from effective uid", func(t *testing.T) {
		effectiveUID := uint32(os.Geteuid())
		if effectiveUID == 0 {
			t.Skip("root execution cannot guarantee a distinct owner without changing a system directory")
		}

		var directoryPath string
		var openedStat syscall.Stat_t
		for _, candidate := range []string{"/", "/System", "/usr", "/var", "/private"} {
			var stat syscall.Stat_t
			if err := syscall.Stat(candidate, &stat); err != nil || stat.Uid == effectiveUID {
				continue
			}
			directory, err := os.Open(candidate)
			if err != nil {
				continue
			}
			err = syscall.Fstat(int(directory.Fd()), &openedStat)
			_ = directory.Close()
			if err != nil || openedStat.Uid == effectiveUID {
				continue
			}
			directoryPath = candidate
			break
		}
		if directoryPath == "" {
			t.Fatal("no readable bounded system directory has an owner distinct from the effective uid")
		}

		nativeHome := []string{
			directoryPath,
			strconv.FormatUint(uint64(openedStat.Dev), 10),
			strconv.FormatUint(openedStat.Ino, 10),
			strconv.FormatUint(uint64(effectiveUID), 10),
		}
		marker := filepath.Join(root, "must-not-execute-owner-mismatch")
		command := run(t, directoryPath, nativeHome, marker)
		output, err := command.CombinedOutput()
		if err == nil {
			t.Fatal("native-home trampoline accepted an opened directory with a mismatched owner uid")
		}
		if code := command.ProcessState.ExitCode(); code != 125 {
			t.Fatalf("native-home trampoline exit code = %d, want 125; output = %q", code, output)
		}
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("provider executed after native-home ownership verification failure: %v", err)
		}
		if bytes.Contains(output, []byte(directoryPath)) {
			t.Fatalf("native-home failure exposed authority path: %q", output)
		}
	})
}

func TestNewRunnerRejectsNilClock(t *testing.T) {
	if _, err := NewRunner(nil); err == nil {
		t.Fatal("NewRunner(nil) succeeded")
	}

	var clock *nilRunnerTestClock
	if _, err := NewRunner(clock); err == nil {
		t.Fatal("NewRunner(typed nil) succeeded")
	}
}

func TestRunnerExactArgvEnvironmentWorkingDirectoryAndStdin(t *testing.T) {
	startedAt := time.Date(2026, 7, 15, 10, 0, 0, 0, time.FixedZone("test", -7*60*60))
	endedAt := startedAt.Add(time.Second)
	clock := &runnerTestClock{times: []time.Time{startedAt, endedAt}}
	runner, err := NewRunner(clock)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("MULGAE_PROCESS_RUNNER_LEAK", "inherited-parent-value")
	workingDirectory := t.TempDir()
	input := []byte("copied stdin")
	literalArgument := "$(touch never-runs); * ; $HOME"
	request := newHelperRequest(
		t,
		workingDirectory,
		"record",
		[]string{"first", literalArgument},
		[]ports.EnvironmentVariable{mustEnvironment(t, "MULGAE_PROCESS_RUNNER_VALUE", "explicit-value")},
		input,
		processTestExecutionTimeout,
		1024,
		1024,
	)
	copy(input, []byte("mutated input"))

	observation := mustRun(t, runner, context.Background(), request)
	assertTermination(t, observation, ports.ProcessTerminationExited)
	assertExitCode(t, observation, 0)

	binary := helperBinary(t)
	want := fmt.Sprintf(
		"argv0=%q\nargs=%q\ncwd=%q\npwd=%q\nenv=%t:%q\nleaked=%q\nstdin=%q\n",
		binary,
		[]string{"first", literalArgument},
		workingDirectory,
		workingDirectory,
		true,
		"explicit-value",
		"",
		"copied stdin",
	)
	if got := string(observation.Stdout()); got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if got := observation.Stderr(); len(got) != 0 {
		t.Fatalf("stderr = %q, want empty", got)
	}
	if got := observation.StartedAt(); !got.Equal(startedAt.UTC()) || got.Location() != time.UTC {
		t.Fatalf("StartedAt() = %s (%s), want %s (UTC)", got, got.Location(), startedAt.UTC())
	}
	if got := observation.EndedAt(); !got.Equal(endedAt.UTC()) || got.Location() != time.UTC {
		t.Fatalf("EndedAt() = %s (%s), want %s (UTC)", got, got.Location(), endedAt.UTC())
	}
	receipt := observation.StdinWriteReceipt()
	if receipt.IntendedByteLength() != int64(len("copied stdin")) ||
		receipt.WrittenByteCount() != int64(len("copied stdin")) ||
		!receipt.Complete() ||
		receipt.SHA256() != runnerTestStdinDigest([]byte("copied stdin")) {
		t.Fatalf("stdin receipt = %#v", receipt)
	}
	if !observation.Valid() {
		t.Fatal("observation is invalid")
	}
}
func TestRunnerRejectsProviderPacketRequests(t *testing.T) {
	packet := runnerTestProviderPacket(t, []byte("packet"))
	binding, err := ports.NewTerminalProviderPacketBinding(packet)
	if err != nil {
		t.Fatal(err)
	}
	binary := helperBinary(t)
	request, err := ports.NewProviderTerminalProcessRequest(
		binary,
		[]string{binary, "-test.run=^TestRunnerHelperProcess$", "--", "exit-zero"},
		[]ports.EnvironmentVariable{
			mustEnvironment(t, "MULGAE_PROCESS_RUNNER_HELPER", "1"),
			mustEnvironment(t, "GOCOVERDIR", t.TempDir()),
		},
		t.TempDir(),
		binding,
		processTestExecutionTimeout,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newTestRunner(t).Run(context.Background(), request); err == nil {
		t.Fatal("Runner.Run() accepted provider packet request")
	}
}
func TestRunnerSeparatesStreamsAndDefensivelyCopiesObservation(t *testing.T) {
	runner := newTestRunner(t)
	request := newHelperRequest(t, t.TempDir(), "streams", nil, nil, nil, processTestExecutionTimeout, 1024, 1024)

	observation := mustRun(t, runner, context.Background(), request)
	assertTermination(t, observation, ports.ProcessTerminationExited)
	assertExitCode(t, observation, 0)
	if got := string(observation.Stdout()); got != "stdout" {
		t.Fatalf("stdout = %q, want %q", got, "stdout")
	}
	if got := string(observation.Stderr()); got != "stderr" {
		t.Fatalf("stderr = %q, want %q", got, "stderr")
	}

	stdout := observation.Stdout()
	stderr := observation.Stderr()
	stdout[0] = 'X'
	stderr[0] = 'Y'
	if got := string(observation.Stdout()); got != "stdout" {
		t.Fatalf("stdout changed through accessor: %q", got)
	}
	if got := string(observation.Stderr()); got != "stderr" {
		t.Fatalf("stderr changed through accessor: %q", got)
	}
	receipt := observation.StdinWriteReceipt()
	if receipt.IntendedByteLength() != 0 || receipt.WrittenByteCount() != 0 ||
		!receipt.Complete() || receipt.SHA256() != runnerTestStdinDigest(nil) {
		t.Fatalf("zero-length stdin receipt = %#v", receipt)
	}
}

func newTestRunner(t *testing.T) *Runner {
	t.Helper()
	runner, err := NewRunner(&runnerTestClock{times: []time.Time{time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)}})
	if err != nil {
		t.Fatal(err)
	}
	runner.probeInterval = 2 * time.Millisecond
	return runner
}

func newHelperRequest(
	t *testing.T,
	workingDirectory string,
	scenario string,
	arguments []string,
	environment []ports.EnvironmentVariable,
	stdin []byte,
	timeout time.Duration,
	_, _ int64,
) ports.ProcessRequest {
	t.Helper()
	binary := helperBinary(t)
	argv := []string{binary, "-test.run=^TestRunnerHelperProcess$", "--", scenario}
	argv = append(argv, arguments...)
	environment = append([]ports.EnvironmentVariable{
		mustEnvironment(t, "MULGAE_PROCESS_RUNNER_HELPER", "1"),
		mustEnvironment(t, "GOCOVERDIR", t.TempDir()),
	}, environment...)
	request, err := ports.NewProcessRequest(
		binary,
		argv,
		environment,
		workingDirectory,
		stdin,
		timeout,
	)
	if err != nil {
		t.Fatal(err)
	}
	return request
}
func runnerTestProviderPacket(t *testing.T, value []byte) ports.ProviderPacket {
	t.Helper()
	packet, err := ports.NewProviderPacket(value, runnerTestStdinDigest(value))
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func helperBinary(t *testing.T) string {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(binary)
}

func mustEnvironment(t *testing.T, name, value string) ports.EnvironmentVariable {
	t.Helper()
	variable, err := ports.NewEnvironmentVariable(name, value)
	if err != nil {
		t.Fatal(err)
	}
	return variable
}

func mustRun(t *testing.T, runner *Runner, ctx context.Context, request ports.ProcessRequest) ports.ProcessObservation {
	t.Helper()
	observation, err := runner.Run(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	return observation
}

type runnerResult struct {
	observation ports.ProcessObservation
	err         error
}

func runRunnerAsync(runner *Runner, ctx context.Context, request ports.ProcessRequest) <-chan runnerResult {
	done := make(chan runnerResult, 1)
	go func() {
		observation, err := runner.Run(ctx, request)
		done <- runnerResult{observation: observation, err: err}
	}()
	return done
}

func waitForRunnerResultAllowError(t *testing.T, done <-chan runnerResult) runnerResult {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(3 * time.Second):
		t.Fatal("runner did not return")
		return runnerResult{}
	}
}

func releaseHelper(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("release"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertTermination(t *testing.T, observation ports.ProcessObservation, want ports.ProcessTermination) {
	t.Helper()
	if got := observation.Termination(); got != want {
		t.Fatalf("termination = %q, want %q", got, want)
	}
	if !observation.Valid() {
		t.Fatalf("observation with termination %q is invalid", gotTermination(observation))
	}
}

func gotTermination(observation ports.ProcessObservation) ports.ProcessTermination {
	return observation.Termination()
}

func assertExitCode(t *testing.T, observation ports.ProcessObservation, want int) {
	t.Helper()
	got, ok := observation.ExitCode()
	if !ok || got != want {
		t.Fatalf("exit code = (%d, %t), want (%d, true)", got, ok, want)
	}
}

func runnerTestStdinDigest(value []byte) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("Mulgae-PROVIDER-STDIN/1"))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write(value)
	return hex.EncodeToString(hash.Sum(nil))
}
func assertZeroStdinReceipt(t *testing.T, observation ports.ProcessObservation) {
	t.Helper()
	receipt := observation.StdinWriteReceipt()
	if receipt.IntendedByteLength() != 0 || receipt.WrittenByteCount() != 0 ||
		!receipt.Complete() || receipt.SHA256() != runnerTestStdinDigest(nil) {
		t.Fatalf("zero-byte stdin receipt = %#v", receipt)
	}
}

func waitForFile(path string, timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	for {
		contents, err := os.ReadFile(path)
		if err == nil && len(bytes.TrimSpace(contents)) > 0 {
			return contents, nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for %s", path)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func helperArguments() []string {
	for index, argument := range os.Args {
		if argument == "--" && index+1 < len(os.Args) {
			return os.Args[index+1:]
		}
	}
	return nil
}

func TestRunnerHelperProcess(t *testing.T) {
	if os.Getenv("MULGAE_PROCESS_RUNNER_HELPER") != "1" {
		return
	}
	arguments := helperArguments()
	if len(arguments) == 0 {
		os.Exit(2)
	}
	switch arguments[0] {
	case "native-home-provider":
		if len(arguments) != 2 || os.WriteFile(arguments[1], []byte("executed"), 0o600) != nil {
			os.Exit(2)
		}
		os.Exit(0)
	case "record":
		stdin, err := io.ReadAll(os.Stdin)
		if err != nil {
			os.Exit(2)
		}
		workingDirectory, err := os.Getwd()
		if err != nil {
			os.Exit(2)
		}
		value, present := os.LookupEnv("MULGAE_PROCESS_RUNNER_VALUE")
		fmt.Fprintf(
			os.Stdout,
			"argv0=%q\nargs=%q\ncwd=%q\npwd=%q\nenv=%t:%q\nleaked=%q\nstdin=%q\n",
			os.Args[0],
			arguments[1:],
			workingDirectory,
			os.Getenv("PWD"),
			present,
			value,
			os.Getenv("MULGAE_PROCESS_RUNNER_LEAK"),
			stdin,
		)
		os.Exit(0)
	case "streams":
		fmt.Fprint(os.Stdout, "stdout")
		fmt.Fprint(os.Stderr, "stderr")
		os.Exit(0)
	case "exit-zero":
		os.Exit(0)
	default:
		os.Exit(2)
	}
}
