//go:build darwin && arm64 && (live_e2e || vm_qualification || haepari_evidence || readcost)

package e2e

import (
	"context"
	"encoding/json"
	"os/exec"
	"slices"
	"testing"
	"time"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
)

func currentCommandResultContractURI(t *testing.T) string {
	t.Helper()
	return binaryfixture.CurrentCommandResultContractURI(t)
}

func commandEnvelopeHasReason(envelope commandEnvelope, code string) bool {
	return binaryfixture.CommandEnvelopeHasReason(envelope, code)
}

func snapshotTestTreeMaterial(t *testing.T, root string) map[string]string {
	t.Helper()
	return binaryfixture.SnapshotTestTreeMaterial(t, root)
}

func initializeOfflineProvidersForRoles(t *testing.T, binary, project string, environment []string, providers, roles, zcodeAppBundle string) {
	t.Helper()
	binaryfixture.InitializeOfflineProvidersForRoles(t, binary, project, environment, providers, roles, zcodeAppBundle)
}

func readRuntimeDiagnosticLog(t *testing.T, project, session, run string) []byte {
	t.Helper()
	return binaryfixture.ReadRuntimeDiagnosticLog(t, project, session, run)
}

type commandEnvelope = binaryfixture.CommandEnvelope

func initializeReviewGitRepository(t *testing.T, directory string) {
	t.Helper()
	binaryfixture.InitializeReviewGitRepository(t, directory)
}

const fakeZCodeReportTemplate = binaryfixture.FakeZCodeReportTemplate

func buildFakeZCode(t *testing.T, root, binary, launcher, logPath, mode string) {
	t.Helper()
	binaryfixture.BuildFakeZCode(t, root, binary, launcher, logPath, mode)
}

func fakeZCodeAppPaths(root string) (string, string, string) {
	return binaryfixture.FakeZCodeAppPaths(root)
}

func buildFakeZCodeWithBarrier(t *testing.T, root, binary, launcher, logPath, barrier string) {
	t.Helper()
	binaryfixture.BuildFakeZCodeWithBarrier(t, root, binary, launcher, logPath, barrier)
}

func buildFakeZCodeWithReport(t *testing.T, root, binary, launcher, logPath, mode, barrier, reportBody string) {
	t.Helper()
	binaryfixture.BuildFakeZCodeWithReport(t, root, binary, launcher, logPath, mode, barrier, reportBody)
}

func readFakeZCodeObservations(t *testing.T, path string) []binaryfixture.FakeZCodeObservation {
	t.Helper()
	return binaryfixture.ReadFakeZCodeObservations(t, path)
}

func fakeZCodeReviewObservations(t *testing.T, path string) []binaryfixture.FakeZCodeObservation {
	t.Helper()
	return binaryfixture.FakeZCodeReviewObservations(t, path)
}

func mustWriteTestFile(t *testing.T, path string, contents []byte) {
	t.Helper()
	binaryfixture.MustWriteTestFile(t, path, contents)
}

func runTestCommand(t *testing.T, directory, name string, arguments ...string) {
	t.Helper()
	binaryfixture.RunTestCommand(t, directory, name, arguments...)
}

func goBuildEnv(base []string) []string {
	return binaryfixture.GoBuildEnv(base)
}

func buildMulgaeBinary(t *testing.T, _ string) string {
	t.Helper()
	return binaryfixture.SharedBinary(t)
}

func integrationNativeHome(t *testing.T, binary string) string {
	t.Helper()
	return binaryfixture.IntegrationNativeHome(t, binary)
}

func readE2EConfig(t *testing.T, project string) adapterconfig.Config {
	t.Helper()
	return binaryfixture.ReadE2EConfig(t, project)
}

type binaryResult struct {
	stdout   []byte
	stderr   []byte
	exitCode int
}

type runningBinary struct {
	inner   *binaryfixture.RunningBinary
	command *exec.Cmd
}

func runMulgaeBinaryWithEnv(t *testing.T, binary, workingDirectory string, environment []string, arguments ...string) binaryResult {
	t.Helper()
	got := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, workingDirectory, environment, arguments...)
	return binaryResult{stdout: got.Stdout, stderr: got.Stderr, exitCode: got.ExitCode}
}

func startMulgaeBinaryWithEnv(t *testing.T, ctx context.Context, binary, workingDirectory string, environment []string, arguments ...string) *runningBinary {
	t.Helper()
	inner := binaryfixture.StartMulgaeBinaryWithEnv(t, ctx, binary, workingDirectory, environment, arguments...)
	return &runningBinary{inner: inner, command: inner.Command}
}

func waitMulgaeBinary(t *testing.T, running *runningBinary) binaryResult {
	t.Helper()
	if running == nil || running.inner == nil {
		t.Fatal("wait for nil Mulgae process")
	}
	got := binaryfixture.WaitMulgaeBinary(t, running.inner)
	return binaryResult{stdout: got.Stdout, stderr: got.Stderr, exitCode: got.ExitCode}
}

func assertSuccessfulConcurrentReview(t *testing.T, project string, result binaryResult) commandEnvelope {
	t.Helper()
	return binaryfixture.AssertSuccessfulConcurrentReview(t, project, binaryfixture.BinaryResult{
		Stdout:   result.stdout,
		Stderr:   result.stderr,
		ExitCode: result.exitCode,
	})
}

func isolatedMulgaeEnvWithController(t *testing.T, home, providerDirectory, controllerHome string) []string {
	t.Helper()
	return binaryfixture.IsolatedMulgaeEnvWithController(t, home, providerDirectory, controllerHome)
}

func withHaepariHome(environment []string, home string) []string {
	return binaryfixture.WithHaepariHome(environment, home)
}

func clearProviderBarrier(t *testing.T, barrier string) {
	t.Helper()
	binaryfixture.ClearProviderBarrier(t, barrier)
}

func canonicalTestTempDir(t *testing.T) string {
	t.Helper()
	return binaryfixture.CanonicalTestTempDir(t)
}

func assertNoProjectProviderLocks(t *testing.T, project string) {
	t.Helper()
	binaryfixture.AssertNoProjectProviderLocks(t, project)
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	return binaryfixture.RepositoryRoot(t)
}

func fakeZCodeObserverSocket(log string) string {
	return binaryfixture.FakeZCodeObserverSocket(log)
}

func startFakeZCodeObserver(t *testing.T, logPath, barrierPath string) {
	t.Helper()
	binaryfixture.StartFakeZCodeObserver(t, logPath, barrierPath)
}

type coordinationMCP struct {
	inner *binaryfixture.CoordinationMCP
}

func startCoordinationMCP(t *testing.T, ctx context.Context, binary, project string, environment []string) *coordinationMCP {
	t.Helper()
	return &coordinationMCP{inner: binaryfixture.StartCoordinationMCP(t, ctx, binary, project, environment)}
}

func (client *coordinationMCP) rpc(method string, params any) (json.RawMessage, error) {
	return client.inner.RPC(method, params)
}

func (client *coordinationMCP) tool(name string, arguments any) (map[string]any, error) {
	return client.inner.Tool(name, arguments)
}

var runsPathOnly = binaryfixture.RunsPathOnly

type runsFixture struct {
	t      *testing.T
	source string
	binary string
	native string
}

type runsEnvelope = binaryfixture.RunsEnvelope

func (fixture runsFixture) inner() binaryfixture.RunsFixture {
	return binaryfixture.RunsFixture{T: fixture.t, Source: fixture.source, Binary: fixture.binary, Native: fixture.native}
}

func (fixture runsFixture) provider(providers, mode, barrier string) ([]string, string) {
	fixture.t.Helper()
	return fixture.inner().Provider(providers, mode, barrier)
}

func decodeRuns(t *testing.T, result binaryResult) runsEnvelope {
	t.Helper()
	return binaryfixture.DecodeRuns(t, binaryfixture.BinaryResult{Stdout: result.stdout, Stderr: result.stderr, ExitCode: result.exitCode})
}

func (fixture runsFixture) list(project string, arguments ...string) runsEnvelope {
	fixture.t.Helper()
	return fixture.inner().List(project, arguments...)
}

func (fixture runsFixture) review(project string, environment []string, exit int, arguments ...string) string {
	fixture.t.Helper()
	return fixture.inner().Review(project, environment, exit, arguments...)
}

func gitText(t *testing.T, directory string, arguments ...string) string {
	t.Helper()
	return binaryfixture.GitText(t, directory, arguments...)
}

func commitReviewTarget(t *testing.T, project string) {
	t.Helper()
	binaryfixture.CommitReviewTarget(t, project)
}

func waitForBarrier(t *testing.T, barrier string) {
	t.Helper()
	binaryfixture.WaitForBarrier(t, barrier)
}

func releaseProviderBarrier(t *testing.T, barrier string) {
	t.Helper()
	binaryfixture.ReleaseProviderBarrier(t, barrier)
}

func interruptQueuedReview(t *testing.T, binary, project string, environment []string, holderExit int, target ...string) string {
	t.Helper()
	return binaryfixture.InterruptQueuedReview(t, binary, project, environment, holderExit, target...)
}

func killReviewAtBarrier(t *testing.T, binary, project string, environment []string, barrier string, target ...string) string {
	t.Helper()
	return binaryfixture.KillReviewAtBarrier(t, binary, project, environment, barrier, target...)
}

const contextRefsSentinel = binaryfixture.ContextRefsSentinel
const contextRefsReport = binaryfixture.ContextRefsReport

func contextRefsSequence(prefix string, count int) []string {
	return binaryfixture.ContextRefsSequence(prefix, count)
}

func contextRefsFlags(values []string) []string {
	return binaryfixture.ContextRefsFlags(values)
}

func ambientDocument(refs []any) string {
	return binaryfixture.AmbientDocument(refs)
}

func withAmbient(environment []string, value string) []string {
	return append(slices.Clone(environment), "AQUARIUM_CONTEXT="+value)
}

func scanSentinels(t *testing.T, label string, outputs ...[]byte) {
	t.Helper()
	binaryfixture.ScanSentinels(t, label, outputs...)
}

type observedReviewSetup struct {
	binary      string
	source      string
	environment func(providers string) []string
	lockStates  func(ctx context.Context) ([]string, []byte)
	onHeld      func(document []byte)
	statusFloor time.Duration
	runsFloor   time.Duration
}

func observedReviewScenario(t *testing.T, setup observedReviewSetup) {
	t.Helper()
	binaryfixture.ObservedReviewScenario(t, binaryfixture.ObservedReviewSetup{
		Binary:      setup.binary,
		Source:      setup.source,
		Environment: setup.environment,
		LockStates:  setup.lockStates,
		OnHeld:      setup.onHeld,
		StatusFloor: setup.statusFloor,
		RunsFloor:   setup.runsFloor,
	})
}
