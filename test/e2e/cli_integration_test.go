//go:build darwin && arm64

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"testing"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
)

const productName = "mulgae"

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

func environmentValue(t *testing.T, environment []string, name string) string {
	t.Helper()
	return binaryfixture.EnvironmentValue(t, environment, name)
}

func initializeOfflineProviders(t *testing.T, binary, project string, environment []string, providers, zcodeAppBundle string) {
	t.Helper()
	binaryfixture.InitializeOfflineProviders(t, binary, project, environment, providers, zcodeAppBundle)
}

func initializeOfflineProvidersForRoles(t *testing.T, binary, project string, environment []string, providers, roles, zcodeAppBundle string) {
	t.Helper()
	binaryfixture.InitializeOfflineProvidersForRoles(t, binary, project, environment, providers, roles, zcodeAppBundle)
}

func dumpRuntimeDiagnostics(t *testing.T, project string, envelope commandEnvelope) {
	t.Helper()
	binaryfixture.DumpRuntimeDiagnostics(t, project, envelope)
}

func readRuntimeDiagnosticLog(t *testing.T, project, session, run string) []byte {
	t.Helper()
	return binaryfixture.ReadRuntimeDiagnosticLog(t, project, session, run)
}

func assertRuntimeDiagnosticStatus(t *testing.T, project, session, run string, wantState domain.RunState, wantP2 string) {
	t.Helper()
	binaryfixture.AssertRuntimeDiagnosticStatus(t, project, session, run, wantState, wantP2)
}

type commandRoleReportURI = binaryfixture.CommandRoleReportURI
type commandEnvelope = binaryfixture.CommandEnvelope
type manifestRoleReport = binaryfixture.ManifestRoleReport

type publishedRoleReport struct {
	transport        string
	providerInstance string
	content          string
}

func readManifestRoleReports(t *testing.T, project string, envelope commandEnvelope) []manifestRoleReport {
	t.Helper()
	return binaryfixture.ReadManifestRoleReports(t, project, envelope)
}

func assertPublishedRoleReports(t *testing.T, project string, envelope commandEnvelope, want map[string]publishedRoleReport) {
	t.Helper()
	converted := make(map[string]binaryfixture.PublishedRoleReport, len(want))
	for role, report := range want {
		converted[role] = binaryfixture.PublishedRoleReport{
			Transport:        report.transport,
			ProviderInstance: report.providerInstance,
			Content:          report.content,
		}
	}
	binaryfixture.AssertPublishedRoleReports(t, project, envelope, converted)
}

func assertCommandRoleReportInventory(t *testing.T, project string, envelope commandEnvelope) {
	t.Helper()
	binaryfixture.AssertCommandRoleReportInventory(t, project, envelope)
}

type fakeZCodeObservation = binaryfixture.FakeZCodeObservation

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

func buildFakeZCodeFixture(t *testing.T, root, binary, launcher, logPath, mode, barrier, reportBody string, journal bool) {
	t.Helper()
	binaryfixture.BuildFakeZCodeFixture(t, root, binary, launcher, logPath, mode, barrier, reportBody, journal)
}

func installFakeZCodeFixture(t *testing.T, root, binary, launcher, logPath, mode, barrier, reportBody string, journal bool) {
	t.Helper()
	binaryfixture.InstallFakeZCodeFixture(t, root, binary, launcher, logPath, mode, barrier, reportBody, journal)
}

func buildFakeHerdrCore(t *testing.T, root, path, socket, paneObservation string) {
	t.Helper()
	binaryfixture.BuildFakeHerdrCore(t, root, path, socket, paneObservation)
}

func readFakeZCodeObservations(t *testing.T, path string) []fakeZCodeObservation {
	t.Helper()
	return binaryfixture.ReadFakeZCodeObservations(t, path)
}

func fakeZCodeReviewObservations(t *testing.T, path string) []fakeZCodeObservation {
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

func assertNullResultFields(t *testing.T, result map[string]json.RawMessage, fields []string) {
	t.Helper()
	binaryfixture.AssertNullResultFields(t, result, fields)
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

func mustAssetID(t *testing.T, value string) ports.AssetID {
	t.Helper()
	id, err := ports.ParseAssetID(value)
	if err != nil {
		t.Fatalf("parse asset ID %q: %v", value, err)
	}
	return id
}

func terminalLF(value []byte) []byte {
	return append(bytes.TrimRight(append([]byte(nil), value...), "\n"), '\n')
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

func runMulgaeBinary(t *testing.T, binary, workingDirectory string, arguments ...string) binaryResult {
	t.Helper()
	got := binaryfixture.RunMulgaeBinary(t, binary, workingDirectory, arguments...)
	return binaryResult{stdout: got.Stdout, stderr: got.Stderr, exitCode: got.ExitCode}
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

func isolatedMulgaeEnv(t *testing.T) []string {
	t.Helper()
	return binaryfixture.IsolatedMulgaeEnv(t)
}

func isolatedMulgaeEnvWith(t *testing.T, home, providerDirectory string) []string {
	t.Helper()
	return binaryfixture.IsolatedMulgaeEnvWith(t, home, providerDirectory)
}

func isolatedMulgaeEnvWithController(t *testing.T, home, providerDirectory, controllerHome string) []string {
	t.Helper()
	return binaryfixture.IsolatedMulgaeEnvWithController(t, home, providerDirectory, controllerHome)
}

func sharedMulgaeProcessEnv(t *testing.T, home, providerDirectory, runtimeRoot string, useXDG bool) []string {
	t.Helper()
	return binaryfixture.SharedMulgaeProcessEnv(t, home, providerDirectory, runtimeRoot, useXDG)
}

func withHaepariHome(environment []string, home string) []string {
	return binaryfixture.WithHaepariHome(environment, home)
}

func uniqueStrings(values ...string) []string {
	return binaryfixture.UniqueStrings(values...)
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

func assertNoGlobalProviderLockNamespace(t *testing.T, runtimeRoot string, useXDG bool) {
	t.Helper()
	binaryfixture.AssertNoGlobalProviderLockNamespace(t, runtimeRoot, useXDG)
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	return binaryfixture.RepositoryRoot(t)
}

type compositionProjectReader struct {
	commit  ports.GitObjectID
	readErr error
	reads   int
}

func (reader *compositionProjectReader) ResolveCommit(context.Context, ports.AnchoredRoot, string) (ports.GitObjectID, error) {
	return reader.commit, nil
}

func (reader *compositionProjectReader) ReadFileAtCommit(context.Context, ports.AnchoredRoot, ports.GitObjectID, ports.SafeRelativePath) ([]byte, error) {
	reader.reads++
	return nil, reader.readErr
}

func fakeZCodeObserverSocket(log string) string {
	return binaryfixture.FakeZCodeObserverSocket(log)
}

func startFakeZCodeObserver(t *testing.T, logPath, barrierPath string) {
	t.Helper()
	binaryfixture.StartFakeZCodeObserver(t, logPath, barrierPath)
}

func logFakeProviderPanic(t *testing.T, project string) {
	t.Helper()
	binaryfixture.LogFakeProviderPanic(t, project)
}
