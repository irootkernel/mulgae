//go:build darwin && arm64

package composition

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"path/filepath"
	"runtime/debug"
	"strings"

	"testing"
	"time"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"

	"github.com/irootkernel/mulgae/internal/adapters/providercli"
	appconfig "github.com/irootkernel/mulgae/internal/app/config"

	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestMalformedProviderLaunchFailsWithoutPublicOutput(t *testing.T) {
	t.Parallel()
	for _, argv := range [][]string{
		{"mulgae", "__mulgae_cleanexec_v1", "relative"},
		{"mulgae", "__mulgae_paneexec_v1"},
		{"mulgae", "__mulgae_paneexec_v1", "relative"},
	} {
		var stdout, stderr bytes.Buffer
		exit := runWithSeams(argv, strings.NewReader(""), &stdout, &stderr, BuildOverrides{}, runtimeSeams{ctx: t.Context(), ambientSet: true})
		if exit != 10 || stdout.Len() != 0 || stderr.String() != "mulgae: provider launch boundary failed\n" {
			t.Fatalf("malformed launch %q: exit=%d, stdout=%q, stderr=%q", argv, exit, stdout.String(), stderr.String())
		}
	}
}

func TestPublicationArtifactRootUsesPrivateMulgaeNamespace(t *testing.T) {
	t.Parallel()
	projectPath := filepath.Join(t.TempDir(), "project")
	project, err := ports.NewAnchoredRoot(projectPath)
	if err != nil {
		t.Fatal(err)
	}
	root, err := publicationArtifactRoot(project)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(projectPath, ".mulgae"); root.String() != want {
		t.Fatalf("publication artifact root = %q, want %q", root.String(), want)
	}
}

func TestRunMCPUsesExplicitRootAndKeepsStdoutProtocolOnly(t *testing.T) {
	t.Parallel()
	root := canonicalTestTempDir(t)
	seams := sharedTestSeams(t, root)
	var stdout, stderr bytes.Buffer
	exit := runWithSeams([]string{"mulgae", "mcp", "--project-root", root}, strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "test"}, seams)
	if exit != 0 || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("MCP EOF = exit %d stdout %q stderr %q", exit, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	exit = runWithSeams([]string{"mulgae", "mcp", "--project-root", "relative"}, strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "test"}, seams)
	if exit != 2 || stdout.Len() != 0 || stderr.String() != "mulgae: usage: mulgae mcp [--project-root ABSOLUTE_PATH]\n" {
		t.Fatalf("MCP usage = exit %d stdout %q stderr %q", exit, stdout.String(), stderr.String())
	}

	file := filepath.Join(root, "not-a-directory")
	if err := os.WriteFile(file, []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	exit = runWithSeams([]string{"mulgae", "mcp", "--project-root", file}, strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "test"}, seams)
	if exit != 2 || stdout.Len() != 0 || stderr.String() != "mulgae: MCP project root is unavailable\n" {
		t.Fatalf("MCP file root = exit %d stdout %q stderr %q", exit, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	exit = runWithSeams([]string{"mulgae", "mcp", "--project-root", root}, strings.NewReader("{\n"), &stdout, &stderr, BuildOverrides{Version: "test"}, seams)
	if exit != 10 || stdout.Len() != 0 || stderr.String() != "mulgae: MCP transport failed\n" {
		t.Fatalf("MCP malformed input = exit %d stdout %q stderr %q", exit, stdout.String(), stderr.String())
	}
}

func TestRunMCPPublishesProductionToolSurface(t *testing.T) {
	t.Parallel()
	root := canonicalTestTempDir(t)
	seams := sharedTestSeams(t, root)
	reader, input := io.Pipe()
	responses := make(chan []byte, 3)
	done := make(chan int, 1)
	go func() {
		done <- runWithSeams([]string{"mulgae", "mcp", "--project-root", root}, reader, mcpCompositionWriter{responses}, io.Discard, BuildOverrides{Version: "test"}, seams)
	}()
	request := func(id int, method string) map[string]any {
		t.Helper()
		raw := `{"jsonrpc":"2.0","id":` + fmt.Sprint(id) + `,"method":"` + method + `","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}` + "\n"
		if _, err := io.WriteString(input, raw); err != nil {
			t.Fatal(err)
		}
		select {
		case response := <-responses:
			var decoded map[string]any
			if err := json.Unmarshal(response, &decoded); err != nil {
				t.Fatalf("decode MCP response %q: %v", response, err)
			}
			return decoded
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for production MCP response")
			return nil
		}
	}
	request(1, "server/discover")
	response := request(2, "tools/list")
	tools := response["result"].(map[string]any)["tools"].([]any)
	names := make([]string, 0, len(tools))
	for _, raw := range tools {
		names = append(names, raw.(map[string]any)["name"].(string))
	}
	if strings.Join(names, ",") != "await_review,cancel_review,get_context,get_run,inspect_review,list_findings,list_runs,preflight_review,run_review,start_review" {
		t.Fatalf("production MCP tools = %v", names)
	}
	response = request(3, "resources/templates/list")
	templates := response["result"].(map[string]any)["resourceTemplates"].([]any)
	var resourceURIs []string
	for _, template := range templates {
		resourceURIs = append(resourceURIs, template.(map[string]any)["uriTemplate"].(string))
	}
	wantResourceURIs := []string{
		"mulgae://runs/{run_id}/findings/{finding_id}/detail{?project_binding,publication_receipt,content_sha256,offset}",
		"mulgae://runs/{run_id}/findings/{finding_id}/evidence{?target_sha256,source_identity_sha256,evidence_index,project_binding,publication_receipt,content_sha256,offset}",
		"mulgae://runs/{run_id}/report{?role,project_binding,publication_receipt,content_sha256,offset}",
		"mulgae://runs/{run_id}/requirements/{requirement_id}{?project_binding,publication_receipt,content_sha256,offset}",
		"mulgae://runs/{run_id}/source-image{?source_identity_sha256,side,path,project_binding,publication_receipt,content_sha256,offset}",
	}
	if strings.Join(resourceURIs, "\n") != strings.Join(wantResourceURIs, "\n") {
		t.Fatalf("production MCP resource templates = %#v", templates)
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case exit := <-done:
		if exit != 0 {
			t.Fatalf("production MCP exit = %d", exit)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for production MCP shutdown")
	}
}

type mcpCompositionWriter struct{ responses chan<- []byte }

func (writer mcpCompositionWriter) Write(value []byte) (int, error) {
	writer.responses <- append([]byte(nil), value...)
	return len(value), nil
}

func TestProductionRunPolicyRejectsGrokArtistBeforeRuntimeConstruction(t *testing.T) {
	t.Parallel()
	roles, err := adapterconfig.CanonicalRolesConfigForUI(testRoleDefaults(), []string{"zcode", "grok"})
	if err != nil {
		t.Fatal(err)
	}
	roles.Artist.PrimaryProvider = "grok"
	raw := adapterconfig.Config{
		Version: adapterconfig.ConfigVersion, Project: adapterconfig.ProjectConfig{Name: "grok-artist", Kind: adapterconfig.ProjectKindUI},
		NativeUser: adapterconfig.NativeUserConfig{Home: "/Users/test"},
		Providers: adapterconfig.ProvidersConfig{
			ZCode: &adapterconfig.ZCodeProviderConfig{AppBundle: "/Applications/ZCode.app"},
			Grok:  &adapterconfig.GrokProviderConfig{Executable: "/bin/grok"},
		},
		Roles:      roles,
		Review:     adapterconfig.ReviewConfig{RequiredRoles: []string{"logic", "security", "maintainability", "product", "documentation", "testing"}, RequestChangesOn: []string{"high", "critical", "blocker"}},
		Validation: adapterconfig.ValidationConfig{Evidence: adapterconfig.EvidenceConfig{RequireVerifiedFor: []string{"high", "critical", "blocker"}}, Repair: adapterconfig.RepairConfig{Enabled: true, MaxAttempts: 1, SameProvider: true}},
		Resources:  adapterconfig.ResourcesConfig{MaxActiveLanes: 7, PrimaryRepairAttempts: 1, RoleMaxInvocations: 2, RunMaxInvocations: 14},
		CI:         adapterconfig.CIConfig{FailOnSeverity: []string{"high", "critical", "blocker"}, DegradedReviewFails: true},
	}
	resolved, err := appconfig.ResolveConfiguration(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, err = deriveProductionRunPolicy(resolved)
	var failure *domain.Failure
	if !errors.As(err, &failure) || failure.Class() != domain.FailureProviderUnavailable || failure.Reason() != "provider_capability_unsupported" {
		t.Fatalf("Grok artist failure = %#v, %v", failure, err)
	}
}

type reviewConfigMutatingAttestor struct {
	path    string
	mutated bool
}

func (attestor *reviewConfigMutatingAttestor) Attest(context.Context, ports.ConfigLocalityRequest) (ports.ConfigLocalityContext, error) {
	return ports.ConfigLocalityContext{}, nil
}
func (attestor *reviewConfigMutatingAttestor) Revalidate(context.Context, ports.ConfigLocalityRequest, ports.ConfigLocalityContext) error {
	if attestor.mutated {
		return nil
	}
	attestor.mutated = true
	return os.WriteFile(attestor.path, []byte("version: 3\n"), 0o600)
}

type recordingReviewSpawnVerifier struct{ called bool }

type writeFunc func([]byte) (int, error)

func (function writeFunc) Write(value []byte) (int, error) { return function(value) }

func (verifier *recordingReviewSpawnVerifier) VerifyProviderSpawn(context.Context, providercli.RuntimeDefinition) error {
	verifier.called = true
	return nil
}

func TestBuildIdentityFrom(t *testing.T) {
	t.Parallel()
	const commit = "0123456789abcdef0123456789abcdef01234567"
	release := &debug.BuildInfo{
		Main: debug.Module{Path: modulePath, Version: "v1.4.2"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: commit},
			{Key: "vcs.modified", Value: "false"},
		},
	}
	identity, err := buildIdentityFrom(release, "", "")
	if err != nil {
		t.Fatalf("release metadata rejected: %v", err)
	}
	if want := "mulgae"; identity.Product != want {
		t.Fatalf("product = %q, want %q", identity.Product, want)
	}
	if want := "v1.4.2"; identity.Version != want {
		t.Fatalf("version = %q, want %q", identity.Version, want)
	}
	if identity.VCSRevision != commit {
		t.Fatalf("VCS revision = %q, want %q", identity.VCSRevision, commit)
	}

	for name, info := range map[string]*debug.BuildInfo{
		"devel":              {Main: debug.Module{Path: modulePath, Version: "(devel)"}, Settings: release.Settings},
		"missing provenance": {Main: debug.Module{Path: modulePath, Version: "v1.4.2"}},
		"wrong module":       {Main: debug.Module{Path: "example.com/wrong", Version: "v1.4.2", Sum: "h1:sum"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := buildIdentityFrom(info, "", ""); err == nil {
				t.Fatal("production metadata accepted")
			}
		})
	}

	linked, err := buildIdentityFrom(
		&debug.BuildInfo{Main: debug.Module{Path: modulePath, Version: "(devel)"}},
		"v1.4.2",
		commit,
	)
	if err != nil {
		t.Fatalf("explicit linker metadata rejected: %v", err)
	}
	if linked != identity {
		t.Fatalf("linked identity = %#v, want %#v", linked, identity)
	}

	moduleRelease := &debug.BuildInfo{
		Main: debug.Module{Path: modulePath, Version: "v0.1.0", Sum: "h1:module-sum"},
	}
	moduleIdentity, err := buildIdentityFrom(moduleRelease, "", "")
	if err != nil {
		t.Fatalf("tagged module metadata rejected: %v", err)
	}
	if moduleIdentity.ModuleSum != "h1:module-sum" || moduleIdentity.VCSRevision != "" ||
		moduleIdentity.ImmutableReference() != "h1:module-sum" {
		t.Fatalf("tagged module identity = %#v", moduleIdentity)
	}
}

func TestStartupTempRootCanonicalizesDarwinEnvironmentValue(t *testing.T) {
	t.Parallel()
	root := canonicalTestTempDir(t)
	link := filepath.Join(canonicalTestTempDir(t), "temp-link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	got, err := startupTempRoot(envLookupMap(map[string]string{"TMPDIR": link + string(filepath.Separator)}))
	if err != nil {
		t.Fatal(err)
	}
	if got != root {
		t.Fatalf("startup temp root = %q, want %q", got, root)
	}

	got, err = startupTempRoot(envLookupMap(map[string]string{"TMPDIR": ""}))
	if err != nil {
		t.Fatal(err)
	}
	if got != "" {
		t.Fatalf("empty startup temp root = %q", got)
	}
}

func TestReviewCompositionPolicyReadFailuresFailClosed(t *testing.T) {
	t.Parallel()
	root, err := ports.NewAnchoredRoot(canonicalTestTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	reader, readerErr := gittarget.New(gittarget.NewExecRunner())
	if readerErr != nil {
		t.Fatal(readerErr)
	}
	_, err = resolveProductionRunPolicy(context.Background(), root, reader)
	var failure *domain.Failure
	if !errors.As(err, &failure) || failure.Class() != domain.FailureConfiguration {
		t.Fatalf("missing local configuration = %#v, want configuration failure", err)
	}
}
func TestProductionConfigCredentialFailuresRemainSecurityFailures(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, yaml, reason string
	}{
		{name: "credential key", yaml: "api_key: redacted\n", reason: string(adapterconfig.ReasonCredentialKeyDetected)},
		{name: "credential value", yaml: "note: \"Bearer abcdefghijklmnop\"\n", reason: string(adapterconfig.ReasonCredentialValueDetected)},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, admissionErr := adapterconfig.Decode([]byte(test.yaml))
			if admissionErr == nil {
				t.Fatal("credential-bearing configuration was accepted")
			}
			classified := productionConfigResolutionFailure(admissionErr)
			var failure *domain.Failure
			if !errors.As(classified, &failure) || failure.Class() != domain.FailureSecurityPolicy || failure.Reason() != test.reason {
				t.Fatalf("credential failure = %#v, want security/%s", classified, test.reason)
			}
		})
	}
}

func TestProviderSpawnRejectsConfigMutationAfterLocalityAttestation(t *testing.T) {
	t.Parallel()
	rootPath := canonicalTestTempDir(t)
	if err := os.Mkdir(filepath.Join(rootPath, ".mulgae"), 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(rootPath, ".mulgae", "config.yaml")
	if err := os.WriteFile(configPath, []byte(compositionProjectConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootPath, ".mulgae", "local.yaml"), []byte(compositionLocalConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := ports.NewAnchoredRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	source, err := adapterconfig.NewLocalConfigSource(root, false)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := source.Observation().Proof()
	if err != nil {
		t.Fatal(err)
	}
	request, err := ports.NewConfigLocalityRequest(root, proof, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	attestor := &reviewConfigMutatingAttestor{path: configPath}
	inner := &recordingReviewSpawnVerifier{}
	verifier := localitySpawnVerifier{inner: inner, source: source, attestor: attestor, request: request}
	if err := verifier.VerifyProviderSpawn(context.Background(), providercli.RuntimeDefinition{}); err == nil {
		t.Fatal("provider spawn accepted config mutation")
	}
	if !attestor.mutated || inner.called {
		t.Fatalf("mutated=%t inner_called=%t", attestor.mutated, inner.called)
	}
}

const compositionProjectConfig = `version: 5
project: {name: "project"}
providers: {grok: {}}
roles:
  logic: {enabled: true, primary_provider: "grok"}
  security: {enabled: false, primary_provider: "grok"}
  maintainability: {enabled: false, primary_provider: "grok"}
  product: {enabled: false, primary_provider: "grok"}
  documentation: {enabled: false, primary_provider: "grok"}
  testing: {enabled: false, primary_provider: "grok"}
review: {required_roles: ["logic"], request_changes_on: ["high", "critical", "blocker"]}
validation:
  evidence: {require_verified_for: ["high", "critical", "blocker"]}
  repair: {enabled: true, max_attempts: 1, same_provider: true}
resources: {max_active_lanes: 1, primary_repair_attempts: 1, role_max_invocations: 2, run_max_invocations: 2}
ci: {fail_on_severity: ["high", "critical", "blocker"], degraded_review_fails: true}
`

const compositionLocalConfig = `version: 5
native_user: {home: "/Users/test"}
providers:
  grok: {executable: "/bin/grok"}
`

type cleanupTrackingReviewerHome struct {
	ports.ReviewerHome
	closes  int
	onClose func() error
}

func (home *cleanupTrackingReviewerHome) Close() error {
	home.closes++
	if home.onClose != nil {
		return home.onClose()
	}
	return nil
}

type failingReviewRunService struct{ err error }

func (service failingReviewRunService) StartReviewRun(context.Context, reviewrun.Request, ports.AnchoredRoot) (reviewrun.RunResult, error) {
	return reviewrun.RunResult{}, service.err
}

type retainedLiveCleanupFailure struct {
	cause   error
	cleanup *reviewrun.LiveRunCleanup
}

func (failure retainedLiveCleanupFailure) Error() string { return "live cleanup pending" }
func (failure retainedLiveCleanupFailure) Unwrap() error { return failure.cause }
func (failure retainedLiveCleanupFailure) LiveCleanup() *reviewrun.LiveRunCleanup {
	return failure.cleanup
}

type failingReviewPreflightService struct{ err error }

func (service failingReviewPreflightService) PreflightReview(context.Context, reviewrun.Request, ports.AnchoredRoot) (reviewrun.PreflightResult, error) {
	return reviewrun.PreflightResult{}, service.err
}

func canonicalTestTempDir(t *testing.T) string {
	t.Helper()
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(path)
}
