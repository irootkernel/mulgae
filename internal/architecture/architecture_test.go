package architecture

import (
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const modulePath = "github.com/irootkernel/mulgae/"

func TestZCodeDesktopInternalsAreCompanionOwned(t *testing.T) {
	root := repositoryRoot(t)
	for _, name := range []string{
		"zcode_protocol.go", "zcode_account.go", "zcode_keychain.go",
		"zcode_protocol_test.go", "zcode_account_test.go", "zcode_keychain_live_test.go", "zcode_live_protocol_test.go",
	} {
		path := filepath.Join(root, "internal", "adapters", "providercli", name)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("retired adapter %s remains: %v", name, err)
		}
	}
	for _, directory := range []string{"internal/adapters/environment", "internal/adapters/providercli", "internal/app/reviewrun", "internal/app/doctor", "internal/composition"} {
		err := filepath.WalkDir(filepath.Join(root, directory), func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			source, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, internal := range []string{
				"Contents/MacOS/ZCode", "Contents/Resources/glm/", "Contents/Resources/zcode/", "zcode.cjs", "app.asar",
				"zcode-builtin.json", "Info.plist", "CFBundleShortVersionString", "enc:v2:os", "keyring", "setting.json", "credentials.json",
			} {
				if strings.Contains(string(source), internal) {
					t.Errorf("%s couples to ZCode Desktop internals via %q", entry.Name(), internal)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestProductionDependencyDirection(t *testing.T) {
	root := repositoryRoot(t)
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if hasBuildIgnoreConstraint(source) {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, source, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if strings.HasPrefix(rel, "internal/domain/") && (strings.HasPrefix(importPath, modulePath) || importPath == "unsafe" || importPath == "C") {
				t.Errorf("%s imports forbidden domain dependency %q", rel, importPath)
			}
			if strings.HasPrefix(rel, "internal/ports/") && (strings.Contains(importPath, "/internal/app/") || strings.Contains(importPath, "/internal/adapters/") || strings.Contains(importPath, "/internal/entrypoint/")) {
				t.Errorf("%s imports outward dependency %q", rel, importPath)
			}
			if strings.HasPrefix(rel, "internal/app/") && (strings.Contains(importPath, "/internal/adapters/") || strings.Contains(importPath, "/internal/builtin")) {
				t.Errorf("%s imports outward dependency %q", rel, importPath)
			}
			if (strings.HasPrefix(rel, "internal/domain/") || strings.HasPrefix(rel, "internal/app/")) && isAdapterCapabilityImport(importPath) {
				t.Errorf("%s imports adapter capability %q", rel, importPath)
			}
			if strings.HasPrefix(rel, "internal/adapters/") && strings.Contains(importPath, "/internal/entrypoint/") {
				t.Errorf("%s imports entrypoint %q", rel, importPath)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestMCPContractProjectionOwnership(t *testing.T) {
	root := repositoryRoot(t)
	composition, err := os.ReadFile(filepath.Join(root, "internal", "composition", "mcp_backend.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		"crypto/sha256",
		"net/url",
		"func parseMCPResourceURI",
		"func chunkMCPResource",
		"func validateMCPPublicationPair",
	} {
		if strings.Contains(string(composition), forbidden) {
			t.Errorf("composition owns MCP contract token %q", forbidden)
		}
	}
	for path, required := range map[string][]string{
		filepath.Join(root, "internal", "entrypoint", "mcp", "resources.go"): {
			"func ParseResourceURI",
		},
		filepath.Join(root, "internal", "entrypoint", "mcp", "projection.go"): {
			"func ProjectRunStatus", "func ProjectInspection",
		},
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, token := range required {
			if !strings.Contains(string(data), token) {
				t.Errorf("%s missing MCP contract owner %q", path, token)
			}
		}
	}
}

func hasBuildIgnoreConstraint(source []byte) bool {
	for _, line := range strings.Split(string(source), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "package ") {
			return false
		}
		if trimmed == "//go:build ignore" {
			return true
		}
	}
	return false
}

func isAdapterCapabilityImport(importPath string) bool {
	lower := strings.ToLower(importPath)
	return importPath == "os" || importPath == "os/exec" ||
		importPath == "github.com/spf13/cobra" || strings.HasSuffix(lower, "/cobra") ||
		strings.Contains(lower, "yaml") || strings.Contains(lower, "jsonschema")
}

func TestBuildIgnoreConstraintDetection(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name   string
		source string
		want   bool
	}{
		{name: "build ignore", source: "//go:build ignore\n\npackage generate\n", want: true},
		{name: "ordinary build tag", source: "//go:build darwin\n\npackage platform\n", want: false},
		{name: "late text", source: "package example\n\n//go:build ignore\n", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := hasBuildIgnoreConstraint([]byte(test.source)); got != test.want {
				t.Fatalf("hasBuildIgnoreConstraint() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestAdapterCapabilityImportClassification(t *testing.T) {
	t.Parallel()

	for _, importPath := range []string{"os", "os/exec", "github.com/spf13/cobra", "gopkg.in/yaml.v3", "github.com/santhosh-tekuri/jsonschema/v5"} {
		if !isAdapterCapabilityImport(importPath) {
			t.Errorf("adapter capability import %q was not rejected", importPath)
		}
	}
	for _, importPath := range []string{"context", "encoding/json", modulePath + "internal/domain"} {
		if isAdapterCapabilityImport(importPath) {
			t.Errorf("core-safe import %q was rejected", importPath)
		}
	}
}

func TestTestTierNaming(t *testing.T) {
	root := repositoryRoot(t)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || !strings.HasPrefix(function.Name.Name, "Test") {
				continue
			}
			name := function.Name.Name
			if (strings.Contains(name, "Integration") && !strings.HasPrefix(name, "TestIntegration")) || (strings.Contains(name, "E2E") && !strings.HasPrefix(name, "TestE2E")) {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s: %s does not use a tier prefix", rel, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRootGoSurface(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(repositoryRoot(t), "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || filepath.Base(files[0]) != "main.go" {
		t.Fatalf("root Go files = %v, want only main.go", files)
	}
}

var makeReleaseVersion = regexp.MustCompile(`(?m)^RELEASE_VERSION := (v[0-9]+\.[0-9]+\.[0-9]+)$`)

func TestMakefileContract(t *testing.T) {
	root := repositoryRoot(t)
	data, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	lines := strings.Split(text, "\n")

	rule := func(target string) (string, string) {
		t.Helper()
		matches := func(line string) bool { return strings.HasPrefix(line, target+":") }
		start := slices.IndexFunc(lines, matches)
		if start < 0 {
			t.Fatalf("Makefile missing target %s", target)
		}
		if slices.ContainsFunc(lines[start+1:], matches) {
			t.Fatalf("Makefile defines target %s more than once", target)
		}
		end := start + 1
		for end < len(lines) {
			line := lines[end]
			continued := end > start+1 && strings.HasSuffix(lines[end-1], "\\")
			if !continued && line != "" && !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, "#") {
				break
			}
			end++
		}
		return lines[start], strings.Join(lines[start+1:end], "\n")
	}
	for _, target := range []string{
		"test", "test-prepare", "test-unit", "test-int", "test-binary-fixture",
		"test-e2e", "test-e2e-system", "test-deploy", "test-deploy-int", "test-deploy-e2e",
		"test-zcode-extended", "test-grok", "test-mcp-clients", "test-herdr",
	} {
		rule(target)
	}
	if !slices.Contains(lines, ".NOTPARALLEL:") {
		t.Fatal("Makefile missing .NOTPARALLEL: serialization guard")
	}
	for _, target := range []string{"test-e2e", "test-e2e-system", "test-zcode-extended", "test-grok", "test-mcp-clients"} {
		header, recipe := rule(target)
		first, _, _ := strings.Cut(recipe, "\n")
		if strings.TrimRight(header, " \t") != target+":" || first != "\t@$(validate_installed_test_inputs)" {
			t.Errorf("%s must have no prerequisites and validate sealed installed inputs before any workload", target)
		}
	}
	for _, retired := range []string{"test-offline", "test-release", "test-e2e-opt-in", "test-agy"} {
		if slices.ContainsFunc(lines, func(line string) bool {
			header, tail, ok := strings.Cut(line, ":")
			return ok && !strings.HasPrefix(line, "\t") && !strings.HasPrefix(tail, "=") &&
				!strings.ContainsAny(header, "#=") && slices.Contains(strings.Fields(header), retired)
		}) || strings.Contains(text, "$(MAKE) "+retired) {
			t.Errorf("Makefile still defines or calls retired or reserved target %s", retired)
		}
	}

	_, prepareRecipe := rule("test-prepare")
	for _, required := range []string{"$(MAKE) fmt-check", "--allow-parallel-runners"} {
		if !strings.Contains(prepareRecipe, required) {
			t.Errorf("test-prepare missing read-only/concurrency token %q", required)
		}
	}
	for _, mutating := range []string{"$(MAKE) fmt\n", "$(MAKE) generate"} {
		if strings.Contains(prepareRecipe, mutating) {
			t.Errorf("test-prepare must remain read-only on tracked files; found %q", strings.TrimSpace(mutating))
		}
	}

	gaoriData, err := os.ReadFile(filepath.Join(root, ".gaori", "tester.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(gaoriData), "\n  offline:\n") || strings.Contains(string(gaoriData), "test-offline") ||
		strings.Contains(string(gaoriData), "\n  release:\n") || strings.Contains(string(gaoriData), "test-release") {
		t.Fatal(".gaori/tester.yaml still references retired or reserved offline/release target")
	}
	for _, target := range []string{"test-unit", "test-int", "test-deploy-int"} {
		_, recipe := rule(target)
		if !strings.Contains(recipe, "test -p 1 ") {
			t.Errorf("%s does not serialize package execution", target)
		}
		if !strings.Contains(recipe, "env ") || !strings.Contains(recipe, "$(NO_NETWORK_ENV)") {
			t.Errorf("%s does not enforce hermetic NO_NETWORK_ENV", target)
		}
	}

	if !makeReleaseVersion.Match(data) {
		t.Fatal("Makefile does not declare a valid RELEASE_VERSION := v<major>.<minor>.<patch>")
	}
	const version = "main.buildVersion=$(RELEASE_VERSION)"
	_, binaryFixture := rule("test-binary-fixture")
	for _, token := range []string{
		version, "main.buildRevision=$$release_commit", `-ldflags "$$release_ldflags"`,
		"-tags=releasecheck", "MULGAE_RELEASE_BINARY", "MULGAE_RELEASE_GOBIN",
		`MULGAE_RELEASE_VERSION="$(RELEASE_VERSION)"`, "MULGAE_RELEASE_REVISION", "./internal/releasecheck",
	} {
		if !strings.Contains(binaryFixture, token) {
			t.Errorf("test-binary-fixture missing installation-contract token %q", token)
		}
	}
	for _, tc := range []struct{ name, revision string }{
		{"test-e2e-system", "$$MULGAE_E2E_COMMIT"},
		{"test-zcode-extended", "$$zcode_ext_commit"},
		{"test-grok", "$$grok_commit"},
		{"test-mcp-clients", "$$mcp_commit"},
	} {
		_, recipe := rule(tc.name)
		if !slices.ContainsFunc(strings.Split(recipe, "\n"), func(line string) bool {
			return strings.Contains(line, "-ldflags ") && strings.Contains(line, version) &&
				strings.Contains(line, "main.buildRevision="+tc.revision)
		}) {
			t.Errorf("%s must pass release version and source revision to -ldflags", tc.name)
		}
	}

	for _, zcodeTarget := range []string{"test-e2e-system", "test-zcode-extended"} {
		_, e2e := rule(zcodeTarget)
		for _, required := range []string{"zcode_app=", `test -d "$$zcode_app"`} {
			if !strings.Contains(e2e, required) {
				t.Errorf("%s missing ZCode app prerequisite %q", zcodeTarget, required)
			}
		}
		for _, forbidden := range []string{"Contents/MacOS/", "Contents/Resources/", "MULGAE_LIVE_CODEX_BIN", "MULGAE_E2E_CODEX_HOME", "MULGAE_E2E_CODEX_FALLBACK_HOME"} {
			if strings.Contains(e2e, forbidden) {
				t.Errorf("%s still requires retired launch token %q", zcodeTarget, forbidden)
			}
		}
		if strings.Contains(e2e, "$(MAKE) test-grok") {
			t.Fatalf("%s still nests the standalone Grok review target", zcodeTarget)
		}
	}

	_, herdr := rule("test-herdr")
	for _, required := range []string{
		"-tags=live_herdr", "./internal/adapters/herdr",
		"test-herdr requires an executable hc/herdr-core binary",
	} {
		if !strings.Contains(herdr, required) {
			t.Errorf("test-herdr missing required token %q", required)
		}
	}
}

func TestMakefileInstalledBinaryProvenance(t *testing.T) {
	root := repositoryRoot(t)
	makeBinary, err := exec.LookPath("make")
	if err != nil {
		t.Fatal(err)
	}
	scratch := t.TempDir()
	fakeGo := filepath.Join(scratch, "go")
	binary := filepath.Join(scratch, "installed mulgae")
	manifest := filepath.Join(scratch, "candidate.json")
	probe := filepath.Join(scratch, "probe.mk")
	for path, contents := range map[string]string{
		fakeGo:   "#!/bin/sh\nexit 0\n",
		binary:   "#!/bin/sh\nexit 99\n",
		manifest: "{\"source\":\"sealed fixture\"}\n",
		probe:    "installed-input-check:\n\t@$(validate_installed_test_inputs)\n",
	} {
		if err := os.WriteFile(path, []byte(contents), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const source = "0123456789012345678901234567890123456789"
	inputs := []string{
		"MULGAE_TEST_INSTALLED_BINARY=" + binary,
		"MULGAE_TEST_SOURCE_COMMIT=" + source,
		"MULGAE_TEST_PREPARED_MANIFEST=" + manifest,
	}
	run := func(t *testing.T, target string, values []string) (string, error) {
		t.Helper()
		args := []string{"--no-print-directory", "-f", filepath.Join(root, "Makefile"),
			"-f", probe, "GO=" + fakeGo, "MAKE=/usr/bin/false", target}
		cmd := exec.Command(makeBinary, args...)
		cmd.Dir = root
		for _, entry := range os.Environ() {
			name, _, _ := strings.Cut(entry, "=")
			if name != "MULGAE_TEST_INSTALLED_BINARY" && name != "MULGAE_TEST_SOURCE_COMMIT" &&
				name != "MULGAE_TEST_PREPARED_MANIFEST" && name != "MAKEFLAGS" && name != "MFLAGS" {
				cmd.Env = append(cmd.Env, entry)
			}
		}
		cmd.Env = append(cmd.Env, values...)
		output, runErr := cmd.CombinedOutput()
		return string(output), runErr
	}
	for _, tc := range []struct {
		name   string
		values []string
	}{
		{"source-without-binary", []string{inputs[1]}},
		{"manifest-without-binary", []string{inputs[2]}},
		{"binary-without-manifest", inputs[:2]},
		{"invalid-source", []string{inputs[0], "MULGAE_TEST_SOURCE_COMMIT=not-a-commit", inputs[2]}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output, err := run(t, "installed-input-check", tc.values)
			if err == nil || !strings.Contains(output, "invalid installed-test inputs") {
				t.Fatalf("unsafe installed inputs were not refused: err=%v output=%s", err, output)
			}
		})
	}
	t.Run("normal-build-inputs", func(t *testing.T) {
		output, err := run(t, "installed-input-check", nil)
		if err != nil || strings.Contains(output, "[installed-test]") {
			t.Fatalf("ordinary build acquired installed-binary inputs: err=%v output=%s", err, output)
		}
	})
	t.Run("sealed-input-provenance", func(t *testing.T) {
		output, err := run(t, "installed-input-check", inputs)
		if err != nil || !strings.Contains(output, "supplied_source_commit="+source) ||
			!strings.Contains(output, binary) || !strings.Contains(output, manifest) {
			t.Fatalf("installed input provenance missing: err=%v output=%s", err, output)
		}
		for _, path := range []string{binary, manifest} {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(output, fmt.Sprintf("%x", sha256.Sum256(data))) {
				t.Fatalf("installed input hash missing for %s: %s", path, output)
			}
		}
	})
	for _, aggregateGate := range []string{"test", "test-deploy", "test-deploy-e2e"} {
		t.Run(aggregateGate+"-refuses-overrides", func(t *testing.T) {
			output, err := run(t, aggregateGate, inputs)
			if err == nil || !strings.Contains(output, "make "+aggregateGate+" refuses installed-binary overrides") {
				t.Fatalf("%s accepted external inputs: err=%v output=%s", aggregateGate, err, output)
			}
		})
	}
}

func TestMakefileOfflineAndFullGateOrchestration(t *testing.T) {
	root := repositoryRoot(t)
	makeBinary, err := exec.LookPath("make")
	if err != nil {
		t.Fatal(err)
	}
	fixtures := t.TempDir()
	fakeGo := writeReleaseGateFakeGo(t, fixtures)
	fakeMake := filepath.Join(fixtures, "fake-make")
	fakeMakeScript := `#!/bin/sh
printf 'make:%s\n' "$@" >> "$FAKE_STAGE_TRACE" || exit 18
[ "$#" -eq 1 ] || exit 19
[ "$1" != "$FAKE_MAKE_FAIL_TARGET" ] || exit 17
case "$FAKE_STAGE_GATE:$1" in
	test:test-e2e|test-deploy:test-deploy-e2e)
		exec "$REAL_MAKE" --no-print-directory -f "$MAKEFILE_PATH" "MAKE=$0" "GO=$FAKE_GO" "$1" ;;
	test:test-prepare|test:test-unit|test:test-int|test:test-e2e-system|\
	test-e2e:test-e2e-system|\
	test-e2e-system:test-binary-fixture|test-e2e-system:test-vm-contract|test-e2e-system:test-vm-driver-compile|\
	test-deploy:test-deploy-int|test-deploy:test-zcode-extended|test-deploy:test-grok|test-deploy:test-mcp-clients|\
	test-deploy-e2e:test-zcode-extended|test-deploy-e2e:test-grok|test-deploy-e2e:test-mcp-clients|\
	test-grok:test-herdr)
		exit 0 ;;
esac
exit 19
`
	if err := os.WriteFile(fakeMake, []byte(fakeMakeScript), 0o700); err != nil {
		t.Fatal(err)
	}
	appBundle := filepath.Join(fixtures, "ZCode.app")
	if err := os.Mkdir(appBundle, 0o700); err != nil {
		t.Fatal(err)
	}
	grok := filepath.Join(fixtures, "grok")
	if err := os.WriteFile(grok, []byte("#!/bin/sh\nexit 99\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	grok, err = filepath.EvalSymlinks(grok)
	if err != nil {
		t.Fatal(err)
	}
	sealedBinary := filepath.Join(fixtures, "sealed-mulgae")
	if err := os.WriteFile(sealedBinary, []byte("#!/bin/sh\nexit 99\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	sealedManifest := filepath.Join(fixtures, "sealed-manifest.json")
	if err := os.WriteFile(sealedManifest, []byte("{\"source\":\"sealed\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Observe native mktemp allocations without changing their arguments or chosen parent.
	shimDir := filepath.Dir(fakeGo)
	mktemp := `#!/bin/sh
created=$(/usr/bin/mktemp "$@") || exit $?
if [ "$#" -eq 1 ] && [ "$1" = "-d" ]; then
	printf '%s\n' "$created" >> "$FAKE_MKTEMP_LOG" || { /bin/rmdir "$created"; exit 1; }
fi
printf '%s\n' "$created"
`
	if err := os.WriteFile(filepath.Join(shimDir, "mktemp"), []byte(mktemp), 0o700); err != nil {
		t.Fatal(err)
	}

	const coreZCodeSelector = "^(TestE2EZCodeGrokReviewAggregation|TestLiveReviewCoordinationPreparesAndCleansController)$"
	const fullZCodeSelector = "^Test(E2E|Live)"
	const extendedZCodeSelector = "^(TestE2EZCodeIndexRequirementsInheritSessionSettings|TestE2EZCodeArtistAndSyntheticHeartbeat)$"

	for _, tc := range []struct {
		name, gate, failMake, failGo string
		trace                        string
		e2eCompleted                 bool
		deployE2ECompleted           bool
		sealed                       bool
	}{
		{name: "full-stages", gate: "test", trace: "make:test-prepare\nmake:test-unit\nmake:test-int\nmake:test-e2e\nmake:test-e2e-system\n", e2eCompleted: true},
		{name: "full-prepare-failure", gate: "test", failMake: "test-prepare", trace: "make:test-prepare\n"},
		{name: "full-unit-failure", gate: "test", failMake: "test-unit", trace: "make:test-prepare\nmake:test-unit\n"},
		{name: "full-integration-failure", gate: "test", failMake: "test-int", trace: "make:test-prepare\nmake:test-unit\nmake:test-int\n"},
		{name: "full-e2e-system-failure", gate: "test", failMake: "test-e2e-system", trace: "make:test-prepare\nmake:test-unit\nmake:test-int\nmake:test-e2e\nmake:test-e2e-system\n"},
		{name: "e2e-delegates-to-system", gate: "test-e2e", trace: "make:test-e2e-system\n"},
		{name: "deploy-stages", gate: "test-deploy", trace: "make:test-deploy-int\nmake:test-deploy-e2e\nmake:test-zcode-extended\nmake:test-grok\nmake:test-mcp-clients\n", deployE2ECompleted: true},
		{name: "deploy-int-failure", gate: "test-deploy", failMake: "test-deploy-int", trace: "make:test-deploy-int\n"},
		{name: "deploy-grok-failure", gate: "test-deploy", failMake: "test-grok", trace: "make:test-deploy-int\nmake:test-deploy-e2e\nmake:test-zcode-extended\nmake:test-grok\n"},
		{name: "zcode-system-ordinary-build", gate: "test-e2e-system", trace: "make:test-binary-fixture\nmake:test-vm-contract\nmake:test-vm-driver-compile\ngo:build\ngo:zcode-workflow\ngo:zcode-capability\n"},
		{name: "zcode-system-binary-fixture-failure", gate: "test-e2e-system", failMake: "test-binary-fixture", trace: "make:test-binary-fixture\n"},
		{name: "zcode-system-workflow-failure", gate: "test-e2e-system", failGo: "zcode-workflow", trace: "make:test-binary-fixture\nmake:test-vm-contract\nmake:test-vm-driver-compile\ngo:build\ngo:zcode-workflow\n"},
		{name: "zcode-system-sealed-binary", gate: "test-e2e-system", sealed: true, trace: "go:zcode-workflow\ngo:zcode-capability\n"},
		{name: "zcode-extended-ordinary-build", gate: "test-zcode-extended", trace: "go:build\ngo:zcode-extended-workflow\n"},
		{name: "zcode-extended-workflow-failure", gate: "test-zcode-extended", failGo: "zcode-extended-workflow", trace: "go:build\ngo:zcode-extended-workflow\n"},
		{name: "grok-ordinary-build", gate: "test-grok", trace: "go:build\nmake:test-herdr\ngo:grok-capability\ngo:grok-review\n"},
		{name: "grok-herdr-failure", gate: "test-grok", failMake: "test-herdr", trace: "go:build\nmake:test-herdr\n"},
		{name: "grok-capability-failure", gate: "test-grok", failGo: "grok-capability", trace: "go:build\nmake:test-herdr\ngo:grok-capability\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			trace := filepath.Join(base, "stages")
			if err := os.WriteFile(trace, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			makefile := filepath.Join(root, "Makefile")
			command := exec.Command(makeBinary, "--no-print-directory", "-f", makefile, "MAKE="+fakeMake, "GO="+fakeGo, tc.gate)
			command.Dir = root
			command.Env = makeTraceEnv(
				"TMPDIR="+base, "PATH="+shimDir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"REAL_MAKE="+makeBinary, "MAKEFILE_PATH="+makefile, "FAKE_GO="+fakeGo, "FAKE_MKTEMP_LOG="+trace+".mktemp",
				"FAKE_STAGE_TRACE="+trace, "FAKE_STAGE_GATE="+tc.gate,
				"FAKE_MAKE_FAIL_TARGET="+tc.failMake, "FAKE_GO_FAIL_STAGE="+tc.failGo,
				"MULGAE_E2E_ZCODE_APP_BUNDLE="+appBundle, "MULGAE_E2E_GROK_EXECUTABLE="+grok,
			)
			if tc.sealed {
				command.Env = append(command.Env,
					"MULGAE_TEST_INSTALLED_BINARY="+sealedBinary,
					"MULGAE_TEST_SOURCE_COMMIT=0123456789012345678901234567890123456789",
					"MULGAE_TEST_PREPARED_MANIFEST="+sealedManifest,
				)
			}
			if tc.gate == "test" || tc.gate == "test-e2e" || tc.gate == "test-deploy" || tc.gate == "test-deploy-e2e" {
				command.Env = append(command.Env, "FAKE_GO_FORBID_WORK=1")
			}
			output, runErr := command.CombinedOutput()
			temps := readMakeTempDirs(t, trace+".mktemp")
			if tc.gate == "test-grok" {
				for _, dir := range temps {
					cleanMakeTempDir(t, dir)
				}
			}
			assertMakeStageTrace(t, trace, tc.trace, output)
			failed := tc.failMake != "" || tc.failGo != ""
			if (runErr != nil) != failed {
				t.Fatalf("%s error = %v, want failure %t\n%s", tc.gate, runErr, failed, output)
			}
			completed := !failed
			if strings.Contains(string(output), "["+tc.gate+"] completed\n") != completed {
				t.Fatalf("%s completion marker present = %t, want %t\n%s", tc.gate, !completed, completed, output)
			}
			if tc.gate == "test" && strings.Contains(string(output), "[test-e2e] completed\n") != tc.e2eCompleted {
				t.Fatalf("test-e2e completion marker should be %t\n%s", tc.e2eCompleted, output)
			}
			if tc.gate == "test-deploy" && strings.Contains(string(output), "[test-deploy-e2e] completed\n") != tc.deployE2ECompleted {
				t.Fatalf("test-deploy-e2e completion marker should be %t\n%s", tc.deployE2ECompleted, output)
			}
			switch tc.gate {
			case "test-e2e-system":
				if tc.failMake != "" {
					break
				}
				if len(temps) != 1 {
					t.Fatalf("ZCode template-less mktemp paths = %q, want one", temps)
				}
				t.Logf("ZCode native mktemp directory: %s", temps[0])
				selector := coreZCodeSelector
				if tc.sealed {
					selector = fullZCodeSelector
				}
				assertZCodeMakeInvocations(t, trace, base, filepath.Join(temps[0], "mulgae"), appBundle, selector, tc.sealed, failed, output)
			case "test-zcode-extended":
				if len(temps) != 1 {
					t.Fatalf("ZCode extended template-less mktemp paths = %q, want one", temps)
				}
				assertZCodeExtendedMakeInvocations(t, trace, base, filepath.Join(temps[0], "mulgae"), appBundle, extendedZCodeSelector, failed, output)
			case "test-grok":
				if len(temps) != 2 {
					t.Fatalf("Grok template-less mktemp paths = %q, want two", temps)
				}
				runtimeDir, err := filepath.EvalSymlinks(temps[1])
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("Grok native mktemp directories: build=%s runtime=%s", temps[0], runtimeDir)
				assertGrokMakeInvocations(t, trace, filepath.Join(temps[0], "mulgae"), runtimeDir, grok, tc.failMake, tc.failGo, output)
			}
		})
	}
}

func assertZCodeMakeInvocations(t *testing.T, trace, base, wantBinary, appBundle, wantSelector string, sealed, failed bool, output []byte) {
	t.Helper()
	if !sealed {
		binary := readMakeGoInvocation(t, trace, "build").argument("-o")
		if binary != wantBinary {
			t.Fatalf("ZCode build output = %q, want %q", binary, wantBinary)
		}
	}
	workflow := readMakeGoInvocation(t, trace, "zcode-workflow")
	workflow.assertTest(t, "live_e2e", wantSelector, "./test/e2e")
	project := workflow.env["MULGAE_E2E_PROJECT_ROOT"]
	if filepath.Dir(project) != base ||
		workflow.env["MULGAE_E2E_BINARY"] != wantBinary || workflow.env["MULGAE_E2E_ZCODE_APP_BUNDLE"] != appBundle {
		t.Fatalf("ZCode workflow did not receive its build output, private project and app bundle: %v", workflow.env)
	}
	if failed {
		if info, err := os.Stat(project); err != nil || !info.IsDir() {
			t.Fatalf("ZCode workflow did not preserve its private project: %v", err)
		}
		if !strings.Contains(string(output), "[test-e2e-system] failed; preserved private project: "+project+"\n") {
			t.Fatalf("ZCode workflow failure did not report its private project:\n%s", output)
		}
		return
	}
	capability := readMakeGoInvocation(t, trace, "zcode-capability")
	capability.assertTest(t, "liveprovider", "^TestLiveZCodeCapability$|^TestLiveCapability(FailureEvidenceIsPrivateAndScreened|MismatchGuidanceDoesNotInventRootCause)$", "./internal/adapters/providercli")
	if capability.env["MULGAE_LIVE_ZCODE_APP_BUNDLE"] != appBundle {
		t.Fatalf("ZCode capability received the wrong app bundle: %v", capability.env)
	}
}

func assertZCodeExtendedMakeInvocations(t *testing.T, trace, base, wantBinary, appBundle, wantSelector string, failed bool, output []byte) {
	t.Helper()
	binary := readMakeGoInvocation(t, trace, "build").argument("-o")
	workflow := readMakeGoInvocation(t, trace, "zcode-extended-workflow")
	workflow.assertTest(t, "live_e2e", wantSelector, "./test/e2e")
	project := workflow.env["MULGAE_E2E_PROJECT_ROOT"]
	if binary != wantBinary || filepath.Dir(project) != base ||
		workflow.env["MULGAE_E2E_BINARY"] != binary || workflow.env["MULGAE_E2E_ZCODE_APP_BUNDLE"] != appBundle {
		t.Fatalf("ZCode extended workflow did not receive its build output, private project and app bundle: %v", workflow.env)
	}
	if failed {
		if info, err := os.Stat(project); err != nil || !info.IsDir() {
			t.Fatalf("ZCode extended workflow did not preserve its private project: %v", err)
		}
		if !strings.Contains(string(output), "[test-zcode-extended] failed; preserved private project: "+project+"\n") {
			t.Fatalf("ZCode extended workflow failure did not report its private project:\n%s", output)
		}
	}
}

func assertGrokMakeInvocations(t *testing.T, trace, wantBinary, runtimeDir, grok, failMake, failGo string, output []byte) {
	t.Helper()
	binary := readMakeGoInvocation(t, trace, "build").argument("-o")
	if binary != wantBinary {
		t.Fatalf("Grok build output = %q, want %q", binary, wantBinary)
	}
	if !strings.Contains(string(output), "[test-grok] retained private runtime: "+runtimeDir+"\n") {
		t.Fatalf("Grok did not report its retained native runtime %q:\n%s", runtimeDir, output)
	}
	if failMake != "" {
		return
	}
	capability := readMakeGoInvocation(t, trace, "grok-capability")
	capability.assertTest(t, "liveprovider", "^TestLiveGrokCapability$", "./internal/adapters/providercli")
	if capability.env["TMPDIR"] != runtimeDir || capability.env["MULGAE_LIVE_GROK_BIN"] != grok {
		t.Fatalf("Grok capability did not receive its executable and retained runtime: %v\n%s", capability.env, output)
	}
	if failGo != "" {
		return
	}
	review := readMakeGoInvocation(t, trace, "grok-review")
	review.assertTest(t, "live_e2e live_grok", "^TestE2EGrokReleaseBinaryReview$", "./test/e2e")
	if review.env["TMPDIR"] != runtimeDir || review.env["MULGAE_E2E_BINARY"] != binary || review.env["MULGAE_E2E_GROK_EXECUTABLE"] != grok {
		t.Fatalf("Grok review did not receive its build output, executable and retained runtime: %v", review.env)
	}
}

func readMakeTempDirs(t *testing.T, logPath string) []string {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	dirs := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	for _, dir := range dirs {
		suffix, ok := strings.CutPrefix(filepath.Base(dir), "tmp.")
		if !filepath.IsAbs(dir) || !ok || suffix == "" {
			t.Fatalf("unexpected template-less mktemp path: %q", dir)
		}
	}
	return dirs
}

func cleanMakeTempDir(t *testing.T, dir string) {
	t.Helper()
	original, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return // The Make recipe already removed its build directory.
	}
	if err != nil || !original.IsDir() {
		t.Errorf("cannot claim test-created temporary directory %q: %v", dir, err)
		return
	}
	t.Cleanup(func() {
		current, err := os.Lstat(dir)
		if os.IsNotExist(err) {
			return
		}
		if err != nil || !os.SameFile(original, current) {
			t.Errorf("test-created temporary directory %q changed before cleanup: %v", dir, err)
			return
		}
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("clean test-created temporary directory %q: %v", dir, err)
		}
	})
}

func makeTraceEnv(values ...string) []string {
	env := slices.DeleteFunc(os.Environ(), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		switch name {
		case "GOBIN", "MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "MAKEOVERRIDES", "MAKELEVEL", "MULGAE_HERDR_CORE_BIN":
			return true
		}
		return strings.HasPrefix(name, "FAKE_") || strings.HasPrefix(name, "MULGAE_TEST_") ||
			strings.HasPrefix(name, "MULGAE_E2E_") || strings.HasPrefix(name, "MULGAE_LIVE_") || strings.HasPrefix(name, "MULGAE_RELEASE_")
	})
	return append(env, values...)
}

func assertMakeStageTrace(t *testing.T, path, want string, output []byte) {
	t.Helper()
	trace, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read stage trace: %v\n%s", err, output)
	}
	if string(trace) != want {
		t.Fatalf("stage trace mismatch: got %q, want %q\n%s", trace, want, output)
	}
}

type makeGoInvocation struct {
	argv []string
	env  map[string]string
}

func readMakeGoInvocation(t *testing.T, trace, stage string) makeGoInvocation {
	t.Helper()
	data, err := os.ReadFile(trace + "." + stage)
	if err != nil {
		t.Fatal(err)
	}
	envText, argvText, ok := strings.Cut(string(data), "\x00\x00")
	if !ok || argvText == "" {
		t.Fatalf("malformed Go invocation for %s", stage)
	}
	env := make(map[string]string)
	for _, entry := range strings.Split(envText, "\x00") {
		key, value, _ := strings.Cut(entry, "=")
		env[key] = value
	}
	return makeGoInvocation{argv: strings.Split(strings.TrimSuffix(argvText, "\x00"), "\x00"), env: env}
}

func (inv makeGoInvocation) argument(flag string) string {
	if index := slices.Index(inv.argv, flag); index >= 0 && index+1 < len(inv.argv) {
		return inv.argv[index+1]
	}
	return ""
}

func (inv makeGoInvocation) assertTest(t *testing.T, tags, selector, pkg string) {
	t.Helper()
	if inv.argv[0] != "test" || !slices.Contains(inv.argv, "-tags="+tags) ||
		!slices.Contains(inv.argv, "-count=1") || inv.argument("-run") != selector || inv.argv[len(inv.argv)-1] != pkg {
		t.Fatalf("unexpected Go test arguments: %q", inv.argv)
	}
}

func TestMakefileReleaseGateUsesTrustedTemporaryDirectoryCreator(t *testing.T) {
	root := repositoryRoot(t)
	base := t.TempDir()
	preexisting := filepath.Join(base, "mulgae-binary-fixture.victim")
	if err := os.Mkdir(preexisting, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(preexisting, "sentinel")
	if err := os.WriteFile(sentinel, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	shimMarker := filepath.Join(base, "path-mktemp-invoked")
	shim := "#!/bin/sh\nprintf invoked > \"$FAKE_MKTEMP_MARKER\"\nprintf '%s\\n' \"$FAKE_MKTEMP_RESULT\"\n"
	if err := os.WriteFile(filepath.Join(bin, "mktemp"), []byte(shim), 0o700); err != nil {
		t.Fatal(err)
	}
	fakeGo := writeReleaseGateFakeGo(t, bin)
	makeBinary, err := exec.LookPath("make")
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(makeBinary, "-f", filepath.Join(root, "Makefile"), "test-binary-fixture", "GO="+fakeGo)
	command.Dir = root
	command.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "TMPDIR="+base, "FAKE_MKTEMP_RESULT="+preexisting, "FAKE_MKTEMP_MARKER="+shimMarker, "FAKE_GO_LOG="+filepath.Join(base, "go.log"), "FAKE_GO_FAIL_INSTALL=1")
	if output, err := command.CombinedOutput(); err == nil {
		t.Fatalf("test-binary-fixture accepted production install failure:\n%s", output)
	}
	if _, err := os.Stat(shimMarker); !os.IsNotExist(err) {
		t.Fatalf("test-binary-fixture used PATH-selected mktemp: %v", err)
	}
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "preserve" {
		t.Fatalf("test-binary-fixture cleanup removed pre-existing content: data=%q err=%v", data, err)
	}
	if info, err := os.Stat(preexisting); err != nil || !info.IsDir() {
		t.Fatalf("test-binary-fixture removed pre-existing directory: info=%v err=%v", info, err)
	}
}

func TestMakefileReleaseGateStopsAfterProductionInstallFailure(t *testing.T) {
	root := repositoryRoot(t)
	bin := t.TempDir()
	fakeGo := writeReleaseGateFakeGo(t, bin)
	logPath := filepath.Join(t.TempDir(), "go.log")
	makeBinary, err := exec.LookPath("make")
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(makeBinary, "-f", filepath.Join(root, "Makefile"), "test-binary-fixture", "GO="+fakeGo)
	command.Dir = root
	command.Env = append(os.Environ(), "FAKE_GO_LOG="+logPath, "FAKE_GO_FAIL_INSTALL=1")
	if output, err := command.CombinedOutput(); err == nil {
		t.Fatalf("test-binary-fixture accepted production install failure:\n%s", output)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "install\n") || strings.Contains(string(log), "test\n") || strings.Contains(string(log), "build\n") {
		t.Fatalf("commands after failed install were executed:\n%s", log)
	}
}

func TestMakefileReleaseGatePreservesReplacedTemporaryRoot(t *testing.T) {
	root := repositoryRoot(t)
	base := t.TempDir()
	bin := t.TempDir()
	fakeGo := writeReleaseGateFakeGo(t, bin)
	makeBinary, err := exec.LookPath("make")
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(makeBinary, "-f", filepath.Join(root, "Makefile"), "test-binary-fixture", "GO="+fakeGo)
	command.Dir = root
	command.Env = append(os.Environ(), "TMPDIR="+base, "FAKE_GO_LOG="+filepath.Join(base, "go.log"), "FAKE_GO_REPLACE_RELEASE_ROOT=1")
	if output, err := command.CombinedOutput(); err == nil {
		t.Fatalf("test-binary-fixture accepted replaced temporary root:\n%s", output)
	}
	matches, err := filepath.Glob(filepath.Join(base, "mulgae-binary-fixture.*", "replacement-sentinel"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 {
		t.Fatalf("replacement sentinel paths = %v, want one preserved replacement", matches)
	}
}

func TestMakefileReleaseGateRejectsUnprotectedTemporaryBase(t *testing.T) {
	root := repositoryRoot(t)
	base := t.TempDir()
	if err := os.Chmod(base, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(base, 0o700) })
	bin := t.TempDir()
	fakeGo := writeReleaseGateFakeGo(t, bin)
	logPath := filepath.Join(t.TempDir(), "go.log")
	makeBinary, err := exec.LookPath("make")
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(makeBinary, "-f", filepath.Join(root, "Makefile"), "test-binary-fixture", "GO="+fakeGo)
	command.Dir = root
	command.Env = append(os.Environ(), "TMPDIR="+base, "FAKE_GO_LOG="+logPath)
	if output, err := command.CombinedOutput(); err == nil {
		t.Fatalf("test-binary-fixture accepted an unprotected temporary base:\n%s", output)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("test-binary-fixture invoked go after rejecting temporary base: %v", err)
	}
}

const nativeHomeOverride = "github.com/irootkernel/mulgae/internal/adapters/environment.buildNativeHomeOverride="

func TestMakefileReleaseGateSupportsTemporaryBaseWithSpaces(t *testing.T) {
	t.Run("production-and-fixture-isolation", func(t *testing.T) {
		root := repositoryRoot(t)
		parent, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		base := filepath.Join(parent, "fixture base")
		if err := os.Mkdir(base, 0o700); err != nil {
			t.Fatal(err)
		}
		fakeGo := writeReleaseGateFakeGo(t, parent)
		makeBinary, err := exec.LookPath("make")
		if err != nil {
			t.Fatal(err)
		}
		makefile := filepath.Join(root, "Makefile")
		trace := filepath.Join(parent, "stages")
		command := exec.Command(makeBinary, "-f", makefile, "test-binary-fixture", "GO="+fakeGo)
		command.Dir = root
		command.Env = makeTraceEnv("TMPDIR="+base, "FAKE_STAGE_TRACE="+trace)
		output, runErr := command.CombinedOutput()
		assertMakeStageTrace(t, trace, "go:install\ngo:releasecheck\ngo:build\ngo:release-fixture\n", output)
		if runErr != nil {
			t.Fatalf("test-binary-fixture rejected a protected temporary base containing spaces: %v\n%s", runErr, output)
		}

		install := readMakeGoInvocation(t, trace, "install")
		installFlags := install.argument("-ldflags")
		if strings.Contains(installFlags, nativeHomeOverride) {
			t.Fatalf("production install received native-home override: %q", installFlags)
		}
		releasecheck := readMakeGoInvocation(t, trace, "releasecheck")
		build := readMakeGoInvocation(t, trace, "build")
		fixture := readMakeGoInvocation(t, trace, "release-fixture")
		if !slices.Equal(install.argv, []string{"install", "-trimpath", "-ldflags", installFlags, "."}) ||
			!slices.Equal(releasecheck.argv, []string{"test", "-tags=releasecheck", "-count=1", "./internal/releasecheck"}) {
			t.Fatalf("unexpected production install or releasecheck arguments: %q, %q", install.argv, releasecheck.argv)
		}

		gobin := install.env["GOBIN"]
		releaseRoot := filepath.Dir(gobin)
		if filepath.Base(gobin) != "bin" || filepath.Dir(releaseRoot) != base ||
			!strings.HasPrefix(filepath.Base(releaseRoot), "mulgae-binary-fixture.") {
			t.Fatalf("GOBIN did not point to the isolated production directory: %q", gobin)
		}
		revisionCmd := exec.Command("git", "rev-parse", "HEAD")
		revisionCmd.Dir = root
		head, err := revisionCmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(makefile)
		if err != nil {
			t.Fatal(err)
		}
		version := makeReleaseVersion.FindSubmatch(data)
		if len(version) != 2 {
			t.Fatal("missing release version declaration")
		}
		revision := strings.TrimSpace(string(head))
		for name, want := range map[string]string{
			"MULGAE_RELEASE_BINARY":   filepath.Join(gobin, "mulgae"),
			"MULGAE_RELEASE_GOBIN":    gobin,
			"MULGAE_RELEASE_VERSION":  string(version[1]),
			"MULGAE_RELEASE_REVISION": revision,
		} {
			if got := releasecheck.env[name]; got != want {
				t.Errorf("releasecheck %s = %q, want %q", name, got, want)
			}
		}

		fixtureBinary := filepath.Join(releaseRoot, "mulgae-isolated-binary-fixture")
		fixtureFlags := build.argument("-ldflags")
		if !slices.Equal(build.argv, []string{"build", "-trimpath", "-ldflags", fixtureFlags, "-o", fixtureBinary, "."}) ||
			fixture.env["MULGAE_E2E_BINARY"] != fixtureBinary || build.env["GOBIN"] != "" {
			t.Fatalf("isolated fixture used the wrong build or binary: %q, %v", build.argv, fixture.env)
		}
		for _, flags := range []string{installFlags, fixtureFlags} {
			if !hasMakeLinkerAssignment(flags, "main.buildVersion="+string(version[1])) ||
				!hasMakeLinkerAssignment(flags, "main.buildRevision="+revision) {
				t.Errorf("missing version or revision linker assignment: %q", flags)
			}
		}
		if strings.Count(fixtureFlags, nativeHomeOverride) != 1 ||
			!hasMakeLinkerAssignment(fixtureFlags, nativeHomeOverride+fixtureBinary+".native-home") {
			t.Fatalf("fixture build must receive one isolated native-home assignment: %q", fixtureFlags)
		}

		if fixture.argv[0] != "test" || !slices.Contains(fixture.argv, "-count=1") || !slices.Contains(fixture.argv, "-v") ||
			fixture.argv[len(fixture.argv)-1] != "./test/integration/releasefixture" {
			t.Fatalf("unexpected binary fixture test arguments: %q", fixture.argv)
		}
		selector, err := regexp.Compile(fixture.argument("-run"))
		if err != nil {
			t.Fatalf("invalid binary fixture selector: %v", err)
		}
		for _, name := range []string{
			"TestIntegrationIsolatedReleaseFixtureLiveSelectors",
			"TestIntegrationIsolatedReleaseFixtureCancelsLiveReviewWithoutReplay",
			"TestIntegrationIsolatedReleaseFixtureProjectContext",
			"TestIntegrationIsolatedReleaseFixtureGuardedAdmission",
			"TestIntegrationIsolatedReleaseFixtureVerifiedContent",
			"TestIntegrationIsolatedReleaseFixtureVerifiedWorkflow",
			"TestIntegrationIsolatedReleaseFixtureRequirements",
			"TestIntegrationSelectiveRecoveryCheckpoint",
			"TestIntegrationSelectiveRecoveryRequirements",
		} {
			if !selector.MatchString(name) {
				t.Errorf("binary fixture selector %q omits %s", selector, name)
			}
		}
		if selector.MatchString("TestIntegrationSelectiveRecoveryRetainsOwnedRequirements") {
			t.Errorf("binary fixture selector is too broad: %q", selector)
		}
		if _, err := os.Stat(releaseRoot); !os.IsNotExist(err) {
			t.Fatalf("test-binary-fixture left its temporary root: %v", err)
		}
		if info, err := os.Stat(base); err != nil || !info.IsDir() {
			t.Fatalf("test-binary-fixture did not preserve the temporary base: %v", err)
		}
	})
}

func hasMakeLinkerAssignment(flags, assignment string) bool {
	padded := " " + flags + " "
	return strings.Contains(padded, " -X "+assignment+" ") ||
		strings.Contains(padded, " -X '"+assignment+"' ") ||
		strings.Contains(padded, " -X \""+assignment+"\" ")
}

func TestMakefileReleaseGateFailsWhenCleanupCannotRemoveTemporaryRoot(t *testing.T) {
	root := repositoryRoot(t)
	base := t.TempDir()
	bin := t.TempDir()
	fakeGo := writeReleaseGateFakeGo(t, bin)
	makeBinary, err := exec.LookPath("make")
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(makeBinary, "-f", filepath.Join(root, "Makefile"), "test-binary-fixture", "GO="+fakeGo)
	command.Dir = root
	command.Env = append(os.Environ(), "TMPDIR="+base, "FAKE_GO_LOG="+filepath.Join(base, "go.log"), "FAKE_GO_LEAK_RELEASE_ROOT=1")
	if output, err := command.CombinedOutput(); err == nil {
		t.Fatalf("test-binary-fixture reported success after incomplete cleanup:\n%s", output)
	}
}

func writeReleaseGateFakeGo(t *testing.T, directory string) string {
	t.Helper()
	bin := filepath.Join(directory, "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(bin, "go")
	pins, err := os.ReadFile(filepath.Join(repositoryRoot(t), "tools", "toolchains.env"))
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`(?m)^GO_VERSION=(.+)$`).FindStringSubmatch(string(pins))
	if len(match) != 2 {
		t.Fatal("missing Go execution pin")
	}
	script := `#!/bin/sh
if [ "$FAKE_GO_FORBID_WORK" = 1 ]; then
	printf 'go:unexpected\n' >> "$FAKE_STAGE_TRACE" || exit 24
	exit 25
fi
if [ "$1" = "version" ]; then
	printf 'go version go__PIN__ darwin/arm64\n'
	exit 0
fi
if [ "$1" = "env" ]; then
	case "$2" in
		GOOS) printf '%s\n' darwin ;;
		GOROOT) printf '%s\n' "${0%/bin/go}" ;;
		GOARCH) printf '%s\n' arm64 ;;
	esac
	exit 0
fi
if [ -n "$FAKE_STAGE_TRACE" ]; then
	stage=unexpected
	case "$1" in
		install|build) stage=$1 ;;
		test)
			case " $* " in
				*" -tags=live_e2e live_grok "*) stage=grok-review ;;
				*" -tags=live_e2e "*)
					case "$FAKE_STAGE_GATE" in
						test-zcode-extended) stage=zcode-extended-workflow ;;
						*) stage=zcode-workflow ;;
					esac ;;
				*" -tags=liveprovider "*)
					case "$FAKE_STAGE_GATE" in
						test-e2e|test-e2e-system) stage=zcode-capability ;;
						test-grok) stage=grok-capability ;;
					esac ;;
				*" -tags=releasecheck "*) stage=releasecheck ;;
				*) stage=release-fixture ;;
			esac ;;
	esac
	printf 'go:%s\n' "$stage" >> "$FAKE_STAGE_TRACE" || exit 24
	[ "$stage" != unexpected ] || exit 25
	{
		printf '%s\000' "TMPDIR=$TMPDIR" "GOBIN=$GOBIN" \
			"MULGAE_RELEASE_BINARY=$MULGAE_RELEASE_BINARY" "MULGAE_RELEASE_GOBIN=$MULGAE_RELEASE_GOBIN" \
			"MULGAE_RELEASE_VERSION=$MULGAE_RELEASE_VERSION" "MULGAE_RELEASE_REVISION=$MULGAE_RELEASE_REVISION" \
			"MULGAE_E2E_BINARY=$MULGAE_E2E_BINARY" "MULGAE_E2E_PROJECT_ROOT=$MULGAE_E2E_PROJECT_ROOT" \
			"MULGAE_E2E_ZCODE_APP_BUNDLE=$MULGAE_E2E_ZCODE_APP_BUNDLE" "MULGAE_LIVE_ZCODE_APP_BUNDLE=$MULGAE_LIVE_ZCODE_APP_BUNDLE" \
			"MULGAE_E2E_GROK_EXECUTABLE=$MULGAE_E2E_GROK_EXECUTABLE" "MULGAE_LIVE_GROK_BIN=$MULGAE_LIVE_GROK_BIN"
		printf '\000'
		printf '%s\000' "$@"
	} > "$FAKE_STAGE_TRACE.$stage" || exit 24
	[ "$stage" != "$FAKE_GO_FAIL_STAGE" ] || exit 23
	exit 0
fi
if [ "$1" = "list" ]; then
	exit 0
fi
printf '%s\n' "$1" >> "$FAKE_GO_LOG"
if [ "$1" = "install" ] && [ "${FAKE_GO_FAIL_INSTALL:-}" = "1" ]; then
	exit 23
fi
if [ "$1" = "install" ] && [ "${FAKE_GO_REPLACE_RELEASE_ROOT:-}" = "1" ]; then
	release_root=${GOBIN%/bin}
	mv "$release_root" "$release_root.original" || exit 24
	mkdir -m 700 "$release_root" || exit 24
	printf '%s\n' preserve > "$release_root/replacement-sentinel" || exit 24
	exit 23
fi
if [ "$1" = "build" ] && [ "${FAKE_GO_LEAK_RELEASE_ROOT:-}" = "1" ]; then
	previous=
	output=
	for argument in "$@"; do
		if [ "$previous" = "-o" ]; then output=$argument; break; fi
		previous=$argument
	done
	release_root=${output%/*}
	printf '%s\n' preserve > "$release_root/unexpected-file" || exit 24
fi
exit 0
`
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(script, "__PIN__", match[1])), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMakefileTestIntPackageFilterFailsClosed(t *testing.T) {
	root := repositoryRoot(t)
	makeBinary, err := exec.LookPath("make")
	if err != nil {
		t.Fatal(err)
	}
	pins, err := os.ReadFile(filepath.Join(root, "tools", "toolchains.env"))
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`(?m)^GO_VERSION=(.+)$`).FindStringSubmatch(string(pins))
	if len(match) != 2 {
		t.Fatal("missing Go execution pin")
	}

	writeFakeGo := func(t *testing.T, dir string) string {
		t.Helper()
		bin := filepath.Join(dir, "bin")
		if err := os.MkdirAll(bin, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(bin, "go")
		script := `#!/bin/sh
if [ "$1" = "version" ]; then
	printf 'go version go__PIN__ darwin/arm64\n'
	exit 0
fi
if [ "$1" = "env" ]; then
	case "$2" in
		GOOS) printf '%s\n' darwin ;;
		GOROOT) printf '%s\n' "${0%/bin/go}" ;;
		GOARCH) printf '%s\n' arm64 ;;
	esac
	exit 0
fi
if [ "$1" = "list" ]; then
	if [ -n "$FAKE_LIST_FILE" ]; then
		cat "$FAKE_LIST_FILE"
	fi
	if [ -n "$FAKE_LIST_EXIT" ]; then
		exit "$FAKE_LIST_EXIT"
	fi
	exit 0
fi
printf '%s\n' "$*" >> "$FAKE_GO_TEST_LOG" || exit 24
exit 0
`
		if err := os.WriteFile(path, []byte(strings.ReplaceAll(script, "__PIN__", match[1])), 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}

	runTestInt := func(t *testing.T, fakeGo, listFile, listExit, testLog string) (string, error) {
		t.Helper()
		cmd := exec.Command(makeBinary, "--no-print-directory", "-f", filepath.Join(root, "Makefile"), "GO="+fakeGo, "test-int")
		cmd.Dir = root
		cmd.Env = makeTraceEnv(
			"FAKE_LIST_FILE="+listFile,
			"FAKE_LIST_EXIT="+listExit,
			"FAKE_GO_TEST_LOG="+testLog,
		)
		out, runErr := cmd.CombinedOutput()
		return string(out), runErr
	}

	t.Run("go-list-failure", func(t *testing.T) {
		dir := t.TempDir()
		fakeGo := writeFakeGo(t, dir)
		matchedDir := filepath.Join(dir, "partial matched")
		if err := os.MkdirAll(matchedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(matchedDir, "int_test.go"), []byte("package partial\nfunc TestIntegrationPartial(t *testing.T) {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		listFile := filepath.Join(dir, "list.json")
		listJSON := fmt.Sprintf(`{"ImportPath":"example.com/partial","Dir":%q,"TestGoFiles":["int_test.go"]}`+"\n", matchedDir)
		if err := os.WriteFile(listFile, []byte(listJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		testLog := filepath.Join(dir, "go-test.log")
		output, err := runTestInt(t, fakeGo, listFile, "23", testLog)
		if err == nil {
			t.Fatalf("test-int succeeded despite go list failure:\n%s", output)
		}
		if strings.Contains(output, "test-int found no packages matching TestIntegration") {
			t.Fatalf("test-int masked go list failure as empty-match:\n%s", output)
		}
		if _, statErr := os.Stat(testLog); !os.IsNotExist(statErr) {
			t.Fatalf("test-int invoked go test after go list failure: %v", statErr)
		}
	})

	t.Run("zero-matching-packages", func(t *testing.T) {
		dir := t.TempDir()
		fakeGo := writeFakeGo(t, dir)
		pkgDir := filepath.Join(dir, "unit only pkg")
		if err := os.MkdirAll(pkgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pkgDir, "unit_test.go"), []byte("package unit\nfunc TestUnitOnly(t *testing.T) {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Write an inactive file on disk containing TestIntegration to prove only active TestGoFiles/XTestGoFiles are scanned.
		if err := os.WriteFile(filepath.Join(pkgDir, "tagged_test.go"), []byte("//go:build live_e2e\npackage unit\nfunc TestIntegrationTagged(t *testing.T) {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		listFile := filepath.Join(dir, "list.json")
		listJSON := fmt.Sprintf(`{"ImportPath":"example.com/unit","Dir":%q,"TestGoFiles":["unit_test.go"]}`+"\n", pkgDir)
		if err := os.WriteFile(listFile, []byte(listJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		testLog := filepath.Join(dir, "go-test.log")
		output, err := runTestInt(t, fakeGo, listFile, "", testLog)
		if err == nil {
			t.Fatalf("test-int succeeded with zero matching TestIntegration packages:\n%s", output)
		}
		if !strings.Contains(output, "test-int found no packages matching TestIntegration") {
			t.Fatalf("test-int missing empty-match diagnostic:\n%s", output)
		}
		if _, statErr := os.Stat(testLog); !os.IsNotExist(statErr) {
			t.Fatalf("test-int invoked go test with zero matching packages: %v", statErr)
		}
	})

	t.Run("space-safe-active-filter", func(t *testing.T) {
		dir := t.TempDir()
		fakeGo := writeFakeGo(t, dir)
		matchedXDir := filepath.Join(dir, "pkg with spaces")
		matchedIntDir := filepath.Join(dir, "internal pkg with spaces")
		skippedDir := filepath.Join(dir, "other pkg")
		for _, p := range []string{matchedXDir, matchedIntDir, skippedDir} {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(matchedXDir, "ext_test.go"), []byte("package demo_test\nfunc TestIntegrationDemo(t *testing.T) {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(matchedIntDir, "int_test.go"), []byte("package internaldemo\nfunc TestIntegrationInternal(t *testing.T) {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(skippedDir, "unit_test.go"), []byte("package other\nfunc TestUnit(t *testing.T) {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		listFile := filepath.Join(dir, "list.json")
		listJSON := fmt.Sprintf(
			`{"ImportPath":"example.com/matched-x","Dir":%q,"XTestGoFiles":["ext_test.go"]}`+"\n"+
				`{"ImportPath":"example.com/matched-int","Dir":%q,"TestGoFiles":["int_test.go"]}`+"\n"+
				`{"ImportPath":"example.com/skipped","Dir":%q,"TestGoFiles":["unit_test.go"]}`+"\n",
			matchedXDir, matchedIntDir, skippedDir,
		)
		if err := os.WriteFile(listFile, []byte(listJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		testLog := filepath.Join(dir, "go-test.log")
		output, err := runTestInt(t, fakeGo, listFile, "", testLog)
		if err != nil {
			t.Fatalf("test-int failed on valid matching package: %v\n%s", err, output)
		}
		logBytes, err := os.ReadFile(testLog)
		if err != nil {
			t.Fatalf("read go-test log: %v", err)
		}
		logLine := strings.TrimSpace(string(logBytes))
		if !strings.Contains(logLine, "test -p 1 ") || !strings.Contains(logLine, "-run ^TestIntegration") ||
			!strings.Contains(logLine, "example.com/matched-x") || !strings.Contains(logLine, "example.com/matched-int") ||
			strings.Contains(logLine, "example.com/skipped") {
			t.Fatalf("unexpected go test invocation: %q", logLine)
		}
	})
}

func TestE2ELiveFamilyCapabilityAndNoSkipContract(t *testing.T) {
	root := repositoryRoot(t)
	data, err := os.ReadFile(filepath.Join(root, "internal", "adapters", "providercli", "registry_live_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, required := range []string{"func TestLiveZCodeCapability", "func TestLiveGrokCapability", "QualifyCurrent"} {
		if !strings.Contains(text, required) {
			t.Errorf("live family capability contract missing %q", required)
		}
	}
	if strings.Contains(text, ".Skip(") || strings.Contains(text, ".Skipf(") {
		t.Fatal("required live family capability certification may not skip prerequisites")
	}
	workflowData, err := os.ReadFile(filepath.Join(root, "test", "e2e", "live_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	workflowText := string(workflowData)
	for _, required := range []string{
		"func TestE2EZCodeGrokReviewAggregation", `"logic": "zcode-logic"`, `"security": "zcode-security"`,
		"MULGAE_E2E_BINARY", "MULGAE_E2E_ZCODE_APP_BUNDLE",
	} {
		if !strings.Contains(workflowText, required) {
			t.Errorf("exact-binary live workflow contract missing %q", required)
		}
	}
	if strings.Contains(workflowText, "MULGAE_E2E_AGY_EXECUTABLE") || strings.Contains(workflowText, "MULGAE_E2E_KIMI_EXECUTABLE") || strings.Contains(workflowText, "MULGAE_E2E_KIMI_DATA_HOME") {
		t.Fatal("mandatory exact-binary workflow still requires AGY or Kimi")
	}
	if strings.Contains(workflowText, ".Skip(") || strings.Contains(workflowText, ".Skipf(") {
		t.Fatal("exact-binary actual-provider workflow may not skip prerequisites")
	}
	herdrLiveData, err := os.ReadFile(filepath.Join(root, "internal", "adapters", "herdr", "live_herdr_darwin_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	herdrLiveText := string(herdrLiveData)
	if !strings.Contains(herdrLiveText, "live_herdr") {
		t.Fatal("live_herdr_darwin_test.go missing live_herdr build tag")
	}
	if strings.Contains(herdrLiveText, ".Skip(") || strings.Contains(herdrLiveText, ".Skipf(") {
		t.Fatal("live_herdr isolated-core test suite may not silently skip")
	}
}

func TestE2EHasNoUntaggedOfflineSuites(t *testing.T) {
	root := repositoryRoot(t)
	hits, err := e2eUntaggedIntegrationTests(filepath.Join(root, "test", "e2e"))
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) > 0 {
		t.Fatalf("test/e2e must not contain untagged TestIntegration* functions (move offline integration tests to test/integration/*): %v", hits)
	}

	t.Run("rejects-untagged-and-allows-tagged", func(t *testing.T) {
		dir := t.TempDir()
		untagged := filepath.Join(dir, "offline_test.go")
		if err := os.WriteFile(untagged, []byte("//go:build darwin && arm64\n\npackage e2e\n\nimport \"testing\"\n\nfunc TestIntegrationSynthetic(t *testing.T) {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		tagged := filepath.Join(dir, "live_test.go")
		if err := os.WriteFile(tagged, []byte("//go:build darwin && arm64 && live_e2e\n\npackage e2e\n\nimport \"testing\"\n\nfunc TestIntegrationTagged(t *testing.T) {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		testdata := filepath.Join(dir, "testdata")
		if err := os.Mkdir(testdata, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(testdata, "ignored_test.go"), []byte("package ignored\nfunc TestIntegrationIgnored(t *testing.T) {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := e2eUntaggedIntegrationTests(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, []string{"offline_test.go:TestIntegrationSynthetic"}) {
			t.Fatalf("e2eUntaggedIntegrationTests() = %v, want [offline_test.go:TestIntegrationSynthetic]", got)
		}
	})
}

func e2eUntaggedIntegrationTests(dir string) ([]string, error) {
	externalTags := []string{"live_e2e", "live_grok", "vm_qualification", "haepari_evidence", "readcost"}
	var hits []string
	err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if hasAnyExternalBuildTag(source, externalTags) {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, source, 0)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			if strings.HasPrefix(fn.Name.Name, "TestIntegration") {
				hits = append(hits, filepath.ToSlash(rel)+":"+fn.Name.Name)
			}
		}
		return nil
	})
	return hits, err
}

func hasAnyExternalBuildTag(source []byte, tags []string) bool {
	for _, line := range strings.Split(string(source), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "package ") {
			return false
		}
		if !strings.HasPrefix(trimmed, "//go:build ") {
			continue
		}
		expr := strings.TrimPrefix(trimmed, "//go:build ")
		for _, tag := range tags {
			if regexp.MustCompile(`\b` + regexp.QuoteMeta(tag) + `\b`).MatchString(expr) {
				return true
			}
		}
	}
	return false
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}
