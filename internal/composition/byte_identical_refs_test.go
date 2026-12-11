//go:build darwin && arm64

package composition

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/adapters/environment"
	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	mulgaeentry "github.com/irootkernel/mulgae/internal/entrypoint/mulgae"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/preflightfixture"
)

// committedReviewGolden reads one committed review golden. I-9 compares
// against these bytes and never captures or rewrites them.
func committedReviewGolden(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "byte-identical", "review", name))
	if err != nil {
		t.Fatalf("golden %s: %v", name, err)
	}
	return raw
}

// byteIdenticalRefsApplication rebuilds the review harness application with
// the ambient context the production seam captured for argv.
func byteIdenticalRefsApplication(t *testing.T, fixture *typedWorkflowFixture, argv []string) *mulgaeentry.Application {
	t.Helper()
	ambient := captureAmbientContext(argv)
	observation := byteIdenticalObservation(t)
	contexts, err := query.NewProjectContextService(byteIdenticalObserver{observation})
	if err != nil {
		t.Fatal(err)
	}
	admission, _ := preflightfixture.ResumeWithRequirements(t, observation)
	runs := reviewrun.NewDeferredRunServiceWithPreflight(
		func(context.Context, ports.AnchoredRoot) (reviewrun.RunService, error) { return fixture, nil },
		func(context.Context, ports.AnchoredRoot) (reviewrun.PreflightService, error) { return fixture, nil },
		admission,
	)
	catalog, validator := mustSharedCompositionTestAssets(t)
	reader, err := gittarget.New(gittarget.NewExecRunner())
	if err != nil {
		t.Fatal(err)
	}
	application, err := mulgaeentry.NewApplication(mulgaeentry.Dependencies{
		Clock: mcpTestClock{}, RequestIDGenerator: mcpTestRequestIDs{}, Catalog: catalog, JSONSchemaValidator: validator,
		SecureWriter: filesystem.NewSecureWriter(), TrustedProjectReader: reader, EnvironmentInspector: environment.NewInspector(),
		ReviewRuns: runs, ProjectContexts: contexts, PublicationQueries: &mcpQueryFake{}, PublicationReports: &mcpReportFake{},
		AmbientContext: ambient,
	})
	if err != nil {
		t.Fatal(err)
	}
	return application
}

const byteIdenticalAmbientLine = "mulgae: warning: AQUARIUM_CONTEXT invalid_json; dropped all\n"

// TestByteIdenticalReviewWithContextRefs is I-9: AQUARIUM_CONTEXT, explicit
// --context-ref and MCP context_refs leave every committed review, preflight,
// MCP and version golden byte-identical. The ambient variants are
// non-vacuous: the review service receives the merged refs for a valid value
// and stderr carries one line for a malformed value on a non-preflight review.
func TestByteIdenticalReviewWithContextRefs(t *testing.T) {
	const valid = `{"v":1,"refs":["aq:test:ambient:1"]}`
	explicit := []string{"--context-ref", "aq:test:explicit:1", "--context-ref", "aq:test:explicit:2"}
	outcomes := map[string]byteIdenticalRunOutcome{}
	for _, outcome := range byteIdenticalRunOutcomes() {
		outcomes[outcome.name] = outcome
	}
	for _, name := range []string{"pass", "resume"} {
		outcome := outcomes[name]
		base := []string{"review", "--workspace", "--roles", "logic"}
		if name == "resume" {
			base = []string{"review", "--resume-run", preflightfixture.ResumeRunID, "--expected-project-binding", byteIdenticalBinding(t).String()}
		}
		for _, variant := range []struct {
			name, ambient string
			arguments     []string
			want          []string
			line          string
		}{
			{"ambient valid", valid, base, []string{"aq:test:ambient:1"}, ""},
			{"ambient A5", `{"v":1,`, base, []string{}, byteIdenticalAmbientLine},
			{"explicit", "", append(slices.Clone(base), explicit...), []string{"aq:test:explicit:1", "aq:test:explicit:2"}, ""},
		} {
			for _, format := range []struct{ output, suffix string }{{"json", ".json"}, {"human", ".txt"}} {
				fixture := outcome.fixture(t)
				argv := append(append([]string{}, variant.arguments...), "--output", format.output)
				if variant.ambient != "" {
					t.Setenv("AQUARIUM_CONTEXT", variant.ambient)
				}
				application := byteIdenticalRefsApplication(t, fixture, append([]string{"mulgae"}, argv...))
				result := application.Run(t.Context(), argv, byteIdenticalObservation(t).Root.String())
				if int(result.ExitCode()) != outcome.exit || !bytes.Equal(result.Stdout(), committedReviewGolden(t, "cli-review-"+name+format.suffix)) {
					t.Fatalf("%s %s %s: exit %d stdout differs from the golden: %q", name, variant.name, format.output, result.ExitCode(), result.Stdout())
				}
				if variant.line != "" && !strings.HasPrefix(string(result.Stderr()), variant.line) ||
					variant.line == "" && strings.Contains(string(result.Stderr()), "AQUARIUM_CONTEXT") {
					t.Fatalf("%s %s %s: stderr %q", name, variant.name, format.output, result.Stderr())
				}
				if len(fixture.requests) != 1 || !slices.Equal(fixture.requests[0].ContextRefs().RawValues(), variant.want) {
					t.Fatalf("%s %s: the review service did not receive the merged refs", name, variant.name)
				}
			}
		}
	}
	for _, input := range preflightfixture.Cases() {
		slug := map[string]string{"eligible with requirements": "eligible-with-requirements", "no change": "no-change", "unbound": "unbound"}[input.Name]
		if slug == "" {
			continue
		}
		scope := "stage"
		if input.Unbound {
			scope = "workspace"
		}
		base := []string{"review", "--" + scope, "--roles", "logic", "--preflight"}
		for _, variant := range []struct {
			name, ambient string
			arguments     []string
		}{
			{"ambient valid", valid, base},
			{"ambient A5", `{"v":1,`, base},
			{"explicit", "", append(slices.Clone(base), explicit...)},
		} {
			for _, format := range []struct{ output, suffix string }{{"json", ".json"}, {"human", ".txt"}} {
				fixture := &typedWorkflowFixture{preflight: input.Build(t)}
				argv := append(append([]string{}, variant.arguments...), "--output", format.output)
				if variant.ambient != "" {
					t.Setenv("AQUARIUM_CONTEXT", variant.ambient)
				}
				application := byteIdenticalRefsApplication(t, fixture, append([]string{"mulgae"}, argv...))
				result := application.Run(t.Context(), argv, byteIdenticalObservation(t).Root.String())
				if result.ExitCode() != 0 || !bytes.Equal(result.Stdout(), committedReviewGolden(t, "cli-review-preflight-"+slug+format.suffix)) ||
					strings.Contains(string(result.Stderr()), "AQUARIUM_CONTEXT") {
					t.Fatalf("preflight %s %s %s: exit %d stdout %q stderr %q", slug, variant.name, format.output, result.ExitCode(), result.Stdout(), result.Stderr())
				}
				if len(fixture.requests) != 1 || fixture.requests[0].ContextRefs().Len() != 0 {
					t.Fatalf("preflight %s %s recorded refs", slug, variant.name)
				}
			}
		}
	}
	t.Run("resume preflight", func(t *testing.T) {
		argv := []string{"review", "--resume-run", preflightfixture.ResumeRunID, "--expected-project-binding", byteIdenticalBinding(t).String(), "--preflight", "--output", "json"}
		argv = append(argv, explicit...)
		t.Setenv("AQUARIUM_CONTEXT", `{"v":1,`)
		fixture := &typedWorkflowFixture{}
		application := byteIdenticalRefsApplication(t, fixture, append([]string{"mulgae"}, argv...))
		result := application.Run(t.Context(), argv, byteIdenticalObservation(t).Root.String())
		if result.ExitCode() != 0 || !bytes.Equal(result.Stdout(), committedReviewGolden(t, "cli-review-resume-preflight.json")) || len(result.Stderr()) != 0 {
			t.Fatalf("resume preflight: exit %d stdout %q stderr %q", result.ExitCode(), result.Stdout(), result.Stderr())
		}
	})
	t.Run("mcp context_refs", func(t *testing.T) {
		refs := []string{"aq:test:explicit:1", "aq:test:explicit:2"}
		for _, name := range []string{"pass", "resume"} {
			fixture := outcomes[name].fixture(t)
			harness := newByteIdenticalReviewHarness(t, fixture)
			input := map[string]any{"target": map[string]string{"kind": "workspace"}, "roles": []string{"logic"}, "context_refs": refs}
			suffix := ""
			if name == "resume" {
				input = map[string]any{"resume_run_id": preflightfixture.ResumeRunID, "expected_project_binding": harness.binding, "context_refs": refs}
				suffix = "-resume"
			}
			withByteIdenticalToolClient(t, harness.backend, func(call byteIdenticalToolCall) {
				if got := call("run_review", input); !bytes.Equal(got, committedReviewGolden(t, "mcp-run-review-"+name+".json")) {
					t.Fatalf("run_review %s with context_refs differs: %s", name, got)
				}
				if got := call("start_review", input); !bytes.Equal(got, committedReviewGolden(t, "mcp-start-review"+suffix+".json")) {
					t.Fatalf("start_review %s with context_refs differs: %s", name, got)
				}
				call("await_review", map[string]any{"invocation_id": rejectionRequestID})
			})
			if len(fixture.requests) != 2 || !slices.Equal(fixture.requests[0].ContextRefs().RawValues(), refs) {
				t.Fatalf("%s: the backend did not receive context_refs", name)
			}
		}
		for _, input := range preflightfixture.Cases() {
			if input.Name != "no change" {
				continue
			}
			harness := newByteIdenticalReviewHarness(t, &typedWorkflowFixture{preflight: input.Build(t)})
			withByteIdenticalToolClient(t, harness.backend, func(call byteIdenticalToolCall) {
				raw := call("preflight_review", map[string]any{"target": map[string]string{"kind": "stage"}, "roles": []string{"logic"}, "context_refs": refs})
				if !bytes.Equal(raw, committedReviewGolden(t, "mcp-preflight-review-no-change.json")) {
					t.Fatalf("preflight_review with context_refs differs: %s", raw)
				}
			})
		}
		harness := newByteIdenticalReviewHarness(t, &typedWorkflowFixture{})
		withByteIdenticalToolClient(t, harness.backend, func(call byteIdenticalToolCall) {
			raw := call("preflight_review", map[string]any{"resume_run_id": preflightfixture.ResumeRunID, "expected_project_binding": harness.binding, "context_refs": refs})
			if !bytes.Equal(raw, committedReviewGolden(t, "mcp-preflight-review-resume.json")) {
				t.Fatalf("resume preflight_review with context_refs differs: %s", raw)
			}
		})
	})
	t.Run("version", func(t *testing.T) {
		for _, value := range []string{valid, `{"v":1,`} {
			for _, version := range []struct{ golden, argument string }{{"version.txt", "version"}, {"version-flag.txt", "--version"}} {
				t.Setenv("AQUARIUM_CONTEXT", value)
				var stdout, stderr bytes.Buffer
				exit := Run([]string{"mulgae", version.argument}, strings.NewReader(""), &stdout, &stderr, BuildOverrides{Version: "v0.0.0-golden"})
				if exit != 0 || stderr.Len() != 0 || !bytes.Equal(stdout.Bytes(), committedReviewGolden(t, version.golden)) {
					t.Fatalf("%s with the variable: exit %d stdout %q stderr %q", version.argument, exit, stdout.String(), stderr.String())
				}
			}
		}
	})
}
