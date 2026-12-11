package mulgae

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/domain"
)

func contextRefArguments(count int, prefix string) ([]string, []string) {
	arguments, values := []string{}, []string{}
	for index := 1; index <= count; index++ {
		value := fmt.Sprintf("aq:test:%s:%02d", prefix, index)
		arguments, values = append(arguments, "--context-ref", value), append(values, value)
	}
	return arguments, values
}

// TestReviewContextRefParsing is U-4: explicit refs on ordinary, preflight
// and resume reviews, their order, the exact usage line per reason, and an
// unchanged request echo.
func TestReviewContextRefParsing(t *testing.T) {
	for _, base := range [][]string{{"review", "--workspace"}, {"review", "--resume-run", cliResumeFixtureID}} {
		plain, err := Parse(base, testProjectRoot, explicitRootRequestID)
		if err != nil {
			t.Fatal(err)
		}
		plainEcho, _ := plain.RequestJSON()
		for _, count := range []int{0, 1, 14} {
			_, values := contextRefArguments(count, "ref")
			slices.Reverse(values)
			reversed := []string{}
			for _, value := range values {
				reversed = append(reversed, "--context-ref", value)
			}
			for _, preflight := range []bool{false, true} {
				argv := append(slices.Clone(base), reversed...)
				if preflight {
					argv = append(argv, "--preflight")
				}
				invocation, err := Parse(argv, testProjectRoot, explicitRootRequestID)
				if err != nil {
					t.Fatalf("%v with %d refs: %v", base, count, err)
				}
				request, _ := invocation.Review()
				want := values
				if preflight {
					want = []string{}
				}
				if got := request.ContextRefs().RawValues(); !slices.Equal(got, want) {
					t.Fatalf("%v preflight=%t refs = %d, want %d in order", base, preflight, len(got), len(want))
				}
				if echo, _ := invocation.RequestJSON(); !preflight && !bytes.Equal(echo, plainEcho) {
					t.Fatalf("%v request echo changed with refs: %s", base, echo)
				}
			}
		}
		_ = refs15(t, base)
	}
	if _, err := Parse([]string{"review", "--workspace", "--context-ref"}, testProjectRoot, explicitRootRequestID); !errors.Is(err, ErrUsage) {
		t.Fatalf("missing value = %v", err)
	}
	if _, err := Parse([]string{"review", "--workspace", "--context-ref", "--preflight"}, testProjectRoot, explicitRootRequestID); !errors.Is(err, ErrUsage) {
		t.Fatalf("flag as value = %v", err)
	}
	for _, argv := range [][]string{
		{"status", "--run", cliResumeFixtureID, "--context-ref", "aq:test:ref:1"},
		{"inspect", "--run", cliResumeFixtureID, "--context-ref", "aq:test:ref:1"},
		{"doctor", "--context-ref", "aq:test:ref:1"},
	} {
		if _, err := Parse(argv, testProjectRoot, explicitRootRequestID); !errors.Is(err, ErrUsage) {
			t.Fatalf("%v accepted --context-ref: %v", argv, err)
		}
	}
	fixture := newFoundationFixture(t)
	root := testAnchoredRoot(t)
	fifteen, _ := contextRefArguments(15, "ref")
	for _, tc := range []struct {
		name string
		refs []string
		line string
	}{
		{"too_many", fifteen, "mulgae: invalid context ref at position 15: too_many"},
		{"too_long", []string{"--context-ref", "aq:test:ref:1", "--context-ref", "aq:test:ref:" + strings.Repeat("a", 245)}, "mulgae: invalid context ref at position 2: too_long"},
		{"invalid_grammar", []string{"--context-ref", "aq:Test:ref:1"}, "mulgae: invalid context ref at position 1: invalid_grammar"},
		{"redaction_altered", []string{"--context-ref", "aq:test:ref:1", "--context-ref", "aq:test:ref:2", "--context-ref", "aq:a:token:secretvalue"}, "mulgae: invalid context ref at position 3: redaction_altered"},
	} {
		for _, format := range []string{"human", "json"} {
			argv := append([]string{"review", "--workspace", "--output", format}, tc.refs...)
			result := fixture.application.Run(context.Background(), argv, root)
			want := tc.line + "\nhint: run mulgae help workflows\n"
			if result.ExitCode() != app.ExitCodeUsage || len(result.Stdout()) != 0 || string(result.Stderr()) != want {
				t.Fatalf("%s %s: exit %d stdout %q stderr %q", tc.name, format, result.ExitCode(), result.Stdout(), result.Stderr())
			}
			if bytes.Contains(result.Stderr(), []byte("secretvalue")) {
				t.Fatalf("%s echoed the ref", tc.name)
			}
		}
	}
}

func refs15(t *testing.T, base []string) error {
	t.Helper()
	refs, _ := contextRefArguments(15, "ref")
	_, err := Parse(append(slices.Clone(base), refs...), testProjectRoot, explicitRootRequestID)
	var refused *contextRefUsageError
	if !errors.As(err, &refused) || refused.position != 15 || refused.reason != domain.ContextRefTooMany || !errors.Is(err, ErrUsage) {
		t.Fatalf("%v with 15 refs = %v", base, err)
	}
	return err
}

// TestReviewAmbientContextDiagnostic is U-13: a non-preflight review that
// passed argument parsing writes exactly one line per ambient fault on every
// result path, receives the merged refs, and keeps its exit and stdout.
//
// No line is written for an argument parse failure, a rejected
// --project-root, review --output aquarium-json, a startup failure, the two
// exits before parsing in Application.run (application unavailable, and
// request-ID creation failure, both exit 10), a preflight, mcp, another
// command, or a hidden mode. The parse, root, preflight and other-command
// cases are below; aquarium-json, mcp and the hidden modes are covered through
// composition.Run in TestRunUnsetsAmbientContext. The two pre-parse exits
// return before the ambient value is decoded, so they cannot write the line.
func TestReviewAmbientContextDiagnostic(t *testing.T) {
	root := testAnchoredRoot(t)
	valid := testRunResult(g006SessionID, "r_019f596a-d050-79e7-b2b7-59822f012273", ".mulgae/runs/manifest.json", g006ReviewArtifactURI,
		g008CommittedTerminalExit(t, domain.ExitCommittedPass), domain.CoverageComplete, nil, nil)
	run := func(ambient AmbientContext, ctx context.Context, fake *reviewRunFake, argv ...string) Result {
		fixture := newFoundationFixture(t)
		fixture.application.ambient = ambient
		fixture.application.reviewRuns = fake
		return fixture.application.Run(ctx, argv, root)
	}
	line := func(class, dropped string) string {
		return "mulgae: warning: AQUARIUM_CONTEXT " + class + "; dropped " + dropped + "\n"
	}
	explicit := []string{"--context-ref", "aq:test:explicit:1"}
	for _, tc := range []struct {
		name, value, line string
	}{
		{"too_large", `{"v":1,"refs":[]}` + strings.Repeat(" ", 4097), line("too_large", "all")},
		{"invalid_utf8", "\xff", line("invalid_utf8", "all")},
		{"invalid_json", `{"v":1,`, line("invalid_json", "all")},
		{"invalid_shape", `{"v":"1","refs":[]}`, line("invalid_shape", "all")},
		{"entries_dropped", `{"v":1,"refs":[1,"aq:test:ambient:1","aq:a:token:1","aq:Bad"]}`, line("entries_dropped", "3")},
	} {
		for _, format := range []string{"human", "json"} {
			argv := append([]string{"review", "--workspace", "--output", format}, explicit...)
			baseline := run(AmbientContext{}, context.Background(), &reviewRunFake{result: valid}, argv...)
			fake := &reviewRunFake{result: valid}
			result := run(NewAmbientContext(tc.value, true), context.Background(), fake, argv...)
			if result.ExitCode() != baseline.ExitCode() || !bytes.Equal(result.Stdout(), baseline.Stdout()) ||
				string(result.Stderr()) != tc.line+string(baseline.Stderr()) {
				t.Fatalf("%s %s: exit %d stdout %q stderr %q", tc.name, format, result.ExitCode(), result.Stdout(), result.Stderr())
			}
			want := []string{"aq:test:explicit:1"}
			if tc.name == "entries_dropped" {
				want = append(want, "aq:test:ambient:1")
			}
			if got := fake.request.ContextRefs().RawValues(); !slices.Equal(got, want) {
				t.Fatalf("%s %s: service refs = %d, want %d", tc.name, format, len(got), len(want))
			}
		}
	}
	// A valid value writes nothing and reaches the service merged after the
	// explicit refs (non-vacuity).
	fake := &reviewRunFake{result: valid}
	result := run(NewAmbientContext(`{"v":1,"refs":["aq:test:ambient:1","aq:test:explicit:1"]}`, true), context.Background(), fake,
		append([]string{"review", "--workspace", "--output", "json"}, explicit...)...)
	if result.ExitCode() != app.ExitCodeSuccess || bytes.Contains(result.Stderr(), []byte("AQUARIUM_CONTEXT")) ||
		!slices.Equal(fake.request.ContextRefs().RawValues(), []string{"aq:test:explicit:1", "aq:test:ambient:1"}) {
		t.Fatalf("valid ambient: exit %d stderr %q refs %d", result.ExitCode(), result.Stderr(), fake.request.ContextRefs().Len())
	}
	faulty := NewAmbientContext(`{"v":1,`, true)
	want := line("invalid_json", "all")
	classified, err := domain.NewFailure("test.review", domain.FailureArtifact, "review artifact unavailable", nil)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, tc := range map[string]struct {
		ctx  context.Context
		fake *reviewRunFake
		argv []string
	}{
		"handler failure":    {context.Background(), &reviewRunFake{err: classified}, []string{"review", "--workspace", "--output", "json"}},
		"resume failure":     {context.Background(), &reviewRunFake{err: classified}, []string{"review", "--resume-run", cliResumeFixtureID}},
		"cancelled context":  {cancelled, &reviewRunFake{result: valid}, []string{"review", "--workspace"}},
		"nil context":        {nil, &reviewRunFake{result: valid}, []string{"review", "--workspace", "--output", "json"}},
		"human success line": {context.Background(), &reviewRunFake{result: valid}, []string{"review", "--workspace"}},
	} {
		result := run(faulty, tc.ctx, tc.fake, tc.argv...)
		if !strings.HasPrefix(string(result.Stderr()), want) || strings.Count(string(result.Stderr()), "AQUARIUM_CONTEXT") != 1 {
			t.Fatalf("%s: stderr %q", name, result.Stderr())
		}
	}
	// No line without a review invocation that passed parsing, and none for
	// preflight or another command.
	for name, argv := range map[string][]string{
		"argv failure":     {"review", "--workspace", "--bogus"},
		"bad ref":          {"review", "--workspace", "--context-ref", "aq:Bad"},
		"project root":     {"review", "--workspace", "--project-root", root},
		"preflight":        {"review", "--workspace", "--preflight", "--output", "json"},
		"other command":    {"status", "--run", cliResumeFixtureID},
		"runs list":        {"runs", "list", "--output", "json"},
		"version":          {"version"},
		"resume preflight": {"review", "--resume-run", cliResumeFixtureID, "--preflight"},
	} {
		fake := &reviewRunFake{result: valid, preflightResult: loadReviewPreflightExample(t)}
		result := run(faulty, context.Background(), fake, argv...)
		if bytes.Contains(result.Stderr(), []byte("AQUARIUM_CONTEXT")) || bytes.Contains(result.Stdout(), []byte("AQUARIUM_CONTEXT")) {
			t.Fatalf("%s wrote the ambient line: %q", name, result.Stderr())
		}
		if name == "preflight" && fake.request.ContextRefs().Len() != 0 {
			t.Fatal("preflight received refs")
		}
	}
}

type failingContextRefsRequestIDs struct{}

func (failingContextRefsRequestIDs) NewRequestID(time.Time) (string, error) {
	return "", errors.New("request identity unavailable")
}

// TestReviewAmbientContextPreParseExits covers the two Application.run exits
// before parsing: neither decodes the ambient value, so neither writes the
// line, and both exit 10.
func TestReviewAmbientContextPreParseExits(t *testing.T) {
	root := testAnchoredRoot(t)
	argv := []string{"review", "--workspace", "--output", "json"}
	var unavailable *Application
	fixture := newFoundationFixture(t)
	fixture.application.ambient = NewAmbientContext(`{"v":1,`, true)
	fixture.application.requestIDs = failingContextRefsRequestIDs{}
	for name, result := range map[string]Result{
		"application unavailable": unavailable.Run(context.Background(), argv, root),
		"request identity":        fixture.application.Run(context.Background(), argv, root),
	} {
		if result.ExitCode() != app.ExitCodeInternal || bytes.Contains(result.Stderr(), []byte("AQUARIUM_CONTEXT")) {
			t.Fatalf("%s: exit %d stderr %q", name, result.ExitCode(), result.Stderr())
		}
	}
}

// TestAmbientContextFormattingSafety is the AmbientContext part of U-1b.
func TestAmbientContextFormattingSafety(t *testing.T) {
	const secret = "aq:test:ambient:secret0123"
	ambient := NewAmbientContext(`{"v":1,"refs":["`+secret+`"]}`, true)
	holder := struct {
		Exported   AmbientContext
		unexported AmbientContext
		List       []AmbientContext
	}{ambient, ambient, []AmbientContext{ambient}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		for _, value := range []any{ambient, holder, &holder, []AmbientContext{ambient}} {
			if text := fmt.Sprintf(verb, value); strings.Contains(text, "secret0123") {
				t.Fatalf("%s printed the ambient value: %s", verb, text)
			}
		}
	}
	wrapped := fmt.Errorf("%w: %v", errors.New("cause"), ambient)
	if strings.Contains(wrapped.Error(), "secret0123") || strings.Contains(errors.Join(wrapped, fmt.Errorf("%v", holder)).Error(), "secret0123") {
		t.Fatal("an error printed the ambient value")
	}
	if _, err := json.Marshal(ambient); err == nil {
		t.Fatal("ambient context marshalled")
	}
	if _, err := json.Marshal(holder); err == nil {
		t.Fatal("a holder of the ambient context marshalled")
	}
	if raw, present := ambient.input(); !present || !strings.Contains(raw, secret) {
		t.Fatal("the decoder lost the captured value")
	}
	if _, present := (AmbientContext{}).input(); present {
		t.Fatal("the zero ambient context is present")
	}
	if _, present := NewAmbientContext("", false).input(); present {
		t.Fatal("an unset variable is present")
	}
}

// TestRunsFilterRedactionAlteredIsUsage is U-11: a grammar-valid filter that
// redaction would alter is a usage failure in native and observation modes,
// and its bytes reach no output.
func TestRunsFilterRedactionAlteredIsUsage(t *testing.T) {
	fixture := runsFixture(t)
	root := testAnchoredRoot(t)
	materializeRunsCase(t, root, "ordinary-v2")
	for _, filter := range []string{"aq:test:token:" + runsCanary, "aq:a:b:AKIA" + strings.ToUpper(runsCanary[:8]) + "01234567", "aq:Bad:" + runsCanary} {
		for _, format := range []string{"human", "json"} {
			result := fixture.application.Run(context.Background(), []string{"runs", "list", "--output", format, "--context-ref", filter}, root)
			if result.ExitCode() != app.ExitCodeUsage || len(result.Stdout()) != 0 || string(result.Stderr()) != "mulgae: invalid command usage\nhint: run mulgae help workflows\n" {
				t.Fatalf("%s: exit %d stdout %q stderr %q", format, result.ExitCode(), result.Stdout(), result.Stderr())
			}
		}
		result := fixture.application.Run(context.Background(), []string{"runs", "list", "--output", "aquarium-json", "--context-ref", filter}, root)
		var document struct {
			Schema string `json:"schema"`
			Error  struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		decoder := json.NewDecoder(bytes.NewReader(result.Stdout()))
		if err := decoder.Decode(&document); err != nil || decoder.More() || result.ExitCode() != app.ExitCodeUsage ||
			document.Schema != "mulgae.error/v1" || document.Error.Code != "invalid_command_usage" {
			t.Fatalf("aquarium-json: exit %d stdout %q (%v)", result.ExitCode(), result.Stdout(), err)
		}
		if bytes.Contains(result.Stdout(), []byte(runsCanary)) || bytes.Contains(result.Stderr(), []byte(runsCanary)) {
			t.Fatal("the filter value reached the output")
		}
	}
}
