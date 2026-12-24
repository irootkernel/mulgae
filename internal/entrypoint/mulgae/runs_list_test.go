//go:build darwin && arm64

package mulgae

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	"github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/runstatus"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/livefixture"
)

const runsCanary = "canary7f3c9e1b"

func TestParseRunsGrammar(t *testing.T) {
	for _, test := range []struct {
		arguments []string
		limit     int
		cursor    *string
		ref       string
		root      string
		echo      string
	}{
		{arguments: []string{"runs", "list"}, limit: 20, echo: `{"request_id":"` + explicitRootRequestID + `","command":"runs","output_format":"human","limit":20,"cursor":null}`},
		{arguments: []string{"runs", "list", "--output", "json", "--limit", "1"}, limit: 1, echo: `{"request_id":"` + explicitRootRequestID + `","command":"runs","output_format":"json","limit":1,"cursor":null}`},
		{arguments: []string{"runs", "--limit", "100", "list"}, limit: 100, echo: `{"request_id":"` + explicitRootRequestID + `","command":"runs","output_format":"human","limit":100,"cursor":null}`},
		{arguments: []string{"runs", "list", "--cursor", ""}, limit: 20, cursor: new(""), echo: `{"request_id":"` + explicitRootRequestID + `","command":"runs","output_format":"human","limit":20,"cursor":""}`},
		{arguments: []string{"runs", "list", "--cursor", "\xff\xfe\x01"}, limit: 20, cursor: new("\xff\xfe\x01"), echo: `{"request_id":"` + explicitRootRequestID + `","command":"runs","output_format":"human","limit":20,"cursor":"��\u0001"}`},
		{arguments: []string{"runs", "list", "--cursor", "e30.ab", "--context-ref", "aq:test:ref:x"}, limit: 20, cursor: new("e30.ab"), ref: "aq:test:ref:x", echo: `{"request_id":"` + explicitRootRequestID + `","command":"runs","output_format":"human","limit":20,"cursor":"e30.ab"}`},
		{arguments: []string{"runs", "list", "--project-root", "/work/explicit", "--context-ref", "aq:gul:task:T-1"}, limit: 20, ref: "aq:gul:task:T-1", root: "/work/explicit", echo: `{"request_id":"` + explicitRootRequestID + `","command":"runs","output_format":"human","limit":20,"cursor":null}`},
	} {
		invocation, err := Parse(test.arguments, testProjectRoot, explicitRootRequestID)
		if err != nil {
			t.Fatalf("Parse(%q): %v", test.arguments, err)
		}
		request, ok := invocation.Runs()
		if invocation.Command() != app.CommandRuns || !ok || request.Limit() != test.limit {
			t.Fatalf("Parse(%q) = %s %+v", test.arguments, invocation.Command(), request)
		}
		cursor, hasCursor := request.Cursor()
		if hasCursor != (test.cursor != nil) || (test.cursor != nil && cursor != *test.cursor) {
			t.Fatalf("Parse(%q) cursor = %q %t", test.arguments, cursor, hasCursor)
		}
		if request.ContextRef().RawValue() != test.ref {
			t.Fatalf("Parse(%q) context ref = %q", test.arguments, request.ContextRef().RawValue())
		}
		if root, explicit := invocation.ExplicitProjectRoot(); explicit != (test.root != "") || root != test.root {
			t.Fatalf("Parse(%q) explicit root = %q %t", test.arguments, root, explicit)
		}
		if echo, _ := invocation.RequestJSON(); string(echo) != test.echo {
			t.Fatalf("Parse(%q) echo\n got: %s\nwant: %s", test.arguments, echo, test.echo)
		}
	}
	for _, arguments := range [][]string{
		{"runs"},
		{"runs", "show"},
		{"runs", "list", "extra"},
		{"runs", "--limit", "5"},
		{"runs", "list", "--limit", "0"},
		{"runs", "list", "--limit", "101"},
		{"runs", "list", "--limit", "-1"},
		{"runs", "list", "--limit", "+5"},
		{"runs", "list", "--limit", "05"},
		{"runs", "list", "--limit", "5.0"},
		{"runs", "list", "--limit", "1e1"},
		{"runs", "list", "--limit", " 5"},
		{"runs", "list", "--limit", ""},
		{"runs", "list", "--limit"},
		{"runs", "list", "--limit", "5", "--limit", "5"},
		{"runs", "list", "--cursor"},
		{"runs", "list", "--cursor", "--output"},
		{"runs", "list", "--cursor", "a", "--cursor", "a"},
		{"runs", "list", "--context-ref", "aq:test:ref:x", "--context-ref", "aq:test:ref:x"},
		{"runs", "list", "--context-ref", "aq:test:ref:x", "--context-ref", "aq:test:ref:y"},
		{"runs", "list", "--context-ref", "aq:Test:ref:x"},
		{"runs", "list", "--context-ref", "aq:test:ref:"},
		{"runs", "list", "--context-ref", "aq:test:ref:x/y"},
		{"runs", "list", "--context-ref", ""},
		{"runs", "list", "--context-ref", "aq:test:ref:" + strings.Repeat("a", 245)},
		{"runs", "list", "--context-ref=aq:test:ref:x"},
		{"runs", "list", "--run", "latest"},
		{"runs", "list", "--output", "yaml"},
	} {
		if _, err := Parse(arguments, testProjectRoot, explicitRootRequestID); !errors.Is(err, ErrUsage) {
			t.Fatalf("Parse(%q) error = %v, want usage", arguments, err)
		}
	}
}

func TestRunsHumanOutputBytes(t *testing.T) {
	ref, cursor := "aq:git:repo:"+strings.Repeat("a", 64), "e30.ab"
	completed, running, committed, head, updated := "completed", "running", "committed", "head", "2026-07-13T03:05:00Z"
	page := runstatus.ListPage{
		ProjectRef: &ref, ProjectBinding: new("sha256:" + strings.Repeat("b", 64)), OmittedCount: 2, NextCursor: &cursor,
		Runs: []runstatus.ListRow{
			{RunID: "r_019f596a-e254-7b6f-93cd-4c67cf3d4b2e", RunState: &completed, PublicationStatus: &committed, Scope: &head, UpdatedAt: &updated},
			{RunID: "r_019f596a-e254-7b6f-93cd-4c67cf3d4b2d", RunState: &running, DiagnosticOnly: true},
			{RunID: "r_019f596a-e254-7b6f-93cd-4c67cf3d4b2c", PublicationStatus: &committed},
		},
	}
	want := "project: " + ref + "\n" +
		"r_019f596a-e254-7b6f-93cd-4c67cf3d4b2e completed committed head 2026-07-13T03:05:00Z\n" +
		"r_019f596a-e254-7b6f-93cd-4c67cf3d4b2d running diagnostic - - diagnostic-only\n" +
		"r_019f596a-e254-7b6f-93cd-4c67cf3d4b2c - committed - -\n" +
		"omitted: 2\n" +
		"next cursor: e30.ab"
	if got := string(runsHumanOutput(page)); got != want {
		t.Fatalf("human output\n got: %q\nwant: %q", got, want)
	}
	if got := string(runsHumanOutput(runstatus.ListPage{})); got != "project: unknown\nomitted: 0" {
		t.Fatalf("empty human output = %q", got)
	}
}

func TestRunsFailureProjection(t *testing.T) {
	for _, exit := range []app.ExitCode{app.ExitCodeUsage, app.ExitCodeArtifact, app.ExitCodeSecurity, app.ExitCodeCancellation, app.ExitCodeInternal} {
		if !permittedFailureExit(app.CommandRuns, exit) || projectedFailureExit(app.CommandRuns, exit) != exit {
			t.Fatalf("runs exit %d is not permitted", exit)
		}
	}
	for _, exit := range []app.ExitCode{app.ExitCodePolicy, app.ExitCodeReadiness} {
		if permittedFailureExit(app.CommandRuns, exit) || projectedFailureExit(app.CommandRuns, exit) != app.ExitCodeInternal {
			t.Fatalf("runs exit %d projected to %d", exit, projectedFailureExit(app.CommandRuns, exit))
		}
	}
	invocation, err := Parse([]string{"runs", "list"}, testProjectRoot, explicitRootRequestID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := failureResultJSON(invocation)
	if err != nil || string(raw) != `{"project_ref":null,"project_binding":null,"runs":null,"omitted_count":null,"next_cursor":null,"revision":null}` {
		t.Fatalf("runs failure result = %s, %v", raw, err)
	}
	for code, message := range map[query.ReadContractError]string{
		query.ErrCursorInvalid:  "The runs cursor is not valid; omit --cursor to start from the first page.",
		query.ErrCursorMismatch: "The runs cursor belongs to another project or version; restart paging without --cursor.",
	} {
		failure := runsCursorFailure(code)
		if failure == nil || failure.message != message || failure.code != string(code) || failure.exit != app.ExitCodeUsage || failure.stage != "query" || failure.humanMessage != "mulgae: "+string(code) {
			t.Fatalf("runs cursor failure %s = %+v", code, failure)
		}
	}
	if runsCursorFailure(query.ErrContentDigestMismatch) != nil {
		t.Fatal("a non-cursor read contract error became a runs cursor failure")
	}
}

// runsFixture wires the real listing graph into the foundation application.
func runsFixture(t *testing.T) foundationFixture {
	t.Helper()
	fixture := newFoundationFixture(t)
	store, err := filesystem.NewPublicationStore(fixture.validator, historicalClock{now: time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC)}, historicalIDs{}, filesystem.NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	queries, err := query.NewService(store, fixture.validator, ports.PublicationStructuredMemberMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	contexts, err := query.NewProjectContextService(gittarget.ProjectBindingObserver{})
	if err != nil {
		t.Fatal(err)
	}
	lister, err := runstatus.NewLister(contexts, filesystem.NewRunListing(), store, runstatus.NewPublicationListingQueries(queries), filesystem.NewDiagnosticStatusReader())
	if err != nil {
		t.Fatal(err)
	}
	fixture.application.runsLister = lister
	fixture.application.resolveProjectRoot = func(root string) (ports.AnchoredRoot, error) {
		canonical, err := filepath.EvalSymlinks(root)
		if err != nil {
			return ports.AnchoredRoot{}, err
		}
		return ports.NewAnchoredRoot(canonical)
	}
	return fixture
}

type historicalClock struct{ now time.Time }

func (c historicalClock) Now() time.Time { return c.now }

type historicalIDs struct{}

func (historicalIDs) NewReviewID(time.Time) (domain.ReviewID, error) {
	return domain.ReviewID{}, errors.New("test fixture does not create reviews")
}

func (historicalIDs) NewRequestID(time.Time) (string, error) {
	return "i_019f5a09-5eec-7001-8001-000000000001", nil
}

func materializeRunsLive(t *testing.T, root string) livefixture.RunInfo {
	t.Helper()
	artifacts := filepath.Join(root, ".mulgae")
	if err := os.Mkdir(artifacts, 0o700); err != nil {
		t.Fatal(err)
	}
	return livefixture.MustMaterializeOrdinary(t, artifacts)
}

type runsEnvelope struct {
	Request json.RawMessage `json:"request"`
	Exit    struct {
		Code int `json:"code"`
	} `json:"exit"`
	Reasons []struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"reasons"`
	Result struct {
		ProjectRef     *string           `json:"project_ref"`
		ProjectBinding *string           `json:"project_binding"`
		Runs           []json.RawMessage `json:"runs"`
		OmittedCount   *int              `json:"omitted_count"`
		NextCursor     *string           `json:"next_cursor"`
		Revision       *string           `json:"revision"`
	} `json:"result"`
}

func runRunsJSON(t *testing.T, fixture foundationFixture, ctx context.Context, root string, arguments ...string) (Result, runsEnvelope) {
	t.Helper()
	result := fixture.application.Run(ctx, append([]string{"runs", "list", "--output", "json"}, arguments...), root)
	schemaID, err := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-command-result.v27.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.validator.Validate(context.Background(), schemaID, bytes.TrimSuffix(result.Stdout(), []byte("\n"))); err != nil {
		t.Fatalf("runs output is not v27-valid: %v\n%s\nstderr %s", err, result.Stdout(), result.Stderr())
	}
	var envelope runsEnvelope
	if err := json.Unmarshal(result.Stdout(), &envelope); err != nil {
		t.Fatal(err)
	}
	if app.ExitCode(envelope.Exit.Code) != result.ExitCode() {
		t.Fatalf("envelope exit %d, process exit %d", envelope.Exit.Code, result.ExitCode())
	}
	return result, envelope
}

func assertRunsFailureResult(t *testing.T, envelope runsEnvelope) {
	t.Helper()
	r := envelope.Result
	if r.ProjectRef != nil || r.ProjectBinding != nil || r.Runs != nil || r.OmittedCount != nil || r.NextCursor != nil || r.Revision != nil {
		t.Fatalf("runs failure result is not all null: %+v", r)
	}
}

func TestApplicationRunsListEnvelopes(t *testing.T) {
	fixture := runsFixture(t)
	root := testAnchoredRoot(t)
	sum := sha256.Sum256([]byte(root + "/.git"))
	wantRef := "aq:git:repo:" + hex.EncodeToString(sum[:])

	t.Run("project without artifacts", func(t *testing.T) {
		result, envelope := runRunsJSON(t, fixture, context.Background(), root)
		if result.ExitCode() != 0 || len(result.Stderr()) != 0 {
			t.Fatalf("exit %d stderr %s", result.ExitCode(), result.Stderr())
		}
		wantEcho := `{"command":"runs","cursor":null,"limit":20,"output_format":"json","request_id":"` + foundationRequestID + `"}`
		if string(envelope.Request) != wantEcho {
			t.Fatalf("request echo\n got: %s\nwant: %s", envelope.Request, wantEcho)
		}
		r := envelope.Result
		if r.ProjectRef == nil || *r.ProjectRef != wantRef || r.ProjectBinding == nil || len(r.Runs) != 0 || r.Runs == nil || *r.OmittedCount != 0 || r.NextCursor != nil || r.Revision == nil {
			t.Fatalf("empty page = %s", result.Stdout())
		}
		if _, err := os.Lstat(filepath.Join(root, ".mulgae")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("runs list created .mulgae: %v", err)
		}
		human := fixture.application.Run(context.Background(), []string{"runs", "list"}, root)
		if human.ExitCode() != 0 || string(human.Stdout()) != "project: "+wantRef+"\nomitted: 0\n" {
			t.Fatalf("human output = %d %q %q", human.ExitCode(), human.Stdout(), human.Stderr())
		}
	})

	c := materializeRunsLive(t, root)
	var binding string
	t.Run("committed historical run", func(t *testing.T) {
		result, envelope := runRunsJSON(t, fixture, context.Background(), root, "--limit", "1")
		if result.ExitCode() != 0 || len(envelope.Result.Runs) != 1 || *envelope.Result.OmittedCount != 0 || envelope.Result.NextCursor != nil {
			t.Fatalf("page = %d %s %s", result.ExitCode(), result.Stdout(), result.Stderr())
		}
		var row map[string]any
		if err := json.Unmarshal(envelope.Result.Runs[0], &row); err != nil {
			t.Fatal(err)
		}
		if row["run_id"] != c.RunID || row["publication_status"] != "committed" || row["kind"] != "status_read" {
			t.Fatalf("row = %s", envelope.Result.Runs[0])
		}
		binding = *envelope.Result.ProjectBinding
	})

	t.Run("cursor failures", func(t *testing.T) {
		runID, err := domain.ParseRunID(c.RunID)
		if err != nil {
			t.Fatal(err)
		}
		foreign, err := query.EncodeRunsCursor(new("sha256:"+strings.Repeat("e", 64)), runID)
		if err != nil {
			t.Fatal(err)
		}
		own, err := query.EncodeRunsCursor(&binding, runID)
		if err != nil {
			t.Fatal(err)
		}
		for _, test := range []struct {
			cursor, code, echo string
		}{
			{"", "cursor_invalid", `""`},
			{strings.Repeat("e", 4097), "cursor_invalid", `"` + strings.Repeat("e", 4097) + `"`},
			{"\xff\xfe", "cursor_invalid", `"��"`},
			{"\x01", "cursor_invalid", `"\u0001"`},
			{"e30", "cursor_invalid", `"e30"`},
			{foreign, "cursor_mismatch", `"` + foreign + `"`},
		} {
			result, envelope := runRunsJSON(t, fixture, context.Background(), root, "--cursor", test.cursor)
			if result.ExitCode() != app.ExitCodeUsage || len(envelope.Reasons) != 1 || envelope.Reasons[0].Code != test.code {
				t.Fatalf("cursor %q: exit %d %s", test.cursor, result.ExitCode(), result.Stdout())
			}
			var echo struct {
				Cursor json.RawMessage `json:"cursor"`
			}
			if err := json.Unmarshal(envelope.Request, &echo); err != nil || string(echo.Cursor) != test.echo {
				t.Fatalf("cursor %q echo = %s", test.cursor, echo.Cursor)
			}
			assertRunsFailureResult(t, envelope)
		}
		result, envelope := runRunsJSON(t, fixture, context.Background(), root, "--cursor", own)
		if result.ExitCode() != 0 || len(envelope.Result.Runs) != 0 || *envelope.Result.OmittedCount != 0 {
			t.Fatalf("own cursor page = %d %s", result.ExitCode(), result.Stdout())
		}
	})

	t.Run("cursor after root admission", func(t *testing.T) {
		long := strings.Repeat("e", 4097)
		rejected := fixture.application.Run(context.Background(), []string{"runs", "list", "--output", "json", "--project-root", root + "/.", "--cursor", long}, root)
		if rejected.ExitCode() != app.ExitCodeUsage || len(rejected.Stdout()) != 0 || string(rejected.Stderr()) != explicitRootUsageStderr {
			t.Fatalf("non-canonical root = %d %q %q", rejected.ExitCode(), rejected.Stdout(), rejected.Stderr())
		}
		elsewhere := byteIdenticalTempRoot(t)
		result, envelope := runRunsJSON(t, fixture, context.Background(), elsewhere, "--project-root", root, "--cursor", long)
		if result.ExitCode() != app.ExitCodeUsage || envelope.Reasons[0].Code != "cursor_invalid" || bytes.Contains(result.Stdout(), []byte(root)) {
			t.Fatalf("canonical root = %d %s", result.ExitCode(), result.Stdout())
		}
	})

	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		result, envelope := runRunsJSON(t, fixture, ctx, root)
		if result.ExitCode() != app.ExitCodeCancellation {
			t.Fatalf("cancelled = %d %s", result.ExitCode(), result.Stdout())
		}
		assertRunsFailureResult(t, envelope)
	})

	t.Run("unsafe artifact root", func(t *testing.T) {
		artifacts := filepath.Join(root, ".mulgae")
		if err := os.Chmod(artifacts, 0o777); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(artifacts, 0o700) }()
		result, envelope := runRunsJSON(t, fixture, context.Background(), root)
		if result.ExitCode() != app.ExitCodeArtifact {
			t.Fatalf("unsafe root = %d %s", result.ExitCode(), result.Stdout())
		}
		assertRunsFailureResult(t, envelope)
	})
}

// TestApplicationRunsNeverEchoesContextRef passes one unique valid ref through
// every outcome; its bytes reach neither stdout nor stderr (R1-06).
func TestApplicationRunsNeverEchoesContextRef(t *testing.T) {
	fixture := runsFixture(t)
	root := testAnchoredRoot(t)
	materializeRunsLive(t, root)
	ref := "aq:test:ref:" + runsCanary
	long := ref + strings.Repeat("a", domain.ContextRefMaxBytes+1-len(ref))
	for _, format := range []string{"json", "human"} {
		for _, test := range []struct {
			arguments []string
			exit      int
		}{
			{[]string{"--context-ref", ref}, 0},
			{[]string{"--context-ref", ref, "--limit", "1"}, 0},
			{[]string{"--context-ref", ref + "!"}, 2},
			{[]string{"--context-ref", long}, 2},
			{[]string{"--context-ref", ref, "--context-ref", ref}, 2},
			{[]string{"--context-ref", ref, "--cursor", ""}, 2},
			{[]string{"--context-ref", ref, "--cursor", "\xff"}, 2},
			{[]string{"--context-ref", ref, "--cursor", "e30.00"}, 2},
		} {
			argv := append([]string{"runs", "list", "--output", format}, test.arguments...)
			result := fixture.application.Run(context.Background(), argv, root)
			if int(result.ExitCode()) != test.exit {
				t.Fatalf("%q: exit %d, want %d; %s %s", argv, result.ExitCode(), test.exit, result.Stdout(), result.Stderr())
			}
			if bytes.Contains(result.Stdout(), []byte(runsCanary)) || bytes.Contains(result.Stderr(), []byte(runsCanary)) {
				t.Fatalf("%q echoed the context ref: %s %s", argv, result.Stdout(), result.Stderr())
			}
			if test.exit == 0 && format == "json" && !bytes.Contains(result.Stdout(), []byte(`"runs":[]`)) {
				t.Fatalf("%q: a ref matched although none is recorded: %s", argv, result.Stdout())
			}
		}
	}
}
