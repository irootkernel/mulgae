package mulgae

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/domain"
)

const (
	testProjectRoot = "/work/project"
	testRequestID   = "i_01234567-89ab-7cde-8f01-23456789abcd"
	testSchemaID    = "https://mulgae.local/schemas/mulgae-command-result.v5.schema.json"

	testRunID = "r_019f596a-cf80-7c67-b265-f37053d51ccf"

	testCurrentTargetSHA256 = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testAttemptID           = "a_019f596a-cf80-7c67-b265-f37053d51ccf"
	testSessionID           = "s_019f596a-cf80-7c67-b265-f37053d51ccf"
)

func TestParseHelpForms(t *testing.T) {
	for _, arguments := range [][]string{nil, {"--help"}, {"help"}} {
		invocation := mustParse(t, arguments)
		if got, want := invocation.Command(), app.CommandHelp; got != want {
			t.Fatalf("Parse(%v) command = %q, want %q", arguments, got, want)
		}
		help, ok := invocation.Help()
		if !ok || help.Topic() != "quickstart" {
			t.Fatalf("Parse(%v) help = %#v, %t; want quickstart", arguments, help, ok)
		}
		assertRequestJSON(t, invocation, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"help","topic":"quickstart","output_format":"human"}`)
	}

	invocation := mustParse(t, []string{"help", "security", "--output", "json"})
	if got, want := invocation.OutputFormat(), OutputFormatJSON; got != want {
		t.Fatalf("help output format = %q, want %q", got, want)
	}
	assertRequestJSON(t, invocation, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"help","topic":"security","output_format":"json"}`)
}

func TestParseInitForms(t *testing.T) {
	defaults := mustParse(t, []string{"init"})
	request, ok := defaults.Init()
	if !ok {
		t.Fatal("init invocation has no init request")
	}
	if got, want := request.ProjectRoot(), testProjectRoot; got != want {
		t.Fatalf("default init project root = %q, want %q", got, want)
	}
	if got, want := request.ProjectName(), "project"; got != want {
		t.Fatalf("default init project name = %q, want %q", got, want)
	}
	if _, present := request.ContextPath(); present {
		t.Fatal("default init context path is present")
	}
	if mode, providers := request.Selection(); mode != "auto" || len(providers) != 0 {
		t.Fatalf("default selection = %s/%v, want auto/[]", mode, providers)
	}
	if request.Overwrite() {
		t.Fatal("init overwrite must remain false")
	}
	if request.ProjectPolicyOptions() {
		t.Fatal("default init unexpectedly records project-policy options")
	}
	assertRequestJSON(t, defaults, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"init","project_root":"/work/project","project_name":"project","context":null,"selection":{"mode":"auto"},"roles":["logic"],"overrides":{},"overwrite":false,"output_format":"human"}`)

	invocation := mustParse(t, []string{
		"init", "--project-root", "/work/other", "--name", "other-project",
		"--context", "src/review", "--providers", "zcode,grok", "--output", "human",
	})
	request, ok = invocation.Init()
	if !ok {
		t.Fatal("explicit init invocation has no init request")
	}
	if got, want := request.ProjectName(), "other-project"; got != want {
		t.Fatalf("init project name = %q, want %q", got, want)
	}
	if !request.ProjectPolicyOptions() {
		t.Fatal("explicit init omitted project-policy option marker")
	}
	if got, present := request.ContextPath(); !present || got != "src/review" {
		t.Fatalf("init context = %q, %t; want src/review, true", got, present)
	}
	_, got := request.Selection()
	if want := []string{"zcode", "grok"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("init intended providers = %v, want %v", got, want)
	}
	assertRequestJSON(t, invocation, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"init","project_root":"/work/other","project_name":"other-project","context":"src/review","selection":{"mode":"selected","provider_ids":["zcode","grok"]},"roles":["logic"],"overrides":{},"overwrite":false,"output_format":"human"}`)

	for _, retiredInit := range [][]string{
		{"init", "--providers", "codex"},
		{"init", "--providers", "agy"},
		{"init", "--codex-executable", "/opt/homebrew/bin/codex"},
		{"init", "--codex-model", "gpt-5.3-codex"},
		{"init", "--codex-reasoning-effort", "xhigh"},
		{"init", "--agy-executable", "/opt/homebrew/bin/agy"},
		{"init", "--agy-model", "gemini-3"},
		{"init", "--agy-reasoning-effort", "max"},
	} {
		if _, err := Parse(retiredInit, testProjectRoot, testRequestID); !errors.Is(err, ErrUsage) {
			t.Errorf("retired init %v error = %v, want usage", retiredInit, err)
		}
	}

	grok := mustParse(t, []string{"init", "--providers", "grok", "--grok-executable", "/opt/homebrew/bin/grok", "--grok-model", "grok-4.5", "--grok-reasoning-effort", "high-precision"})
	grokRequest, ok := grok.Init()
	grokExecutable, grokModel, grokEffort, grokModelSet, grokEffortSet := grokRequest.GrokOverrides()
	if !ok || grokExecutable != "/opt/homebrew/bin/grok" || grokModel != "grok-4.5" || grokEffort != "high-precision" || !grokModelSet || !grokEffortSet {
		t.Fatalf("Grok init request = %#v, %t", grokRequest, ok)
	}
	assertRequestJSON(t, grok, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"init","project_root":"/work/project","project_name":"project","context":null,"selection":{"mode":"selected","provider_ids":["grok"]},"roles":["logic"],"overrides":{"grok_executable":"/opt/homebrew/bin/grok","grok_model":"grok-4.5","grok_reasoning_effort":"high-precision"},"overwrite":false,"output_format":"human"}`)

	zcode := mustParse(t, []string{"init", "--providers", "zcode", "--zcode-model", "account:zai-individual-coding-plan/GLM-5.3", "--zcode-reasoning-effort", "high"})
	zcodeRequest, ok := zcode.Init()
	_, zcodeModel, zcodeEffort, zcodeModelSet, zcodeEffortSet := zcodeRequest.ZCodeOverrides()
	if !ok || zcodeModel != "account:zai-individual-coding-plan/GLM-5.3" || zcodeEffort != "high" || !zcodeModelSet || !zcodeEffortSet {
		t.Fatalf("ZCode init request = %#v, %t", zcodeRequest, ok)
	}
	assertRequestJSON(t, zcode, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"init","project_root":"/work/project","project_name":"project","context":null,"selection":{"mode":"selected","provider_ids":["zcode"]},"roles":["logic"],"overrides":{"zcode_model":"account:zai-individual-coding-plan/GLM-5.3","zcode_reasoning_effort":"high"},"overwrite":false,"output_format":"human"}`)

	automatic := mustParse(t, []string{"init", "--providers", "auto", "--grok-executable", "/opt/homebrew/bin/grok"})
	automaticRequest, ok := automatic.Init()
	if !ok || automaticRequest.GrokExecutable() != "/opt/homebrew/bin/grok" {
		t.Fatalf("automatic init request = %#v, %t", automaticRequest, ok)
	}
	assertRequestJSON(t, automatic, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"init","project_root":"/work/project","project_name":"project","context":null,"selection":{"mode":"auto"},"roles":["logic"],"overrides":{"grok_executable":"/opt/homebrew/bin/grok"},"overwrite":false,"output_format":"human"}`)

	subset := mustParse(t, []string{"init", "--roles", "testing,security,logic"})
	subsetRequest, ok := subset.Init()
	if !ok || !reflect.DeepEqual(subsetRequest.Roles(), []string{"logic", "security", "testing"}) {
		t.Fatalf("init roles = %#v, %t", subsetRequest, ok)
	}
	assertRequestJSON(t, subset, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"init","project_root":"/work/project","project_name":"project","context":null,"selection":{"mode":"auto"},"roles":["logic","security","testing"],"overrides":{},"overwrite":false,"output_format":"human"}`)

	ui := mustParse(t, []string{"init", "--project-kind", "ui", "--roles", "artist", "--artist-brief", "docs/ux-ui-info.md", "--artist-design-specs", "design-specs/**/*.png,design-specs/**/*.webp"})
	uiRequest, ok := ui.Init()
	if !ok || !reflect.DeepEqual(uiRequest.Roles(), []string{"logic", "artist"}) {
		t.Fatalf("UI init roles = %#v, %t", uiRequest, ok)
	}
	assertRequestJSON(t, ui, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"init","project_root":"/work/project","project_name":"project","context":null,"project_kind":"ui","artist_brief":"docs/ux-ui-info.md","artist_design_specs":["design-specs/**/*.png","design-specs/**/*.webp"],"selection":{"mode":"auto"},"roles":["logic","artist"],"overrides":{},"overwrite":false,"output_format":"human"}`)

	refresh := mustParse(t, []string{"init", "--refresh-local", "--grok-executable", "/opt/homebrew/bin/grok", "--output", "json"})
	refreshRequest, ok := refresh.Init()
	if !ok || !refreshRequest.RefreshLocal() {
		t.Fatalf("refresh init request = %#v, %t", refreshRequest, ok)
	}
	if refreshRequest.ProjectPolicyOptions() {
		t.Fatal("local refresh unexpectedly records project-policy options")
	}
	assertRequestJSON(t, refresh, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"init","project_root":"/work/project","project_name":"project","context":null,"selection":{"mode":"auto"},"roles":["logic"],"overrides":{"grok_executable":"/opt/homebrew/bin/grok"},"overwrite":false,"refresh_local":true,"output_format":"json"}`)
	for _, arguments := range [][]string{
		{"init", "--refresh-local", "--name", "other"},
		{"init", "--refresh-local", "--providers", "agy"},
		{"init", "--refresh-local", "--roles", "logic,security"},
		{"init", "--refresh-local", "--agy-permission-mode", "safe"},
		{"init", "--refresh-local", "--grok-model", "grok-4.5"},
		{"init", "--refresh-local", "--grok-reasoning-effort", ""},
	} {
		if _, err := Parse(arguments, testProjectRoot, testRequestID); !errors.Is(err, ErrUsage) {
			t.Errorf("Parse(%v) error = %v, want usage", arguments, err)
		}
	}
	for _, arguments := range [][]string{
		{"init", "--refresh-local", "--zcode-model", "account:zai-individual-coding-plan/GLM-5.3"},
		{"init", "--refresh-local", "--zcode-reasoning-effort", "low"},
	} {
		_, err := Parse(arguments, testProjectRoot, testRequestID)
		if !errors.Is(err, ErrUsage) || !strings.HasSuffix(err.Error(), ": init --refresh-local accepts only machine-local overrides") {
			t.Errorf("Parse(%v) error = %v, want machine-local override rejection", arguments, err)
		}
	}
	for _, arguments := range [][]string{
		{"init", "--providers", "zcode", "--grok-model", "grok-4.5"},
		{"init", "--providers", "zcode", "--grok-reasoning-effort", ""},
		{"init", "--providers", "grok", "--grok-model", ""},
		{"init", "--providers", "grok", "--grok-model", "../grok"},
		{"init", "--providers", "grok", "--grok-reasoning-effort", "high/precision"},
		{"init", "--providers", "grok", "--zcode-model", "account:zai-individual-coding-plan/GLM-5.3"},
		{"init", "--providers", "zcode", "--zcode-model", "zai/GLM-5.3"},
		{"init", "--providers", "zcode", "--zcode-model", "account:zai-individual-coding-plan/GLM-5.3/"},
		{"init", "--providers", "zcode", "--zcode-reasoning-effort", "high/precision"},
	} {
		if _, err := Parse(arguments, testProjectRoot, testRequestID); !errors.Is(err, ErrUsage) {
			t.Errorf("Parse(%v) error = %v, want usage", arguments, err)
		}
	}
	for _, roles := range []string{"logic,logic", "unknown"} {
		if _, err := Parse([]string{"init", "--roles", roles}, testProjectRoot, testRequestID); !errors.Is(err, ErrUsage) {
			t.Errorf("init --roles %q error = %v, want usage", roles, err)
		}
	}
}

func TestParseDoctorAndConfigForms(t *testing.T) {
	doctor := mustParse(t, []string{"doctor", "--project-root", "/work/doctor", "--output", "json"})
	doctorRequest, ok := doctor.Doctor()
	if !ok || doctorRequest.ProjectRoot() != "/work/doctor" || !doctorRequest.CheckProviders() || !doctorRequest.CheckPlatform() {
		t.Fatalf("doctor request = %#v, %t; want canonical all-check request", doctorRequest, ok)
	}
	assertRequestJSON(t, doctor, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"doctor","project_root":"/work/doctor","check_providers":true,"check_platform":true,"output_format":"json"}`)

	defaults := mustParse(t, []string{"config"})
	configRequest, ok := defaults.Config()
	if !ok {
		t.Fatal("config invocation has no config request")
	}
	if got, want := configRequest.Mode(), ConfigModeEffective; got != want {
		t.Fatalf("default config mode = %q, want %q", got, want)
	}
	assertRequestJSON(t, defaults, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"config","project_root":"/work/project","mode":"effective","output_format":"human"}`)

	invocation := mustParse(t, []string{"config", "--mode", "provenance", "--output", "json"})
	configRequest, ok = invocation.Config()
	if !ok {
		t.Fatal("explicit config invocation has no config request")
	}
	if got, want := configRequest.Mode(), ConfigModeProvenance; got != want {
		t.Fatalf("config mode = %q, want %q", got, want)
	}
	assertRequestJSON(t, invocation, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"config","project_root":"/work/project","mode":"provenance","output_format":"json"}`)
}

func TestParseHeartbeatRequiresExplicitProviderAndPreservesAuthorization(t *testing.T) {
	invocation := mustParse(t, []string{"heartbeat", "--provider", "zcode", "--authorize-live-request", "--output", "json"})
	request, ok := invocation.Heartbeat()
	if !ok || request.ProjectRoot() != testProjectRoot || request.ProviderID() != "zcode" || !request.Authorized() {
		t.Fatalf("heartbeat request = %#v, %t", request, ok)
	}
	assertRequestJSON(t, invocation, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"heartbeat","project_root":"/work/project","provider_id":"zcode","authorize_live_request":true,"output_format":"json"}`)

	unauthorized := mustParse(t, []string{"heartbeat", "--provider", "grok"})
	request, ok = unauthorized.Heartbeat()
	if !ok || request.Authorized() {
		t.Fatalf("unauthorized heartbeat request = %#v, %t", request, ok)
	}
	for _, arguments := range [][]string{
		{"heartbeat"},
		{"heartbeat", "--provider", "unknown"},
		{"heartbeat", "--provider", "zcode", "--credential-profile", "primary"},
		{"heartbeat", "--provider", "zcode", "--authorize-live-request", "--authorize-live-request"},
	} {
		if _, err := Parse(arguments, testProjectRoot, testRequestID); !errors.Is(err, ErrUsage) {
			t.Errorf("Parse(%v) error = %v, want usage", arguments, err)
		}
	}
}

func TestParseHeartbeatRejectsRetiredProviders(t *testing.T) {
	for _, arguments := range [][]string{
		{"heartbeat", "--provider", "cursor"},
		{"heartbeat", "--provider", "cursor", "--authorize-live-request", "--output", "json"},
		{"heartbeat", "--provider", "codex"},
		{"heartbeat", "--provider", "codex", "--authorize-live-request", "--output", "json"},
		{"heartbeat", "--provider", "agy"},
		{"heartbeat", "--provider", "agy", "--authorize-live-request", "--output", "json"},
	} {
		if _, err := Parse(arguments, testProjectRoot, testRequestID); !errors.Is(err, ErrUsage) {
			t.Errorf("Parse(%v) error = %v, want usage", arguments, err)
		}
	}
}

func TestParseSchemaForms(t *testing.T) {
	list := mustParse(t, []string{"schema", "list", "--output", "json"})
	request, ok := list.Schema()
	if !ok || request.Operation() != SchemaOperationList {
		t.Fatalf("schema list = %#v, %t; want list request", request, ok)
	}
	if _, available := list.RequestJSON(); available {
		t.Fatal("schema list supplied a fabricated schema request JSON object despite having no v1 list variant")
	}

	show := mustParse(t, []string{"schema", "show", testSchemaID})
	request, ok = show.Schema()
	if !ok || request.Operation() != SchemaOperationShow {
		t.Fatalf("schema show = %#v, %t; want show request", request, ok)
	}
	if got, present := request.SchemaID(); !present || got != testSchemaID {
		t.Fatalf("schema show ID = %q, %t; want %q, true", got, present, testSchemaID)
	}
	assertRequestJSON(t, show, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"schema","schema_id":"https://mulgae.local/schemas/mulgae-command-result.v5.schema.json","export_path":null,"output_format":"human"}`)

	export := mustParse(t, []string{"schema", "export", testSchemaID, "contracts/result.json", "--project-root", "/work/export", "--output", "human"})
	request, ok = export.Schema()
	if !ok || request.Operation() != SchemaOperationExport || request.ProjectRoot() != "/work/export" {
		t.Fatalf("schema export = %#v, %t; want export request", request, ok)
	}
	if got, present := request.ExportPath(); !present || got != "contracts/result.json" {
		t.Fatalf("schema export path = %q, %t; want contracts/result.json, true", got, present)
	}
	assertRequestJSON(t, export, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"schema","schema_id":"https://mulgae.local/schemas/mulgae-command-result.v5.schema.json","export_path":"contracts/result.json","output_format":"human"}`)
}
func TestParsePublicationQueryForms(t *testing.T) {
	status := mustParse(t, []string{"status", "--run", testRunID, "--output", "json"})
	statusRequest, ok := status.Status()
	if !ok || statusRequest.RunID() != testRunID {
		t.Fatalf("status request = %#v, %t; want %q", statusRequest, ok, testRunID)
	}
	assertRequestJSON(t, status, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"status","run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf","output_format":"json"}`)

	report := mustParse(t, []string{"report", "--run", testRunID, "--output-path", "reports/run.json"})
	reportRequest, ok := report.Report()
	if !ok || reportRequest.RunID() != testRunID || reportRequest.OutputPath() != "reports/run.json" {
		t.Fatalf("report request = %#v, %t; want run and output path", reportRequest, ok)
	}
	assertRequestJSON(t, report, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"report","run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf","output_path":"reports/run.json","output_format":"human"}`)

	findings := mustParse(t, []string{"findings", "--run", testRunID, "--severity", "critical", "--output", "json"})
	findingsRequest, ok := findings.Findings()
	if !ok || findingsRequest.RunID() != testRunID || findingsRequest.MinimumSeverity() != domain.SeverityCritical {
		t.Fatalf("findings request = %#v, %t; want critical threshold", findingsRequest, ok)
	}
	assertRequestJSON(t, findings, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"findings","run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf","minimum_severity":"critical","output_format":"json"}`)

	excerpt := mustParse(t, []string{"excerpt", "--run", testRunID, "--finding", "F_SOURCE-1", "--current-target-sha256", testCurrentTargetSHA256})
	excerptRequest, ok := excerpt.Excerpt()
	if !ok ||
		excerptRequest.RunID() != testRunID ||
		excerptRequest.FindingID() != "F_SOURCE-1" ||
		excerptRequest.CurrentTargetSHA256() != testCurrentTargetSHA256 {
		t.Fatalf("excerpt request = %#v, %t; want immutable excerpt fields", excerptRequest, ok)
	}
	assertRequestJSON(t, excerpt, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"excerpt","run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf","finding_id":"F_SOURCE-1","current_target_sha256":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","output_format":"human"}`)
}
func TestParseRetentionAndExportRequestForms(t *testing.T) {
	clean := mustParse(t, []string{"clean", "--older-than", "30d"})
	cleanRequest, ok := clean.Clean()
	if !ok || cleanRequest.OlderThanDays() != 30 || cleanRequest.All() || cleanRequest.DryRun() {
		t.Fatalf("clean request = %#v, %t; want 30-day cleanup", cleanRequest, ok)
	}
	assertRequestJSON(t, clean, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"clean","older_than_days":30,"all":false,"dry_run":false,"output_format":"human"}`)

	all := mustParse(t, []string{"clean", "--all", "--dry-run"})
	allRequest, ok := all.Clean()
	if !ok || allRequest.OlderThanDays() != 0 || !allRequest.All() || !allRequest.DryRun() {
		t.Fatalf("clean all dry-run request = %#v, %t", allRequest, ok)
	}
	assertRequestJSON(t, all, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"clean","older_than_days":null,"all":true,"dry_run":true,"output_format":"human"}`)

	export := mustParse(t, []string{"export", "--run", testRunID})
	exportRequest, ok := export.Export()
	if !ok || exportRequest.RunID() != testRunID || exportRequest.OutputPath() != ".mulgae/exports/"+testRunID+".zip" || !exportRequest.Redacted() {
		t.Fatalf("export request = %#v, %t; want fixed redacted export", exportRequest, ok)
	}
	assertRequestJSON(t, export, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"export","run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf","output_path":".mulgae/exports/r_019f596a-cf80-7c67-b265-f37053d51ccf.zip","redacted":true,"output_format":"human"}`)

	explicitExport := mustParse(t, []string{"export", "--run", testRunID, "--output-path", "exports/review.zip"})
	explicitExportRequest, ok := explicitExport.Export()
	if !ok || explicitExportRequest.OutputPath() != "exports/review.zip" {
		t.Fatalf("explicit export request = %#v, %t; want preserved output path", explicitExportRequest, ok)
	}
}

type parserTestResolver struct {
	runID     string
	attemptID string
	target    string
	err       error
}

func (resolver parserTestResolver) ResolveRun(context.Context, string) (string, error) {
	return resolver.runID, resolver.err
}

func (resolver parserTestResolver) ResolveAttempt(context.Context, string, string, string) (string, error) {
	return resolver.attemptID, resolver.err
}

func (resolver parserTestResolver) CaptureTarget(context.Context) (string, error) {
	return resolver.target, resolver.err
}

func TestParseResolvedPreservesHistoricalExportSelector(t *testing.T) {
	resolver := parserTestResolver{runID: testRunID}
	export, err := ParseResolved(context.Background(), []string{"export", "--run", "latest"}, testProjectRoot, testRequestID, resolver)
	if err != nil {
		t.Fatalf("ParseResolved export error = %v", err)
	}
	assertRequestJSON(t, export, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"export","run_id":"r_019f596a-cf80-7c67-b265-f37053d51ccf","output_path":".mulgae/exports/r_019f596a-cf80-7c67-b265-f37053d51ccf.zip","redacted":true,"output_format":"human"}`)
}
func TestParseReviewRequests(t *testing.T) {
	defaults := mustParse(t, []string{"review", "--workspace"})
	defaultRequest, ok := defaults.Review()
	if !ok || !reflect.DeepEqual(defaultRequest.Roles(), []string{"logic", "security", "maintainability", "product", "documentation", "testing"}) {
		t.Fatalf("default review roles = %#v, %t; want fixed role order", defaultRequest, ok)
	}
	assertRequestJSON(t, defaults, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"review","target":{"kind":"workspace","value":""},"objective":null,"roles":["logic","security","maintainability","product","documentation","testing"],"role_selection":"project_default","artist_brief":null,"artist_design_specs":[],"session_id":null,"output_format":"human"}`)
	review := mustParse(t, []string{"review", "--commit", "HEAD", "--objective", "Review changes.", "--roles", "testing,logic", "--session", testSessionID, "--output", "json"})
	request, ok := review.Review()
	if !ok {
		t.Fatal("review invocation has no review request")
	}
	if got, want := request.Roles(), []string{"logic", "testing"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("review roles = %v, want %v", got, want)
	}
	roles := request.Roles()
	roles[0] = "mutated"
	if got := request.Roles()[0]; got != "logic" {
		t.Fatalf("review roles mutated through accessor = %q", got)
	}
	if got, present := request.SessionID(); !present || got != testSessionID {
		t.Fatalf("review session = %q, %t; want %q, true", got, present, testSessionID)
	}
	assertRequestJSON(t, review, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"review","target":{"kind":"commit","value":"HEAD"},"objective":"Review changes.","roles":["logic","testing"],"role_selection":"explicit","artist_brief":null,"artist_design_specs":[],"session_id":"s_019f596a-cf80-7c67-b265-f37053d51ccf","output_format":"json"}`)

	preflight := mustParse(t, []string{"review", "--stage", "--preflight", "--output", "json"})
	preflightRequest, ok := preflight.Review()
	if !ok || !preflightRequest.Preflight() {
		t.Fatalf("preflight review request = %#v, %t", preflightRequest, ok)
	}
	assertRequestJSON(t, preflight, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"review","target":{"kind":"stage","value":""},"objective":null,"roles":["logic","security","maintainability","product","documentation","testing"],"role_selection":"project_default","artist_brief":null,"artist_design_specs":[],"session_id":null,"preflight":true,"output_format":"json"}`)

	artist := mustParse(t, []string{"review", "--workspace", "--roles", "product,artist", "--artist-brief", "docs/roadmap.md", "--artist-design-specs", "design-specs/**/*.png,design-specs/**/*.webp"})
	artistRequest, ok := artist.Review()
	brief, present := artistRequest.ArtistBrief()
	if !ok || !present || brief != "docs/roadmap.md" || !reflect.DeepEqual(artistRequest.ArtistDesignSpecs(), []string{"design-specs/**/*.png", "design-specs/**/*.webp"}) {
		t.Fatalf("artist review request = %#v, %t", artistRequest, ok)
	}
	assets := artistRequest.ArtistDesignSpecs()
	assets[0] = "mutated.png"
	if artistRequest.ArtistDesignSpecs()[0] != "design-specs/**/*.png" {
		t.Fatal("artist design specs mutated through accessor")
	}
	assertRequestJSON(t, artist, `{"request_id":"i_01234567-89ab-7cde-8f01-23456789abcd","command":"review","target":{"kind":"workspace","value":""},"objective":null,"roles":["product","artist"],"role_selection":"explicit","artist_brief":"docs/roadmap.md","artist_design_specs":["design-specs/**/*.png","design-specs/**/*.webp"],"session_id":null,"output_format":"human"}`)
	for _, arguments := range [][]string{
		{"review", "--workspace", "--roles", "logic", "--artist-brief", "brief.md"},
		{"review", "--workspace", "--roles", "artist", "--artist-brief", "../brief.md"},
		{"review", "--workspace", "--roles", "artist", "--artist-design-specs", "design-specs/**/*.png,design-specs/**/*.png"},
		{"review", "--stage", "--preflight", "--session", testSessionID},
	} {
		if _, err := Parse(arguments, testProjectRoot, testRequestID); !errors.Is(err, ErrUsage) {
			t.Errorf("Parse(%v) error = %v, want usage", arguments, err)
		}
	}

}

func TestParseReviewProjectTargetModes(t *testing.T) {
	for _, test := range []struct {
		arguments   []string
		kind, value string
	}{
		{[]string{"review", "--workspace"}, "workspace", ""},
		{[]string{"review", "--stage"}, "stage", ""},
		{[]string{"review", "--head"}, "head", ""},
		{[]string{"review", "--commit", "main"}, "commit", "main"},
		{[]string{"review", "--diff", "main..topic"}, "diff", "main..topic"},
		{[]string{"review", "--diff", "main...topic"}, "diff", "main...topic"},
	} {
		invocation, err := Parse(test.arguments, testProjectRoot, testRequestID)
		if err != nil {
			t.Fatalf("Parse(%v): %v", test.arguments, err)
		}
		request, ok := invocation.Review()
		if !ok || request.Target().Kind() != test.kind || request.Target().Value() != test.value {
			t.Fatalf("Parse(%v) target = %#v", test.arguments, request.Target())
		}
	}
	if _, err := Parse([]string{"review", "--diff", "git"}, testProjectRoot, testRequestID); err == nil {
		t.Fatal("deprecated --diff git was accepted")
	}
	if _, err := Parse([]string{"review", "--workspace", "--workspace"}, testProjectRoot, testRequestID); err == nil {
		t.Fatal("multiple project target modes were accepted")
	}
}

func TestParseResolvedDistinguishesSelectorUsageFromOperationalFailures(t *testing.T) {
	for _, message := range []string{"zero matches", "ambiguous matches"} {
		selectorErr := fmt.Errorf("%w: %s", ErrSelectorUnavailable, message)
		resolver := parserTestResolver{err: selectorErr}
		if _, err := ParseResolved(context.Background(), []string{"export", "--run", "latest", "--output-path", "exports/review.zip"}, testProjectRoot, testRequestID, resolver); !errors.Is(err, ErrRunSelectorUnavailable) || errors.Is(err, ErrUsage) {
			t.Errorf("ParseResolved selector error = %v, want run selector unavailable", err)
		}
	}
	operational := errors.New("resolver failed")
	if _, err := ParseResolved(context.Background(), []string{"export", "--run", "latest", "--output-path", "exports/review.zip"}, testProjectRoot, testRequestID, parserTestResolver{err: operational}); !errors.Is(err, operational) || errors.Is(err, ErrUsage) {
		t.Errorf("ParseResolved operational error = %v, want preserved non-usage cause", err)
	}
	if _, err := ParseResolved(context.Background(), []string{"rerun", "--run", testRunID, "--role", "logic", "--provider", "kimi"}, testProjectRoot, testRequestID, parserTestResolver{}); !errors.Is(err, ErrUsage) {
		t.Errorf("ParseResolved zero attempt selector error = %v, want usage error", err)
	}
}

type countingParserResolver struct {
	calls int
}

func (resolver *countingParserResolver) ResolveRun(context.Context, string) (string, error) {
	resolver.calls++
	return testRunID, nil
}

func (resolver *countingParserResolver) ResolveAttempt(context.Context, string, string, string) (string, error) {
	resolver.calls++
	return testAttemptID, nil
}

func (resolver *countingParserResolver) CaptureTarget(context.Context) (string, error) {
	resolver.calls++
	return "retired-fixture-token", nil
}

func mustParse(t *testing.T, arguments []string) Invocation {
	t.Helper()
	invocation, err := Parse(arguments, testProjectRoot, testRequestID)
	if err != nil {
		t.Fatalf("Parse(%v): %v", arguments, err)
	}
	return invocation
}

func assertRequestJSON(t *testing.T, invocation Invocation, want string) {
	t.Helper()
	got, available := invocation.RequestJSON()
	if !available {
		t.Fatal("request JSON is unavailable")
	}
	if string(got) != want {
		t.Fatalf("request JSON = %s, want %s", got, want)
	}
}
