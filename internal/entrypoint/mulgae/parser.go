package mulgae

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/irootkernel/mulgae/internal/app"
	appconfig "github.com/irootkernel/mulgae/internal/app/config"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/text/unicode/norm"
)

const (
	maximumPathLength             = 4096
	maximumSchemaIdentifierLength = 1024
)

// ErrUsage marks an argument error that the CLI must render with exit code 2.
var ErrUsage = errors.New("mulgae usage error")

// ErrSelectorUnavailable marks a syntactically valid selector that has no unique match.
var ErrSelectorUnavailable = errors.New("mulgae selector unavailable")

// ErrProjectRootMismatch marks selector resolution attempted outside the
// canonical project root that owns Mulgae artifacts.
var ErrProjectRootMismatch = errors.New("mulgae project root mismatch")

// ErrRunSelectorUnavailable marks a syntactically valid run selector that has
// no committed match.
var ErrRunSelectorUnavailable = errors.New("mulgae run selector unavailable")

// ErrAttemptSelectorUnavailable marks a syntactically valid attempt selector
// that has no unique committed match.
var ErrAttemptSelectorUnavailable = errors.New("mulgae attempt selector unavailable")

const (
	resolvedSyntaxRunID = "r_019f596a-cf80-7c67-b265-f37053d51ccf"
)

// Parse converts command-line arguments into one immutable Mulgae invocation. The
// caller must supply a canonical default project root and a UUIDv7 request ID.
// Parse does not inspect the filesystem, environment, or service state.
func Parse(arguments []string, defaultProjectRoot, requestID string) (Invocation, error) {
	if !validAbsoluteRoot(defaultProjectRoot) {
		return Invocation{}, usageError("default project root is not canonical")
	}
	if !validRequestID(requestID) {
		return Invocation{}, usageError("request ID is not a UUIDv7 invocation ID")
	}
	if len(arguments) == 0 {
		return parseHelp(nil, requestID)
	}
	if arguments[0] == "--help" {
		if len(arguments) != 1 {
			return Invocation{}, usageError("--help cannot be combined with other arguments")
		}
		return parseHelp(nil, requestID)
	}

	command, err := parseCommand(arguments[0])
	if err != nil {
		return Invocation{}, err
	}
	remaining := arguments[1:]
	switch command {
	case app.CommandContext:
		return parseContext(remaining, requestID)
	case app.CommandRuns:
		return parseRuns(remaining, requestID)
	case app.CommandHelp:
		return parseHelp(remaining, requestID)
	case app.CommandInit:
		return parseInit(remaining, defaultProjectRoot, requestID)
	case app.CommandDoctor:
		return parseDoctor(remaining, defaultProjectRoot, requestID)
	case app.CommandReview:
		return parseReview(remaining, requestID)
	case app.CommandStatus:
		return parseStatus(remaining, requestID)
	case app.CommandReport:
		return parseReport(remaining, requestID)
	case app.CommandProviders:
		return parseProviders(remaining, defaultProjectRoot, requestID)
	case app.CommandHeartbeat:
		return parseHeartbeat(remaining, defaultProjectRoot, requestID)
	case app.CommandRoles:
		return parseRoles(remaining, requestID)
	case app.CommandInspect, app.CommandReadFinding, app.CommandReadReport, app.CommandFindings:
		return parseVerifiedRead(command, remaining, requestID)
	case app.CommandExcerpt:
		return parseExcerpt(remaining, requestID)
	case app.CommandConfig:
		return parseConfig(remaining, defaultProjectRoot, requestID)
	case app.CommandSchema:
		return parseSchema(remaining, defaultProjectRoot, requestID)
	case app.CommandClean:
		return parseClean(remaining, requestID)
	case app.CommandExport:
		return parseExport(remaining, requestID)
	default:
		if len(remaining) != 0 {
			return Invocation{}, usageError("future command %q does not accept arguments in this milestone", command)
		}
		return Invocation{
			command:      command,
			availability: AvailabilityFutureMilestone,
			requestID:    requestID,
			outputFormat: OutputFormatHuman,
		}, nil
	}
}

// ParseResolved resolves documented CLI selectors before freezing the exact schema
// request object. Parse remains the pure canonical-ID entry point.
func ParseResolved(ctx context.Context, arguments []string, defaultProjectRoot, requestID string, resolver RequestResolver) (Invocation, error) {
	if len(arguments) == 0 {
		return Parse(arguments, defaultProjectRoot, requestID)
	}
	validated, err := resolvedSyntaxArguments(arguments)
	if err != nil {
		return Invocation{}, err
	}
	if _, err := Parse(validated, defaultProjectRoot, requestID); err != nil {
		return Invocation{}, err
	}
	normalized := cloneStrings(arguments)
	switch normalized[0] {
	case string(app.CommandExport):
		if err := resolveRunFlag(ctx, normalized, "--run", resolver); err != nil {
			return Invocation{}, err
		}
	}
	return Parse(normalized, defaultProjectRoot, requestID)
}

// resolvedSyntaxArguments substitutes canonical placeholders for selectors
// that require filesystem or stdin access. Parse can then reject malformed
// command grammar before any resolver performs I/O.
func resolvedSyntaxArguments(arguments []string) ([]string, error) {
	normalized := cloneStrings(arguments)
	if len(normalized) == 0 {
		return normalized, nil
	}
	switch normalized[0] {
	case string(app.CommandExport):
		replaceSelectorValue(normalized, "--run", "latest", resolvedSyntaxRunID)
	}
	return normalized, nil
}

func replaceSelectorValue(arguments []string, flag, selector, replacement string) {
	for index := 1; index+1 < len(arguments); index++ {
		if arguments[index] == flag && arguments[index+1] == selector {
			arguments[index+1] = replacement
			return
		}
	}
}

func resolveRunFlag(ctx context.Context, arguments []string, flag string, resolver RequestResolver) error {
	for index := 1; index < len(arguments); index++ {
		if arguments[index] != flag {
			continue
		}
		if index+1 == len(arguments) || strings.HasPrefix(arguments[index+1], "--") {
			return nil
		}
		if arguments[index+1] != "latest" {
			return nil
		}
		if resolver == nil {
			return usageError("%s latest selector requires a resolver", flag)
		}
		runID, err := resolver.ResolveRun(ctx, "latest")
		if err != nil {
			if errors.Is(err, ErrSelectorUnavailable) {
				return fmt.Errorf("%w: %v", ErrRunSelectorUnavailable, err)
			}
			return fmt.Errorf("resolve latest run: %w", err)
		}
		arguments[index+1] = runID
		return nil
	}
	return nil
}

func selectorOption(arguments []string, flag string) (string, bool, error) {
	var value string
	present := false
	for index := 1; index < len(arguments); index++ {
		if arguments[index] != flag {
			continue
		}
		if present {
			return "", false, usageError("duplicate flag")
		}
		if index+1 == len(arguments) || strings.HasPrefix(arguments[index+1], "--") {
			return "", false, usageError("flag value is missing")
		}
		value, present = arguments[index+1], true
	}
	return value, present, nil
}

func parseCommand(value string) (app.CommandName, error) {
	command := app.CommandName(value)
	switch command {
	case app.CommandInspect, app.CommandReadFinding, app.CommandReadReport, app.CommandContext, app.CommandInit,
		app.CommandDoctor,
		app.CommandReview,
		app.CommandStatus,
		app.CommandReport,
		app.CommandFindings,
		app.CommandExcerpt,
		app.CommandProviders,
		app.CommandHeartbeat,
		app.CommandRoles,
		app.CommandConfig,
		app.CommandSchema,
		app.CommandClean,
		app.CommandExport,
		app.CommandHelp,
		app.CommandRuns:
		return command, nil
	default:
		return "", usageError("unknown command")
	}
}

func parseHelp(arguments []string, requestID string) (Invocation, error) {
	positionals, options, err := parseOptions(arguments, map[string]bool{
		"--output": true,
	})
	if err != nil {
		return Invocation{}, err
	}
	if len(positionals) > 1 {
		return Invocation{}, usageError("help accepts at most one topic")
	}
	topic := "quickstart"
	if len(positionals) == 1 {
		topic = positionals[0]
	}
	if !validHelpTopic(topic) {
		return Invocation{}, usageError("unsupported help topic")
	}
	outputFormat, err := optionOutputFormat(options)
	if err != nil {
		return Invocation{}, err
	}
	requestJSON, err := marshalRequest(struct {
		RequestID    string       `json:"request_id"`
		Command      string       `json:"command"`
		Topic        string       `json:"topic"`
		OutputFormat OutputFormat `json:"output_format"`
	}{
		RequestID:    requestID,
		Command:      string(app.CommandHelp),
		Topic:        topic,
		OutputFormat: outputFormat,
	})
	if err != nil {
		return Invocation{}, err
	}
	return Invocation{
		command:        app.CommandHelp,
		availability:   AvailabilityFoundation,
		requestID:      requestID,
		outputFormat:   outputFormat,
		requestJSON:    requestJSON,
		hasRequestJSON: true,
		help:           &HelpRequest{topic: topic},
	}, nil
}

func parseInit(arguments []string, defaultProjectRoot, requestID string) (Invocation, error) {
	positionals, options, err := parseOptions(arguments, map[string]bool{
		"--project-root": true, "--name": true, "--context": true, "--providers": true, "--roles": true,
		"--project-kind": true, "--artist-brief": true, "--artist-design-specs": true,
		"--native-home":      true,
		"--zcode-app-bundle": true,
		"--zcode-model":      true, "--zcode-reasoning-effort": true,
		"--output":          true,
		"--grok-executable": true, "--grok-model": true, "--grok-reasoning-effort": true,
		"--refresh-local": false,
	})
	if err != nil {
		return Invocation{}, err
	}
	if len(positionals) != 0 {
		return Invocation{}, usageError("init accepts no positional arguments")
	}
	projectRoot, err := optionProjectRoot(options, defaultProjectRoot)
	if err != nil {
		return Invocation{}, err
	}
	projectName := filepath.Base(projectRoot)
	if value, present := options["--name"]; present {
		projectName = value
	}
	if !validProjectName(projectName) {
		return Invocation{}, usageError("project name is not a canonical token")
	}

	request := InitRequest{
		projectRoot: projectRoot, projectName: projectName, selectionMode: "auto", roleIDs: []string{"logic"},
	}
	for _, flag := range []string{"--name", "--context", "--providers", "--roles", "--project-kind", "--artist-brief", "--artist-design-specs", "--zcode-model", "--zcode-reasoning-effort", "--grok-model", "--grok-reasoning-effort"} {
		if _, present := options[flag]; present {
			request.projectPolicyOptions = true
			break
		}
	}
	_, request.refreshLocal = options["--refresh-local"]
	if request.refreshLocal {
		if request.projectPolicyOptions {
			return Invocation{}, usageError("init --refresh-local accepts only machine-local overrides")
		}
	}
	if rolesValue, present := options["--roles"]; present {
		request.roleIDs, err = parseCanonicalRolesCSV(rolesValue)
		if err != nil {
			return Invocation{}, err
		}
		if !containsString(request.roleIDs, "logic") {
			request.roleIDs = append([]string{"logic"}, request.roleIDs...)
		}
	}
	if value, present := options["--project-kind"]; present {
		if value != "ui" && value != "non_ui" {
			return Invocation{}, usageError("project kind must be ui or non_ui")
		}
		request.projectKind, request.hasProjectKind = value, true
	}
	artistBrief, hasArtistBrief := options["--artist-brief"]
	if hasArtistBrief {
		value := artistBrief
		if !validRelativePath(value) {
			return Invocation{}, usageError("artist brief path is not safe")
		}
		request.artistBriefPath = value
	}
	if value, present := options["--artist-design-specs"]; present {
		request.artistDesignGlobs, err = parseArtistGlobsCSV(value)
		if err != nil {
			return Invocation{}, err
		}
	}
	ui := request.hasProjectKind && request.projectKind == "ui"
	if !ui && (containsString(request.roleIDs, "artist") || request.artistBriefPath != "" || len(request.artistDesignGlobs) != 0) {
		return Invocation{}, usageError("artist requires an explicitly declared UI project")
	}
	if ui && !containsString(request.roleIDs, "artist") && (request.artistBriefPath != "" || len(request.artistDesignGlobs) != 0) {
		return Invocation{}, usageError("artist inputs require the artist role")
	}
	if value, present := options["--context"]; present {
		if !validRelativePath(value) {
			return Invocation{}, usageError("context path is not a safe relative path")
		}
		request.contextPath = value
		request.hasContextPath = true
	}
	if value, present := options["--providers"]; present {
		if value != "auto" {
			providers, parseErr := parseProviderCSV(value, intendedProvider)
			if parseErr != nil {
				return Invocation{}, parseErr
			}
			request.selectionMode = "selected"
			request.providerIDs = canonicalProviderOrder(providers)
		}
	}
	for flag, destination := range map[string]*string{"--zcode-app-bundle": &request.zcodeAppBundle, "--zcode-model": &request.zcodeModel, "--zcode-reasoning-effort": &request.zcodeReasoningEffort, "--grok-executable": &request.grokExecutable, "--grok-model": &request.grokModel, "--grok-reasoning-effort": &request.grokReasoningEffort} {
		if value, present := options[flag]; present {
			*destination = value
		}
	}
	_, request.hasGrokModel = options["--grok-model"]
	_, request.hasGrokReasoningEffort = options["--grok-reasoning-effort"]
	_, request.hasZCodeModel = options["--zcode-model"]
	_, request.hasZCodeReasoningEffort = options["--zcode-reasoning-effort"]
	if value, present := options["--native-home"]; present {
		if !validAbsoluteRoot(value) {
			return Invocation{}, usageError("native home is not canonical")
		}
		request.nativeHome = value
		request.hasNativeHome = true
	}
	for _, value := range []string{request.zcodeAppBundle, request.grokExecutable} {
		if value != "" && !validAbsoluteRoot(value) {
			return Invocation{}, usageError("provider path is not canonical")
		}
	}
	if request.hasGrokModel && !appconfig.ValidGrokModel(request.grokModel) {
		return Invocation{}, usageError("Grok model is invalid")
	}
	if request.hasGrokReasoningEffort && !appconfig.ValidGrokReasoningEffort(request.grokReasoningEffort) {
		return Invocation{}, usageError("Grok reasoning effort is invalid")
	}
	if request.hasZCodeModel && !appconfig.ValidZCodeModel(request.zcodeModel) {
		return Invocation{}, usageError("ZCode model must be provider-qualified")
	}
	if request.hasZCodeReasoningEffort && !appconfig.ValidZCodeReasoningEffort(request.zcodeReasoningEffort) {
		return Invocation{}, usageError("ZCode reasoning effort is invalid")
	}
	if request.selectionMode == "selected" {
		selected := request.providerIDs
		if !containsString(selected, "zcode") && (request.zcodeAppBundle != "" || request.hasZCodeModel || request.hasZCodeReasoningEffort) {
			return Invocation{}, usageError("ZCode override requires ZCode selection")
		}
		if !containsString(selected, "grok") && (request.grokExecutable != "" || request.hasGrokModel || request.hasGrokReasoningEffort) {
			return Invocation{}, usageError("Grok override requires Grok selection")
		}
	}
	outputFormat, err := optionOutputFormat(options)
	if err != nil {
		return Invocation{}, err
	}
	type selectionJSON struct {
		Mode        string   `json:"mode"`
		ProviderIDs []string `json:"provider_ids,omitempty"`
	}
	type overridesJSON struct {
		ZCodeAppBundle       string `json:"zcode_app_bundle,omitempty"`
		ZCodeModel           string `json:"zcode_model,omitempty"`
		ZCodeReasoningEffort string `json:"zcode_reasoning_effort,omitempty"`
		GrokExecutable       string `json:"grok_executable,omitempty"`
		GrokModel            string `json:"grok_model,omitempty"`
		GrokReasoningEffort  string `json:"grok_reasoning_effort,omitempty"`
	}
	requestJSON, err := marshalRequest(struct {
		RequestID    string        `json:"request_id"`
		Command      string        `json:"command"`
		ProjectRoot  string        `json:"project_root"`
		ProjectName  string        `json:"project_name"`
		Context      *string       `json:"context"`
		ProjectKind  *string       `json:"project_kind,omitempty"`
		ArtistBrief  *string       `json:"artist_brief,omitempty"`
		ArtistDesign []string      `json:"artist_design_specs,omitempty"`
		Selection    selectionJSON `json:"selection"`
		Roles        []string      `json:"roles"`
		Overrides    overridesJSON `json:"overrides"`
		Overwrite    bool          `json:"overwrite"`
		RefreshLocal *bool         `json:"refresh_local,omitempty"`
		OutputFormat OutputFormat  `json:"output_format"`
	}{
		RequestID: requestID, Command: string(app.CommandInit), ProjectRoot: request.projectRoot, ProjectName: request.projectName, Context: optionalString(request.contextPath, request.hasContextPath), ProjectKind: optionalString(request.projectKind, request.hasProjectKind), ArtistBrief: optionalString(request.artistBriefPath, request.artistBriefPath != ""), ArtistDesign: cloneStrings(request.artistDesignGlobs), Selection: selectionJSON{Mode: request.selectionMode, ProviderIDs: cloneStrings(request.providerIDs)}, Roles: cloneStrings(request.roleIDs), Overrides: overridesJSON{ZCodeAppBundle: request.zcodeAppBundle, ZCodeModel: request.zcodeModel, ZCodeReasoningEffort: request.zcodeReasoningEffort, GrokExecutable: request.grokExecutable, GrokModel: request.grokModel, GrokReasoningEffort: request.grokReasoningEffort}, Overwrite: false, RefreshLocal: optionalBool(request.refreshLocal), OutputFormat: outputFormat,
	})
	if err != nil {
		return Invocation{}, err
	}
	return Invocation{
		command:        app.CommandInit,
		availability:   AvailabilityFoundation,
		requestID:      requestID,
		outputFormat:   outputFormat,
		requestJSON:    requestJSON,
		hasRequestJSON: true,
		init:           &request,
	}, nil
}

// rejectedInitJSONIntent reports whether an invalid init argv still expresses
// an unambiguous machine-output request. Duplicate --output json flags remain
// invalid usage, but they do not make the requested representation ambiguous.
func rejectedInitJSONIntent(argv []string) bool {
	if len(argv) == 0 || argv[0] != string(app.CommandInit) {
		return false
	}
	found := false
	for index := 1; index < len(argv); index++ {
		if argv[index] != "--output" {
			continue
		}
		if index+1 >= len(argv) || argv[index+1] != string(OutputFormatJSON) {
			return false
		}
		found = true
		index++
	}
	return found
}

func parseProviders(arguments []string, defaultProjectRoot, requestID string) (Invocation, error) {
	positionals := make([]string, 0, len(arguments))
	options := make(map[string]string, 2)
	includeUnverified := false
	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]
		if !strings.HasPrefix(argument, "-") {
			positionals = append(positionals, argument)
			continue
		}
		switch argument {
		case "--include-unverified":
			if includeUnverified {
				return Invocation{}, usageError("duplicate flag")
			}
			if index+1 < len(arguments) && !strings.HasPrefix(arguments[index+1], "--") {
				return Invocation{}, usageError("boolean flag does not accept a value")
			}
			includeUnverified = true
		case "--project-root", "--output":
			if _, duplicate := options[argument]; duplicate {
				return Invocation{}, usageError("duplicate flag")
			}
			if index+1 == len(arguments) || strings.HasPrefix(arguments[index+1], "--") {
				return Invocation{}, usageError("flag value is missing")
			}
			options[argument] = arguments[index+1]
			index++
		default:
			return Invocation{}, usageError("unknown flag")
		}
	}
	if len(positionals) != 0 {
		return Invocation{}, usageError("providers accepts no positional arguments")
	}
	projectRoot, err := optionProjectRoot(options, defaultProjectRoot)
	if err != nil {
		return Invocation{}, err
	}
	outputFormat, err := optionOutputFormat(options)
	if err != nil {
		return Invocation{}, err
	}
	request := ProvidersRequest{
		projectRoot:       projectRoot,
		includeUnverified: includeUnverified,
	}
	requestJSON, err := marshalRequest(struct {
		RequestID         string       `json:"request_id"`
		Command           string       `json:"command"`
		ProjectRoot       string       `json:"project_root"`
		IncludeUnverified bool         `json:"include_unverified"`
		OutputFormat      OutputFormat `json:"output_format"`
	}{
		RequestID:         requestID,
		Command:           string(app.CommandProviders),
		ProjectRoot:       request.projectRoot,
		IncludeUnverified: request.includeUnverified,
		OutputFormat:      outputFormat,
	})
	if err != nil {
		return Invocation{}, err
	}
	return Invocation{
		command:        app.CommandProviders,
		availability:   AvailabilityFoundation,
		requestID:      requestID,
		outputFormat:   outputFormat,
		requestJSON:    requestJSON,
		hasRequestJSON: true,
		providers:      &request,
	}, nil
}

func parseHeartbeat(arguments []string, defaultProjectRoot, requestID string) (Invocation, error) {
	positionals := make([]string, 0)
	options := make(map[string]string, 4)
	authorized := false
	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]
		if !strings.HasPrefix(argument, "-") {
			positionals = append(positionals, argument)
			continue
		}
		switch argument {
		case "--authorize-live-request":
			if authorized {
				return Invocation{}, usageError("duplicate flag")
			}
			authorized = true
		case "--provider", "--project-root", "--output":
			if _, duplicate := options[argument]; duplicate {
				return Invocation{}, usageError("duplicate flag")
			}
			if index+1 == len(arguments) || strings.HasPrefix(arguments[index+1], "--") {
				return Invocation{}, usageError("flag value is missing")
			}
			options[argument] = arguments[index+1]
			index++
		default:
			return Invocation{}, usageError("unknown flag")
		}
	}
	if len(positionals) != 0 || options["--provider"] == "" {
		return Invocation{}, usageError("heartbeat requires --provider and accepts no positional arguments")
	}
	provider := options["--provider"]
	if !intendedProvider(provider) {
		return Invocation{}, usageError("heartbeat provider is invalid")
	}
	projectRoot, err := optionProjectRoot(options, defaultProjectRoot)
	if err != nil {
		return Invocation{}, err
	}
	outputFormat, err := optionOutputFormat(options)
	if err != nil {
		return Invocation{}, err
	}
	request := HeartbeatRequest{projectRoot: projectRoot, providerID: provider, authorized: authorized}
	requestJSON, err := marshalRequest(struct {
		RequestID            string       `json:"request_id"`
		Command              string       `json:"command"`
		ProjectRoot          string       `json:"project_root"`
		ProviderID           string       `json:"provider_id"`
		AuthorizeLiveRequest bool         `json:"authorize_live_request"`
		OutputFormat         OutputFormat `json:"output_format"`
	}{requestID, string(app.CommandHeartbeat), projectRoot, provider, authorized, outputFormat})
	if err != nil {
		return Invocation{}, err
	}
	return Invocation{command: app.CommandHeartbeat, availability: AvailabilityFoundation, requestID: requestID, outputFormat: outputFormat, requestJSON: requestJSON, hasRequestJSON: true, heartbeat: &request}, nil
}

func parseContext(arguments []string, requestID string) (Invocation, error) {
	positionals, options, err := parseOptions(arguments, map[string]bool{"--output": true, "--project-root": true})
	if err != nil {
		return Invocation{}, err
	}
	projectRoot, explicit, err := optionExplicitProjectRoot(options)
	if err != nil {
		return Invocation{}, err
	}
	if len(positionals) != 0 {
		return Invocation{}, usageError("context accepts no positional arguments")
	}
	outputFormat, observation, err := readOutputFormat(app.CommandContext, options)
	if err != nil {
		return Invocation{}, err
	}
	requestJSON, err := marshalRequest(struct {
		RequestID    string       `json:"request_id"`
		Command      string       `json:"command"`
		OutputFormat OutputFormat `json:"output_format"`
	}{requestID, string(app.CommandContext), outputFormat})
	if err != nil {
		return Invocation{}, err
	}
	return Invocation{
		command: app.CommandContext, availability: AvailabilityFoundation, requestID: requestID,
		outputFormat: outputFormat, requestJSON: requestJSON, hasRequestJSON: true,
		explicitProjectRoot: projectRoot, hasExplicitProjectRoot: explicit, observation: observation,
	}, nil
}

func parseRoles(arguments []string, requestID string) (Invocation, error) {
	positionals, options, err := parseOptions(arguments, map[string]bool{"--output": true})
	if err != nil {
		return Invocation{}, err
	}
	if len(positionals) != 0 {
		return Invocation{}, usageError("roles accepts no positional arguments")
	}
	outputFormat, err := optionOutputFormat(options)
	if err != nil {
		return Invocation{}, err
	}
	request := RolesRequest{}
	requestJSON, err := marshalRequest(struct {
		RequestID    string       `json:"request_id"`
		Command      string       `json:"command"`
		OutputFormat OutputFormat `json:"output_format"`
	}{requestID, string(app.CommandRoles), outputFormat})
	if err != nil {
		return Invocation{}, err
	}
	return Invocation{
		command: app.CommandRoles, availability: AvailabilityFoundation, requestID: requestID,
		outputFormat: outputFormat, requestJSON: requestJSON, hasRequestJSON: true, roles: &request,
	}, nil
}

func reviewOptionGrammar() map[string]bool {
	return map[string]bool{
		"--workspace": false, "--stage": false, "--head": false,
		"--diff": true, "--commit": true, "--objective": true,
		"--roles": true, "--artist-brief": true, "--artist-design-specs": true,
		"--session": true, "--preflight": false, "--output": true,
		"--expected-project-binding": true, "--requirements": true,
		"--resume-run": true, "--artist-input-mode": true,
	}
}

func parseResumeReview(arguments []string) (ReviewRequest, error) {
	arguments, refs, err := extractContextRefs(arguments)
	if err != nil {
		return ReviewRequest{}, err
	}
	positionals, options, err := parseOptions(arguments, reviewOptionGrammar())
	if err != nil {
		return ReviewRequest{}, err
	}
	if len(positionals) != 0 {
		return ReviewRequest{}, usageError("review accepts no positional arguments")
	}
	return parseResumeOptions(options, refs)
}

// contextRefUsageError is an explicit --context-ref admission failure. Its
// usage line names only the 1-based position and the reason, never the value.
type contextRefUsageError struct {
	position int
	reason   domain.ContextRefReason
}

func (err *contextRefUsageError) Error() string {
	return fmt.Sprintf("invalid context ref at position %d: %s", err.position, err.reason)
}

func (err *contextRefUsageError) Unwrap() error { return ErrUsage }

// extractContextRefs takes every --context-ref VALUE pair out of a review's
// arguments in order and admits the values as explicit refs. The remaining
// arguments keep their order for parseOptions.
func extractContextRefs(arguments []string) ([]string, domain.ConstrainedContextRefs, error) {
	remaining := make([]string, 0, len(arguments))
	var values []domain.ExplicitContextRef
	for index := 0; index < len(arguments); index++ {
		if arguments[index] != "--context-ref" {
			remaining = append(remaining, arguments[index])
			continue
		}
		if index+1 == len(arguments) || strings.HasPrefix(arguments[index+1], "--") {
			return nil, domain.ConstrainedContextRefs{}, usageError("flag value is missing")
		}
		values = append(values, domain.ExplicitContextRef{Value: arguments[index+1]})
		index++
	}
	refs, err := domain.AdmitExplicitContextRefs(values)
	if err != nil {
		var refused *domain.ContextRefAdmissionError
		if errors.As(err, &refused) {
			return nil, domain.ConstrainedContextRefs{}, &contextRefUsageError{position: refused.Position, reason: refused.Reason}
		}
		return nil, domain.ConstrainedContextRefs{}, fmt.Errorf("%w: %w", ErrUsage, err)
	}
	return remaining, refs, nil
}

// parseResumeOptions builds a resume request. A preflight validates refs and
// records none.
func parseResumeOptions(options map[string]string, refs domain.ConstrainedContextRefs) (ReviewRequest, error) {
	_, preflight := options["--preflight"]
	if _, session := options["--session"]; session {
		return ReviewRequest{}, usageError("review --resume-run cannot import a session")
	}
	var err error
	input := reviewrun.ResumeRequestInput{ParentRunID: options["--resume-run"], Preflight: preflight}
	if !preflight {
		input.ContextRefs = refs
	}
	for _, flag := range []string{"--workspace", "--stage", "--head", "--diff", "--commit"} {
		if _, found := options[flag]; found {
			input.TargetSupplied = true
		}
	}
	_, input.RolesSupplied = options["--roles"]
	_, input.RequirementsSupplied = options["--requirements"]
	if value, ok := options["--objective"]; ok {
		if !validObjective(value) {
			return ReviewRequest{}, usageError("review objective is malformed")
		}
		input.Objective = &value
	}
	if value, ok := options["--expected-project-binding"]; ok {
		input.ExpectedProjectBinding, err = domain.ParseProjectBinding(value)
		if err != nil {
			return ReviewRequest{}, fmt.Errorf("%w: %w", ErrUsage, reviewrun.ErrGuardInvalid)
		}
	}
	if value, ok := options["--artist-brief"]; ok {
		if !validRelativePath(value) {
			return ReviewRequest{}, usageError("artist brief path is not safe")
		}
		input.ArtistBrief = &value
	}
	if value, ok := options["--artist-design-specs"]; ok {
		input.ArtistGlobs, err = parseArtistGlobsCSV(value)
		if err != nil {
			return ReviewRequest{}, err
		}
	}
	if value, ok := options["--artist-input-mode"]; ok {
		input.ArtistMode = &value
	}
	return reviewrun.NewResumeRequest(input)
}

func parseReview(arguments []string, requestID string) (Invocation, error) {
	arguments, refs, err := extractContextRefs(arguments)
	if err != nil {
		return Invocation{}, err
	}
	positionals, options, err := parseOptions(arguments, reviewOptionGrammar())
	if err != nil {
		return Invocation{}, err
	}
	if len(positionals) != 0 {
		return Invocation{}, usageError("review accepts no positional arguments")
	}
	if id, resume := options["--resume-run"]; resume {
		request, err := parseResumeOptions(options, refs)
		if err != nil {
			return Invocation{}, fmt.Errorf("%w: %w", ErrUsage, err)
		}
		output, err := optionOutputFormat(options)
		if err != nil {
			return Invocation{}, err
		}
		wire := map[string]any{"request_id": requestID, "command": "review", "resume_run_id": id, "output_format": string(output)}
		for flag, key := range map[string]string{"--objective": "objective", "--expected-project-binding": "expected_project_binding", "--artist-brief": "artist_brief", "--artist-input-mode": "artist_input_mode"} {
			if value, ok := options[flag]; ok {
				wire[key] = value
			}
		}
		if value, ok := options["--artist-design-specs"]; ok {
			wire["artist_design_specs"], _ = parseArtistGlobsCSV(value)
		}
		if request.Preflight() {
			wire["preflight"] = true
		}
		raw, err := marshalRequest(wire)
		if err != nil {
			return Invocation{}, err
		}
		return Invocation{command: app.CommandReview, availability: AvailabilityFoundation, requestID: requestID, outputFormat: output, requestJSON: raw, hasRequestJSON: true, review: &request}, nil
	}
	if _, supplied := options["--artist-input-mode"]; supplied {
		return Invocation{}, usageError("--artist-input-mode requires --resume-run")
	}
	target, err := optionLiveTarget(options)
	if err != nil {
		return Invocation{}, err
	}
	request := reviewRequestSyntax{target: target}
	if objective, present := options["--objective"]; present {
		if !validObjective(objective) {
			return Invocation{}, usageError("review objective is malformed")
		}
		request.objective, request.hasObjective = objective, true
	}
	if rolesValue, present := options["--roles"]; present {
		request.roles, err = parseCanonicalRolesCSV(rolesValue)
		if err != nil {
			return Invocation{}, err
		}
		request.rolesExplicit = true
	} else {
		request.roles = coreRoleNames()
	}
	if path, present := options["--requirements"]; present {
		if !validRelativePath(path) {
			return Invocation{}, usageError("requirements path is not safe")
		}
		request.requirementsPath, request.hasRequirements = path, true
	}
	if artistBrief, present := options["--artist-brief"]; present {
		if !validRelativePath(artistBrief) {
			return Invocation{}, usageError("artist brief path is not safe")
		}
		request.artistBriefPath, request.hasArtistBrief = artistBrief, true
	}
	if value, present := options["--artist-design-specs"]; present {
		request.artistDesignGlobs, err = parseArtistGlobsCSV(value)
		if err != nil {
			return Invocation{}, err
		}
	}
	if request.rolesExplicit && !containsString(request.roles, "artist") && (request.hasArtistBrief || len(request.artistDesignGlobs) != 0) {
		return Invocation{}, usageError("artist inputs require the artist role")
	}
	if sessionID, present := options["--session"]; present {
		session, parseErr := domain.ParseSessionID(sessionID)
		if parseErr != nil {
			return Invocation{}, usageError("session ID is not a canonical UUIDv7")
		}
		request.sessionID, request.hasSessionID = session.String(), true
	}
	_, request.preflight = options["--preflight"]
	if !request.preflight {
		request.contextRefs = refs
	}
	request.expectedProjectBinding = options["--expected-project-binding"]
	binding, hasBinding := options["--expected-project-binding"]
	if hasBinding {
		if _, err := domain.ParseProjectBinding(binding); err != nil {
			return Invocation{}, fmt.Errorf("%w: %w", ErrUsage, reviewrun.ErrGuardInvalid)
		}
	}

	if request.preflight && request.hasSessionID {
		return Invocation{}, usageError("review --preflight cannot import a session")
	}
	outputFormat, err := optionOutputFormat(options)
	if err != nil {
		return Invocation{}, err
	}
	var objective, artistBrief, sessionID, requirementsPath *string
	var expectedBinding *string
	if hasBinding {
		expectedBinding = &request.expectedProjectBinding
	}
	if request.hasRequirements {
		requirementsPath = &request.requirementsPath
	}
	if request.hasObjective {
		objective = &request.objective
	}
	if request.hasArtistBrief {
		artistBrief = &request.artistBriefPath
	}
	if request.hasSessionID {
		sessionID = &request.sessionID
	}
	artistDesign := cloneStrings(request.artistDesignGlobs)
	if artistDesign == nil {
		artistDesign = []string{}
	}
	var preflight *bool
	if request.preflight {
		value := true
		preflight = &value
	}
	requestJSON, err := marshalRequest(struct {
		RequestID string `json:"request_id"`
		Command   string `json:"command"`
		Target    struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
		} `json:"target"`
		RequirementsPath *string      `json:"requirements_path,omitempty"`
		Objective        *string      `json:"objective"`
		Roles            []string     `json:"roles"`
		RoleSelection    string       `json:"role_selection"`
		ArtistBrief      *string      `json:"artist_brief"`
		ArtistDesign     []string     `json:"artist_design_specs"`
		SessionID        *string      `json:"session_id"`
		Preflight        *bool        `json:"preflight,omitempty"`
		ExpectedBinding  *string      `json:"expected_project_binding,omitempty"`
		OutputFormat     OutputFormat `json:"output_format"`
	}{
		requestID, string(app.CommandReview), struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
		}{request.target.kind, request.target.value}, requirementsPath, objective, cloneStrings(request.roles), map[bool]string{true: "explicit", false: "project_default"}[request.rolesExplicit], artistBrief, artistDesign, sessionID, preflight, expectedBinding, outputFormat,
	})
	if err != nil {
		return Invocation{}, err
	}
	typedRequest := request.freeze()
	return Invocation{
		command: app.CommandReview, availability: AvailabilityFoundation, requestID: requestID,
		outputFormat: outputFormat, requestJSON: requestJSON, hasRequestJSON: true, review: &typedRequest,
	}, nil
}

func parseDoctor(arguments []string, defaultProjectRoot, requestID string) (Invocation, error) {
	positionals, options, err := parseOptions(arguments, map[string]bool{
		"--project-root": true,
		"--output":       true,
	})
	if err != nil {
		return Invocation{}, err
	}
	if len(positionals) != 0 {
		return Invocation{}, usageError("doctor accepts no positional arguments")
	}
	projectRoot, err := optionProjectRoot(options, defaultProjectRoot)
	if err != nil {
		return Invocation{}, err
	}
	outputFormat, err := optionOutputFormat(options)
	if err != nil {
		return Invocation{}, err
	}
	request := DoctorRequest{
		projectRoot:    projectRoot,
		checkProviders: true,
		checkPlatform:  true,
	}
	requestJSON, err := marshalRequest(struct {
		RequestID      string       `json:"request_id"`
		Command        string       `json:"command"`
		ProjectRoot    string       `json:"project_root"`
		CheckProviders bool         `json:"check_providers"`
		CheckPlatform  bool         `json:"check_platform"`
		OutputFormat   OutputFormat `json:"output_format"`
	}{
		RequestID:      requestID,
		Command:        string(app.CommandDoctor),
		ProjectRoot:    request.projectRoot,
		CheckProviders: request.checkProviders,
		CheckPlatform:  request.checkPlatform,
		OutputFormat:   outputFormat,
	})
	if err != nil {
		return Invocation{}, err
	}
	return Invocation{
		command:        app.CommandDoctor,
		availability:   AvailabilityFoundation,
		requestID:      requestID,
		outputFormat:   outputFormat,
		requestJSON:    requestJSON,
		hasRequestJSON: true,
		doctor:         &request,
	}, nil
}
func parseStatus(arguments []string, requestID string) (Invocation, error) {
	positionals, options, err := parseOptions(arguments, map[string]bool{
		"--run":          true,
		"--output":       true,
		"--project-root": true,
	})
	if err != nil {
		return Invocation{}, err
	}
	if len(positionals) != 0 {
		return Invocation{}, usageError("status accepts no positional arguments")
	}
	projectRoot, explicit, err := optionExplicitProjectRoot(options)
	if err != nil {
		return Invocation{}, err
	}
	runID, err := optionRunID(options)
	if err != nil {
		return Invocation{}, err
	}
	outputFormat, observation, err := readOutputFormat(app.CommandStatus, options)
	if err != nil {
		return Invocation{}, err
	}
	request := StatusRequest{runID: runID}
	requestJSON, err := marshalRequest(struct {
		RequestID    string       `json:"request_id"`
		Command      string       `json:"command"`
		RunID        string       `json:"run_id"`
		OutputFormat OutputFormat `json:"output_format"`
	}{
		RequestID:    requestID,
		Command:      string(app.CommandStatus),
		RunID:        request.runID,
		OutputFormat: outputFormat,
	})
	if err != nil {
		return Invocation{}, err
	}
	return Invocation{
		command:        app.CommandStatus,
		availability:   AvailabilityFoundation,
		requestID:      requestID,
		outputFormat:   outputFormat,
		requestJSON:    requestJSON,
		hasRequestJSON: true,
		status:         &request,

		explicitProjectRoot:    projectRoot,
		hasExplicitProjectRoot: explicit,
		observation:            observation,
	}, nil
}

func parseReport(arguments []string, requestID string) (Invocation, error) {
	positionals, options, err := parseOptions(arguments, map[string]bool{
		"--run":         true,
		"--output-path": true,
		"--output":      true,
	})
	if err != nil {
		return Invocation{}, err
	}
	if len(positionals) != 0 {
		return Invocation{}, usageError("report accepts no positional arguments")
	}
	runID, err := optionRunID(options)
	if err != nil {
		return Invocation{}, err
	}
	outputPath, present := options["--output-path"]
	if !present {
		return Invocation{}, usageError("report requires --output-path")
	}
	if !validRelativePath(outputPath) {
		return Invocation{}, usageError("report output path is not a safe relative path")
	}
	if reportOutputUsesControlNamespace(outputPath) {
		return Invocation{}, usageError("report output path is reserved")
	}
	outputFormat, err := optionOutputFormat(options)
	if err != nil {
		return Invocation{}, err
	}
	request := ReportRequest{
		runID:      runID,
		outputPath: outputPath,
	}
	requestJSON, err := marshalRequest(struct {
		RequestID    string       `json:"request_id"`
		Command      string       `json:"command"`
		RunID        string       `json:"run_id"`
		OutputPath   string       `json:"output_path"`
		OutputFormat OutputFormat `json:"output_format"`
	}{
		RequestID:    requestID,
		Command:      string(app.CommandReport),
		RunID:        request.runID,
		OutputPath:   request.outputPath,
		OutputFormat: outputFormat,
	})
	if err != nil {
		return Invocation{}, err
	}
	return Invocation{
		command:        app.CommandReport,
		availability:   AvailabilityFoundation,
		requestID:      requestID,
		outputFormat:   outputFormat,
		requestJSON:    requestJSON,
		hasRequestJSON: true,
		report:         &request,
	}, nil
}

func parseExcerpt(arguments []string, requestID string) (Invocation, error) {
	for _, argument := range arguments {
		switch strings.SplitN(argument, "=", 2)[0] {
		case "--evidence-index", "--offset", "--expected-project-binding", "--expected-publication-receipt", "--expected-content-sha256", "--source-identity-sha256":
			return parseVerifiedRead(app.CommandExcerpt, arguments, requestID)
		}
	}
	positionals, options, err := parseOptions(arguments, map[string]bool{
		"--run":                   true,
		"--finding":               true,
		"--current-target-sha256": true,
		"--output":                true,
	})
	if err != nil {
		return Invocation{}, err
	}
	if len(positionals) != 0 {
		return Invocation{}, usageError("excerpt accepts no positional arguments")
	}
	runID, err := optionRunID(options)
	if err != nil {
		return Invocation{}, err
	}
	findingID, present := options["--finding"]
	if !present {
		return Invocation{}, usageError("excerpt requires --finding")
	}
	if !validFindingID(findingID) {
		return Invocation{}, usageError("finding ID is malformed")
	}
	currentTargetSHA256, present := options["--current-target-sha256"]
	if !present {
		return Invocation{}, usageError("excerpt requires --current-target-sha256")
	}
	if !validSHA256Identifier(currentTargetSHA256) {
		return Invocation{}, usageError("current target SHA-256 is not canonical")
	}
	outputFormat, err := optionOutputFormat(options)
	if err != nil {
		return Invocation{}, err
	}
	request := ExcerptRequest{
		runID:               runID,
		findingID:           findingID,
		currentTargetSHA256: currentTargetSHA256,
	}
	requestJSON, err := marshalRequest(struct {
		RequestID           string       `json:"request_id"`
		Command             string       `json:"command"`
		RunID               string       `json:"run_id"`
		FindingID           string       `json:"finding_id"`
		CurrentTargetSHA256 string       `json:"current_target_sha256"`
		OutputFormat        OutputFormat `json:"output_format"`
	}{
		RequestID:           requestID,
		Command:             string(app.CommandExcerpt),
		RunID:               request.runID,
		FindingID:           request.findingID,
		CurrentTargetSHA256: request.currentTargetSHA256,
		OutputFormat:        outputFormat,
	})
	if err != nil {
		return Invocation{}, err
	}
	return Invocation{
		command:        app.CommandExcerpt,
		availability:   AvailabilityFoundation,
		requestID:      requestID,
		outputFormat:   outputFormat,
		requestJSON:    requestJSON,
		hasRequestJSON: true,
		excerpt:        &request,
	}, nil
}

func parseConfig(arguments []string, defaultProjectRoot, requestID string) (Invocation, error) {
	positionals, options, err := parseOptions(arguments, map[string]bool{
		"--project-root": true, "--mode": true, "--output": true,
	})
	if err != nil {
		return Invocation{}, err
	}
	if len(positionals) != 0 {
		return Invocation{}, usageError("config accepts no positional arguments")
	}
	projectRoot, err := optionProjectRoot(options, defaultProjectRoot)
	if err != nil {
		return Invocation{}, err
	}
	request := ConfigRequest{
		projectRoot: projectRoot,
		mode:        ConfigModeEffective,
	}
	if value, present := options["--mode"]; present {
		switch ConfigMode(value) {
		case ConfigModeEffective, ConfigModeProvenance:
			request.mode = ConfigMode(value)
		default:
			return Invocation{}, usageError("unsupported configuration mode")
		}
	}
	outputFormat, err := optionOutputFormat(options)
	if err != nil {
		return Invocation{}, err
	}
	requestJSON, err := marshalRequest(struct {
		RequestID    string       `json:"request_id"`
		Command      string       `json:"command"`
		ProjectRoot  string       `json:"project_root"`
		Mode         ConfigMode   `json:"mode"`
		OutputFormat OutputFormat `json:"output_format"`
	}{
		RequestID:    requestID,
		Command:      string(app.CommandConfig),
		ProjectRoot:  request.projectRoot,
		Mode:         request.mode,
		OutputFormat: outputFormat,
	})
	if err != nil {
		return Invocation{}, err
	}
	return Invocation{
		command:        app.CommandConfig,
		availability:   AvailabilityFoundation,
		requestID:      requestID,
		outputFormat:   outputFormat,
		requestJSON:    requestJSON,
		hasRequestJSON: true,
		config:         &request,
	}, nil
}

func parseSchema(arguments []string, defaultProjectRoot, requestID string) (Invocation, error) {
	positionals, options, err := parseOptions(arguments, map[string]bool{
		"--project-root": true,
		"--output":       true,
	})
	if err != nil {
		return Invocation{}, err
	}
	if len(positionals) == 0 {
		return Invocation{}, usageError("schema requires an operation")
	}
	projectRoot, err := optionProjectRoot(options, defaultProjectRoot)
	if err != nil {
		return Invocation{}, err
	}
	outputFormat, err := optionOutputFormat(options)
	if err != nil {
		return Invocation{}, err
	}
	request := SchemaRequest{
		projectRoot: projectRoot,
	}
	switch positionals[0] {
	case string(SchemaOperationList):
		if len(positionals) != 1 {
			return Invocation{}, usageError("schema list accepts no additional positional arguments")
		}
		request.operation = SchemaOperationList
		return Invocation{
			command:      app.CommandSchema,
			availability: AvailabilityFoundation,
			requestID:    requestID,
			outputFormat: outputFormat,
			schema:       &request,
		}, nil
	case string(SchemaOperationShow):
		if len(positionals) != 2 {
			return Invocation{}, usageError("schema show requires exactly one schema ID")
		}
		request.operation = SchemaOperationShow
		request.schemaID = positionals[1]
		request.hasSchemaID = true
	case string(SchemaOperationExport):
		if len(positionals) != 3 {
			return Invocation{}, usageError("schema export requires a schema ID and export path")
		}
		request.operation = SchemaOperationExport
		request.schemaID = positionals[1]
		request.hasSchemaID = true
		request.exportPath = positionals[2]
		request.hasExportPath = true
	default:
		return Invocation{}, usageError("unsupported schema operation")
	}
	if !validSchemaID(request.schemaID) {
		return Invocation{}, usageError("schema ID does not match the command contract")
	}
	if request.hasExportPath && !validRelativePath(request.exportPath) {
		return Invocation{}, usageError("schema export path is not a safe relative path")
	}
	if outputFormat == OutputFormatJSON && request.hasExportPath {
		if _, present := options["--project-root"]; present {
			return Invocation{}, usageError("JSON schema export cannot represent an explicit project root")
		}
	}
	var exportPath *string
	if request.hasExportPath {
		exportPath = &request.exportPath
	}
	requestJSON, err := marshalRequest(struct {
		RequestID    string       `json:"request_id"`
		Command      string       `json:"command"`
		SchemaID     string       `json:"schema_id"`
		ExportPath   *string      `json:"export_path"`
		OutputFormat OutputFormat `json:"output_format"`
	}{
		RequestID:    requestID,
		Command:      string(app.CommandSchema),
		SchemaID:     request.schemaID,
		ExportPath:   exportPath,
		OutputFormat: outputFormat,
	})
	if err != nil {
		return Invocation{}, err
	}
	return Invocation{
		command:        app.CommandSchema,
		availability:   AvailabilityFoundation,
		requestID:      requestID,
		outputFormat:   outputFormat,
		requestJSON:    requestJSON,
		hasRequestJSON: true,
		schema:         &request,
	}, nil
}

func parseClean(arguments []string, requestID string) (Invocation, error) {
	positionals, options, err := parseOptions(arguments, map[string]bool{
		"--older-than": true, "--all": false, "--dry-run": false, "--output": true,
	})
	if err != nil {
		return Invocation{}, err
	}
	if len(positionals) != 0 {
		return Invocation{}, usageError("clean accepts no positional arguments")
	}
	olderThan, hasOlderThan := options["--older-than"]
	_, all := options["--all"]
	if hasOlderThan == all {
		return Invocation{}, usageError("clean requires exactly one of --older-than or --all")
	}
	request := CleanRequest{all: all}
	if hasOlderThan {
		days, err := parseCleanDays(olderThan)
		if err != nil {
			return Invocation{}, err
		}
		request.olderThanDays = days
	}
	_, request.dryRun = options["--dry-run"]
	outputFormat, err := optionOutputFormat(options)
	if err != nil {
		return Invocation{}, err
	}
	var olderThanDays *int64
	if hasOlderThan {
		olderThanDays = &request.olderThanDays
	}
	requestJSON, err := marshalRequest(struct {
		RequestID     string       `json:"request_id"`
		Command       string       `json:"command"`
		OlderThanDays *int64       `json:"older_than_days"`
		All           bool         `json:"all"`
		DryRun        bool         `json:"dry_run"`
		OutputFormat  OutputFormat `json:"output_format"`
	}{requestID, string(app.CommandClean), olderThanDays, request.all, request.dryRun, outputFormat})
	if err != nil {
		return Invocation{}, err
	}
	return Invocation{command: app.CommandClean, availability: AvailabilityFoundation, requestID: requestID, outputFormat: outputFormat, requestJSON: requestJSON, hasRequestJSON: true, clean: &request}, nil
}

func parseCleanDays(value string) (int64, error) {
	if len(value) < 2 || value[len(value)-1] != 'd' || value[0] < '1' || value[0] > '9' {
		return 0, usageError("clean age must be a positive whole-day duration")
	}
	for _, character := range value[:len(value)-1] {
		if character < '0' || character > '9' {
			return 0, usageError("clean age must be a positive whole-day duration")
		}
	}
	days, err := strconv.ParseInt(value[:len(value)-1], 10, 64)
	if err != nil || days > int64((1<<63-1)/int64(24*time.Hour)) {
		return 0, usageError("clean age exceeds the supported range")
	}
	return days, nil
}

func parseExport(arguments []string, requestID string) (Invocation, error) {
	positionals, options, err := parseOptions(arguments, map[string]bool{
		"--run": true, "--output-path": true, "--output": true,
	})
	if err != nil {
		return Invocation{}, err
	}
	if len(positionals) != 0 {
		return Invocation{}, usageError("export accepts no positional arguments")
	}
	runID, err := optionRunID(options)
	if err != nil {
		return Invocation{}, err
	}
	outputPath, present := options["--output-path"]
	if !present {
		outputPath = path.Join(".mulgae", "exports", runID+".zip")
	} else if !validRelativePath(outputPath) {
		return Invocation{}, usageError("export --output-path must be a safe relative path")
	}
	outputFormat, err := optionOutputFormat(options)
	if err != nil {
		return Invocation{}, err
	}
	request := ExportRequest{runID: runID, outputPath: outputPath, redacted: true}
	requestJSON, err := marshalRequest(struct {
		RequestID    string       `json:"request_id"`
		Command      string       `json:"command"`
		RunID        string       `json:"run_id"`
		OutputPath   string       `json:"output_path"`
		Redacted     bool         `json:"redacted"`
		OutputFormat OutputFormat `json:"output_format"`
	}{requestID, string(app.CommandExport), request.runID, request.outputPath, request.redacted, outputFormat})
	if err != nil {
		return Invocation{}, err
	}
	return Invocation{command: app.CommandExport, availability: AvailabilityFoundation, requestID: requestID, outputFormat: outputFormat, requestJSON: requestJSON, hasRequestJSON: true, export: &request}, nil
}
func optionLiveTarget(options map[string]string) (TargetRequest, error) {
	var target TargetRequest
	count := 0
	for _, scope := range []domain.LiveSourceScope{domain.LiveSourceWorkspace, domain.LiveSourceStage, domain.LiveSourceHead, domain.LiveSourceCommit, domain.LiveSourceDiff} {
		value, present := options["--"+string(scope)]
		if !present {
			continue
		}
		count++
		if scope == domain.LiveSourceWorkspace || scope == domain.LiveSourceStage || scope == domain.LiveSourceHead {
			value = ""
		}
		if _, err := ports.NewLiveSourceSelector(scope, value); err != nil {
			return TargetRequest{}, usageError("review source selector is malformed")
		}
		target = TargetRequest{kind: string(scope), value: value}
	}
	if count != 1 {
		return TargetRequest{}, usageError("review requires exactly one source selector")
	}
	return target, nil
}

func parseRolesCSV(value string) ([]string, error) {
	if value == "" || strings.ContainsAny(value, "\x00\r\n") {
		return nil, usageError("role list is malformed")
	}
	roles := strings.Split(value, ",")
	if len(roles) > len(domain.FixedRoleOrder()) {
		return nil, usageError("role list exceeds supported roles")
	}
	seen := make(map[string]struct{}, len(roles))
	for _, role := range roles {
		if !validRole(role) {
			return nil, usageError("role list contains a malformed role")
		}
		if _, duplicate := seen[role]; duplicate {
			return nil, usageError("role list contains a duplicate role")
		}
		seen[role] = struct{}{}
	}
	return roles, nil
}
func fixedRoleNames() []string {
	fixedRoles := domain.FixedRoleOrder()
	roles := make([]string, len(fixedRoles))
	for index, role := range fixedRoles {
		roles[index] = string(role)
	}
	return roles
}

func coreRoleNames() []string {
	fixedRoles := domain.CoreRoleOrder()
	roles := make([]string, len(fixedRoles))
	for index, role := range fixedRoles {
		roles[index] = string(role)
	}
	return roles
}

func validArtistGlob(value string) bool {
	if !validRelativePath(value) || strings.ContainsAny(value, "[]{}!\\") {
		return false
	}
	switch strings.ToLower(path.Ext(value)) {
	case ".png", ".jpg", ".jpeg", ".webp":
		return true
	default:
		return false
	}
}

func parseArtistGlobsCSV(value string) ([]string, error) {
	globs := strings.Split(value, ",")
	if len(globs) == 0 || len(globs) > 16 {
		return nil, usageError("artist design spec list is invalid")
	}
	seen := make(map[string]struct{}, len(globs))
	for _, pattern := range globs {
		if !validArtistGlob(pattern) {
			return nil, usageError("artist design spec glob is not safe")
		}
		if _, duplicate := seen[pattern]; duplicate {
			return nil, usageError("artist design spec list contains a duplicate glob")
		}
		seen[pattern] = struct{}{}
	}
	return globs, nil
}

func parseCanonicalRolesCSV(value string) ([]string, error) {
	roles, err := parseRolesCSV(value)
	if err != nil {
		return nil, err
	}
	selected := make(map[domain.Role]struct{}, len(roles))
	for _, role := range roles {
		parsed := domain.Role(role)
		if !parsed.Valid() {
			return nil, usageError("role list contains an unsupported role")
		}
		selected[parsed] = struct{}{}
	}
	canonical := make([]string, 0, len(roles))
	for _, role := range domain.FixedRoleOrder() {
		if _, present := selected[role]; present {
			canonical = append(canonical, string(role))
		}
	}
	return canonical, nil
}

func validTargetValue(value string) bool {
	return value != "" && len(value) <= maximumPathLength && !strings.ContainsAny(value, "\x00\r\n")
}

func validObjective(value string) bool {
	return value != "" && len(value) <= 12000 && !strings.ContainsAny(value, "\x00\r\n")
}

func validRole(value string) bool {
	if len(value) == 0 || len(value) > 64 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, character := range value[1:] {
		if (character < 'a' || character > 'z') &&
			(character < '0' || character > '9') &&
			character != '_' && character != '-' {
			return false
		}
	}
	return true
}

func validCommandFindingID(value string) bool {
	if len(value) == 0 || len(value) > 64 || value[0] < 'A' || value[0] > 'Z' {
		return false
	}
	for _, character := range value[1:] {
		if (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') &&
			character != '_' && character != '-' {
			return false
		}
	}
	return true
}

func parseOptions(arguments []string, allowed map[string]bool) ([]string, map[string]string, error) {
	positionals := make([]string, 0, len(arguments))
	options := make(map[string]string, len(allowed))
	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]
		if !strings.HasPrefix(argument, "-") {
			positionals = append(positionals, argument)
			continue
		}
		requiresValue, allowedFlag := allowed[argument]
		if !strings.HasPrefix(argument, "--") || argument == "--" || !allowedFlag {
			return nil, nil, usageError("unknown flag")
		}
		if _, duplicate := options[argument]; duplicate {
			return nil, nil, usageError("duplicate flag")
		}
		if !requiresValue {
			options[argument] = "true"
			continue
		}
		if index+1 == len(arguments) || strings.HasPrefix(arguments[index+1], "--") {
			return nil, nil, usageError("flag value is missing")
		}
		options[argument] = arguments[index+1]
		index++
	}
	return positionals, options, nil
}

func optionRunID(options map[string]string) (string, error) {
	value, present := options["--run"]
	if !present {
		return "", usageError("command requires --run")
	}
	runID, err := domain.ParseRunID(value)
	if err != nil {
		return "", usageError("run ID is not a canonical UUIDv7")
	}
	return runID.String(), nil
}
func optionRequiredRunID(options map[string]string, flag string) (string, error) {
	value, present := options[flag]
	if !present {
		return "", usageError("command requires %s", flag)
	}
	runID, err := domain.ParseRunID(value)
	if err != nil {
		return "", usageError("run ID is not a canonical UUIDv7")
	}
	return runID.String(), nil
}

func optionProjectRoot(options map[string]string, defaultProjectRoot string) (string, error) {
	projectRoot := defaultProjectRoot
	if value, present := options["--project-root"]; present {
		projectRoot = value
	}
	if !validAbsoluteRoot(projectRoot) {
		return "", usageError("project root is not canonical")
	}
	return projectRoot, nil
}

// optionExplicitProjectRoot reads the optional root of a read command. It
// checks only the lexical form; admission compares it with the canonical root.
func optionExplicitProjectRoot(options map[string]string) (string, bool, error) {
	value, present := options["--project-root"]
	if !present {
		return "", false, nil
	}
	if !validAbsoluteRoot(value) {
		return "", false, usageError("project root is not canonical")
	}
	return value, true, nil
}

func optionOutputFormat(options map[string]string) (OutputFormat, error) {
	if value, present := options["--output"]; present {
		if value == string(OutputFormatJSON) {
			return OutputFormatJSON, nil
		}
		if value == string(OutputFormatHuman) {
			return OutputFormatHuman, nil
		}
		return "", usageError("unsupported output format")
	}
	return OutputFormatHuman, nil
}

func parseProviderCSV(value string, allowed func(string) bool) ([]string, error) {
	if value == "" || strings.ContainsAny(value, "\x00\r\n \t") {
		return nil, usageError("provider list is malformed")
	}
	values := strings.Split(value, ",")
	providers := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, provider := range values {
		if provider == "" || !allowed(provider) {
			return nil, usageError("provider list contains an unsupported provider")
		}
		if _, duplicate := seen[provider]; duplicate {
			return nil, usageError("provider list contains a duplicate provider")
		}
		seen[provider] = struct{}{}
		providers = append(providers, provider)
	}
	return providers, nil
}

func canonicalProviderOrder(values []string) []string {
	result := make([]string, 0, len(values))
	for _, family := range []string{"zcode", "grok"} {
		if containsString(values, family) {
			result = append(result, family)
		}
	}
	return result
}
func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}
func optionalString(value string, present bool) *string {
	if !present {
		return nil
	}
	copyValue := value
	return &copyValue
}

func optionalBool(value bool) *bool {
	if !value {
		return nil
	}
	return &value
}

func intendedProvider(value string) bool {
	switch value {
	case "zcode", "grok":
		return true
	default:
		return false
	}
}

func validHelpTopic(value string) bool {
	switch value {
	case "quickstart", "config", "providers", "role-paths", "prompts",
		"workflows", "artifacts", "validation", "ci", "exit-codes", "security":
		return true
	default:
		return false
	}
}

func validAbsoluteRoot(value string) bool {
	return value != "" &&
		len(value) <= maximumPathLength &&
		!strings.ContainsAny(value, "\x00\r\n") &&
		!strings.Contains(value, "\\") &&
		filepath.IsAbs(value) &&
		filepath.Clean(value) == value
}

func validRelativePath(value string) bool {
	if value == "" || len(value) > maximumPathLength || strings.ContainsAny(value, "\x00\r\n") || strings.Contains(value, "\\") {
		return false
	}
	if path.IsAbs(value) || filepath.IsAbs(value) || value == "." || value == ".." || path.Clean(value) != value {
		return false
	}
	for _, component := range strings.Split(value, "/") {
		if component == "." || component == ".." {
			return false
		}
	}
	return true
}

func validProjectName(value string) bool {
	if !utf8.ValidString(value) || !norm.NFC.IsNormalString(value) {
		return false
	}
	visible := 0
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
		if !unicode.IsSpace(character) {
			visible++
		}
	}
	return visible >= 1 && visible <= 128
}

func validMinimumSeverity(value domain.Severity) bool {
	switch value {
	case domain.SeverityLow,
		domain.SeverityMedium,
		domain.SeverityHigh,
		domain.SeverityCritical,
		domain.SeverityBlocker:
		return true
	default:
		return false
	}
}

func validFindingID(value string) bool {
	return validCommandFindingID(value)
}

func validSHA256Identifier(value string) bool {
	const prefix = "sha256:"
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+64 {
		return false
	}
	for _, character := range value[len(prefix):] {
		if character < '0' || character > '9' {
			if character < 'a' || character > 'f' {
				return false
			}
		}
	}
	return true
}
func validGitObjectID(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			if character < 'a' || character > 'f' {
				return false
			}
		}
	}
	return true
}

func validSchemaID(value string) bool {
	const prefix = "https://mulgae.local/schemas/"
	const suffix = ".schema.json"
	if len(value) == 0 || len(value) > maximumSchemaIdentifierLength || !strings.HasPrefix(value, prefix) || !strings.HasSuffix(value, suffix) {
		return false
	}
	identifier := value[len(prefix) : len(value)-len(suffix)]
	if identifier == "" {
		return false
	}
	for index := range identifier {
		character := identifier[index]
		if (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') ||
			character == '.' || character == '-' {
			continue
		}
		return false
	}
	return true
}

func validRequestID(value string) bool {
	if len(value) != 38 || !strings.HasPrefix(value, "i_") || value[10] != '-' || value[15] != '-' || value[20] != '-' || value[25] != '-' || value[16] != '7' {
		return false
	}
	if value[21] != '8' && value[21] != '9' && value[21] != 'a' && value[21] != 'b' {
		return false
	}
	for index := 2; index < len(value); index++ {
		if index == 10 || index == 15 || index == 20 || index == 25 {
			continue
		}
		character := value[index]
		if !(character >= '0' && character <= '9' || character >= 'a' && character <= 'f') {
			return false
		}
	}
	return true
}

func marshalRequest(request any) ([]byte, error) {
	encoded, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("mulgae parser: marshal command request: %w", err)
	}
	return encoded, nil
}

func usageError(format string, arguments ...any) error {
	return fmt.Errorf("%w: %s", ErrUsage, fmt.Sprintf(format, arguments...))
}
