package mulgae

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/irootkernel/mulgae/internal/adapters/cli"
	"github.com/irootkernel/mulgae/internal/app"
	appconfig "github.com/irootkernel/mulgae/internal/app/config"
	"github.com/irootkernel/mulgae/internal/app/doctor"
	appheartbeat "github.com/irootkernel/mulgae/internal/app/heartbeat"
	appinit "github.com/irootkernel/mulgae/internal/app/init"
	apppublication "github.com/irootkernel/mulgae/internal/app/publication"
	appquery "github.com/irootkernel/mulgae/internal/app/query"
	appreport "github.com/irootkernel/mulgae/internal/app/report"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/app/runstatus"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// RequestIDGenerator creates the request identifier bound into a parsed command
// request and its command-result envelope.
type RequestIDGenerator interface {
	NewRequestID(time.Time) (string, error)
}

// RunStatusView names the application-owned safe status used by CLI projection.
type RunStatusView = runstatus.PublicationStatus

// RoleReportURI names the verified role-report identity used by CLI status.
type RoleReportURI = runstatus.RoleReportURI

type RetentionRequest struct {
	OlderThanDays int64
	All           bool
	DryRun        bool
}

// RetentionResult is the authoritative cleanup summary.
type RetentionResult struct {
	DryRun           bool
	AffectedRunCount int
	AffectedBytes    int64
}

// RetentionService is the command-facing retention workflow boundary.
type RetentionService interface {
	CleanRuns(context.Context, RetentionRequest) (RetentionResult, error)
}

// RedactedExportRequest is the complete schema-backed export selection.
type RedactedExportRequest struct {
	RunID        string
	OutputPath   string
	Redacted     bool
	ProjectRoot  ports.AnchoredRoot
	ArtifactRoot ports.AnchoredRoot
}

// RedactedExportResult is the authoritative persisted export projection.
type RedactedExportResult struct {
	ExportManifestURI string
	BundleURI         string
	Redacted          bool
}

// RedactedExportService is the command-facing export workflow boundary.
type RedactedExportService interface {
	ExportRedactedRun(context.Context, RedactedExportRequest) (RedactedExportResult, error)
}

// ProjectCompositeResult returns the one shared public data shape consumed by
// CLI structured output and MCP tool results.
type RetentionServiceFunc func(context.Context, RetentionRequest) (RetentionResult, error)

func (fn RetentionServiceFunc) CleanRuns(ctx context.Context, request RetentionRequest) (RetentionResult, error) {
	return fn(ctx, request)
}

// RedactedExportServiceFunc adapts a command export function to RedactedExportService.
type RedactedExportServiceFunc func(context.Context, RedactedExportRequest) (RedactedExportResult, error)

func (fn RedactedExportServiceFunc) ExportRedactedRun(ctx context.Context, request RedactedExportRequest) (RedactedExportResult, error) {
	return fn(ctx, request)
}

// HeartbeatService performs one explicitly authorized synthetic live request.
type HeartbeatService interface {
	ProbeProvider(context.Context, ports.AnchoredRoot, appheartbeat.Request) (appheartbeat.Result, error)
}

// InitServiceFactory binds the renderer callback without moving construction earlier.
type InitServiceFactory func(ports.ConfigInstaller, ports.EnvironmentInspector, ports.ConfigLocalityAttestor, appinit.ResultPrevalidator, ports.Clock, ports.ConfigSourceFactory, appconfig.Codec, ports.ContractCatalog) (*appinit.Service, error)

// Dependencies are the explicit inward dependencies required by Application.
// The G006 query/report pair is optional for source compatibility, but it must
// be supplied as one complete pair. EvidenceReader is optional and absent
// authority evidence remains unverified. ResolveProjectRoot canonicalizes an
// explicit read root; without it an explicit --project-root fails closed as an
// internal error.
type Dependencies struct {
	NewLocalDoctor          func(doctor.LocalDependencies) *doctor.LocalService
	DoctorPlatform          doctor.LocalPlatformEvidence
	ConfigSources           ports.ConfigSourceFactory
	ConfigCodec             appconfig.Codec
	Accounts                appconfig.AccountObserver
	SelectConfigLocality    appconfig.LocalitySelector
	NewInitService          InitServiceFactory
	ProjectContexts         *appquery.ProjectContextService
	ResolveProjectRoot      func(string) (ports.AnchoredRoot, error)
	Clock                   ports.Clock
	RequestIDGenerator      RequestIDGenerator
	RequestResolver         RequestResolver
	Catalog                 ports.ContractCatalog
	JSONSchemaValidator     cli.SchemaValidator
	SecureWriter            ports.SecureFileWriter
	TrustedProjectReader    ports.TrustedProjectReader
	EnvironmentInspector    ports.EnvironmentInspector
	ProviderVersionObserver ports.ProviderVersionObserver
	TerminalRuntimeObserver ports.TerminalRuntimeObserver
	Heartbeats              HeartbeatService
	PublicationQueries      runstatus.PublicationQueries
	DiagnosticQueries       ports.RuntimeDiagnosticQuery
	RunsLister              *runstatus.Lister
	PublicationReports      appreport.PublicationReportService
	ReviewRuns              reviewrun.RunService
	Retention               RetentionService
	Exports                 RedactedExportService
	EvidenceReader          doctor.EvidenceReader
	// ToolVersion is the executable version that observation documents carry
	// as tool_version.
	ToolVersion string
	// AmbientContext is the ambient caller context process entry captured for
	// a review invocation; the zero value is unset.
	AmbientContext AmbientContext
}

// Application is the executable foundation command surface. It owns no mutable
// process state and only reaches the filesystem, Git, and environment through
// the injected ports.
type Application struct {
	newLocalDoctor          func(doctor.LocalDependencies) *doctor.LocalService
	doctorPlatform          doctor.LocalPlatformEvidence
	configSources           ports.ConfigSourceFactory
	configCodec             appconfig.Codec
	accounts                appconfig.AccountObserver
	selectConfigLocality    appconfig.LocalitySelector
	newInitService          InitServiceFactory
	projectContexts         *appquery.ProjectContextService
	resolveProjectRoot      func(string) (ports.AnchoredRoot, error)
	clock                   ports.Clock
	requestIDs              RequestIDGenerator
	requestResolver         RequestResolver
	catalog                 ports.ContractCatalog
	validator               cli.SchemaValidator
	writer                  ports.SecureFileWriter
	projectReader           ports.TrustedProjectReader
	inspector               ports.EnvironmentInspector
	versionObserver         ports.ProviderVersionObserver
	terminalRuntimeObserver ports.TerminalRuntimeObserver
	heartbeats              HeartbeatService
	publicationQueries      runstatus.PublicationQueries
	diagnosticQueries       ports.RuntimeDiagnosticQuery
	runsLister              *runstatus.Lister
	publicationReports      appreport.PublicationReportService
	reviewRuns              reviewrun.RunService
	retention               RetentionService
	exports                 RedactedExportService
	evidenceReader          doctor.EvidenceReader
	renderer                *cli.EnvelopeRenderer
	handlers                map[app.CommandName]applicationCommandHandler
	toolVersion             string
	ambient                 AmbientContext
}

// Result is the complete process projection of one invocation. Stdout and
// Stderr return caller-owned copies so a caller cannot mutate application-owned
// response bytes.
type Result struct {
	stdout []byte
	stderr []byte
	exit   app.ExitCode
	// observation is the outcome a selected observation read recorded for
	// the final conversion in Run. It is never set in native mode.
	observation *observationOutcome
}

// ResultStream identifies the process stream whose delivery failed.
type ResultStream string

const (
	// ResultStreamStdout is the command result stream.
	ResultStreamStdout ResultStream = "stdout"
	// ResultStreamStderr is the command diagnostic stream.
	ResultStreamStderr ResultStream = "stderr"
)

// ResultWriteError reports an incomplete command-result delivery.
type ResultWriteError struct {
	stream ResultStream
	cause  error
}

func (err *ResultWriteError) Error() string {
	return fmt.Sprintf("write result %s: %v", err.stream, err.cause)
}

// Unwrap returns the underlying writer failure.
func (err *ResultWriteError) Unwrap() error { return err.cause }

// Stream returns the stream whose delivery failed.
func (err *ResultWriteError) Stream() ResultStream { return err.stream }

// Stdout returns a defensive copy of command standard output.
func (result Result) Stdout() []byte { return cloneApplicationBytes(result.stdout) }

// Stderr returns a defensive copy of command standard error.
func (result Result) Stderr() []byte { return cloneApplicationBytes(result.stderr) }

// WriteTo delivers stdout and stderr without requiring callers to obtain
// defensive byte copies. Future file-backed command projections use this same
// boundary while the existing Result accessors remain compatible.
func (result Result) WriteTo(stdout, stderr io.Writer) error {
	if stdout == nil {
		return &ResultWriteError{stream: ResultStreamStdout, cause: fmt.Errorf("nil result writer")}
	}
	if stderr == nil {
		return &ResultWriteError{stream: ResultStreamStderr, cause: fmt.Errorf("nil result writer")}
	}
	if err := writeCompleteResult(stdout, result.stdout); err != nil {
		return &ResultWriteError{stream: ResultStreamStdout, cause: err}
	}
	if err := writeCompleteResult(stderr, result.stderr); err != nil {
		return &ResultWriteError{stream: ResultStreamStderr, cause: err}
	}
	return nil
}

func writeCompleteResult(destination io.Writer, value []byte) error {
	for len(value) > 0 {
		written, err := destination.Write(value)
		if written < 0 || written > len(value) {
			return io.ErrShortWrite
		}
		value = value[written:]
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// ExitCode returns the assigned Mulgae process exit code.
func (result Result) ExitCode() app.ExitCode { return result.exit }

// NewApplication constructs the foundation CLI application. Required dependencies
// are rejected before any command can execute. The online workflow trio is one
// authority capability; resolver, review, retention, and export capabilities are
// independently optional. Optional typed-nil dependencies are normalized.
func NewApplication(dependencies Dependencies) (*Application, error) {
	return newApplication(dependencies, cli.CommandSpecs(), applicationCommandHandlers())
}

func newApplication(
	dependencies Dependencies,
	specs []cli.CommandSpec,
	handlers map[app.CommandName]applicationCommandHandler,
) (*Application, error) {
	if err := validateApplicationCommandHandlers(specs, handlers); err != nil {
		return nil, fmt.Errorf("mulgae application: command handlers: %w", err)
	}
	if nilApplicationDependency(dependencies.Clock) {
		return nil, fmt.Errorf("mulgae application: nil clock")
	}
	if nilApplicationDependency(dependencies.RequestIDGenerator) {
		return nil, fmt.Errorf("mulgae application: nil request ID generator")
	}
	if nilApplicationDependency(dependencies.Catalog) {
		return nil, fmt.Errorf("mulgae application: nil contract catalog")
	}
	if nilApplicationDependency(dependencies.JSONSchemaValidator) {
		return nil, fmt.Errorf("mulgae application: nil JSON schema validator")
	}
	if nilApplicationDependency(dependencies.SecureWriter) {
		return nil, fmt.Errorf("mulgae application: nil secure writer")
	}
	if nilApplicationDependency(dependencies.TrustedProjectReader) {
		return nil, fmt.Errorf("mulgae application: nil trusted project reader")
	}
	if nilApplicationDependency(dependencies.EnvironmentInspector) {
		return nil, fmt.Errorf("mulgae application: nil environment inspector")
	}
	if nilApplicationDependency(dependencies.PublicationQueries) != nilApplicationDependency(dependencies.PublicationReports) {
		return nil, fmt.Errorf("mulgae application: incomplete G006 service dependencies")
	}
	if nilApplicationDependency(dependencies.RequestResolver) {
		dependencies.RequestResolver = nil
	}
	if nilApplicationDependency(dependencies.ReviewRuns) {
		dependencies.ReviewRuns = nil
	}

	if nilApplicationDependency(dependencies.Retention) {
		dependencies.Retention = nil
	}
	if nilApplicationDependency(dependencies.Exports) {
		dependencies.Exports = nil
	}
	evidenceReader := dependencies.EvidenceReader
	if nilApplicationDependency(evidenceReader) {
		evidenceReader = nil
	}

	renderer, err := cli.NewEnvelopeRenderer(dependencies.Clock, dependencies.JSONSchemaValidator)
	if err != nil {
		return nil, fmt.Errorf("mulgae application: command envelope renderer: %w", err)
	}
	application := &Application{
		newLocalDoctor:          dependencies.NewLocalDoctor,
		doctorPlatform:          dependencies.DoctorPlatform,
		configSources:           dependencies.ConfigSources,
		configCodec:             dependencies.ConfigCodec,
		accounts:                dependencies.Accounts,
		selectConfigLocality:    dependencies.SelectConfigLocality,
		newInitService:          dependencies.NewInitService,
		projectContexts:         dependencies.ProjectContexts,
		resolveProjectRoot:      dependencies.ResolveProjectRoot,
		clock:                   dependencies.Clock,
		requestIDs:              dependencies.RequestIDGenerator,
		requestResolver:         dependencies.RequestResolver,
		catalog:                 dependencies.Catalog,
		validator:               dependencies.JSONSchemaValidator,
		writer:                  dependencies.SecureWriter,
		projectReader:           dependencies.TrustedProjectReader,
		inspector:               dependencies.EnvironmentInspector,
		versionObserver:         dependencies.ProviderVersionObserver,
		terminalRuntimeObserver: dependencies.TerminalRuntimeObserver,
		heartbeats:              dependencies.Heartbeats,
		publicationQueries:      dependencies.PublicationQueries,
		diagnosticQueries:       dependencies.DiagnosticQueries,
		runsLister:              dependencies.RunsLister,
		publicationReports:      dependencies.PublicationReports,
		reviewRuns:              dependencies.ReviewRuns,
		retention:               dependencies.Retention,
		exports:                 dependencies.Exports,
		evidenceReader:          evidenceReader,
		renderer:                renderer,
		handlers:                cloneApplicationHandlers(handlers),
		toolVersion:             dependencies.ToolVersion,
		ambient:                 dependencies.AmbientContext,
	}
	return application, nil
}

// Run parses and executes argv against canonicalDefaultRoot. It never returns
// raw adapter errors: machine output contains a validated envelope when the
// parser supplied a contract-valid request, while human failures use stderr.
// With --output aquarium-json, an observation read runs as a JSON read, and
// its outcome is then converted to one observation or error document; the
// mode on any other command is invalid usage before anything runs.
func (application *Application) Run(ctx context.Context, argv []string, canonicalDefaultRoot string) Result {
	selected, read := ObservationRequest(argv)
	if selected && !read {
		return ObservationRejection(application.observationVersion())
	}
	result := application.run(ctx, argv, canonicalDefaultRoot, selected)
	if !selected {
		return result
	}
	return application.observe(ctx, result)
}

func (application *Application) observationVersion() string {
	if application == nil {
		return ""
	}
	return application.toolVersion
}

// observe is the final conversion of a selected observation read. A signal
// seen on the incoming context wins over every outcome, including a completed
// success that is not yet written. Stderr keeps the native line.
func (application *Application) observe(ctx context.Context, result Result) Result {
	version := application.observationVersion()
	cancelled := func() bool { return ctx != nil && ctx.Err() != nil }
	if cancelled() {
		row, _ := observationErrorRow(observationCancelledCode)
		return observationErrorResult(version, row, result.stderr)
	}
	outcome := result.observation
	switch {
	case outcome != nil && outcome.success:
		var document []byte
		err := errObservationProjection
		if result.exit == app.ExitCodeSuccess {
			document, err = application.observationSuccess(ctx, outcome, result.stdout)
		}
		if err != nil {
			row, _ := observationErrorRow(observationInternalFailureCode)
			return observationErrorResult(version, row, result.stderr)
		}
		if cancelled() {
			row, _ := observationErrorRow(observationCancelledCode)
			return observationErrorResult(version, row, result.stderr)
		}
		return newResult(document, result.stderr, app.ExitCodeSuccess)
	case outcome != nil:
		return observationErrorResult(version, projectObservationFailure(outcome.invocation.Command(), outcome.code, result.exit), result.stderr)
	case result.exit == app.ExitCodeUsage:
		row, _ := observationErrorRow(observationInvalidUsageCode)
		return observationErrorResult(version, row, result.stderr)
	default:
		row, _ := observationErrorRow(observationInternalFailureCode)
		return observationErrorResult(version, row, result.stderr)
	}
}

// observedResult records an observation read's outcome on its result.
func observedResult(invocation Invocation, result Result, outcome observationOutcome) Result {
	if invocation.Observation() {
		outcome.invocation = invocation
		result.observation = &outcome
	}
	return result
}

// preFreezeObservation records the failure code of a read that failed before
// its request was frozen.
func preFreezeObservation(selected bool, argv []string, result Result, code string) Result {
	if !selected {
		return result
	}
	command := app.CommandName("")
	if len(argv) != 0 {
		command = app.CommandName(argv[0])
	}
	result.observation = &observationOutcome{invocation: Invocation{command: command}, code: code}
	return result
}

func (application *Application) run(ctx context.Context, argv []string, canonicalDefaultRoot string, selected bool) (final Result) {
	if application == nil || application.renderer == nil {
		return errorResult(app.ExitCodeInternal, "mulgae: application is unavailable")
	}
	contextUnavailable := ctx == nil

	requestID, err := application.newRequestID()
	if err != nil {
		return errorResult(app.ExitCodeInternal, "mulgae: invocation could not be created")
	}
	var invocation Invocation
	if application.requestResolver != nil {
		invocation, err = ParseResolved(ctx, cloneApplicationStrings(argv), canonicalDefaultRoot, requestID, application.requestResolver)
	} else {
		invocation, err = Parse(cloneApplicationStrings(argv), canonicalDefaultRoot, requestID)
	}
	if err == nil {
		err = application.admitExplicitProjectRoot(invocation)
	}
	if err != nil {
		var readError appquery.ReadContractError
		if errors.As(err, &readError) {
			return preFreezeObservation(selected, argv, errorResult(app.ExitCodeUsage, "mulgae: "+readError.Error()), readError.Error())
		}
		if code, ok := reviewrun.GuardReason(err); ok {
			return errorResult(app.ExitCodeUsage, "mulgae: "+code)
		}
		var refused *contextRefUsageError
		if errors.As(err, &refused) {
			return errorResult(app.ExitCodeUsage, "mulgae: "+refused.Error())
		}
		if errors.Is(err, ErrUsage) {
			if rejectedInitJSONIntent(argv) {
				return application.renderRejectedInit(ctx, requestID)
			}
			return errorResult(app.ExitCodeUsage, "mulgae: invalid command usage")
		}
		if len(argv) != 0 && argv[0] == string(app.CommandExport) &&
			(errors.Is(err, ErrProjectRootMismatch) || errors.Is(err, ErrRunSelectorUnavailable) || errors.Is(err, ErrAttemptSelectorUnavailable)) {
			return rejectedSelectorHumanResult(selectorFailure(app.CommandExport, requestID, err))
		}
		class := reducedFailureClass(err, domain.FailureInternal)
		if class == domain.FailureArtifact && appquery.IsRetiredProviderArtifact(err) {
			command := app.CommandExport
			if len(argv) != 0 {
				if parsed, parseErr := app.ParseCommandName(argv[0]); parseErr == nil {
					command = parsed
				}
			}
			failure := normalizeExecutionFailure(command, *executionFailureFor(command, err, domain.FailureArtifact))
			human := appendHumanFailureDetails([]byte(failure.humanMessage), failure)
			return preFreezeObservation(selected, argv, errorResult(projectedFailureExit(command, failure.exit), string(human)), failure.code)
		}
		result := errorResult(requestedExit(class), humanFailureMessage(class))
		if selected && len(argv) != 0 {
			failure := normalizeExecutionFailure(app.CommandName(argv[0]), *executionFailureFor(app.CommandName(argv[0]), err, class))
			result = preFreezeObservation(selected, argv, result, failure.code)
		}
		return result
	}
	// From here a non-preflight review owns the ambient context: it merges
	// the ambient refs after its explicit refs, and every result it returns
	// carries the one diagnostic line a fault produces.
	if line := application.mergeAmbientContext(&invocation); line != "" {
		defer func() { final = withLeadingDiagnostic(final, line) }()
	}
	if invocation.FutureMilestone() {
		return errorResult(app.ExitCodeUsage, "mulgae: command is unavailable in this foundation milestone")
	}
	if invocation.OutputFormat() == OutputFormatJSON {
		if _, available, err := envelopeRequestJSON(invocation); err != nil {
			return errorResult(app.ExitCodeInternal, "mulgae: command result could not be rendered")
		} else if !available {
			return errorResult(app.ExitCodeUsage, "mulgae: invalid command usage")
		}
	}
	if contextUnavailable {
		return application.renderFailure(context.Background(), invocation, execution{
			failure: executionFailureFor(invocation.Command(), context.Canceled, domain.FailureCancelled),
		})
	}
	if err := ctx.Err(); err != nil {
		return application.renderFailure(envelopeContext(ctx), invocation, execution{
			failure: executionFailureFor(invocation.Command(), err, domain.FailureCancelled),
		})
	}

	root := canonicalDefaultRoot
	if explicit, present := invocation.ExplicitProjectRoot(); present {
		root = explicit
	}
	execution := application.execute(ctx, invocation, root)
	if execution.direct != nil {
		return newResult(execution.direct.Stdout(), execution.direct.Stderr(), execution.direct.ExitCode())
	}
	if execution.failure != nil {
		return application.renderFailure(ctx, invocation, execution)
	}
	return application.renderSuccess(ctx, invocation, execution)
}

// mergeAmbientContext decodes the captured ambient context once for a
// non-preflight review, ordinary or resume, and gives the invocation the
// merged refs. It returns the diagnostic line of a fault, or "".
func (application *Application) mergeAmbientContext(invocation *Invocation) string {
	request, ok := invocation.Review()
	if invocation.Command() != app.CommandReview || !ok || request.Preflight() {
		return ""
	}
	merged, line := application.ambient.mergeAmbientContext(request.ContextRefs())
	request = request.WithContextRefs(merged)
	invocation.review = &request
	return line
}

// withLeadingDiagnostic puts one diagnostic line before a result's stderr.
func withLeadingDiagnostic(result Result, line string) Result {
	result.stderr = append([]byte(line+"\n"), result.stderr...)
	return result
}

// admitExplicitProjectRoot accepts a read command's --project-root only when it
// equals the canonical root. A rejection is a usage failure before any request
// is frozen, and the resolver's error, which may name the path, is dropped.
func (application *Application) admitExplicitProjectRoot(invocation Invocation) error {
	root, explicit := invocation.ExplicitProjectRoot()
	if !explicit {
		return nil
	}
	if application.resolveProjectRoot == nil {
		return errors.New("project root resolver is unavailable")
	}
	canonical, err := application.resolveProjectRoot(root)
	if err != nil || canonical.String() != root {
		return usageError("project root is not canonical")
	}
	return nil
}

func selectorFailure(command app.CommandName, requestID string, err error) *executionFailure {
	failure := executionFailureFor(command, err, domain.FailureInternal)
	failure.stage = "cli." + string(command) + ".resolve"
	if failure.class == domain.FailureInternal {
		failure.code = "selector_resolution_failed"
		failure.message = "Selector resolution failed before command execution."
		failure.humanMessage = "mulgae: selector resolution failed"
		failure.exit = app.ExitCodeInternal
		failure.recommendedNextCommand = "report this failure with request ID " + requestID
	}
	switch {
	case errors.Is(err, ErrUsage):
		failure.class = domain.FailureConfiguration
		failure.code = "invalid_command_usage"
		failure.message = "The " + string(command) + " command usage is invalid."
		failure.humanMessage = "mulgae: invalid " + string(command) + " command usage"
		failure.stage = "cli." + string(command) + ".parse"
		failure.exit = app.ExitCodeUsage
		failure.recommendedNextCommand = "mulgae help workflows"
	case errors.Is(err, ErrProjectRootMismatch):
		failure.class = domain.FailureConfiguration
		failure.code = "project_root_mismatch"
		failure.message = "The Mulgae artifact root is unavailable in the current directory."
		failure.humanMessage = "mulgae: Mulgae artifacts are unavailable in the current directory"
		failure.stage = "cli.project.resolve"
		failure.exit = app.ExitCodeUsage
		failure.recommendedNextCommand = "run from an initialized Git worktree root; initialize the intended root only with explicit authorization"
	case errors.Is(err, ErrRunSelectorUnavailable):
		failure.class = domain.FailureArtifact
		failure.code = "run_selector_unavailable"
		failure.message = "The run selector did not resolve to a committed run."
		failure.humanMessage = "mulgae: selected run is unavailable"
		failure.exit = app.ExitCodeArtifact
		failure.recommendedNextCommand = "verify the selected run from the Git worktree root"
	case errors.Is(err, ErrAttemptSelectorUnavailable):
		failure.class = domain.FailureArtifact
		failure.code = "attempt_selector_unavailable"
		failure.message = "The role and provider-instance selector did not resolve to exactly one committed attempt."
		failure.humanMessage = "mulgae: selected attempt is unavailable"
		failure.exit = app.ExitCodeArtifact
		failure.recommendedNextCommand = "use mulgae status to verify the run and provider instance"
	}
	return failure
}

func rejectedSelectorHumanResult(failure *executionFailure) Result {
	human := appendHumanFailureDetails([]byte(failure.humanMessage), *failure)
	return errorResult(projectedFailureExit(app.CommandExport, failure.exit), string(human))
}

func (application *Application) renderRejectedInit(ctx context.Context, requestID string) Result {
	if ctx == nil {
		ctx = context.Background()
	}
	requestJSON, err := json.Marshal(struct {
		RequestID    string       `json:"request_id"`
		Command      string       `json:"command"`
		RequestState string       `json:"request_state"`
		OutputFormat OutputFormat `json:"output_format"`
	}{
		RequestID:    requestID,
		Command:      string(app.CommandInit),
		RequestState: "invalid",
		OutputFormat: OutputFormatJSON,
	})
	if err != nil {
		return errorResult(app.ExitCodeInternal, "mulgae: command result could not be rendered")
	}
	resultJSON, err := json.Marshal(appinit.NewRejectedRequestResult())
	if err != nil {
		return errorResult(app.ExitCodeInternal, "mulgae: command result could not be rendered")
	}
	diagnostic, err := app.NewDiagnosticWithRetryable(
		"cli.init",
		domain.FailureConfiguration,
		"init_selection_invalid",
		"The init selection is invalid.",
		false,
	)
	if err != nil {
		return errorResult(app.ExitCodeInternal, "mulgae: command result could not be rendered")
	}
	commandResult, err := app.NewCommandFailure(app.CommandInit, app.ExitCodeUsage, diagnostic)
	if err != nil {
		return errorResult(app.ExitCodeInternal, "mulgae: command result could not be rendered")
	}
	output, err := application.renderer.Render(envelopeContext(ctx), commandResult, requestJSON, resultJSON)
	if err != nil {
		return errorResult(app.ExitCodeInternal, "mulgae: command result could not be rendered")
	}
	return newResult(output, nil, app.ExitCodeUsage)
}

func (application *Application) newRequestID() (requestID string, err error) {
	defer func() {
		if recover() != nil {
			requestID = ""
			err = errors.New("request ID generator failed")
		}
	}()
	now := application.clock.Now()
	if now.IsZero() {
		return "", errors.New("clock returned zero time")
	}
	requestID, err = application.requestIDs.NewRequestID(now)
	if err != nil {
		return "", err
	}
	if !validRequestID(requestID) {
		return "", errors.New("request ID generator returned an invalid ID")
	}
	return requestID, nil
}

type execution struct {
	// observation holds the facts an observation read records for its
	// document; native rendering ignores it.
	observation            observationFacts
	readReasons            []app.Diagnostic
	human                  []byte
	data                   []byte
	failureData            []byte
	failure                *executionFailure
	exit                   app.ExitCode
	committedReasons       []string
	committedReasonDetails []app.CommittedReason
	postCommitFailure      func(error) error
	verbatim               bool
	direct                 *Result
}

type executionFailure struct {
	class                  domain.FailureClass
	code                   string
	message                string
	humanMessage           string
	retryable              bool
	hasRetryable           bool
	stage                  string
	exit                   app.ExitCode
	diagnosticURI          string
	role                   string
	provider               string
	recommendedNextCommand string
}

func (application *Application) renderSuccess(ctx context.Context, invocation Invocation, run execution) Result {
	if invocation.OutputFormat() == OutputFormatHuman {
		if run.verbatim {
			return newResult(escapeTerminalControls(run.human), nil, run.exit)
		}
		return newResult(terminalOutput(run.human), nil, run.exit)
	}

	request, available, requestErr := envelopeRequestJSON(invocation)
	if requestErr != nil {
		return errorResult(app.ExitCodeInternal, "mulgae: command result could not be rendered")
	}
	if !available {
		return errorResult(app.ExitCodeUsage, "mulgae: invalid command usage")
	}
	var commandResult app.CommandResult
	var err error
	if len(run.committedReasonDetails) != 0 {
		commandResult, err = app.NewCommittedCommandOutcomeWithReasons(invocation.Command(), run.exit, run.data, run.committedReasonDetails)
	} else if len(run.committedReasons) != 0 {
		commandResult, err = app.NewCommittedCommandOutcome(invocation.Command(), run.exit, run.data, run.committedReasons)
	} else if len(run.readReasons) != 0 {
		commandResult, err = app.NewCommandReadSuccess(invocation.Command(), run.data, run.readReasons)
	} else {
		commandResult, err = app.NewCommandSuccess(invocation.Command(), run.data)
	}
	if err != nil {
		err = mapPostCommitFailure(run, err)
		return application.renderFailure(context.WithoutCancel(ctx), invocation, execution{
			failureData: run.failureData,
			failure:     executionFailureFor(invocation.Command(), err, domain.FailureInternal),
		})
	}
	output, err := application.renderer.Render(context.WithoutCancel(ctx), commandResult, request, nil)
	if err != nil {
		err = mapPostCommitFailure(run, err)
		return application.renderFailure(context.WithoutCancel(ctx), invocation, execution{
			failureData: run.failureData,
			failure:     executionFailureFor(invocation.Command(), err, domain.FailureInternal),
		})
	}
	return observedResult(invocation, newResult(output, nil, run.exit), observationOutcome{success: true, facts: run.observation})
}

func mapPostCommitFailure(run execution, err error) error {
	if run.postCommitFailure == nil {
		return err
	}
	return run.postCommitFailure(err)
}

func (application *Application) renderFailure(ctx context.Context, invocation Invocation, run execution) Result {
	failure := normalizeExecutionFailure(invocation.Command(), *run.failure)
	exit := projectedFailureExit(invocation.Command(), failure.exit)
	if invocation.OutputFormat() == OutputFormatHuman {
		if len(run.human) != 0 {
			human := appendHumanFailureDetails(run.human, failure)
			return newResult(terminalOutput(appendDiagnosticURI(human, failure.diagnosticURI)), nil, exit)
		}
		if failure.humanMessage != "" {
			human := appendHumanFailureDetails([]byte(failure.humanMessage), failure)
			return errorResult(exit, string(appendDiagnosticURI(human, failure.diagnosticURI)))
		}
		human := appendHumanFailureDetails([]byte(humanFailureMessage(failure.class)), failure)
		return errorResult(exit, string(appendDiagnosticURI(human, failure.diagnosticURI)))
	}
	request, available, requestErr := envelopeRequestJSON(invocation)
	if requestErr != nil {
		return errorResult(app.ExitCodeInternal, "mulgae: command result could not be rendered")
	}
	if !available {
		return errorResult(app.ExitCodeUsage, "mulgae: invalid command usage")
	}
	resultData := run.failureData
	var err error
	if len(resultData) == 0 {
		resultData, err = failureResultJSON(invocation)
		if err != nil {
			return errorResult(app.ExitCodeInternal, "mulgae: command result could not be rendered")
		}
	}
	message := failure.message
	if message == "" {
		message = actionableFallbackMessage(failure)
	}
	var diagnostic app.Diagnostic
	if failure.hasRetryable {
		diagnostic, err = app.NewDiagnosticWithRetryableDetails(
			failure.stage, failure.class, failure.code, message, failure.retryable,
			failure.role, failure.provider, failure.diagnosticURI, failure.recommendedNextCommand,
		)
	} else {
		diagnostic, err = app.NewDiagnostic(
			failure.stage,
			failure.class,
			failure.code,
			message,
			failure.role, failure.provider, domain.AttemptID{}, failure.diagnosticURI, failure.recommendedNextCommand,
		)
	}
	if err != nil {
		return errorResult(app.ExitCodeInternal, "mulgae: command result could not be rendered")
	}
	commandResult, err := app.NewCommandFailure(invocation.Command(), exit, diagnostic)
	if err != nil {
		return errorResult(app.ExitCodeInternal, "mulgae: command result could not be rendered")
	}
	output, err := application.renderer.Render(envelopeContext(ctx), commandResult, request, resultData)
	if err != nil {
		return errorResult(app.ExitCodeInternal, "mulgae: command result could not be rendered")
	}
	return observedResult(invocation, newResult(output, nil, exit), observationOutcome{code: failure.code})
}

func normalizeExecutionFailure(command app.CommandName, failure executionFailure) executionFailure {
	if failure.code == "" {
		failure.code = "internal_failure"
	}
	if failure.stage == "" {
		failure.stage = "cli." + string(command)
	}
	if failure.recommendedNextCommand == "" {
		switch failure.class {
		case domain.FailureCancelled:
			failure.recommendedNextCommand = "retry the command when ready"
		default:
			failure.recommendedNextCommand = "mulgae doctor"
		}
	}
	return failure
}

func actionableFallbackMessage(failure executionFailure) string {
	return fmt.Sprintf(
		"%s Failure at stage %s with code %s; hint: %s.",
		stableFailureMessage(failure.class), failure.stage, failure.code, humanFailureHint(failure),
	)
}

func appendHumanFailureDetails(message []byte, failure executionFailure) []byte {
	trimmed := bytes.TrimRight(message, "\n")
	details := fmt.Sprintf("\ncode: %s\nstage: %s\nhint: %s", failure.code, failure.stage, humanFailureHint(failure))
	return append(append([]byte(nil), trimmed...), details...)
}

func humanFailureHint(failure executionFailure) string {
	hint := strings.TrimSpace(failure.recommendedNextCommand)
	if strings.HasPrefix(hint, "mulgae ") {
		return "run " + hint
	}
	return hint
}

func failureResultJSON(invocation Invocation) ([]byte, error) {
	switch invocation.Command() {
	case app.CommandContext:
		return []byte(`{"project_binding":null,"capabilities":null}`), nil
	case app.CommandRuns:
		return []byte(`{"project_ref":null,"project_binding":null,"runs":null,"omitted_count":null,"next_cursor":null,"revision":null}`), nil
	case app.CommandHelp:
		request, available := invocation.Help()
		if !available {
			return nil, errors.New("missing help request")
		}
		return json.Marshal(struct {
			Kind     string `json:"kind"`
			Topic    string `json:"topic"`
			Rendered bool   `json:"rendered"`
		}{"help_rendered", request.Topic(), false})
	case app.CommandInit:
		request, available := invocation.Init()
		if !available {
			return nil, errors.New("missing init request")
		}
		mode, ids := request.Selection()
		if mode == "auto" {
			ids = []string{}
		}
		return json.Marshal(struct {
			Kind                  string   `json:"kind"`
			ConfigURI             string   `json:"config_uri"`
			ConfigSHA256          string   `json:"config_sha256"`
			SelectedProviderIDs   []string `json:"selected_provider_ids"`
			CandidateProviderIDs  []string `json:"candidate_provider_ids"`
			ConfiguredProviderIDs []string `json:"configured_provider_ids"`
			ConfiguredRoleIDs     []string `json:"configured_role_ids"`
			WriteState            string   `json:"write_state"`
			Committed             bool     `json:"committed"`
			DestinationState      string   `json:"destination_state"`
			Discovery             []any    `json:"discovery"`
		}{"initialization_failed", ".mulgae/config.yaml", "", ids, []string{}, []string{}, []string{}, "not_attempted", false, "not_observed", []any{}})
	case app.CommandRoles:
		return json.Marshal(struct {
			Kind  string `json:"kind"`
			Roles []any  `json:"roles"`
		}{"roles_listed", []any{}})
	case app.CommandReview:
		if request, available := invocation.Review(); available && request.Preflight() {
			return reviewPreflightFailureJSON(), nil
		}
		return json.Marshal(struct {
			Kind              string  `json:"kind"`
			SessionID         *string `json:"session_id"`
			RunID             *string `json:"run_id"`
			RunManifestURI    *string `json:"run_manifest_uri"`
			ReviewArtifactURI *string `json:"review_artifact_uri"`
		}{"review_started", nil, nil, nil, nil})
	case app.CommandDoctor:
		return json.Marshal(struct {
			Kind            string  `json:"kind"`
			DoctorResultURI *string `json:"doctor_result_uri"`
			Readiness       string  `json:"readiness"`
			Doctor          any     `json:"doctor"`
		}{"diagnosed", nil, "unverified", nil})
	case app.CommandConfig:
		request, available := invocation.Config()
		if !available {
			return nil, errors.New("missing config request")
		}
		return json.Marshal(struct {
			Kind         string     `json:"kind"`
			Mode         ConfigMode `json:"mode"`
			ConfigURI    string     `json:"config_uri"`
			ConfigSHA256 string     `json:"config_sha256"`
		}{"configuration_failed", request.Mode(), ".mulgae/config.yaml", ""})
	case app.CommandSchema:
		request, available := invocation.Schema()
		if !available {
			return nil, errors.New("missing schema request")
		}
		schemaID, available := request.SchemaID()
		if !available {
			return nil, errors.New("missing schema ID")
		}
		return json.Marshal(struct {
			Kind      string  `json:"kind"`
			SchemaID  string  `json:"schema_id"`
			ExportURI *string `json:"export_uri"`
		}{"schema_inspected", schemaID, nil})
	case app.CommandStatus:
		request, available := invocation.Status()
		if !available {
			return nil, errors.New("missing status request")
		}
		return json.Marshal(struct {
			Kind              string  `json:"kind"`
			RunID             string  `json:"run_id"`
			RunState          *string `json:"run_state"`
			PublicationStatus *string `json:"publication_status"`
			RecoveryAction    *string `json:"recovery_action"`
			FinalArtifactURI  *string `json:"final_artifact_uri"`
		}{"status_failed", request.RunID(), nil, nil, nil, nil})
	case app.CommandReport:
		return json.Marshal(struct {
			Kind      string  `json:"kind"`
			ReportURI *string `json:"report_uri"`
		}{"report_failed", nil})
	case app.CommandInspect, app.CommandReadFinding, app.CommandReadReport:
		return json.Marshal(map[string]any{"kind": "verified_read_failed"})
	case app.CommandFindings:
		request, available := invocation.Findings()
		if !available {
			return nil, errors.New("missing findings request")
		}
		return json.Marshal(struct {
			Kind              string  `json:"kind"`
			RunID             string  `json:"run_id"`
			FindingCount      *int    `json:"finding_count"`
			ReviewArtifactURI *string `json:"review_artifact_uri"`
		}{"findings_failed", request.RunID(), nil, nil})
	case app.CommandExcerpt:
		if invocation.verifiedRead != nil {
			return json.Marshal(map[string]any{"kind": "verified_read_failed"})
		}
		return json.Marshal(struct {
			Kind          string  `json:"kind"`
			EvidenceState string  `json:"evidence_state"`
			ExcerptURI    *string `json:"excerpt_uri"`
			ExcerptBase64 *string `json:"excerpt_base64"`
			ExcerptSHA256 *string `json:"excerpt_sha256"`
		}{"excerpt_failed", "unverifiable", nil, nil, nil})
	case app.CommandClean:
		return json.Marshal(struct {
			Kind             string `json:"kind"`
			DryRun           bool   `json:"dry_run"`
			AffectedRunCount int    `json:"affected_run_count"`
			AffectedBytes    int64  `json:"affected_bytes"`
		}{"clean_completed", false, 0, 0})
	case app.CommandExport:
		return json.Marshal(struct {
			Kind              string  `json:"kind"`
			ExportManifestURI *string `json:"export_manifest_uri"`
			BundleURI         *string `json:"bundle_uri"`
			Redacted          bool    `json:"redacted"`
		}{"export_created", nil, nil, true})
	default:
		return nil, errors.New("missing command failure projection")
	}
}

func executionFailureFor(command app.CommandName, err error, fallback domain.FailureClass) (failure *executionFailure) {
	defer func() {
		if failure == nil {
			return
		}
		if uri, ok := reviewrun.RuntimeDiagnosticURIFromError(err); ok {
			failure.diagnosticURI = uri.String()
		}
		if reason, ok := reviewrun.CoordinationFailureReason(err); ok {
			class := reducedFailureClass(err, fallback)
			if class == domain.FailureConfiguration || class == domain.FailureArtifact || class == domain.FailureCancelled {
				failure.class, failure.exit, failure.code = class, requestedExit(class), string(reason)
				failure.stage = "review.coordination"
				failure.message, failure.humanMessage = "Review coordination failed: "+string(reason)+".", "mulgae: "+string(reason)
				failure.retryable, failure.hasRetryable = false, true
			}
		}
	}()
	if code, ok := reviewrun.GuardReason(err); ok && reducedFailureClass(err, domain.FailureConfiguration) == domain.FailureConfiguration {
		return &executionFailure{class: domain.FailureConfiguration, code: code, message: "Review admission rejected the request.", humanMessage: "mulgae: " + code, stage: "review.admission", exit: app.ExitCodeUsage, retryable: false, hasRetryable: true, recommendedNextCommand: "repeat preflight for the intended project and request"}
	}
	var readError appquery.ReadContractError
	if command == app.CommandRuns && errors.As(err, &readError) && reducedFailureClass(err, domain.FailureConfiguration) == domain.FailureConfiguration {
		if failure := runsCursorFailure(readError); failure != nil {
			return failure
		}
	}
	if errors.As(err, &readError) && reducedFailureClass(err, domain.FailureConfiguration) == domain.FailureConfiguration {
		return &executionFailure{class: domain.FailureConfiguration, code: readError.Error(), message: "The verified read selectors no longer match the publication.", humanMessage: "mulgae: " + readError.Error(), stage: "query", exit: app.ExitCodeUsage, retryable: false, hasRetryable: true}
	}
	var source *ports.LiveSourceError
	if errors.As(err, &source) && source != nil {
		if sourceClass, ok := reviewrun.LiveSourceFailureClass(source.Code()); ok && reducedFailureClass(err, sourceClass) == sourceClass {
			return &executionFailure{class: sourceClass, code: string(source.Code()), message: "Review source admission failed at stage review.source; hint: run mulgae help workflows.", humanMessage: "mulgae: " + string(source.Code()), stage: "review.source", exit: requestedExit(sourceClass), recommendedNextCommand: "mulgae help workflows", retryable: false, hasRetryable: true}
		}
	}
	if providers, loginRequired := reviewrun.ProviderLoginRequiredProvidersFromError(err); loginRequired &&
		reducedFailureClass(err, fallback) == domain.FailureAuthentication {
		providerList := strings.Join(providers, ", ")
		return &executionFailure{
			class:        domain.FailureAuthentication,
			code:         "provider_login_required",
			message:      "Login is required for provider " + providerList + ". Authenticate outside Mulgae, then rerun the command.",
			humanMessage: "mulgae: login required for provider " + providerList + "; authenticate outside Mulgae, then rerun the command",
			retryable:    false,
			hasRetryable: true,
			stage:        "cli." + string(command),
			exit:         app.ExitCodeReadiness,
		}
	}
	class := reducedFailureClass(err, fallback)
	if failures, qualificationFailed := reviewrun.ProviderQualificationFailuresFromError(err); qualificationFailed &&
		(class.ProviderFault() || class == domain.FailureConfiguration && reviewrun.IsAllBlockedQualification(err)) {
		facts := make([]string, 0, len(failures))
		for _, failure := range failures {
			facts = append(facts, failure.ProviderInstance()+"="+failure.ReasonCode())
		}
		failureList := strings.Join(facts, ", ")
		if permissionFailures := qualificationPermissionDeniedFailures(failures); len(permissionFailures) > 0 &&
			(class == domain.FailureAuthentication || class == domain.FailureConfiguration && reviewrun.IsAllBlockedQualification(err)) {
			hint := providerFailureHint(review.AttemptConditionProviderPermissionDenied)
			providers := make([]string, len(permissionFailures))
			for index, failure := range permissionFailures {
				providers[index] = failure.ProviderInstance()
			}
			providerList := strings.Join(providers, ", ")
			message := "Provider permission denied during qualification for " + providerList + "; hint: run " + hint + "."
			humanMessage := "mulgae: provider permission denied during qualification for " + providerList
			if len(permissionFailures) != len(failures) {
				otherFacts := make([]string, 0, len(failures)-len(permissionFailures))
				for _, failure := range failures {
					if failure.DiagnosticCause() != domain.DiagnosticCausePermissionDenied {
						otherFacts = append(otherFacts, failure.ProviderInstance()+"="+failure.ReasonCode())
					}
				}
				otherFailureList := strings.Join(otherFacts, ", ")
				message += " Other qualification failures: " + otherFailureList + "."
				humanMessage += "; other qualification failures: " + otherFailureList
			}
			return &executionFailure{
				class:                  domain.FailureAuthentication,
				code:                   "provider_permission_denied",
				message:                message,
				humanMessage:           humanMessage,
				retryable:              false,
				hasRetryable:           true,
				stage:                  "provider.qualify",
				exit:                   requestedExit(domain.FailureAuthentication),
				provider:               permissionFailures[0].ProviderInstance(),
				recommendedNextCommand: hint,
			}
		}
		retryable := qualificationFailureRetryable(class)
		message := "Provider qualification failed: " + failureList + ". Resolve provider qualification, then rerun the command."
		if retryable {
			message = "Provider qualification failed: " + failureList + ". Retry the command after resolving provider readiness."
		}
		return &executionFailure{
			class:        class,
			code:         "provider_qualification_failed",
			message:      message,
			humanMessage: "mulgae: provider qualification failed: " + failureList,
			retryable:    retryable,
			hasRetryable: true,
			stage:        "cli." + string(command),
			exit:         requestedExit(class),
		}
	}
	if failures, executionFailed := reviewrun.ProviderExecutionFailuresFromError(err); executionFailed && class != domain.FailureCancelled {
		if winner, ok := reviewrun.AttemptedProviderFailureFromError(err); ok && winner.FailureClass() == class {
			facts := make([]string, 0, len(failures))
			facts = append(facts, fmt.Sprintf("role=%s provider=%s reason=%s", winner.Role(), winner.ProviderInstance(), winner.ReasonCode()))
			for _, failure := range failures {
				if failure.Role() != winner.Role() {
					facts = append(facts, fmt.Sprintf("role=%s provider=%s reason=%s", failure.Role(), failure.ProviderInstance(), failure.ReasonCode()))
				}
			}
			failureList := strings.Join(facts, ", ")
			hint := providerFailureHint(review.AttemptCondition(winner.ReasonCode()))
			return &executionFailure{
				class:                  class,
				code:                   providerExecutionFailureCode(winner),
				message:                "Provider execution failed at stage provider.execute: " + failureList + "; hint: run " + hint + ".",
				humanMessage:           "mulgae: provider execution failed: " + failureList,
				retryable:              false,
				hasRetryable:           true,
				stage:                  "provider.execute",
				exit:                   requestedExit(class),
				role:                   string(winner.Role()),
				provider:               winner.ProviderInstance(),
				recommendedNextCommand: hint,
			}
		}
	}
	if stage, cause, preparationFailed := reviewrun.ReviewPreparationFailureFromError(err); preparationFailed {
		_, runID, hasIdentity := reviewrun.RuntimeDiagnosticIdentityFromError(err)
		if hasIdentity {
			hint := "mulgae status --run " + runID.String() + " --output json"
			return &executionFailure{
				class: domain.FailureInternal, code: "review_preparation_failed",
				message:      "Review preparation failed at stage review.prepare." + string(stage) + " with cause " + string(cause) + "; hint: run " + hint + ".",
				humanMessage: "mulgae: review preparation failed at review.prepare." + string(stage),
				retryable:    false, hasRetryable: true, stage: "review.prepare." + string(stage),
				exit: app.ExitCodeInternal, recommendedNextCommand: hint,
			}
		}
	}
	if diagnostic, ok := apppublication.FailureDiagnosticFromError(err); ok {
		hint := "rerun the review"
		if _, runID, hasIdentity := reviewrun.RuntimeDiagnosticIdentityFromError(err); hasIdentity {
			hint = "mulgae status --run " + runID.String() + " --output json"
		}
		if class == domain.FailureCancelled {
			return &executionFailure{
				class:                  domain.FailureCancelled,
				code:                   "request_cancelled",
				message:                stableFailureMessage(domain.FailureCancelled),
				humanMessage:           humanFailureMessage(domain.FailureCancelled),
				retryable:              false,
				hasRetryable:           true,
				stage:                  string(diagnostic.Phase()),
				exit:                   app.ExitCodeCancellation,
				recommendedNextCommand: hint,
			}
		}
		if class == domain.FailureArtifact {
			return &executionFailure{
				class:                  domain.FailureArtifact,
				code:                   string(diagnostic.Cause()),
				message:                diagnostic.Failure() + " at phase " + string(diagnostic.Phase()) + "; " + diagnostic.Mitigation() + ".",
				humanMessage:           "mulgae: " + diagnostic.Failure() + " at phase " + string(diagnostic.Phase()),
				retryable:              false,
				hasRetryable:           true,
				stage:                  string(diagnostic.Phase()),
				exit:                   app.ExitCodeArtifact,
				recommendedNextCommand: hint,
			}
		}
	}
	failure = &executionFailure{
		class: class,
		stage: "cli." + string(command),
		exit:  requestedExit(class),
	}
	switch class {
	case domain.FailureConfiguration:
		failure.code = "configuration_rejected"
	case domain.FailureArtifact:
		if appquery.IsRetiredProviderArtifact(err) {
			failure.code = appquery.RetiredProviderArtifactReason
			failure.message = "Artifacts referencing a retired provider cannot be read or exported; hint: run mulgae clean --all --dry-run."
			failure.humanMessage = "mulgae: artifact references a retired provider and cannot be read or exported"
			failure.retryable = false
			failure.hasRetryable = true
			failure.recommendedNextCommand = "mulgae clean --all --dry-run"
		} else {
			failure.code = "artifact_unavailable"
		}
	case domain.FailureSecurityPolicy:
		if reason, ok := ports.ConfigLocalityReasonFromError(err); ok {
			failure.code = string(reason)
		} else {
			failure.code = "security_rejected"
		}
	case domain.FailureCancelled:
		failure.code = "request_cancelled"
	case domain.FailureProviderUnavailable:
		failure.code = "provider_unavailable"
		var typed *domain.Failure
		if errors.As(err, &typed) && typed.Reason() == "provider_capability_unsupported" {
			failure.code = "provider_capability_unsupported"
		}
	case domain.FailureTimeout:
		failure.code = "execution_timeout"
	case domain.FailureInvalidOutput:
		failure.code = "invalid_provider_output"
	case domain.FailureAuthentication:
		failure.code = "provider_authentication_failed"
	case domain.FailureQuota:
		failure.code = "provider_quota_exceeded"
	case domain.FailureRateLimit:
		failure.code = "provider_rate_limited"
	default:
		failure.class = domain.FailureInternal
		failure.code = "internal_failure"
		failure.exit = app.ExitCodeInternal
	}
	return failure
}

func qualificationPermissionDeniedFailures(failures []reviewrun.ProviderQualificationFailure) []reviewrun.ProviderQualificationFailure {
	permissionFailures := make([]reviewrun.ProviderQualificationFailure, 0, len(failures))
	for _, failure := range failures {
		if failure.DiagnosticCause() == domain.DiagnosticCausePermissionDenied {
			permissionFailures = append(permissionFailures, failure)
		}
	}
	return permissionFailures
}

func providerExecutionFailureCode(failure reviewrun.TerminalProviderFailure) string {
	if failure.LoginRequired() {
		return "login_required"
	}
	switch failure.ReasonCode() {
	case string(review.AttemptConditionProviderPermissionDenied):
		return "provider_permission_denied"
	case string(review.AttemptConditionProviderTimeout):
		return "provider_timeout"
	case string(review.AttemptConditionProviderSpawnFailed):
		return "provider_spawn_failed"
	case string(review.AttemptConditionTimeout):
		return "execution_timeout"
	case string(review.AttemptConditionRateLimit):
		return "provider_rate_limited"
	case string(review.AttemptConditionProviderOutputMissing):
		return "provider_output_missing"
	case string(review.AttemptConditionProviderOutputDecodeFailed):
		return "provider_output_decode_failed"
	case string(review.AttemptConditionProtocolEventDecodeFailed):
		return "provider_protocol_event_decode_failed"
	case string(review.AttemptConditionInvalidProviderOutput),
		string(review.AttemptConditionUnrepairableProviderOutput),
		string(review.AttemptConditionSemanticContradiction),
		string(review.AttemptConditionInvalidEvidenceClaim),
		string(review.AttemptConditionUnrepairableEvidence):
		return "candidate_validation_failed"
	}
	return "provider_execution_failed"
}

// providerFailureHint names the command that can actually move a provider
// failure forward. It routes from the coordinator's own condition rather than
// the narrowed public code, because the public code lumps distinct conditions
// together and would send the operator to the wrong command.
//
// A role runs on exactly one provider and Mulgae never substitutes another, so
// recovering a failed role is the operator's decision and this hint is most of
// what they have to make it. `mulgae doctor` is only useful when the provider
// itself is unusable; for a provider that merely failed this once it reports
// "eligible" and wastes the operator's time.
func providerFailureHint(condition review.AttemptCondition) string {
	switch {
	case condition == review.AttemptConditionProviderPermissionDenied:
		// Permission is configuration, not provider health.
		return "mulgae config --mode effective"
	case review.ConditionProviderUnusable(condition):
		// Log in, restore quota, or install the provider before rerunning.
		return "mulgae doctor"
	case review.ConditionProviderFault(condition):
		// The provider failed this once. Run the role again, here or elsewhere.
		return "mulgae help workflows"
	default:
		// Not the provider's fault; doctor stays the conservative entry point.
		return "mulgae doctor"
	}
}

func appendDiagnosticURI(message []byte, uri string) []byte {
	if uri == "" {
		return cloneApplicationBytes(message)
	}
	output := bytes.TrimRight(cloneApplicationBytes(message), "\n")
	output = append(output, []byte("\ndiagnostic_uri: ")...)
	return append(output, uri...)
}

func qualificationFailureRetryable(class domain.FailureClass) bool {
	switch class {
	case domain.FailureProviderUnavailable,
		domain.FailureInvalidOutput,
		domain.FailureTimeout,
		domain.FailureAuthentication,
		domain.FailureQuota,
		domain.FailureRateLimit:
		return true
	default:
		return false
	}
}

func reducedFailureClass(err error, fallback domain.FailureClass) domain.FailureClass {
	selected, _ := app.SelectFailure(err, app.FailureCLIRawFallback, fallback)
	return selected.Class
}

func requestedExit(class domain.FailureClass) app.ExitCode {
	switch class {
	case domain.FailureConfiguration:
		return app.ExitCodeUsage
	case domain.FailureArtifact:
		return app.ExitCodeArtifact
	case domain.FailureSecurityPolicy:
		return app.ExitCodeSecurity
	case domain.FailureCancelled:
		return app.ExitCodeCancellation
	case domain.FailureProviderUnavailable, domain.FailureInvalidOutput, domain.FailureTimeout, domain.FailureAuthentication, domain.FailureQuota, domain.FailureRateLimit:
		return app.ExitCodeReadiness
	default:
		return app.ExitCodeInternal
	}
}

func permittedFailureExit(command app.CommandName, requested app.ExitCode) bool {
	allowed := map[app.CommandName]map[app.ExitCode]bool{
		app.CommandContext:     {app.ExitCodeUsage: true, app.ExitCodeSecurity: true, app.ExitCodeCancellation: true, app.ExitCodeInternal: true},
		app.CommandRuns:        {app.ExitCodeUsage: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true, app.ExitCodeCancellation: true, app.ExitCodeInternal: true},
		app.CommandInit:        {app.ExitCodeUsage: true, app.ExitCodeReadiness: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true, app.ExitCodeCancellation: true, app.ExitCodeInternal: true},
		app.CommandDoctor:      {app.ExitCodeUsage: true, app.ExitCodeReadiness: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true, app.ExitCodeCancellation: true},
		app.CommandStatus:      {app.ExitCodeUsage: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true, app.ExitCodeCancellation: true, app.ExitCodeInternal: true},
		app.CommandReport:      {app.ExitCodeUsage: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true, app.ExitCodeCancellation: true, app.ExitCodeInternal: true},
		app.CommandInspect:     {app.ExitCodeUsage: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true, app.ExitCodeCancellation: true, app.ExitCodeInternal: true},
		app.CommandReadFinding: {app.ExitCodeUsage: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true, app.ExitCodeCancellation: true, app.ExitCodeInternal: true},
		app.CommandReadReport:  {app.ExitCodeUsage: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true, app.ExitCodeCancellation: true, app.ExitCodeInternal: true},
		app.CommandFindings:    {app.ExitCodeUsage: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true, app.ExitCodeCancellation: true, app.ExitCodeInternal: true},
		app.CommandExcerpt:     {app.ExitCodeUsage: true, app.ExitCodeReadiness: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true, app.ExitCodeCancellation: true, app.ExitCodeInternal: true},
		app.CommandProviders:   {app.ExitCodeUsage: true, app.ExitCodeReadiness: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true},
		app.CommandHeartbeat:   {app.ExitCodeUsage: true, app.ExitCodeReadiness: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true, app.ExitCodeCancellation: true, app.ExitCodeInternal: true},
		app.CommandRoles:       {app.ExitCodeUsage: true},
		app.CommandReview:      {app.ExitCodePolicy: true, app.ExitCodeUsage: true, app.ExitCodeReadiness: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true, app.ExitCodeCancellation: true, app.ExitCodeInternal: true},
		app.CommandClean:       {app.ExitCodeUsage: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true},
		app.CommandExport:      {app.ExitCodeUsage: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true},
		app.CommandConfig:      {app.ExitCodeUsage: true, app.ExitCodeReadiness: true, app.ExitCodeArtifact: true, app.ExitCodeSecurity: true, app.ExitCodeCancellation: true, app.ExitCodeInternal: true},
	}
	return allowed[command][requested]
}

// projectedFailureExit preserves the expanded G006 operational exits while
// keeping older foundation commands inside their frozen command-result schema.
func projectedFailureExit(command app.CommandName, requested app.ExitCode) app.ExitCode {
	if permittedFailureExit(command, requested) {
		return requested
	}
	switch command {
	case app.CommandInit, app.CommandDoctor, app.CommandProviders, app.CommandHeartbeat, app.CommandSchema:
		return app.ExitCodeArtifact
	case app.CommandConfig:
		return app.ExitCodeSecurity
	case app.CommandHelp, app.CommandRoles:
		return app.ExitCodeUsage
	default:
		return app.ExitCodeInternal
	}
}

func stableFailureMessage(class domain.FailureClass) string {
	switch class {
	case domain.FailureConfiguration:
		return "The command configuration is invalid."
	case domain.FailureArtifact:
		return "A required artifact could not be read or written."
	case domain.FailureSecurityPolicy:
		return "The secure output policy rejected the command output."
	case domain.FailureCancelled:
		return "The command was cancelled."
	case domain.FailureProviderUnavailable, domain.FailureTimeout, domain.FailureAuthentication, domain.FailureQuota, domain.FailureRateLimit:
		return "Required readiness evidence is unverified."
	default:
		return "The command could not be completed."
	}
}

func humanFailureMessage(class domain.FailureClass) string {
	switch class {
	case domain.FailureConfiguration:
		return "mulgae: configuration could not be resolved"
	case domain.FailureArtifact:
		return "mulgae: a required artifact could not be read or written"
	case domain.FailureSecurityPolicy:
		return "mulgae: secure output policy rejected the command output"
	case domain.FailureCancelled:
		return "mulgae: request was cancelled"
	default:
		return "mulgae: command could not be completed"
	}
}

func newResult(stdout, stderr []byte, exit app.ExitCode) Result {
	return Result{
		stdout: cloneApplicationBytes(stdout),
		stderr: cloneApplicationBytes(stderr),
		exit:   exit,
	}
}
func isG008Command(command app.CommandName) bool {
	switch command {
	case app.CommandClean, app.CommandExport:
		return true
	default:
		return false
	}
}

func errorResult(exit app.ExitCode, message string) Result {
	trimmed := strings.TrimRight(message, "\n")
	if !strings.Contains(strings.ToLower(trimmed), "hint:") {
		hint := "run mulgae doctor"
		if exit == app.ExitCodeUsage {
			hint = "run mulgae help workflows"
		} else if exit == app.ExitCodeCancellation {
			hint = "retry the command when ready"
		}
		trimmed += "\nhint: " + hint
	}
	return newResult(nil, terminalOutput([]byte(trimmed)), exit)
}

func terminalOutput(value []byte) []byte {
	trimmed := bytes.TrimRight(escapeTerminalControls(value), "\n")
	return append(trimmed, '\n')
}

// escapeTerminalControls changes only human presentation; stored content and
// machine projections retain their original bytes.
func escapeTerminalControls(value []byte) []byte {
	var output bytes.Buffer
	for len(value) > 0 {
		character, size := utf8.DecodeRune(value)
		if character < 0x20 && character != '\n' && character != '\t' || character >= 0x7f && character <= 0x9f {
			fmt.Fprintf(&output, "\\x%02x", character)
		} else {
			output.Write(value[:size])
		}
		value = value[size:]
	}
	return output.Bytes()
}

func envelopeContext(ctx context.Context) context.Context {
	if ctx != nil && ctx.Err() != nil {
		return context.WithoutCancel(ctx)
	}
	return ctx
}

func cloneApplicationBytes(value []byte) []byte {
	if value == nil {
		return nil
	}
	return append([]byte(nil), value...)
}
func envelopeRequestJSON(invocation Invocation) ([]byte, bool, error) {
	if request, available := invocation.RequestJSON(); available {
		return request, true, nil
	}
	return nil, false, nil
}

func cloneApplicationStrings(value []string) []string {
	if value == nil {
		return nil
	}
	return append([]string(nil), value...)
}

func nilApplicationDependency(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
