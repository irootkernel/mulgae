//go:build darwin && arm64

package composition

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"syscall"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/adapters/environment"
	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	herdradapter "github.com/irootkernel/mulgae/internal/adapters/herdr"
	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	processadapter "github.com/irootkernel/mulgae/internal/adapters/process"
	runtimeadapter "github.com/irootkernel/mulgae/internal/adapters/runtime"
	"github.com/irootkernel/mulgae/internal/app/doctor"
	appinit "github.com/irootkernel/mulgae/internal/app/init"
	"github.com/irootkernel/mulgae/internal/app/publication"
	appquery "github.com/irootkernel/mulgae/internal/app/query"
	appreport "github.com/irootkernel/mulgae/internal/app/report"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/app/runstatus"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	mcpentry "github.com/irootkernel/mulgae/internal/entrypoint/mcp"
	"github.com/irootkernel/mulgae/internal/entrypoint/mulgae"
	"github.com/irootkernel/mulgae/internal/ports"
)

const (
	productName = "mulgae"
	modulePath  = "github.com/irootkernel/mulgae"
)

// BuildOverrides carries release metadata injected into the executable by the
// release build.
type BuildOverrides struct {
	Version  string
	Revision string
}

// captureAmbientContext reads and unsets the ambient caller context before any
// other work, so no child process, hidden mode or later lookup can see it. Only
// a review invocation keeps the value; every other command drops it.
func captureAmbientContext(argv []string) mulgae.AmbientContext {
	raw, present := os.LookupEnv(mulgae.AmbientContextVariable)
	_ = os.Unsetenv(mulgae.AmbientContextVariable)
	if len(argv) < 2 || argv[1] != "review" {
		return mulgae.AmbientContext{}
	}
	return mulgae.NewAmbientContext(raw, present)
}

// Run composes and executes the production command, returning its process exit
// code to the thin package-main wrapper.
func Run(argv []string, stdin io.Reader, stdout, stderr io.Writer, overrides BuildOverrides) (exitCode int) {
	return runWithSeams(argv, stdin, stdout, stderr, overrides, runtimeSeams{})
}

func runWithSeams(argv []string, stdin io.Reader, stdout, stderr io.Writer, overrides BuildOverrides, seams runtimeSeams) (exitCode int) {
	if stderr != nil {
		stderr = &synchronizedWriter{inner: stderr}
	}
	ambient := seams.ambient
	if !seams.ambientSet {
		ambient = captureAmbientContext(argv)
	}
	arguments := []string(nil)
	if len(argv) > 0 {
		arguments = argv[1:]
	}
	info, _ := debug.ReadBuildInfo()
	version := versionInfoFrom(info, overrides.Version, overrides.Revision)
	handled, err := processadapter.ExecInheritedDirectory(argv)
	if handled {
		writeDiagnostic(stderr, "mulgae: provider launch boundary failed\n")
		if err != nil {
			return 10
		}
		return 0
	}
	if handled, err := herdradapter.RunWatchdogMode(argv); handled {
		if err != nil {
			return 10
		}
		return 0
	}
	// Observation output is selected by an argv scan before any startup work.
	// The hidden launch and watchdog modes above never take this path.
	observation, read := mulgae.ObservationRequest(arguments)
	if observation && !read {
		return deliverResult(stdout, stderr, mulgae.ObservationRejection(version.Version), arguments)
	}
	if handled, exitCode := mulgae.HandleVersion(arguments, stdout, stderr, version.Product, version.Version); handled {
		return exitCode
	}
	ctx := seams.ctx
	if ctx == nil {
		signal.Ignore(syscall.SIGPIPE)
		var stop context.CancelFunc
		ctx, stop = signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
	}
	startupFailure := func(line string) int {
		return observationStartupFailure(ctx, stdout, stderr, observation, version.Version, line)
	}
	mcpMode := len(arguments) > 0 && arguments[0] == "mcp"
	var root ports.AnchoredRoot
	if seams.workingDir != "" {
		root, err = canonicalRoot(seams.workingDir)
	} else {
		root, err = currentRoot()
	}
	if mcpMode {
		command, parseErr := mcpentry.Parse(arguments[1:])
		if parseErr != nil {
			writeDiagnostic(stderr, "mulgae: usage: mulgae mcp [--project-root ABSOLUTE_PATH]\n")
			return 2
		}
		if explicit, present := command.ProjectRoot(); present {
			root, err = canonicalRoot(explicit)
		}
	}
	if err != nil {
		if mcpMode {
			writeDiagnostic(stderr, "mulgae: MCP project root is unavailable\n")
			return 2
		}
		return startupFailure("mulgae: current directory is unavailable\n")
	}
	if err := ports.ValidateResourceLimits(); err != nil {
		return startupFailure("mulgae: runtime resource limits are incompatible\n")
	}

	catalog := seams.catalog
	if catalog == nil {
		catalog = builtin.NewCatalog()
	}
	validator := seams.validator
	if validator == nil {
		validator, err = jsonschema.New(ctx, catalog)
		if err != nil {
			return startupFailure("mulgae: embedded contract catalog is unavailable\n")
		}
	}
	var gitAdapter ports.TrustedProjectReader = seams.projectReader
	if gitAdapter == nil {
		gitAdapter, err = gittarget.New(gittarget.NewExecRunner())
		if err != nil {
			return startupFailure("mulgae: trusted project reader is unavailable\n")
		}
	}
	clock := runtimeadapter.SystemClock{}
	ids := runtimeadapter.NewUUIDv7Generator()
	writer := filesystem.NewSecureWriter()
	publicationStore, err := filesystem.NewPublicationStore(validator, clock, ids, writer)
	if err != nil {
		return startupFailure("mulgae: publication store is unavailable\n")
	}
	publicationStore.SetResumeParentVerifier(resumeParentReader{publicationStore, validator}.readProtectedMaterial)
	queryService, err := appquery.NewService(publicationStore, validator, ports.PublicationStructuredMemberMaxBytes)
	if err != nil {
		return startupFailure("mulgae: publication query service is unavailable\n")
	}
	reportService, err := appreport.NewService(queryService)
	if err != nil {
		return startupFailure("mulgae: publication report service is unavailable\n")
	}
	exportInstaller, err := filesystem.NewExportInstaller(writer)
	if err != nil {
		return startupFailure("mulgae: export installer is unavailable\n")
	}
	artifactRoot, err := publicationArtifactRoot(root)
	if err != nil {
		return startupFailure("mulgae: artifact root is unavailable\n")
	}
	runSelector := filesystem.NewRunSelector(artifactRoot)
	requestResolver, err := mulgae.NewG008RequestResolver(artifactRoot, queryService, runSelector)
	if err != nil {
		return startupFailure("mulgae: G008 request resolver is unavailable\n")
	}
	cleanupStore, err := filesystem.NewCleanupStore(artifactRoot, publicationStore, clock)
	if err != nil {
		return startupFailure("mulgae: cleanup store is unavailable\n")
	}
	publicationService, err := publication.NewService(publicationStore, validator, clock, ports.PublicationStructuredMemberMaxBytes)
	if err != nil {
		return startupFailure("mulgae: publication recovery service is unavailable\n")
	}
	cleanupStore.SetResumeRecovery(func(ctx context.Context, run ports.PublicationRun) error {
		_, err := publicationService.Recover(ctx, run)
		return err
	})
	g008Dependencies, err := mulgae.NewG008Dependencies(mulgae.G008Composition{
		ArtifactRoot:    artifactRoot,
		Queries:         queryService,
		RequestResolver: requestResolver,
		Clock:           clock,
		IDs:             ids,
		ExportInstaller: exportInstaller,
		CleanStore:      cleanupStore,
		CleanValidator:  validator,
	})
	if err != nil {
		return startupFailure("mulgae: G008 offline services are unavailable\n")
	}
	build, buildErr := buildIdentityFrom(info, overrides.Version, overrides.Revision)
	startupInspector := seams.environmentInspector
	if startupInspector == nil {
		startupInspector = environment.NewStartupDiscoveryInspector(seams.getenv("PATH"), root)
	}
	providerVersions := seams.providerVersions
	if providerVersions == nil {
		providerVersions = environment.NewProviderVersionObserver()
	}
	terminalObserver := seams.terminalObserver
	if terminalObserver == nil {
		terminalObserver = herdradapter.NewExecutableObserver()
	}
	accounts := seams.accountObserver()
	resumeAdmission, err := composeResumeAdmission(publicationStore, validator, catalog, gitAdapter)
	if err != nil {
		return startupFailure("mulgae: recovery admission is unavailable\n")
	}
	reviewRuns := seams.reviewRuns
	if reviewRuns == nil {
		reviewRuns = reviewrun.NewDeferredRunServiceWithPreflight(func(reviewContext context.Context, reviewRoot ports.AnchoredRoot) (reviewrun.RunService, error) {
			if buildErr != nil {
				return nil, unavailableBuildMetadata(buildErr)
			}
			return composeReviewRuns(reviewContext, build, reviewRoot, catalog, validator, gitAdapter, clock, ids, writer, publicationStore, stderr, seams)
		}, func(reviewContext context.Context, reviewRoot ports.AnchoredRoot) (reviewrun.PreflightService, error) {
			return composeReviewPreflight(reviewContext, catalog, reviewRoot, gitAdapter)
		}, resumeAdmission)
	}
	heartbeats := deferredHeartbeatService{clock: clock, compose: func(heartbeatContext context.Context, heartbeatRoot ports.AnchoredRoot) (*productionRuntimeGraph, error) {
		if buildErr != nil {
			return nil, unavailableBuildMetadata(buildErr)
		}
		return composeProductionRuntimeGraph(heartbeatContext, build, heartbeatRoot, catalog, validator, gitAdapter, clock, ids, writer, publicationStore, seams)
	}}
	publicationQueries := runstatus.NewPublicationQueryService(queryService)
	publicationReports := appreport.NewPublicationReportService(reportService)
	diagnosticQueries := filesystem.NewDiagnosticStatusReader()
	projectContexts, err := appquery.NewProjectContextService(gittarget.ProjectBindingObserver{})
	if err != nil {
		return startupFailure("mulgae: project context is unavailable\n")
	}
	runsLister, err := runstatus.NewLister(projectContexts, filesystem.NewRunListing(), publicationStore, runstatus.NewPublicationListingQueries(queryService), diagnosticQueries)
	if err != nil {
		return startupFailure("mulgae: runs listing is unavailable\n")
	}
	application, err := mulgae.NewApplication(mulgae.Dependencies{
		AmbientContext:          ambient,
		ToolVersion:             version.Version,
		NewLocalDoctor:          doctor.NewLocalService,
		DoctorPlatform:          doctor.LocalPlatformEvidence{Cell: runtime.GOOS + "-" + runtime.GOARCH, Native: runtime.GOOS == "darwin" && runtime.GOARCH == "arm64"},
		ConfigSources:           adapterconfig.SourceFactory{},
		ConfigCodec:             adapterconfig.YAMLCodec{},
		Accounts:                accounts,
		SelectConfigLocality:    adapterconfig.SelectLocality,
		NewInitService:          appinit.NewService,
		ProjectContexts:         projectContexts,
		ResolveProjectRoot:      canonicalRoot,
		Clock:                   clock,
		RequestIDGenerator:      ids,
		RequestResolver:         g008Dependencies.RequestResolver,
		Catalog:                 catalog,
		JSONSchemaValidator:     validator,
		SecureWriter:            writer,
		TrustedProjectReader:    gitAdapter,
		EnvironmentInspector:    startupInspector,
		ProviderVersionObserver: providerVersions,
		TerminalRuntimeObserver: terminalObserver,
		Heartbeats:              heartbeats,
		// SOT defines no canonical non-hidden production evidence source. Doctor
		// reports that absence without blocking readiness; every review still
		// performs its own fail-closed live qualification.
		EvidenceReader:     nil,
		ReviewRuns:         reviewRuns,
		PublicationQueries: publicationQueries,
		DiagnosticQueries:  diagnosticQueries,
		RunsLister:         runsLister,
		PublicationReports: publicationReports,
		Retention:          g008Dependencies.Retention,
		Exports:            g008Dependencies.Exports,
	})
	if err != nil {
		return startupFailure("mulgae: application is unavailable\n")
	}
	if mcpMode {
		backend, err := newMCPBackend(root, artifactRoot, reviewRuns, publicationQueries, diagnosticQueries, publicationReports, runSelector)
		if err != nil {
			writeDiagnostic(stderr, "mulgae: MCP application services are unavailable\n")
			return 10
		}
		backend.projectContexts = projectContexts
		backend.contextLease, backend.contextError = projectContexts.Open(ctx, root)
		if backend.contextLease == nil {
			// Git binding stays unavailable. Only an independently pinned non-Git
			// directory may serve unguarded workspace reviews for this server.
			if lease, err := gittarget.OpenUnboundWorkspaceRoot(ctx, root); err == nil {
				backend.workspaceLease = lease
				defer func() {
					if err := lease.Close(); err != nil {
						writeDiagnostic(stderr, "mulgae: workspace context cleanup failed\n")
						if exitCode == 0 {
							exitCode = 10
						}
					}
				}()
			}
		}
		if backend.contextLease != nil {
			defer func() {
				if err := backend.contextLease.Close(); err != nil {
					writeDiagnostic(stderr, "mulgae: project context cleanup failed\n")
					if exitCode == 0 {
						exitCode = 10
					}
				}
			}()
		}
		schemaID, err := ports.ParseAssetID("https://mulgae.local/schemas/mulgae-mcp-tool-result.v1.schema.json")
		if err != nil {
			writeDiagnostic(stderr, "mulgae: MCP result contract is unavailable\n")
			return 10
		}
		_, resultSchema, err := catalog.Read(ctx, schemaID)
		if err != nil {
			writeDiagnostic(stderr, "mulgae: MCP result contract is unavailable\n")
			return 10
		}
		return runMCP(ctx, stdin, stdout, stderr, mcpentry.Config{
			Name: productName, Version: version.Version, ProjectRoot: root.String(), Backend: backend,
			NewRequestID:     func() (string, error) { return ids.NewRequestID(clock.Now()) },
			ToolResultSchema: resultSchema,
		})
	}

	result := application.Run(ctx, arguments, root.String())
	return deliverResult(stdout, stderr, result, arguments)
}

func runMCP(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, config mcpentry.Config) int {
	if err := mcpentry.Serve(ctx, stdin, stdout, config); err != nil {
		if ctx.Err() != nil {
			return 9
		}
		writeDiagnostic(stderr, "mulgae: MCP transport failed\n")
		return 10
	}
	return 0
}

// observationStartupFailure keeps the native stderr line of a startup failure.
// For an observation read it also writes one error document: request_cancelled
// when SIGINT or SIGTERM arrived, internal_failure otherwise. A failed stdout
// write leaves the native exit.
func observationStartupFailure(ctx context.Context, stdout, stderr io.Writer, observation bool, toolVersion, line string) int {
	if !observation {
		writeDiagnostic(stderr, line)
		return 10
	}
	document, exit := mulgae.ObservationStartupFailure(toolVersion, ctx.Err() != nil)
	if written, err := stdout.Write(document); err != nil || written != len(document) {
		writeDiagnostic(stderr, line)
		return 10
	}
	writeDiagnostic(stderr, line)
	return exit
}

func writeDiagnostic(stderr io.Writer, message string) {
	_, _ = io.WriteString(stderr, message)
}

type synchronizedWriter struct {
	mu    sync.Mutex
	inner io.Writer
}

func (w *synchronizedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.inner.Write(p)
}

type productionChildRunResolver struct{ queries *appquery.Service }

func (resolver productionChildRunResolver) ResolvePublicationRun(ctx context.Context, root ports.AnchoredRoot, runID domain.RunID) (ports.PublicationRun, error) {
	if resolver.queries == nil {
		return ports.PublicationRun{}, fmt.Errorf("production child run resolver: query service is required")
	}
	return resolver.queries.ResolveRun(ctx, root, runID)
}

func publicationArtifactRoot(projectRoot ports.AnchoredRoot) (ports.AnchoredRoot, error) {
	if !projectRoot.Valid() {
		return ports.AnchoredRoot{}, fmt.Errorf("publication artifact root: invalid project root")
	}
	return ports.NewAnchoredRoot(filepath.Join(projectRoot.String(), ".mulgae"))
}

func deliverResult(stdout, stderr io.Writer, result mulgae.Result, argv []string) int {
	if err := result.WriteTo(stdout, stderr); err != nil {
		var writeErr *mulgae.ResultWriteError
		if errors.As(err, &writeErr) && writeErr.Stream() == mulgae.ResultStreamStdout {
			if len(argv) > 0 && argv[0] == "init" && result.ExitCode() == 0 {
				_, _ = io.WriteString(stderr, "mulgae: init committed .mulgae/config.yaml; result delivery failed\n")
				return 7
			}
			_, _ = io.WriteString(stderr, "mulgae: standard output write failed\n")
		}
		return 10
	}
	return int(result.ExitCode())
}

func deliverOutput(stdout, stderr io.Writer, output, diagnostic []byte, exitCode int, argv []string) int {
	if written, err := stdout.Write(output); err != nil || written != len(output) {
		if len(argv) > 0 && argv[0] == "init" && exitCode == 0 {
			_, _ = io.WriteString(stderr, "mulgae: init committed .mulgae/config.yaml; result delivery failed\n")
			return 7
		}
		_, _ = io.WriteString(stderr, "mulgae: standard output write failed\n")
		return 10
	}
	if _, err := stderr.Write(diagnostic); err != nil {
		return 10
	}
	return exitCode
}

func currentRoot() (ports.AnchoredRoot, error) {
	workingDirectory, err := os.Getwd()
	if err != nil {
		return ports.AnchoredRoot{}, err
	}
	return canonicalRoot(workingDirectory)
}

func canonicalRoot(root string) (ports.AnchoredRoot, error) {
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return ports.AnchoredRoot{}, err
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return ports.AnchoredRoot{}, fmt.Errorf("canonical root is not a directory")
	}
	absolute, err := filepath.Abs(resolved)
	if err != nil {
		return ports.AnchoredRoot{}, err
	}
	return ports.NewAnchoredRoot(filepath.Clean(absolute))
}

func buildIdentityFrom(info *debug.BuildInfo, versionOverride, revisionOverride string) (reviewrun.BuildIdentity, error) {
	version := versionInfoFrom(info, versionOverride, revisionOverride)
	if version.Product != productName || version.Module != modulePath {
		return reviewrun.BuildIdentity{}, fmt.Errorf("module metadata is unavailable")
	}
	if version.Version == "" || version.Version == "(devel)" {
		return reviewrun.BuildIdentity{}, fmt.Errorf("release version metadata is unavailable")
	}
	moduleSum := ""
	if version.ModuleSum != nil {
		moduleSum = *version.ModuleSum
	}
	vcsRevision := ""
	if version.VCSRevision != nil {
		vcsRevision = *version.VCSRevision
	}
	identity := reviewrun.BuildIdentity{
		Product:     version.Product,
		Version:     version.Version,
		Module:      version.Module,
		ModuleSum:   moduleSum,
		VCSRevision: vcsRevision,
	}
	if !identity.Valid() {
		return reviewrun.BuildIdentity{}, fmt.Errorf("build metadata is invalid")
	}
	return identity, nil
}

type versionInfo struct {
	Product     string
	Version     string
	Module      string
	ModuleSum   *string
	VCSRevision *string
}

func versionInfoFrom(info *debug.BuildInfo, versionOverride, revisionOverride string) versionInfo {
	result := versionInfo{Product: productName, Version: "(devel)", Module: modulePath}
	if info != nil {
		if info.Main.Version != "" {
			result.Version = info.Main.Version
		}
		if info.Main.Path != "" {
			result.Module = info.Main.Path
		}
		if info.Main.Sum != "" {
			moduleSum := info.Main.Sum
			result.ModuleSum = &moduleSum
		}
		if revision := buildSetting(info, "vcs.revision"); revision != "" &&
			buildSetting(info, "vcs.modified") == "false" {
			result.VCSRevision = &revision
		}
	}
	if versionOverride != "" {
		result.Version = versionOverride
	}
	if revisionOverride != "" {
		result.VCSRevision = &revisionOverride
	}
	return result
}

func buildSetting(info *debug.BuildInfo, key string) string {
	for _, setting := range info.Settings {
		if setting.Key == key {
			return setting.Value
		}
	}
	return ""
}
