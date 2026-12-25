# Development verification policy

This page defines the canonical development verification policy delivered by
[EPIC-015](../roadmap/README.md#epic-015-development-verification-simplification)
across the [Makefile](../../Makefile), optional
[Gaori configuration](../../.gaori/tester.yaml), [AGENTS.md](../../AGENTS.md),
and [contributor verification guidance](README.md#local-checks).

The [roadmap](../roadmap/README.md#epic-015-development-verification-simplification)
owns Task order, delivery status, and Epic acceptance.

## Purpose and scope

Reduce the time spent preparing and repeating development checks while
preserving product behavior, trust boundaries and supported historical reads.
Keep unit, integration and E2E as the existing test categories. Execution scope
depends on the change and the claim being made.

This work changes test fixtures, build preparation, selected assertions and
repository guidance. It does not change provider policy, public commands or
schemas, production validation, publication authority, accounts or installed
tools. A production behavior change needs its own explicit scope and evidence.

## Command contract

Mulgae follows the unified two-axis `aquarium-test-contract/v1` architecture
defined in root [`TESTING.md`](../../TESTING.md) (superseding the historical
`EPIC-015` `make test-offline` / `gaori run offline` aggregate; historical
benchmark tables below retain their original `EPIC-015`/`EPIC-024`/`EPIC-025`
command labels as recorded history):

| Entry point | Claim and execution |
|---|---|
| Focused Go test or individual Make target | Verifies the affected behavior during a Task. Use an explicit package and anchored test selection when selecting tests. |
| `make test-prepare`, `make test-unit`, `make test-int` | Read-only static/guardrail checks (`fmt-check`, lint with `--allow-parallel-runners`, default + 10 tagged `go vet` checks, `internal/architecture`) followed by strict zero-network (`NO_NETWORK_ENV`) unit and integration suites. |
| `make test-binary-fixture` | Preserves exact installed-binary checks (`internal/releasecheck`) and the 9 isolated binary-fixture checks without live providers. |
| `make test` (`test-prepare -> test-unit -> test-int -> test-e2e` / `test-e2e-system`) | Routine complete development gate. Runs read-only `test-prepare`, hermetic `test-unit` and `test-int`, and `test-e2e-system` (`test-binary-fixture`, VM contract/driver compile checks, live ZCode capability/coordination probes, and core two-role ZCode live review `TestE2EZCodeGrokReviewAggregation`). |
| `make test-deploy` (`test-deploy-int -> test-deploy-e2e`) | Disjoint Epic/Initiative closeout and release verification gate. Runs hermetic `test-deploy-int` (`TestReadCostMeasurement` under `-tags=readcost`) followed by `test-deploy-e2e` (`test-zcode-extended`, `test-grok` with `test-herdr`, and `test-mcp-clients`). |

Gaori wraps these targets through [`.gaori/tester.yaml`](../../.gaori/tester.yaml)
(`prepare`, `unit`, `int`, `binary-fixture`, `e2e-system`, `e2e`, `full`,
`zcode-extended`, `grok`, `mcp-clients`, `deploy-int`, `deploy-e2e`, `deploy`).
Gaori remains an optional execution adapter and adds no acceptance step.

Complete native claims apply to Apple Silicon macOS (`darwin/arm64`). Other
platforms may omit platform-constrained tests and must report that limitation
instead of claiming complete native coverage.

`make test-int` discovers build-constraint-active packages declaring
`^func TestIntegration` from `go list -json ./...` via the pinned Python runtime
and fails closed if `go list` fails or matches zero packages, avoiding redundant
test-binary builds for unit-only packages. Neither `make test` nor
`make test-deploy` executes any behavioral test stage a second time; no
`test-offline` target exists.

### Release obligations

Keep the mandatory ZCode live checks. The separately adopted historical
`v0.1.26` release requirement covered all five providers at the time, including
the standalone Grok, Cursor, and AGY campaigns and enabled Codex profile checks,
on the release candidate (Cursor, Codex, and AGY review providers and their
`make test-cursor`, `make test-agy`, and `make test-e2e-opt-in` targets were
subsequently retired in `v0.1.28`, converging the active release-candidate
obligation to the two active providers `zcode` and `grok`, including
`make test-grok` and `make test-herdr`). The normal `make test` default
alone does not discharge that additional obligation.

EPIC-015 activated this development completion policy in TASK-070. Its
harness-only scope does not require a routine live-provider rerun after each
Task or at Epic closeout. Report live checks as unexecuted for this Epic and
make no new native-provider compatibility claim. Existing release obligations,
explicitly requested live checks and checks justified by an actual provider
boundary change still apply.

## Select checks from the change

| Change | Iteration and Task evidence | Wider verification |
|---|---|---|
| Ordinary prose, links or agent wording with no changed executable or normative meaning | Read back the text, check references and run `git diff --check`. | Broaden only if command claims or an affected contract changed. |
| CLI parsing, result mapping or a test fixture used by those tests | Relevant parser, application and fixture tests. | Include the affected public-schema and integration checks when their behavior changes. |
| Shared compiled test assets | Existing constructor and corruption negatives plus affected consumers and concurrent consumers under `-race`. | Complete offline suite on the final Epic candidate. |
| Test compilation cache or binary-build helper | Representative consumers, output/home isolation and affected release-harness checks. | Complete offline suite and the affected exact-release checks on the final candidate. |
| Provider protocol, permissions, credential or process authority | Affected adapter/process regressions and deterministic integration checks. | Relevant native-provider certification under its existing authority; this is outside EPIC-015's intended code scope. |
| Publication, recovery or historical compatibility | Relevant application/filesystem/read/recovery tests, including failure cases. | Complete candidate verification and any affected exact-binary checks. |

A text edit that changes a public option, exit code, identifier, schema,
permission or normative behavior is a contract change. Its formatting does not
qualify it for the ordinary-prose row.

Preserve a successful check when its tested inputs and assumptions still apply.
After a correction, identify the affected behavior and rerun the checks whose
evidence changed. Refresh the entire suite when shared changes or unresolved
failures invalidate the broader result. Neither a punctuation correction nor
a new review round automatically invalidates every previous check.

Record the selection and reason in the existing plan or handoff. Keep required
independent reviews and their authority. Reviewers can inspect unchanged
evidence and focus on the correction; the policy adds no review round or
mandatory live Mulgae review. Repository guidance must tell the selected
Aquarium workflow which checks are Task-owned and which belong to the final
candidate. A separately required broader check should be named as such, with
its reason, rather than silently counted as another routine Task gate.

## Test fixture ownership

In [application_test.go](../../internal/entrypoint/mulgae/application_test.go),
`sharedFoundationAssets` initializes one package-shared default
`*builtin.Catalog` (`builtin.NewCatalog()`) and catalog-verified
`*jsonschema.Validator` (`jsonschema.New(context.Background(), catalog)`) once
via `sync.Once`. Both objects are safe for concurrent reuse across tests:
`builtin.Catalog` accessors return defensive copies, and `jsonschema.Validator`
eagerly verifies catalog integrity, strict JSON syntax, Draft 2020-12
metadata/references/formats, and bidirectional pairs in `New`, then compiles
each schema lazily at most once via per-schema `sync.Once` on first validation
without capturing caller context, backed by concurrency-safe `ecmaRegexp`
(`*regexp2.Regexp`) engines with no mutable validation state on the compiled
schema graph. The same package-scoped `sync.Once` fixture reuse applies across
`internal/app/publication`, `internal/composition`, `internal/app/query`,
`internal/app/reviewrun`, `internal/adapters/jsonschema` (`pairs_test.go`),
`internal/adapters/filesystem`, and `internal/adapters/cli`.

A shared initializer must use `context.Background()` and return its value or
error without retaining a caller's `*testing.T`, cancelled context, temporary
path, or cleanup callback. Each caller handles initialization failure on its own
test goroutine.

Wrapper fixtures (`newFoundationFixtureWithWriter`,
`newFoundationFixtureWithEvidence`, `newG006FixtureWithWriter`,
`newG008Fixture`, `newG008Composition`, `newG008RealE2EFixture`,
`historicalValidator`, `retainedResolverFixture`, `retainedSchema`,
`newMCPTestApplicationWithReviewRuns`, `requirementsExecutionApplication`,
`recoveryReadFixture`, `mustSharedQueryTestValidator`,
`mustSharedReviewRunTestAssets`, and `newBuiltinValidator`) obtain shared
immutable assets directly and construct their `Application` and `gittarget`
reader once, retaining their own mutable dependencies without intermediate
discarded constructions.

Keep writers, request IDs, repositories, native homes, provider state, clocks
with mutable state, and other mutable dependencies independent per test.
Constructor-failure, cancellation, altered-catalog, and corrupt-schema tests
continue to construct fresh `Catalog` and `Validator` instances. Preserve
defensive copies, output bytes, and failure classification. Do not move this
optimization into a production singleton.

## Compiler cache and binary isolation

In [build.go](../../internal/testsupport/binaryfixture/build.go), `SharedBinary`
and the package-scoped fake-provider builders compile through `GoBuildEnv`,
which reuses the inherited or caller-supplied `GOCACHE` when set and falls back
to one suite-scoped temporary directory (`fallbackGoCacheDir`, initialized on
demand and cleaned up by `CleanupSharedAssets` from each package's `TestMain`)
only when `GOCACHE` is empty, while preserving `GOPROXY=off` and `GOSUMDB=off`.
`SharedBinary` compiles one package-lifetime `mulgae` binary with a once-seeded
companion `<binary>.native-home` (`.zcode/v2/{setting,credentials}.json` and
`.grok/auth.json` at mode `0600`; `.mulgae/home/AGENTS.md` is intentionally not
pre-seeded so `RENAME_EXCL` first-run creation stays exercised), validates that
`MULGAE_E2E_BINARY` already has its companion `<binary>.native-home` directory
(failing closed without creating it or falling back to real `HOME`), and keeps
`IntegrationNativeHome` strictly read-only. `BuildIsolatedBinary` remains
available for dedicated per-call binary and `.native-home` isolation tests
(`TestBuildHelpersReuseCompilerCacheAndIsolateMutableOutputs`). Cleanup removes
only test-owned temporary directories and never deletes a shared `GOCACHE` or
developer provider home.

Static parameterized fake-provider binaries
([zcode/main.go](../../internal/testsupport/binaryfixture/testdata/zcode/main.go)
for `herdr-zcode`,
[herdr/main.go](../../internal/testsupport/binaryfixture/testdata/herdr/main.go)
for `hc`, and
[grok/main.go](../../internal/testsupport/binaryfixture/testdata/grok/main.go)
for `grok`) are compiled at most once per package process into a
package-lifetime `os.MkdirTemp` directory cleaned up by
`binaryfixture.CleanupSharedAssets()` in `TestMain` (never stored inside a
caller's `t.TempDir()`, and never calling `t.Fatal` inside shared initializers
per `DF-029`). `InstallFakeZCodeFixture`, `BuildFakeHerdrCore`, and
`InstallFakeGrokFixture` install each precompiled master binary into its
per-fixture path by copying (`io.Copy` into a temp file renamed to mode `0700`,
guaranteeing `Nlink == 1` — never hardlinking, because
`herdr.ResolveZCodePackage` and live-root checks reject `st_nlink != 1`) and
writing a sibling mode-`0600` `<executable>.fixture.json` configuration file
(`herdr/main.go` and `grok/main.go` retain `-ldflags` defaults when no sidecar
JSON is present).

For in-process CLI and stdio MCP verification without subprocess compilation or
process-global `t.Chdir`/`t.Setenv`/signal churn, `internal/composition` exposes
unexported package-internal seams (`internal/composition/seams_darwin.go`,
`runWithSeams`) whose zero value preserves exact production `composition.Run`
and `captureAmbientContext` behavior. Tests inject per-test `context.Context`,
working directory, ambient context value, environment lookup (`PATH`,
`HAEPARI_*`, `TMPDIR`, `HC_SOCKET`, `HC_TERMINAL_SOCKET`), account/runtime
observers, `TrustedProjectReader`/`ConfigLocalityAttestor`, `ReviewLockTransport`,
`herdr` base dir, and `RunService`/`PreflightService` overrides to run safely
under `t.Parallel()` and `-race`.

Since `EPIC-025`, `SharedBinary` compiles one package-shared `mulgae` binary
with a once-seeded read-only `<binary>.native-home` per consuming package
process (cleaned up via `CleanupSharedAssets()` in `TestMain`), avoiding per-test
re-linking without adding any environment-variable override to `InstalledUser()`.
`BuildIsolatedBinary` remains available strictly when a test intentionally
mutates `nativeHome` or verifies cache reuse and isolation.

Keep the distinction between the Go compiler cache (`GOCACHE`) and cached test
results (`-count=1`). Also retain the existing instrumentation claim: `-race` on
the Go test process does not automatically instrument a child binary built
without that flag. Do not describe that child as race-instrumented.

The disposable caches specified by [release design gates](../gating-rules.md)
have their own confinement requirements. This policy does not remove those
requirements merely because ordinary integration builds reuse a compiler cache.

## Assertions and repeated scenarios

Keep behavior-based checks for package boundaries, trust boundaries, failure
propagation, mandatory live-check no-skip behavior, release isolation and
historical compatibility. Preserve public grammar and legacy-path rejection.
Remove assertions
that only pin ordinary prose, line wrapping, a helper's name, source placement
or a duplicated literal count.

For an affected requirement, identify existing coverage or state why the
assertion concerns presentation rather than a runtime contract. A deleted
assertion does not automatically require a new test. Add a small behavioral
check only when a real requirement would otherwise lose coverage. Do not build
a general Makefile parser, source analyzer or validation framework for this
cleanup.

Keep release instructions consistent with the surviving version checks when
removing duplicated version literals. Preserve patch-only waiver conditions
and exact installed-binary version verification.

Review integration/release scenario overlap by the claim each execution
establishes. Distinguish repeated executions of isolated fixture binaries from
the separate production installed-binary checks. Compare build flags,
version/revision inputs, test instrumentation, fixture lifetimes and isolation.
Keep repetitions that prove distinct required claims and record the rationale;
deleting scenarios is not a completion quota.

### Assertion coverage basis (`TASK-073`)

- **`RELEASE_VERSION` and linker stamping (`TestMakefileContract`)**: `Makefile`
  owns the release version literal. `TestMakefileContract` verifies that
  `Makefile` declares a valid `RELEASE_VERSION := v<major>.<minor>.<patch>`
  line, passes `MULGAE_RELEASE_VERSION` to `./internal/releasecheck` in
  `test-binary-fixture`, and stamps `main.buildVersion=$(RELEASE_VERSION)` in each of
  the exact-binary target slices (`test-binary-fixture`, `test-e2e-system`,
  `test-zcode-extended`, `test-grok`, and `test-mcp-clients`).
  `internal/releasecheck` (`TestInstalledRootModuleContract`)
  and the manual/waiver temporary-`GOBIN` checks verify `mulgae --version`,
  `mulgae version`, and `mulgae version --json` on the installed binary.
- **Live E2E and MCP projection ownership (`TestE2ELiveFamilyCapabilityAndNoSkipContract`, `TestMCPContractProjectionOwnership`)**:
  `TestE2ELiveFamilyCapabilityAndNoSkipContract` retains the exported test
  entrypoints (`TestLiveZCodeCapability`, `TestLiveGrokCapability`,
  `TestE2EZCodeGrokReviewAggregation`), `QualifyCurrent`, role routing
  (`zcode-logic`, `zcode-security`), and the no-`.Skip(`/`.Skipf(` invariant
  across the active live test files without pinning unexported helper names in
  `test/e2e/live_test.go`.
  `TestMCPContractProjectionOwnership` retains the forbidden composition tokens
  and exported MCP entrypoints (`ParseResourceURI`, `ProjectRunStatus`,
  `ProjectInspection`) alongside the AST ownership guards in
  `internal/architecture/ownership_boundaries_test.go`, without pinning
  unexported helper names (`projectResource`, `resourceChunkEnd`).
- **Embedded help and catalog contracts (`TestCatalogHelpCoversProjectLocalInitContract`, `TestCatalogDocumentationContract`)**:
  `TestCatalogHelpCoversProjectLocalInitContract` retains the configuration
  authority paths (`<canonical-project-root>/.mulgae/config.yaml`,
  `<canonical-project-root>/.mulgae/local.yaml`), `--providers auto|FAMILY[,FAMILY...]`
  grammar, the `FAMILY := zcode | grok` set,
  `execution.workspace_access` and `Config v2` rejection tokens, and forbidden
  legacy paths (`~/.config/mulgae`, `$XDG_CONFIG_HOME/mulgae`,
  `--providers kimi`, `--providers cursor`, `--providers codex`, `--providers agy`)
  without pinning multi-line paragraph prose or `\n` line
  wrapping. `TestCatalogDocumentationContract` remains unchanged because it
  exercises `Catalog.List` client-side kind filtering and `Catalog.Read`
  context-cancellation behavior.

### Integration and binary-fixture scenario overlap assessment (`TASK-073`)

Since `EPIC-025`, all nine binary-fixture scenarios (`LiveSelectors`,
`CancelsLiveReviewWithoutReplay`, `ProjectContext`, `GuardedAdmission`,
`VerifiedContent`, `VerifiedWorkflow`, `Requirements`,
`SelectiveRecoveryCheckpoint`, and `SelectiveRecoveryRequirements`) live in
`test/integration/releasefixture` and execute in both `make test-int` and
`make test-binary-fixture` under distinct build and artifact conditions:

1. **`make test-int` (package-shared unstripped development binary)**: runs the
   Go test binary under `-p 1 -parallel 8 -race` with `MULGAE_E2E_BINARY` unset.
   `binaryfixture.SharedBinary` builds one unstripped binary per package
   (without `-trimpath`), stamps synthetic linker metadata
   (`main.buildVersion=v1.4.2`,
   `main.buildRevision=0123456789abcdef0123456789abcdef01234567`), and binds a
   once-seeded read-only companion `<binary>.native-home` via
   `buildNativeHomeOverride`.
2. **`make test-binary-fixture` Step 1 (`./internal/releasecheck` on installed `GOBIN/mulgae`)**:
   installs the unmodified production binary with `$(GO) install -trimpath` and
   real `RELEASE_VERSION` / `HEAD` revision linker flags (without
   `buildNativeHomeOverride`) into an isolated mode-`0700` `GOBIN`, then verifies
   `debug/buildinfo` (`-trimpath=true`, `vcs.revision=HEAD`),
   `mulgae --version`, `mulgae version`, `mulgae version --json`, and help output.
3. **`make test-binary-fixture` Step 2 (shared `-trimpath` version-stamped isolated-fixture binary)**:
   builds one shared binary **with** `-trimpath`, real
   `main.buildVersion=$(RELEASE_VERSION)`, real
   `main.buildRevision=$$(git rev-parse HEAD)`, and `buildNativeHomeOverride`
   inside the guarded mode-`0700` `mulgae-binary-fixture.*` temporary root, then runs
   all nine scenarios under `-parallel 8` against that single prebuilt binary
   via `MULGAE_E2E_BINARY`.

All nine scenarios are retained in `make test-binary-fixture`: Step 2 proves that a
single `-trimpath` binary stamped with the real `RELEASE_VERSION` and `HEAD`
commit revision (and injected via `MULGAE_E2E_BINARY`) satisfies
`buildIdentityFrom` and every end-to-end CLI/MCP live-selector, cancellation,
project-context, guarded-admission, verified-content, verified-workflow,
requirements, and selective-recovery contract without reading the operator's
real `HOME`. Neither `make test-int` (no `-trimpath`, synthetic
version/revision, package-shared build) nor `internal/releasecheck`
(version/help/buildinfo only) establishes that claim alone. Reusing the single
`release_fixture_binary` in `make test-binary-fixture`, the package-shared
`SharedBinary` and fake-provider masters from `EPIC-025`, and the shared
compiler cache from `TASK-072` in `make test-int` eliminates redundant
compilation and linking overhead without reducing scenario coverage.

## Measured outcomes (`EPIC-015`)

Matched focused measurements and final candidate gates were recorded on
`go1.27.1 darwin/arm64` with a warm host `GOCACHE` and `MULGAE_E2E_BINARY`
unset:

| Check | Command | Baseline (`4beb843`, `TASK-070`) | Task milestone (`eebc6d9` / `3f1ef2a`) | Final candidate (with 6-package fixture reuse) | Removed work |
|---|---|---:|---:|---:|---|
| Focused CLI fixture selection | `go test -p 1 -race -count=1 ./internal/entrypoint/mulgae -run '^(TestApplicationHelpAndUsageOutput\|TestApplicationG006FailureParityAcrossCommands)$'` | `62.333s` (`62.759s` initial) | `5.170s` (`5.567s` initial, `375ae33` in `TASK-071`) | `5.852s` | Repeated `builtin.NewCatalog` and 82-pair `jsonschema.New` compilation plus discarded intermediate `Application` and `gittarget` constructions per helper call |
| Focused integration build selection | `go test -p 1 -race -count=1 ./test/e2e -run '^(TestIntegrationIsolatedReleaseFixtureProjectContext\|TestIntegrationIsolatedReleaseFixtureVerifiedWorkflow)$'` | `35.318s` (`29.389s` initial) | `16.948s` (`229ecc8` in `TASK-072`; `2315` cache entries populated on first build and reused with `10` added on second in `TestBuildHelpersReuseCompilerCacheAndIsolateMutableOutputs`) | `19.541s` | Per-build empty `GOCACHE` directories that forced cold compilation for every `buildMulgaeBinary` and `buildFakeZCodeWithReport` call |
| Repository unit test stage (`test-unit` package execution sum) | `make test-unit` (`go test -p 1 -timeout 90m -race -count=1 -skip '^TestIntegration' ...`) | — | `1636.0s` (`3f1ef2a`) | `516.6s` (`-68.4%`) | Package-scoped `sync.Once` reuse of immutable `builtin.Catalog` and `jsonschema.Validator` across `publication` (`521.6s` → `32.0s`), `composition` (`477.8s` → `52.3s`), `recovery` (`111.4s` → `4.6s`), `query` (`106.9s` → `14.0s`), `jsonschema` (`91.6s` → `15.7s`), and `reviewrun` (`18.4s` → `14.2s`) |
| Repository integration test stage (`test-int` package execution sum) | `make test-int` (`go test -p 1 -timeout 90m -race -count=1 -run '^TestIntegration' ./...`) | — | `520.0s` (`3f1ef2a`) | `338.1s` (`-35.0%`) | Package-scoped `sync.Once` fixture reuse across `reviewrun` (`176.5s` → `60.1s`), `publication` (`89.2s` → `47.9s`), and `composition` (`14.1s` → `6.8s`) |
| Complete deterministic offline gate | `make test-offline` (via `gaori run offline`) | — | `2357.1s` (`3f1ef2a`, `exit 0`) | `909.0s` (`-61.4%`, `exit 0`) | Runs `test-prepare`, `test-unit`, and `test-int` once in order with package-scoped immutable `Catalog` and `Validator` reuse across all bottleneck test packages |
| Exact-binary release harness gate | `make test-release` (via `gaori run release`) | — | `166.0s` (`exit 0`) | `166.0s` (`exit 0`) | Verifies `internal/releasecheck` on the installed `-trimpath` `GOBIN/mulgae` binary and all seven isolated-fixture scenarios on one shared release-stamped fixture binary |

Live-provider gates (`make test-e2e`, `make test-grok`, `make test-cursor`,
`make test-agy`, and `MULGAE_E2E_OPT_IN=1 make test-e2e-opt-in`) were
unexecuted under the activated harness-only `EPIC-015` policy; the mandatory
`make test` release gate and the active multi-provider release-candidate
obligations remain in force (with Cursor, Codex, and AGY review providers and
`make test-cursor`, `make test-agy`, and `make test-e2e-opt-in` subsequently
retired in `v0.1.28`).

## Measured outcomes (`EPIC-024`)

Matched before/after measurements on Apple M5 Pro (`darwin/arm64`,
`go1.27.4`) comparing the `EPIC-024` baseline (`bca78f79` / `e01d4db6` /
`TASK-112`) against the integrated `TASK-126` candidate (lazy per-schema JSON
Schema compilation, `test-int` active-package filtering, package-internal
`composition` seams with `t.Parallel()`, copied `sync.Once` parameterized
fake-provider binaries, template Git cloning, process-probe seam, and `DF-037`
live scenario preservation + minimal `--stage` fixture):

| Check | Baseline | Integrated candidate (`TASK-126`) | Delta / notes |
|---|---:|---:|---|
| `gaori run offline` (`make test-offline`) | `4,207.2s` (`70.1m`, `20261221T070932`) | `2,249.4s` (`37.5m`, `20261221T200837`, exit `0`) | `-46.5%` (`-1,957.8s`) |
| `test-prepare` (`internal/architecture`) | `13.7s` | `16.0s` | Includes active-package filter and contract tests |
| `test-unit` package sum (`48` packages) | `1,029.6s` (`17.2m`) | `648.1s` (`10.8m`) | `-37.1%` (`composition` `379.5s` → `88.5s`; `filesystem` `90.1s` → `33.4s`) |
| `test-int` package sum | `3,114.7s` (`51.9m`, `49` pkgs / `40` `[no tests to run]`) | `1,525.0s` (`25.4m`, `9` pkgs / `0` `[no tests to run]`) | `-51.0%` (`composition` `713.6s` → `10.8s`; `filesystem` `396.4s` → `53.6s`; `test/e2e` `1,722.6s` → `1,214.2s`) |
| `gaori run release` (`make test-release`) | `231.2s` (`3.9m`, `20261221T081939`) | `166.2s` (`2.8m`, `20261221T204630`, exit `0`) | `-28.1%` (`releasecheck` `3.021s` + 9 release-fixture scenarios `156.244s`) |
| `-tags readcost` fixed baseline CPU (`runs list`, no `.mulgae`) | `1,227 ms` p50 / `1,749 ms` p95 | `168.9 ms` p50 / `183.1 ms` p95 | `-86.2%` p50 (wall `119.4 / 140.1 ms`); `runs list --limit 20` A `253.2 / 289.5 ms`, B `306.8 / 373.2 ms` (`N ≈ 3,831` crossing); `status committed` A `196.2 / 209.5 ms`; `status live composite` A `256.8 / 295.9 ms` (exit `0`) |
| `gaori run e2e` (`make test-e2e`, Master-authorized) | `1,325.1s` (`22.1m`, package sum in `20261215T235152`) | `1,004.4s` pkg sum / `1,011.8s` total (`16.9m`, `20261221T205011`, exit `0`) | `-24.2%` pkg sum (`-23.6%` total): `TestE2EZCodeGrokReviewAggregation` `261.87s`, `TestE2EZCodeIndexRequirementsInheritSessionSettings` `446.52s` (was `545.78s`), `TestE2EZCodeArtistAndSyntheticHeartbeat` `242.70s` (was `448.11s`), `TestLiveReviewCoordinationPreparesAndCleansController` `1.14s`, `TestLiveZCodeCapability` `51.36s`; host homes and operator `default` `herdr-core` unchanged |

### Live E2E failure preservation and offline helper contract (`DF-037`)

In [live_helpers_test.go](../../test/e2e/live_helpers_test.go) (`//go:build darwin && arm64`)
and [live_test.go](../../test/e2e/live_test.go) (`//go:build darwin && arm64 && live_e2e`):

- Live scenarios allocate isolated Git repositories via
  `prepareLiveScenarioRepositoryRoot(t)`, which combines
  `prepareLiveReviewCoordination(t)`, `allocateLiveScenarioProjectRoot(t)`, and
  baseline `git init`/config.
- `allocateLiveScenarioProjectRoot(t)` creates a unique mode-`0700`,
  `EvalSymlinks`-canonicalized `<seq>-<sanitized-test-name>` child directory
  under `MULGAE_E2E_PROJECT_ROOT` when set (never clearing it across scenarios
  or subtests), or under `os.MkdirTemp` when unset, cleaning up in `t.Cleanup`
  only when `!t.Failed()` and logging the preserved scenario root on failure.
- `TestE2EZCodeIndexRequirementsInheritSessionSettings` runs on a minimal
  3-line `--stage` `index_marker.go` fixture with an unstaged worktree decoy
  and a concise non-leaking `--objective`, decodes requirement `reason`,
  `structured_extraction_status`, `limitations`, and `role_outcomes`, and logs
  `summarizeLiveFailureDiagnostics` (credential- and prose-screened `.mulgae/`
  summary covering requirement reasons, `001-initial`/`002-extract` invocation
  status and runtime events, and validation state without logging secrets,
  absolute paths, raw provider transcripts, or private source) on failure.
- The 10 pure-offline `TestLive*` tests and their pure helpers/types live in
  untagged `test/e2e/live_helpers_test.go` so `make test-unit` executes them on
  every offline run alongside `TestLiveScenarioProjectRootAllocation` and
  `TestLiveFailureDiagnosticsSummarizer`, while
  `TestLiveReviewCoordinationPreparesAndCleansController` stays under
  `live_e2e`.

## Measured outcomes (`EPIC-025`)

Matched before/after measurements on Apple M5 Pro (`darwin/arm64`, `go1.27.4`)
comparing the `EPIC-024` baseline (`c18a9e4`, `git_dirty: true`, `TASK-126`
candidate runs `20261221T200837` / `20261221T204630`) against the integrated
`EPIC-025` candidate (`be13e99`, runs `20261222T062427` / `20261222T065510`):

| Check | `EPIC-024` baseline | `EPIC-025` integrated candidate | Delta / notes |
|---|---:|---:|---|
| `gaori run offline` (`make test-offline`) | `2,249.4s` (`37.5m`) | `1,843.2s` (`30.7m`, exit `0`) | `-18.1%` (`-406.2s`) |
| `test-unit` package sum | `648.1s` (`48` pkgs) | `803.2s` (`53` pkgs) | Includes `test/e2e` (`1.419s`, 13 `TestLive*`) and new `binaryfixture` unit controls; host-load variance is an unproven hypothesis |
| `test-int` package sum | `1,525.0s` (`25.4m`, `9` pkgs) | `948.1s` (`15.8m`, `12` pkgs) | `-37.8%` (`-576.9s`); exact 12 active pkgs (8 internal + 4 `test/integration/*`), `test/e2e` excluded |
| Offline black-box binary suites (`test/e2e` -> 4 `test/integration/*`) | `1,214.2s` (`20.2m`) | `557.7s` (`9.3m`) | `-54.1%` (`-656.5s`): `releasefixture` `69.079s`, `recovery` `42.039s`, `qualification` `246.332s` (`mulgae=1 fake_grok=1`, 50/50 parallel subtests), `cockpit` `200.253s` |
| 8 internal integration packages | `310.8s` (`5.2m`) | `390.4s` (`6.5m`) | Unchanged code; host-load variance is an unproven hypothesis |
| `gaori run release` (`make test-release`) | `166.2s` (`2.8m`) | `68.7s` (`1.1m`, exit `0`) | `-58.7%` (`releasecheck` `2.499s` + `releasefixture` `61.144s`; `61.5s` in `TASK-128`) |
| `-tags readcost` (`TestReadCostMeasurement`, exit `0`) | `168.9 / 183.1 ms` fixed CPU p50/p95 | `187.6 / 223.5 ms` fixed CPU p50/p95 | Load avg `8.5`–`15.7`; `runs list --limit 20` A `238.8 / 276.8 ms`, B `327.3 / 412.2 ms` (`N ≈ 2,506`, within `600 ms` budget); `DF-034` lazy compilation intact |

Bounded intra-package `t.Parallel()` rules (`-parallel 8` placed after literal
`test -p 1 ` in `Makefile` `test-int` and added to `test-binary-fixture`):

- Eligible (`24` scenarios plus `50` subtests in
  `TestIntegrationQualificationIsolationCLIAndMCP`): zero `t.Setenv`/`os.Setenv`/
  `os.Unsetenv`/`t.Chdir`/`os.Chdir`, independent `CanonicalTestTempDir` and
  `haeparifixture` socket, read-only shared `nativeHome`, and no tight
  timer-expiry or signal/flock settling assertion.
- Serial (`8` scenarios): `CancelsLiveReviewWithoutReplay`,
  `SelectiveRecoveryTerminalAndCoordination`, `QualificationAdapterTimer`,
  `IndependentProcessesDoNotShareProviderLocks`,
  `PublicationLockCancellationPreservesTypedFailureAndArtifacts`,
  `ObservationMode`, `ObservedReviewBinary`, and `RunsList`.
- Architecture guards: `TestE2EHasNoUntaggedOfflineSuites` prevents untagged
  `TestIntegration*` regressions in `test/e2e`; `TestTestSupportDependencyDirection`
  permits `internal/testsupport/**` sibling imports while blocking external
  production and `fakeprovider` imports; `TestAmbientContextAccessIsConfined`
  keeps `"AQUARIUM_"` literals out of non-`_test.go` files (including
  `internal/testsupport/binaryfixture/*.go`, so `withAmbient` stays in
  `*_test.go`).
- Direct session checks (recorded outside Gaori run artifacts): `-tags readcost`,
  isolated `GATE-001` (`11/11`), isolated `GATE-002` (`19/19`), historical
  corpus checks, `make test-vm-driver-compile`, `make test-vm-contract`, and the
  12x `go vet` matrix.
- Master subsequently verified a full `make test` pass on 2026-12-22 after
  fixing a pre-existing `dev` `probe()` timeout livelock (`016a247`).
  `make test-grok` and `make test-mcp-clients` remain separate
  release-candidate gates; `-tags haepari_evidence` is compile/vet-verified
  only.

## Known limits

- **Per-subtest Git repository creation**: `internal/entrypoint/mulgae` and
  `internal/adapters/filesystem` now clone static baseline Git repositories from
  package-scoped `sync.Once` templates (built with `context.Background()` and no
  `*testing.T` capture per `DF-029`, cleaned up by `TestMain`) into canonical
  `filepath.EvalSymlinks(t.TempDir())` roots and run
  `git update-index -q --refresh` so cached index stat metadata (`ino`/`mtime`)
  matches the copied files. Explicit exclusions still initialize fresh Git
  repositories directly: `internal/adapters/gittarget`, tests asserting
  workspace/index byte or inode immutability, unborn checkout locality tests
  (`TestApplicationDoctorAcceptsVerifiedUnbornCheckout`,
  `TestApplicationHelpRemainsRepositoryIndependent`), and `DF-011`
  descriptor-stability controls.
- **Pre-existing `SIGKILL` and fixture namespace leftovers**:
  `TestIntegrationIsolatedReleaseFixtureRunsList` (`test/integration/cockpit`)
  and `TestReadCostMeasurement` (`test/e2e`, `-tags readcost`, five calls)
  intentionally send `SIGKILL` via `KillReviewAtBarrier`, so Mulgae cannot
  clean up each killed invocation's
  `/private/tmp/mulgae-provider-namespaces-<uid>/mulgae-review-namespaces-*`
  and empty `/private/tmp/mulgae-zcode/<id>` directories (pre-existing
  behavior). In addition, `TMPDIR` retains pre-existing `mulgae-content-*` and
  `mulgae-provider-namespaces-*` directories from offline runs (same pattern
  present before `EPIC-025`). Ordinary test runs leave zero stray `mulgae` or
  test `herdr-core` processes, an empty `/private/tmp/mgh-<uid>`, and zero
  `mulgae-binary-fixtures-*` or `mulgae-fixture-gocache-*` directories.
- **Open deferred feedback (`DF-028` and `DF-029`)**:
  [DF-028](../deferred-feedback/README.md#deferred-feedback) records an
  unresolved protected-directory failure under load, including a later
  serialized observation; preserve the rejection, report any occurrence, and do
  not assume that global parallelism is safe (`EPIC-025` kept `Makefile` `-p 1`
  package serialization separate from `DF-028`).
  [DF-029](../deferred-feedback/README.md#deferred-feedback) remains open with
  its standing rule that shared initialization and worker goroutines must never
  retain or invoke a caller's `*testing.T` fatal handler.
- **Separate `go vet ./...` coverage**: `golangci-lint` enables `govet` but
  excludes test files. A separate `go vet ./...` in `make test-prepare`
  therefore provides additional test-file coverage and is retained.
- **No timing or percentage gates**: comparable before/after observations
  document the removed repeated setup without introducing a percentage target,
  percentile threshold, or benchmark service.

## Structural slimming outcomes (`EPIC-026`)

Comparing the `6f188b8` stabilization baseline against the integrated `EPIC-026`
candidate (`TASK-132` through `TASK-136`) on `darwin/arm64`:

| Metric | Baseline (`6f188b8`) | Post-`EPIC-026` candidate | Outcome |
|---|---:|---:|---|
| Go files (`internal` + `test`) | `888` | `679` (`344` prod + `335` test) | `-23.5%` (`209` obsolete/coupled Go files retired) |
| Production Go (`internal`, non-test) | `155,438 LOC` | `128,467 LOC` | `-17.4%` (`internal/ports` non-test Go cut `-52.3%` from `15,897 LOC` to `7,575 LOC` across `10` idiomatic files) |
| Test Go (`internal` `*_test.go` + `test/**`) | `200,397 LOC` | `100,845 LOC` | `-49.7%` (`99,552 LOC` of obsolete/coupled Go tests + `301K+` historical corpus/schema lines retired) |
| Embedded JSON Schemas (`*.schema.json`) | `118` | `44` (`44` paired examples) | `-62.7%` (`74` superseded/captured schema pairs retired) |
| Pre-launch credential-root hardlink traversal | Recursive `SYS_GETATTRLISTBULK` walk per pane | `0` syscalls (`0ms`) | Enforced directly by kernel Seatbelt `CredentialRoots` / `ControlPlaneRoots` subpaths and sockets |
| Pre-dispatch live LLM turns per `mulgae review` | `1`–`2` live LLM turns | `0` live LLM turns | Offline route admission on `mulgae review`; live synthetic probing isolated to `mulgae heartbeat --authorize-live-request` |
