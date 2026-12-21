# Test-pyramid realignment, production seams, and live E2E hardening

## Execution authority

The [roadmap](../roadmap/README.md#epic-024-test-pyramid-realignment-production-seams-and-live-e2e-hardening)
owns the identity, ordering, dependencies, and status of `EPIC-024` and its
member Tasks (`TASK-123` through `TASK-126`). This temporary dossier defines
the technical design, implementation boundaries, repository-guard invariants,
and task-level acceptance checks for `EPIC-024`. It does not create a second
status authority.

The audit basis is `2db6828` (`[DOC] Close EPIC-023 live-review severity and
verdict calibration`), following Master's 2026-12-22 adoption of Option B:
combine targeted, non-breaking production seams (`jsonschema` on-demand
compilation resolving `DF-034`, plus package-internal `composition` boundary
and ambient-state seams) with three-tier test-pyramid realignment (`Unit` ->
`Integration` -> `E2E`), `DF-037` live ZCode E2E failure-evidence preservation,
and minimal `--stage` scenario isolation.

After explicit Epic acceptance, promote durable runtime, verification, and
deferred-feedback outcomes to their canonical owners, replace `Detailed SOT`
with `Canonical Outcomes` in the roadmap, and remove this dossier and its
`docs/todo/README.md` entry under the
[TODO dossier lifecycle](../README.md#todo-dossier-lifecycle).

## Measured baseline and problem statement

Recent standalone Gaori and read-cost runs establish why `make test` currently
requires roughly 92 to 95 minutes while still losing failure evidence on a
sporadic live ZCode scenario:

1. **Complete gate (`gaori run full` / `make test`, run `20261215T235152` on `e01d4db6`)**:
   `5,517.8s` (`92.0m`), exit `0`, including `make test-e2e` at `1,325.1s`
   (`22.1m`).
2. **Offline deterministic gate (`gaori run offline` / `make test-offline`, run `20261221T070932` on `bca78f79`)**:
   `4,207.2s` (`70.1m`), exit `0`:
   - `test-prepare`: `13.7s` (`internal/architecture`: `13.703s`).
   - `test-unit` (`48` packages under `-p 1 -race -count=1 -skip '^TestIntegration'`):
     package sum `1,029.6s` (`17.2m`), led by `internal/composition`
     (`379.542s`), `internal/entrypoint/mulgae` (`114.913s`),
     `internal/adapters/filesystem` (`90.101s`), `internal/adapters/process`
     (`81.965s`), `internal/app/reviewrun` (`40.850s`),
     `internal/entrypoint/mcp` (`37.372s`), `internal/app/publication`
     (`34.851s`), `internal/adapters/providercli` (`33.603s`), and
     `internal/adapters/cli` (`26.837s`).
   - `test-int` (`49` packages under `-p 1 -race -count=1 -run '^TestIntegration'`):
     package sum `3,114.7s` (`51.9m`), led by `test/e2e` (`1,722.634s`),
     `internal/composition` (`713.609s`), `internal/adapters/filesystem`
     (`396.411s`), `internal/app/reviewrun` (`91.211s`),
     `internal/app/publication` (`58.797s`),
     `internal/entrypoint/mulgae` (`40.708s`), and
     `internal/adapters/gittarget` (`30.330s`), plus `40` packages reporting
     `[no tests to run]` across `52.5s` of race-instrumented binary link/startup
     overhead.
3. **Release-binary gate (`gaori run release` / `make test-release`, run `20261221T081939` on `bca78f79`)**:
   `231.2s` (`3.9m`), exit `0` (`internal/releasecheck` `3.047s` + 9 prebuilt
   isolated-release-fixture scenarios in `test/e2e` `224.122s`).
4. **Live ZCode E2E stage (`make test-e2e`, `1,325.1s` / `22.1m`)**:
   - `test/e2e` (`1,276.809s`):
     `TestE2EZCodeIndexRequirementsInheritSessionSettings` (`545.78s`),
     `TestE2EZCodeArtistAndSyntheticHeartbeat` (`448.11s`: `artist_png`
     `385.99s` + `synthetic_heartbeat` `59.65s`),
     `TestE2EZCodeGrokReviewAggregation` (`282.18s`),
     `TestLiveReviewCoordinationPreparesAndCleansController` (live `haepari`
     controller check), plus 10 pure-offline `TestLive*` helper tests compiled
     behind `live_e2e` (`0.00s`–`0.33s`).
   - `internal/adapters/providercli` (`48.282s`):
     `TestLiveZCodeCapability` (`47.93s`) plus two offline failure-evidence unit
     tests.

Four root causes explain both the test runtime inflation and two open deferred
feedback entries (`DF-034` and `DF-037`):

- **Eager 118-pair JSON Schema compilation on every `composition.Run` (`DF-034`)**:
  [run.go](../../internal/composition/run.go) constructs `builtin.NewCatalog()`
  and `jsonschema.New(ctx, catalog)` before dispatching any command other than
  `version` and rejected non-read `--output aquarium-json`.
  [validator.go](../../internal/adapters/jsonschema/validator.go) eagerly
  compiles all `authoritativePairCount = 118` schemas and their `regexp2`
  engines during `New`. In production, every read command (`status`,
  `runs list`, `context`, `inspect`) burns ~`1.2s` of CPU before reading a run,
  exceeding the 2%-of-one-core observer budget at every run count
  ([Cockpit observation read cost](../implementation-tips/README.md#cockpit-observation-read-cost),
  [DF-034](../deferred-feedback/README.md#deferred-feedback)). Under `-race`,
  repeated `composition.Run` calls pay a multi-second schema-compile tax per
  call (to be quantified directly by `TASK-123`'s matched before/after timing
  check), driving `internal/composition`'s `1,093.1s` (`18.2m`) and adding over
  a second to every CLI subprocess across `test/e2e`.
- **Closed outer wiring and process-global state in `internal/composition`**:
  While `internal/domain`, `internal/ports`, `internal/app/*`,
  `internal/entrypoint/mulgae`, and `internal/entrypoint/mcp` already use narrow
  consumer-owned interfaces, `internal/composition` hardwires
  `environment.AccountObserver{}`, `haepari.NewClient(...)`,
  `herdradapter.NewSession(...)`, and `gittarget.NewExecRunner()`, mutates
  process environment via `os.Unsetenv("AQUARIUM_CONTEXT")`, reads process
  environment variables across five sites, and reads `os.Getwd()`. Tests
  therefore cannot inject an isolated native home or port fakes in process
  (`t.Chdir` and `t.Setenv` also forbid `t.Parallel()`), forcing 33 workflow
  matrices into `test/e2e` where `buildMulgaeBinary` and `buildFakeZCode*`
  execute ~88 `go build` invocations using `-ldflags` `buildNativeHomeOverride`.
- **Repeated Git subprocess and process-probe overhead in Unit and Integration tests**:
  Unit and integration suites across `internal/entrypoint/mulgae` and
  `internal/adapters/filesystem` repeatedly spawn `git init`/`git commit`
  subprocesses for static baseline repositories, and
  `internal/adapters/process` uses fixed sleep intervals where a narrow test
  probe seam belongs.
- **Discarded failure evidence (`DF-037`) and coupled fixture noise in `TestE2EZCodeIndexRequirementsInheritSessionSettings`**:
  In [live_zcode_certification_test.go](../../test/e2e/live_zcode_certification_test.go),
  line 32 forces `t.Setenv("MULGAE_E2E_PROJECT_ROOT", "")` (as do `:92` and
  `live_coordination_test.go:70`), causing `t.TempDir()` to erase `.mulgae/`
  (`role-reports/logic.md`, `attempts/*/invocations/*`, `validation/*.json`,
  `mulgae-runtime.jsonl`) immediately when a scenario fails, and lines 61–70
  omit `reason` when decoding `inspect` requirement rows. Separately, sporadic
  ~15-minute `Evaluated: 0` (`Verdict: "unverified"`, `Origin: "mulgae_derived"`)
  runs are aggravated because `runLiveZCodeReview` (`maxAttempts=1`) retries
  only whole-run failures while `coordinator.go` degrades bounded `002-extract`
  citation/timeout faults (`invalid_assessment` or `answer_omitted`) within a
  `passed` run, and the test reuses `initializeLiveE2ERepository`'s unrelated
  staged `report.go` defect without `--objective`.

Consistent with the
[development verification policy](../implementation-tips/development-verification.md#known-limits),
arbitrary wall-clock or percentage thresholds are not flaky CI gates (outside
`DF-034`'s normative `status <= 200ms` and `runs list <= 600ms` CPU observer
budget); instead, each Task records matched before/after stage and package
timings alongside deterministic work-elimination counts (`0` schemas compiled at
`jsonschema.New`, `1` fake-provider compilation per `test/e2e` process).

## Approved architectural decisions and non-goals

### 1. Two-phase fail-closed `jsonschema.Validator` (`DF-034`)

`jsonschema.New(ctx, catalog)` remains fail-closed at startup over the entire
embedded catalog without paying the 118-schema `jschema.Compiler.Compile` +
`regexp2` compilation cost up front:

- **Eager startup validation in `New(ctx, catalog)`**: list all catalog assets;
  enforce strictly ascending non-duplicate IDs, media types, byte lengths, and
  SHA-256 digests; strictly decode every JSON schema and JSON example; verify
  Draft 2020-12 `$schema`, root-only `$id` matching the catalog `AssetID`,
  local-fragment-only `$ref`/`$dynamicRef`, and `supportedFormat` allowlist;
  verify all `authoritativePairCount = 118` forward and reverse entries in
  `example:file-catalog.v1.valid.json` via `buildPairs`; and retain verified
  raw schema documents for isolated on-demand compilation.
- **Concurrency-safe on-demand per-schema compilation on `Validate` / `ValidatePair`**:
  each registered schema ID owns an immutable descriptor and `sync.Once` slot
  compiling through an isolated `newSchemaCompiler()` populated from the
  verified in-memory schema document (`verifySchemaReferences` guarantees every
  schema uses local `#...` fragments only and zero cross-schema `$ref` targets).
  Unknown schema IDs fail immediately with `StageSchema` before any compilation.
  Check `ctx.Err()` before entering `sync.Once` and compile without binding a
  caller's cancellable `ctx` into the shared slot so cancellation never poisons
  subsequent callers.
- **Intended first-use `StageCompile` surface**: under lazy compilation, a
  compiler-level failure (`StageCompile`) surfaces on first `Validate` for that
  schema rather than during `New`. This is an intentional, fail-closed design
  choice: `Diagnostic.DocumentViolation()` is `true` only for `StageDecode` and
  `StageValidation` (`validator.go:94-96`), so `StageCompile` is classified as
  an infrastructure failure (never as repairable provider output in
  `internal/app/validation/review.go:129-132`), while
  `TestValidatorAcceptsExactAuthoritativePairs` compiles and validates all 118
  pairs in `make test-unit`.

### 2. Package-internal `composition` seams and ambient-state separation

Public `composition.Run(argv, stdin, stdout, stderr, overrides)` keeps its exact
signature and production security properties:

- **Ambient environment confinement (`TestAmbientContextAccessIsConfined`)**:
  [context_refs_access_test.go](../../internal/architecture/context_refs_access_test.go)
  enforces that `"AQUARIUM_CONTEXT"` is declared once in
  `internal/entrypoint/mulgae/ambient_context.go` and that only
  `captureAmbientContext` in `internal/composition/run.go` references
  `AmbientContextVariable` or calls `os.LookupEnv` / `os.Unsetenv` on it.
  Public `Run` continues to call `captureAmbientContext(argv)` (scrubbing the
  process environment before any child spawn) and `os.Getwd()`, then delegates
  to an unexported `runWithSeams(argv, stdin, stdout, stderr, overrides, seams)`
  in `internal/composition`.
- **Explicit environment read sites and nil-default `runtimeSeams`**: when
  `seams` fields are `nil`/zero, execution uses the exact current production
  adapters. When `lookupEnv` is supplied, it is threaded through every
  environment read site in `internal/composition`:
  - `internal/composition/run.go:193`: `PATH` (`NewStartupDiscoveryInspector`)
  - `internal/composition/review.go:69-70`: `HAEPARI_LOCK_GRANT`,
    `HAEPARI_HOME`, and `HAEPARI_PARENT_CONTEXT`
  - `internal/composition/review.go:677`: `TMPDIR` (`startupTempRoot`)
  - `internal/composition/live_source.go:381-382`: `HC_SOCKET` and
    `HC_TERMINAL_SOCKET` (`productionLiveControlPlanePaths`)
  - `internal/composition/production_graph.go:196`: populates
    `herdradapter.SessionOptions` with `HasInheritedSocket: true`,
    `InheritedHCSocket`, `HasAmbientTerminalSocket: true`,
    `AmbientTerminalSocket`, and an optional per-test `BaseDir` so
    `herdr.NewSession` (`session_darwin.go:187-200`) does not fall back to
    `os.Getenv` or collide on the host-shared `/private/tmp/mgh-<uid>`.
  - Adapter-owned process-environment reads outside `internal/composition`
    remain in `herdr/resolve_darwin.go:65,69` (`MULGAE_HERDR_CORE_BIN`, `PATH`
    via `run.go:244` `NewExecutableObserver()`),
    `herdr/resolve_zcode_darwin.go:117` (`MULGAE_HERDR_ZCODE_BIN` via
    `environment/zcode_companion.go:103,107` alongside `InstalledUser()`), and
    `providercli/grok_terminal.go:427` (`HC_SOCKET`, `HC_TERMINAL_SOCKET`
    during Grok qualification/terminal execution). Rather than widening external
    adapter signatures, `runtimeSeams` exposes the observer ports already
    accepted by `mulgae.Dependencies` (`environmentInspector`,
    `providerVersions`, `terminalObserver` at `run.go:241-244`) for hermetic
    parallel tests.
- **`t.Parallel()` safety boundary**: default Herdr `BaseDir`
  (`/private/tmp/mgh-<uid>`) and the managed provider namespace parent
  (`/private/tmp/mulgae-provider-namespaces-<uid>`) are host-shared,
  `signal.NotifyContext` / `signal.Ignore(syscall.SIGPIPE)` in `run.go:100-101`
  are process-global, and the three adapter discovery/terminal paths above read
  process environment directly. `t.Parallel()` is enabled only on `composition`
  tests that avoid terminal sessions (or inject an isolated per-test Herdr
  `BaseDir` / fake `reviewRuns`), inject seam doubles whenever `doctor`/`init`
  observer or provider-discovery paths run (keeping tests that exercise real
  `ExecutableObserver`, real `ObserveZCodeCompanion`, or Grok terminal
  qualification sequential with `t.Setenv`), and do not mutate process-global
  environment or assert process-global signal state.

### 3. Three-tier test-pyramid contract (`Unit` -> `Integration` -> `E2E`)

Every scenario is placed at the lowest tier capable of proving its contract,
retaining both happy-path and critical fail-closed edge cases at each tier
without repeating identical matrices across tiers:

| Tier | Make target | Scope and isolation rule | Permitted dependencies |
|---|---|---|---|
| Architecture & static prepare | `make test-prepare` | AST dependency direction, ownership guards, tier naming, Makefile behavior traces, codegen idempotence, lint/vet. | In-memory AST/files and fake-`go`/`make` shims (`FAKE_STAGE_TRACE`). |
| Unit (`!TestIntegration`) | `make test-unit` | Domain invariants, ports, parsers, validators, reducers, coordinator state machines, CLI/MCP projection, and isolated adapter logic. Must cover happy + edge/fail-closed cases without external daemons or live network calls. | Pure memory, consumer-owned port test doubles (such as `ownerTestClock`, `ownerTestStore`, `ownerTestTransport`, `integratedLiveProvider`, `countingLiveSource`), and Darwin kernel unit boundaries required by `GATE-002`. |
| Integration (`^TestIntegration`) | `make test-int` | Multi-component wiring across real filesystem publication journals, real `haeparifixture` Unix-socket wiring, real `git` plumbing/worktrees where Git object/descriptor semantics are under test, real `composition` CLI+MCP wiring with boundary fakes, and bounded OS process/flock/signal binary contracts. | `t.TempDir()` (`EvalSymlinks`), shared immutable `Catalog`/`Validator`, refreshed template Git clones where history is static, `haeparifixture`, and copied (`Nlink == 1`) `sync.Once` parameterized fake-provider binaries for retained binary tests. Zero live network/LLM calls. |
| Release binary | `make test-release` | Production `-trimpath` `go install` provenance (`internal/releasecheck`) plus the 9 pinned isolated-release-fixture scenarios on one shared release-stamped `-trimpath` binary (`MULGAE_E2E_BINARY`). | Prebuilt `-trimpath` binary + copied `sync.Once` parameterized fake provider + isolated Haepari Unix-socket fixture. |
| Live E2E | `make test-e2e` (and standalone `make test-grok`, `make test-herdr`) | Real installed binary + real `herdr-core` + real `herdr-zcode` + real `haepari` + real ZCode Desktop / Grok CLI + outer macOS Seatbelt + live qualification, multi-role review, staged Git `B-1` BashGate + requirements extraction, multimodal artist read, and synthetic heartbeat. | Real local companions/providers inside isolated `0700` project/runtime roots; zero host `~/.mulgae`, `~/.zcode`, `~/.grok`, `~/.haepari*`, or `default` `herdr-core` mutation. |

### 4. `DF-037` resolution vs. live scenario flakiness mitigation

`DF-037` closure and live-provider latency/flakiness mitigation are kept
explicitly distinct:

- **Deterministic `DF-037` resolution (evidence preservation + requirement `reason` logging)**:
  - Stop clearing `MULGAE_E2E_PROJECT_ROOT` across
    `live_zcode_certification_test.go:32,:92` and `live_coordination_test.go:70`.
  - Extract a shared `prepareLiveScenarioRepositoryRoot(t)` helper from
    `initializeLiveE2ERepository` (`test/e2e/live_test.go:439-454`) that runs
    `prepareLiveReviewCoordination(t)`, allocates the scenario root via
    `allocateLiveScenarioProjectRoot(t)` using an atomic per-process sequence
    prefix plus sanitized `t.Name()`, and initializes baseline `git init`/config
    so multiple scenarios, nested/repeated calls within one test (such as
    `TestLiveReviewCoordinationPreparesAndCleansController`'s `standalone` and
    `selected installation` subtests), and custom scenario fixtures all share
    isolated Haepari coordination and collision-free mode-`0700` child
    directories under `MULGAE_E2E_PROJECT_ROOT` (or under `os.MkdirTemp` with
    `!t.Failed()` cleanup and failure path logging when standalone).
  - Decode `Reason` (plus `Limitations`, `StructuredExtractionStatus`, and
    `RoleOutcomes`) in `TestE2EZCodeIndexRequirementsInheritSessionSettings`
    and log a credential-screened `.mulgae/` failure summary (`reason`,
    `001-initial` and `002-extract` runtime events, validation status) whenever
    the provider verdict check fails, satisfying `DF-037`'s re-entry check.
- **Live scenario noise and latency mitigation (separate from `DF-037` re-entry)**:
  - A live LLM scenario cannot be guaranteed flake-free by fixture design alone,
    but replacing `initializeLiveE2ERepository`'s unrelated staged `report.go`
    defect in `TestE2EZCodeIndexRequirementsInheritSessionSettings` with a
    dedicated minimal 3-line `--stage` repository builder built on top of
    `prepareLiveScenarioRepositoryRoot(t)` — **retaining a distinct unstaged
    worktree decoy** (certifying index-only reads) and passing a concise
    non-leaking `--objective` — removes multi-file exploration noise and
    trailing-blank-line quote ambiguity without bypassing Haepari coordination
    or `DF-037` root preservation.
- **Offline `TestLive*` hygiene**:
  - Move the **10** pure-offline `TestLive*` tests currently compiled behind
    `//go:build darwin && arm64 && live_e2e` (7 in `live_test.go`, 2 in
    `live_zcode_certification_test.go`, 1 in `live_gate_evidence_test.go`)
    along with the pure helper functions and envelope/manifest types they
    reference into an untagged `//go:build darwin && arm64` file
    (`test/e2e/live_helpers_test.go`) so `make test-unit` runs them on every
    offline run. Keep `TestLiveReviewCoordinationPreparesAndCleansController`
    (`live_coordination_test.go`, which requires `haepari` on `PATH` and starts
    a real controller) under `live_e2e`.

### Non-goals

- No changes to public CLI grammar, flags, exit codes, human/JSON/`aquarium-json`
  output bytes, or MCP tool/resource wire contracts.
- No changes to embedded JSON Schemas, paired JSON examples, `assets/roles.yaml`,
  or `internal/builtin/assets/prompts/**` (`CHECKSUMS.sha256` must remain
  byte-identical at `57ecd3c8e036a12e38fe6c24ac8ca52af9e59f9a007e7a16623350612d9e7e58`
  so existing partial runs do not hit `resume_policy_changed`).
- No weakening of macOS Seatbelt profiles, `__mulgae_paneexec_v1`,
  `herdr-zcode` package member `Nlink == 1` and SHA-256 verification, or
  `herdr-core` process-group teardown proofs.
- No global removal of `-p 1` from `Makefile` `test-unit` or `test-int`
  (`TestMakefileContract` pins `test -p 1 `, and `DF-028` documents multi-process
  `-race` load sensitivity).

## Repository guards and immutable constraints

Every Task in `EPIC-024` must keep these existing repository guards green:

| Guard / authority | Owner | Immutable constraint |
|---|---|---|
| `TestProductionDependencyDirection`, `TestWireLeafDependencyDirection`, `TestEstablishedOwnershipDependencyDirection`, `TestMCPCLIImportOwnership` | `internal/architecture` | Zero outward or forbidden OS/adapter imports in `domain`, `ports`, and `app/*`; zero `internal/entrypoint/mulgae` imports in `mcp_backend.go` and `review.go`. |
| `TestAmbientContextAccessIsConfined`, `TestContextRefRawAccessIsConfined`, `TestLiveCompositeRefsNeverNil` | `internal/architecture/context_refs_access_test.go` | `"AQUARIUM_CONTEXT"` literal exists only in `ambient_context.go`; `AmbientContextVariable` and `os.LookupEnv`/`os.Unsetenv` of it appear only inside `captureAmbientContext` in `internal/composition/run.go`. |
| `TestTestTierNaming` | `internal/architecture/architecture_test.go` | Any test function containing `Integration` starts with `TestIntegration`; any containing `E2E` starts with `TestE2E`. |
| `TestMakefileContract` & `TestMakefileOfflineAndFullGateOrchestration` | `internal/architecture/architecture_test.go` | `test-unit` and `test-int` contain `test -p 1 `; `.gaori/tester.yaml` maps `offline` to `["make", "test-offline"]`; `test-e2e`, `test-grok`, and `test-mcp-clients` run `@$(validate_installed_test_inputs)` first; `FAKE_STAGE_TRACE` (`FAKE_GO_FORBID_WORK=1` on `test`/`test-offline`) matches exact stage traces. |
| `TestMakefileReleaseGateSupportsTemporaryBaseWithSpaces` | `internal/architecture/architecture_test.go` | `test-release` builds installed `GOBIN/mulgae` without `buildNativeHomeOverride`, runs `releasecheck`, builds one `-trimpath` fixture binary with `buildNativeHomeOverride`, and matches the exact 9 `TestIntegration*` release scenarios in `./test/e2e`. |
| `TestE2ELiveFamilyCapabilityAndNoSkipContract` | `internal/architecture/architecture_test.go` | Pins `TestLiveZCodeCapability`, `TestLiveGrokCapability`, `QualifyCurrent` in `registry_live_test.go`, `TestE2EZCodeGrokReviewAggregation` (`"logic": "zcode-logic"`, `"security": "zcode-security"`, `MULGAE_E2E_BINARY`, `MULGAE_E2E_ZCODE_APP_BUNDLE`) in `test/e2e/live_test.go`, `live_herdr`, and forbids `.Skip(` / `.Skipf(`. |
| `GATE-001` & `GATE-002` | `docs/gating-rules.md` | Retain the 11 named contract tests across `reviewrun`, `entrypoint/mulgae`, and `entrypoint/mcp` (`GATE-001`) and the 19 named Darwin boundary tests across `providercli` and `process` (`GATE-002`) on default untagged `darwin/arm64` test runs. |
| Historical compatibility corpus & byte-identical goldens | `internal/testsupport/historical`, `internal/composition/byte_identical_*_test.go` | Keep all 8 historical corpus families and `v27` / `aquarium-json` byte-identical goldens unmodified. |
| `DF-028` & `DF-029` | `docs/deferred-feedback/README.md` | Do not invoke `t.Fatal` on worker goroutines or inside `sync.Once` shared initializers (`DF-029`); serialize `go test` package processes (`DF-028`). |

## Task specifications and verification gates

Tasks execute sequentially (`TASK-123` -> `TASK-124` -> `TASK-125` ->
`TASK-126`). Each Task updates the contributor documentation affected by its
own behavior change and records matched before/after timings (plus a 1-line
source -> target mapping in task verification notes for any moved or merged test
so coverage never disappears silently).

### TASK-123: Lazy JSON Schema compilation (`DF-034`) and `test-int` package filtering

- **Files**:
  - `internal/adapters/jsonschema/validator.go`
  - `internal/adapters/jsonschema/validator_test.go` (and `pairs_test.go` if needed)
  - `Makefile` (`test-int` recipe)
  - `docs/implementation-tips/development-verification.md` (lazy `Validator`
    internal state description and `make test-int` selection)
  - `docs/implementation-tips/README.md` (`make test-int` / Gaori `integration`
    description if affected)
- **Implementation**:
  1. Refactor `jsonschema.Validator` so `New(ctx, catalog)` performs complete
     eager catalog metadata, byte-length, SHA-256, JSON strict-decode, Draft
     2020-12 `$schema`/`$id`/local-fragment-only `$ref`/format verification, and
     118-pair bidirectional `buildPairs` validation, storing each verified
     schema's pre-decoded document and source metadata in an immutable map entry
     with a concurrency-safe lazy-compile holder (`sync.Once`, checking caller
     `ctx.Err()` before entering `sync.Once` so a cancelled context never
     poisons the cached slot).
  2. Compile an individual schema via `newSchemaCompiler()` on first
     `Validate(ctx, schemaID, raw)` or `ValidatePair(ctx, schemaID, exampleID)`
     for that `schemaID`, preserving exact `Diagnostic` `Stage` values
     (`StageContext`, `StageCatalog`, `StageCompile`, `StageSchema`,
     `StageDecode`, `StageValidation`, `StageRuntime`), path redaction,
     `MaxInputBytes`, and `regexpMatchTimeout`.
  3. Update `Makefile` `test-int` to pre-filter candidate packages using
     build-constraint-aware `$(GO) list` metadata (`Dir`, `TestGoFiles`,
     `XTestGoFiles`) for `func TestIntegration` (never a raw directory grep that
     would count inactive build-tagged files) before invoking
     `$(GO) test -p 1 -timeout $(TEST_TIMEOUT) -race -count=1 -run '^TestIntegration' $$packages`,
     preserving the `test -p 1 ` literal and `FAKE_STAGE_TRACE` compatibility.
  4. Update `docs/implementation-tips/development-verification.md` (and
     `docs/implementation-tips/README.md` where `test-int` is described) in the
     same change.
- **Required tests**:
  - Keep `TestValidatorAcceptsExactAuthoritativePairs` compiling and validating
    all 118 pairs.
  - Add a deterministic compile-count / lazy-touch unit test in
    `internal/adapters/jsonschema` proving `New(ctx, catalog)` compiles `0`
    schemas at construction, `Validate` on 1 schema compiles only `1` schema,
    unknown schema IDs fail with `StageSchema` and `0` compilations, a
    cancelled caller context before first `Validate` returns `StageContext`
    without poisoning a subsequent valid `Validate` on the same `Validator`, an
    uncompilable regex/schema fails closed with `StageCompile`, and 32
    concurrent goroutines under `-race` validating overlapping and distinct
    schemas produce deterministic results with zero races.
- **Task verification**:
  - `./dev go test -p 1 -race -count=1 ./internal/adapters/jsonschema ./internal/builtin ./internal/architecture`
  - Focused `internal/composition` before/after timing check
    (`./dev go test -p 1 -race -count=1 ./internal/composition -run '^TestIntegrationObservationCorpus$'`)
    and `make test-int` package-count check.
  - `make fmt-check`, `./dev go tool golangci-lint run ./internal/adapters/jsonschema/...`,
    and `git diff --check`.

### TASK-124: Internal `composition` seams, parallel in-process workflows, and parameterized `test/e2e` fake-provider binary

- **Files**:
  - `internal/composition/run.go`, `review.go`, `live_source.go`,
    `production_graph.go` (plus an internal `seams_darwin.go` if cleaner)
  - `internal/composition/*_test.go`
  - `test/e2e/cli_integration_test.go` and related `test/e2e/*_integration_test.go`
  - `docs/implementation-tips/development-verification.md` ("Compiler cache and
    binary isolation")
- **Implementation**:
  1. Introduce an unexported `runtimeSeams` struct in `internal/composition`
     carrying optional overrides for `workingDir`, `ambient` (`ambientSet bool`,
     `ambient mulgae.AmbientContext`), `lookupEnv` (threaded through `PATH` in
     `run.go:193`, `HAEPARI_*` in `review.go:69-70`, `TMPDIR` in
     `review.go:677`, `HC_SOCKET`/`HC_TERMINAL_SOCKET` in
     `live_source.go:381-382`, and `herdradapter.SessionOptions`
     `HasInheritedSocket`/`HasAmbientTerminalSocket` plus optional `herdrBaseDir`
     in `production_graph.go:196`), `accounts` (`appconfig.AccountObserver`),
     `environmentInspector`, `providerVersions`, and `terminalObserver`
     (matching `mulgae.Dependencies` at `run.go:241-244`), `projectReader`
     (`ports.TrustedProjectReader`), `lockTransport`
     (`ports.ReviewLockTransport`), and optional `reviewRuns` seam, defaulting
     every unset field to the exact production implementation. Keep
     `captureAmbientContext` in `internal/composition/run.go` as the sole
     reader/unsetter of `mulgae.AmbientContextVariable`.
  2. Migrate `internal/composition` tests off `t.Chdir` and `t.Setenv` onto
     `runWithSeams` where process inheritance itself is not under test
     (retaining `TestCaptureAmbientContext`, `TestRunUnsetsAmbientContext`, and
     `TestAmbientContextAbsentFromInheritingSpawn` on the real `Run` process
     seam), and enable `t.Parallel()` strictly on tests that avoid host-shared
     `/private/tmp/mgh-<uid>` and `/private/tmp/mulgae-provider-namespaces-<uid>`
     (or inject isolated per-test roots / fake `reviewRuns`) and do not hit
     real adapter process-env readers (`herdr/resolve_darwin.go:65,69`,
     `herdr/resolve_zcode_darwin.go:117`, `providercli/grok_terminal.go:427`;
     tests exercising real `ExecutableObserver`, real `ObserveZCodeCompanion`
     provider discovery, or Grok terminal qualification without seam doubles
     retain `t.Setenv` and run sequentially).
  3. In `test/e2e`, replace per-test generated Go source compilation in
     `installFakeZCodeFixture` / `buildFakeHerdrCore` (~52 `go build`s per
     `test-int` run) with a `sync.Once`-compiled static parameterized fake
     `herdr-zcode` and fake `hc` binary installed by **copying** (`Nlink == 1`,
     never hardlinking, because `herdr.ResolveZCodePackage` rejects any package
     member with `st_nlink != 1` at `resolve_zcode_darwin.go:280`) alongside a
     per-fixture JSON config file. Keep per-test `buildMulgaeBinary` (with its
     per-binary `-ldflags` `.native-home`) for the binary tests retained in
     `test/e2e`, and move non-process CLI/MCP workflow duplicates into
     in-process `internal/composition` tests via `runtimeSeams` (recording each
     moved test's retaining target in the task verification notes).
  4. Retain all 9 `make test-release` scenarios
     (`TestIntegrationIsolatedReleaseFixture*` [7] +
     `TestIntegrationSelectiveRecoveryCheckpoint` +
     `TestIntegrationSelectiveRecoveryRequirements`) and genuine multi-process /
     signal / flock / external-env binary tests
     (`TestIntegrationIndependentProcessesDoNotShareProviderLocks`,
     `TestIntegrationPublicationLockCancellationPreservesTypedFailureAndArtifacts`,
     `TestIntegrationIsolatedReleaseFixtureObservationMode`,
     `TestIntegrationObservedReviewBinary`, `TestIntegrationContextRefsBinary`,
     `TestIntegrationHaepariLockAttribution`,
     `TestIntegrationSharedHaepariInstallationSerializesCLIAndMCP`) in `test/e2e`.
  5. Update `docs/implementation-tips/development-verification.md` to reflect
     the copied `sync.Once` parameterized fake-provider binary.
- **Required tests**:
  - Verify `TestAmbientContextAccessIsConfined`, `TestContextRefRawAccessIsConfined`,
    `TestMCPContractProjectionOwnership`, `TestMCPCLIImportOwnership`, and
    `TestMakefileReleaseGateSupportsTemporaryBaseWithSpaces`.
  - Add an in-process `composition` seam parity test (without asserting
    process-global `signal.NotifyContext` / `SIGPIPE` state) proving nil/zero
    `runtimeSeams` selects production defaults and injected fake boundaries
    exercise real `composition` CLI + stdio MCP wiring safely under
    `t.Parallel()` + `-race`.
  - Keep `TestBuildHelpersReuseCompilerCacheAndIsolateMutableOutputs` passing
    with per-fixture `.native-home` isolation, `Nlink == 1` fake-companion
    verification, and `GOCACHE` preservation.
- **Task verification**:
  - `./dev go test -p 1 -race -count=1 ./internal/architecture ./internal/composition ./test/e2e`
  - `make test-release` (via `gaori run release`) and matched before/after
    timings for `internal/composition` and `test/e2e`.

### TASK-125: Template Git fixtures, process-probe seam, and unit/integration fixture cleanup

- **Files**:
  - `internal/app/reviewrun/*_test.go` (only if minor fixture cleanup is warranted)
  - `internal/entrypoint/mulgae/*_test.go`
  - `internal/adapters/filesystem/*_test.go`
  - `internal/adapters/cli/*_test.go` (conditional on post-`TASK-123` measurement)
  - `internal/adapters/process/{runner_darwin.go,runner_test.go}`
  - `docs/implementation-tips/development-verification.md` ("Known limits")
- **Implementation**:
  1. Re-measure `internal/adapters/filesystem` and `internal/adapters/cli` after
     `TASK-123`; apply a package-scoped `sync.Once` default validator helper
     (`context.Background()`, `DF-029` compliant) **only** where repeated
     `jsonschema.New` construction still accounts for material runtime, keeping
     constructor/corruption tests on fresh instances.
  2. Keep `internal/app/reviewrun`'s existing 8-method in-memory
     `ownerTestTransport` (`coordination_owner_test.go:65`) for unit tests and
     keep `live_service_integration_darwin_test.go` on real `haeparifixture` +
     `haepari.NewClient` where Unix-socket client wiring and disconnect/restart
     are under test (reusing an in-memory `ports.ReviewLockTransport` double
     only where non-socket tests previously spun up `haeparifixture` solely to
     satisfy composition wiring).
  3. Add a `sync.Once` template Git repository cloner for tests in
     `internal/entrypoint/mulgae` and `internal/adapters/filesystem` that only
     need a standard initialized baseline Git repository: copy `.git` + worktree
     into a canonical `EvalSymlinks(t.TempDir())` root and run
     `git update-index -q --refresh` once inside the cloner before returning so
     cached index stat metadata (`ino`/`mtime`) matches the copied files.
     Explicitly exclude any test that asserts workspace/index byte or inode
     immutability, `internal/adapters/gittarget`, and `DF-011` live-source
     descriptor-stability controls.
  4. Make `processGroupProbeInterval` in `internal/adapters/process` configurable
     via an unexported test seam on `Runner` (defaulting to `10 * time.Millisecond`
     in production) and tighten artificial multi-second sleeps in
     `internal/adapters/process/runner_test.go` without renaming or removing any
     `GATE-002` `TestLiveBoundary*` or `TestPaneExecManagedNamespaceIsolation`
     test.
  5. Update `docs/implementation-tips/development-verification.md` ("Known
     limits") to reflect template Git cloning boundaries.
- **Required tests**:
  - Verify all 11 `GATE-001` tests and all 19 `GATE-002` tests by exact anchored
    name under `-race`.
  - Verify all 8 historical corpus consumer tests under both inherited `TMPDIR`
    and a symlinked temporary parent.
- **Task verification**:
  - `./dev go test -p 1 -race -count=1 ./internal/app/reviewrun ./internal/entrypoint/mulgae ./internal/adapters/filesystem ./internal/adapters/cli ./internal/adapters/process ./internal/adapters/haepari ./internal/adapters/gittarget`
  - `./dev go test -p 1 -race -count=1 ./internal/testsupport/historical ./internal/app/query`
    and matched before/after package timings.

### TASK-126: `DF-037` live E2E evidence preservation, minimal `--stage` fixture, integrated certification, and canonical promotion

- **Files**:
  - `test/e2e/live_zcode_certification_test.go`
  - `test/e2e/live_test.go`
  - `test/e2e/live_coordination_test.go`
  - `test/e2e/live_gate_evidence_test.go`
  - `test/e2e/live_helpers_test.go` (untagged `darwin && arm64` home for the 10
    offline `TestLive*` unit tests and referenced pure helpers/types)
  - `docs/deferred-feedback/README.md` (`DF-034`, `DF-037`)
  - `docs/implementation-tips/README.md` (`#cockpit-observation-read-cost` and
    live E2E preservation notes)
  - `docs/implementation-tips/development-verification.md` (final measured
    outcomes reconciliation)
  - `CHANGELOG.md` (`v0.1.29 - Unreleased`, recording the `DF-034` read-command
    setup CPU reduction)
  - `docs/roadmap/README.md` and `docs/todo/*` (at closeout preparation)
- **Implementation**:
  1. Remove `t.Setenv("MULGAE_E2E_PROJECT_ROOT", "")` from
     `live_zcode_certification_test.go` (`:32`, `:92`) and
     `live_coordination_test.go` (`:70`), and extract a shared
     `prepareLiveScenarioRepositoryRoot(t)` helper from
     `initializeLiveE2ERepository` (`live_test.go:439-454`) that calls
     `prepareLiveReviewCoordination(t)`, allocates a unique mode-`0700` child
     directory (`<atomic-seq>-<sanitized-t.Name()>`) via
     `allocateLiveScenarioProjectRoot(t)` under `MULGAE_E2E_PROJECT_ROOT` when
     set or under `os.MkdirTemp` (cleaned up in `t.Cleanup` **only when
     `!t.Failed()`**, logging the preserved path on failure) when unset, and
     initializes baseline `git init`/config.
  2. Extend `TestE2EZCodeIndexRequirementsInheritSessionSettings` to decode
     `Reason` (plus `Limitations`, `StructuredExtractionStatus`, and
     `RoleOutcomes`) from `mulgae inspect`, and add a credential-screened
     `.mulgae/` failure diagnostic logger reporting requirement `reason`,
     `001-initial` and `002-extract` invocation outcomes/causes from
     `mulgae-runtime.jsonl`, and validation state whenever `Evaluated != 1` or
     `Origin != "provider"` (completing `DF-037`'s re-entry check).
  3. Separate from `DF-037` evidence preservation, reduce live scenario noise in
     `TestE2EZCodeIndexRequirementsInheritSessionSettings` by building a
     dedicated minimal 3-line `--stage` fixture on top of
     `prepareLiveScenarioRepositoryRoot(t)` (retaining both Haepari controller
     setup and per-scenario root preservation while committing only
     `index_marker.go` baseline + staged marker line with clean LF termination +
     **unstaged worktree decoy** so index-only `B-1` read certification stays
     intact without staging the unrelated `report.go` defect) and passing a
     concise `--objective` containing zero marker characters.
  4. Move the **10** pure-offline `TestLive*` tests along with the pure helper
     functions and envelope/manifest types they reference (for example,
     `liveCommandEnvelope`, `liveManifest`, `livePublishedRun`,
     `liveProcessArguments`, `nativeLiveZCodeLaunch`,
     `liveZCodeLaunchCountsMatch`, `recordLiveGateAttempt`,
     `resolveLiveExecutable`, `resolveLiveDirectory`, `liveFixtureStartupPath`,
     `liveFocusedAttemptRetryable`, `validateLivePublishedEnvelope`,
     `normalizeLiveArtifactURI`, `liveTerminalProcessState`, and their
     transitive pure helpers) into untagged
     `//go:build darwin && arm64` `test/e2e/live_helpers_test.go` so
     `make test-unit` runs them offline:
     - `TestLiveRetryableReasonRequiresMatchingCodeAndAuthority`
     - `TestLivePrerequisitePathsFailClosed`
     - `TestLiveFixtureCommandEnvironmentCanonicalizesStartupPath`
     - `TestLiveUnavailableWorkflowStagesDoNotGainRetryAuthority`
     - `TestLiveChildWorkflowRequiresCommittedIdentity`
     - `TestLiveArtifactURINormalizationIsProjectBound`
     - `TestLiveTerminalProcessStateAcceptsCompletedProcesses`
     - `TestLiveZCodeLaunchCountMatching`
     - `TestLiveZCodeLaunchMetadataKeepsScenarioGraph`
     - `TestLiveGateEvidenceKeepsFailedAttemptWithoutPrivateProse`
     Keep `TestLiveReviewCoordinationPreparesAndCleansController`
     (`live_coordination_test.go`) under `live_e2e` and keep
     `TestE2ELiveFamilyCapabilityAndNoSkipContract` green.
  5. Execute integrated verification:
     - `gaori run offline` (`make test-offline`), recording new stage/package
       timings against the `4,207.2s` baseline.
     - `gaori run release` (`make test-release`).
     - All 10 build-tag `go vet` combinations:
       `live_e2e`, `'live_e2e live_grok'`, `liveprovider`, `live_zcode_herdr`,
       `live_herdr`, `vm_qualification`, `haepari_evidence`, `readcost`,
       `releasecheck`, and `'mcpclientcheck requirementsclientcheck'`.
     - Read-cost verification (`TestReadCostMeasurement` under `-tags readcost`)
       proving read-command fixed CPU setup drops within the 2%-of-one-core
       observer budget (`status <= 200ms`, `runs list <= 600ms`), closing
       `DF-034`.
     - Verify `internal/builtin/assets/CHECKSUMS.sha256` is untouched.
     - With Master's explicit live-execution authorization, run `gaori run e2e`
       (`make test-e2e`) with untouched host `~/.mulgae`, `~/.zcode`, `~/.grok`,
       `~/.haepari*`, and `default` `herdr-core` (`ps`-verified), confirming
       `DF-037` closure.
  6. Update `docs/deferred-feedback/README.md` (`DF-034` and `DF-037`),
     `docs/implementation-tips/README.md`,
     `docs/implementation-tips/development-verification.md`, and `CHANGELOG.md`
     (`v0.1.29 - Unreleased`), verify all relative Markdown links and
     `git diff --check`, and prepare `EPIC-024` closeout for Master's explicit
     acceptance.
