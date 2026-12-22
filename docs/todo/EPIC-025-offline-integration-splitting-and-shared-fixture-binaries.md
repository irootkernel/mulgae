# Offline integration package splitting, shared fixture binaries, and bounded parallelization

## Execution authority

The [roadmap](../roadmap/README.md#epic-025-offline-integration-package-splitting-shared-fixture-binaries-and-bounded-parallelization)
owns the identity, ordering, dependencies, and status of `EPIC-025` and its
member Tasks (`TASK-127` through `TASK-131`). This temporary dossier defines
the technical design, package and harness boundaries, security proofs, complete
1-to-1 test preservation mapping, and task-level acceptance checks for
`EPIC-025`. It does not create a second status authority.

The audit basis is `1382825` (`[DOC] Close out EPIC-024 and retire temporary
dossier`), following `EPIC-024` closeout and Master's request to eliminate the
remaining `test/e2e` offline integration bottleneck while keeping all public
CLI/MCP contracts, wire schemas, embedded assets, and Seatbelt/credential/
native-home trust boundaries unchanged.

After explicit Epic acceptance, promote durable verification and architecture
outcomes to their canonical owners, replace `Detailed SOT` with `Canonical
Outcomes` in the roadmap, and remove this dossier and its
`docs/todo/README.md` entry under the
[TODO dossier lifecycle](../README.md#todo-dossier-lifecycle).

## Measured baseline and problem statement

Post-`EPIC-024` measurements on native Apple Silicon macOS (`darwin/arm64`,
`go1.27.4`, Apple M5 Pro) establish why `make test` still requires roughly 57
to 67 minutes and why `test/e2e` dominates deterministic offline verification:

1. **Offline deterministic gate (`gaori run offline` / `make test-offline`, run `20261221T200837`)**:
   `2,249.4s` (`37.5m`, down `-46.5%` from `4,207.2s` / `70.1m` on `bca78f79`):
   - `test-prepare` (`internal/architecture`): `16.0s`.
   - `test-unit` (`48` packages under `-p 1 -timeout 90m -race -count=1 -skip '^TestIntegration'`):
     `648.1s` (`10.8m`).
   - `test-int` (`9` active packages filtered by `^func TestIntegration`, under
     `-p 1 -v -timeout 90m -race -count=1 -run '^TestIntegration'`):
     `1,525.0s` (`25.4m`):
     - The `8` internal integration packages combined (`internal/composition`
       `10.8s`, `internal/adapters/filesystem` `53.6s`,
       `internal/adapters/gittarget`, `internal/adapters/process`,
       `internal/app/publication`, `internal/app/review`,
       `internal/app/reviewrun`, and `internal/entrypoint/mulgae`): `310.8s`
       (`311s`–`353s` / `5.2`–`5.9m` across post-`EPIC-024` runs).
     - `github.com/irootkernel/mulgae/test/e2e` alone: `1,214.2s`
       (`1,214s`–`1,452s` / `20.2`–`24.2m` across post-`EPIC-024` runs, ~`80%`
       of `test-int`).
2. **Release-binary gate (`gaori run release` / `make test-release`, run `20261221T204630`)**:
   `166.2s` (`2.8m`), exit `0` (`internal/releasecheck` `3.021s` + the `9`
   release-fixture scenarios in `test/e2e` `156.244s`, ~`17.4s` per scenario on
   one shared `MULGAE_E2E_BINARY`).
3. **Live ZCode E2E gate (`gaori run e2e` / `make test-e2e`, run `20261221T205011`)**:
   `1,011.8s` (`16.9m`; `17`–`25m` across live runs), bringing full `make test`
   on `e381e1f` to ~`57`–`67m`.

Note on exact test inventory: while initial scoping referred to 30 offline
`TestIntegration*` functions, AST inspection of all `40` `.go` files in
`test/e2e` at `1382825` identifies **32** `TestIntegration*` functions, **18**
offline non-integration `Test*` unit functions, and **12** build-tagged external
or evidence `Test*` functions (`62` top-level `Test*` functions plus `TestMain`).
Every one of these `62` tests is accounted for 1-to-1 below.

Four structural causes explain `test/e2e`'s `20.2`–`24.2m` offline cost and
blurred ownership boundary:

- **Four distinct test tiers share one `test/e2e` package**:
  `test/e2e` mixes (a) `18` default-tag unit tests executed during
  `make test-unit`, (b) `32` offline black-box binary integration tests
  (`TestIntegration*`) executed during `make test-int` against fake ZCode, fake
  Grok, and `haeparifixture` with zero live LLM calls, (c) `9` release-fixture
  scenarios re-executed by `make test-release` via `MULGAE_E2E_BINARY`, and
  (d) `12` build-tagged live/VM/evidence gate tests (`live_e2e`,
  `live_e2e && live_grok`, `vm_qualification`, `haepari_evidence`, `readcost`).
  Sharing the directory name `test/e2e` with `make test-e2e` obscures offline
  failure attribution in `make test-int`.
- **Zero intra-package `t.Parallel()` across all `32` `TestIntegration*` tests (primary wall-clock driver)**:
  Every offline binary integration test in `test/e2e`—including
  `TestIntegrationQualificationIsolationCLIAndMCP`'s `50` subtests, each running
  CLI, foreground MCP `run_review`, and async MCP `start_review`/`await_review`
  back to back (`150` review executions)—runs strictly serially on a single
  test worker even when scenarios use independent `CanonicalTestTempDir`
  repositories, independent `haeparifixture` Unix sockets, and per-invocation
  provider namespaces and `herdr-core` sessions.
- **90 per-test subprocess builds inside `make test-int` (`32` `mulgae` + `58` fake-Grok, `97` total across default-tag and tagged `test/e2e` files)**:
  `buildMulgaeBinary` ([cli_integration_test.go](../../test/e2e/cli_integration_test.go))
  appears at `39` call sites (`32` in `TestIntegration*`, `2` in
  `TestBuildHelpersReuseCompilerCacheAndIsolateMutableOutputs`, and `5` in
  build-tagged `haepari_evidence` / `readcost` suites), re-linking the full
  `mulgae` binary per test solely to stamp a distinct `-ldflags -X
  github.com/irootkernel/mulgae/internal/adapters/environment.buildNativeHomeOverride=<dir>`.
  In addition, `newQualificationIsolationFixture`
  ([qualification_fixture_test.go](../../test/e2e/qualification_fixture_test.go)),
  `TestIntegrationSelectiveRecoveryCheckpoint`
  ([selective_recovery_checkpoint_test.go](../../test/e2e/selective_recovery_checkpoint_test.go),
  at initial setup and inside `assertMixedBlockedResume`), and
  `TestIntegrationSelectiveRecoveryRetainsArtistRasterObservation`
  ([selective_recovery_raster_test.go](../../test/e2e/selective_recovery_raster_test.go),
  both at initial setup and pre-resume) run `go build` on
  `./test/e2e/testdata/grok` **58 times** during `make test-int` (`50` subtests
  of `TestIntegrationQualificationIsolationCLIAndMCP` + `2` subtests of
  `TestIntegrationQualificationBlockedArtistExcludesPNG` +
  `TestIntegrationMissingConfiguredExecutablePublishesHealthyRole` +
  `TestIntegrationQualificationAdapterTimer` + `2` builds in
  `TestIntegrationSelectiveRecoveryCheckpoint` + `2` builds in
  `TestIntegrationSelectiveRecoveryRetainsArtistRasterObservation`) solely to
  pass `-X main.qualificationMode=...` and `-X main.reviewMode=...`. While warm
  `GOCACHE` keeps this link/compile tax to roughly `2`–`3m` serially, spawning
  `90` `go build` toolchains alongside parallel subtests would add severe CPU
  and I/O contention unless replaced by `sync.Once` shared binaries first.
- **Guard pins on `./test/e2e`, `test/vm` overlay paths, and `-p 1`**:
  [Makefile](../../Makefile) line `148` and
  `TestMakefileReleaseGateSupportsTemporaryBaseWithSpaces`
  ([architecture_test.go](../../internal/architecture/architecture_test.go)
  line `952`) pin the `9` release-fixture scenarios to `./test/e2e`,
  `test/vm/{prepare.py,contract_test.py}` stages `test/e2e/testdata/herdr/main.go`
  as a working-tree test overlay while classifying non-`_test.go` `internal/**`
  files as committed `production_inputs`, and `TestMakefileContract` (line
  `312`) plus `TestMakefileTestIntPackageFilterFailsClosed` (line `1272`) pin
  `test -p 1 ` under open `DF-028`.

## Architectural decisions and rejected alternatives

### 1. Package boundary redesign (`internal/testsupport/binaryfixture` + 4 domain `test/integration/*` packages + live-focused `test/e2e`)

Extract shared black-box binary and fake-provider helpers into
`internal/testsupport/binaryfixture` (`//go:build darwin && arm64`) and split
the `32` offline `TestIntegration*` suites out of `test/e2e` into four focused
domain integration packages under `test/integration/`:

| Package | Role & gate membership | `TestIntegration*` count | Unit / tagged `Test*` count |
|---|---|---|---|
| `internal/testsupport/binaryfixture` | Shared `mulgae` binary builder (`SharedBinary` + `BuildIsolatedBinary`), `sync.Once` fake `herdr-zcode`, fake `hc`, and fake `grok` masters (`Nlink == 1` copy installers) + relocated `testdata/{zcode,herdr,grok}`, `go.mod`-walking `RepositoryRoot`, subprocess & attached-MCP harness (`CoordinationMCP`), qualification/login fixture builders, and cockpit observation helpers. Forbidden to non-`_test.go` production files by `TestTestSupportDependencyDirection` and staged as a working-tree test overlay in `test/vm/prepare.py`. | `0` | `2` (`make test-unit`) |
| `test/integration/releasefixture` | Exact-binary release-contract scenarios executed by **both** `make test-int` (default shared dev binary) and `make test-release` (`MULGAE_E2E_BINARY` `-trimpath` release binary), plus frozen verified-consumer envelope unit checks and relocated `testdata/verified-consumer`. | `9` (`8` parallel, `1` serial) | `3` (`make test-unit`) |
| `test/integration/recovery` | Offline selective-recovery composite, owned-requirements retention, raster artist retention, terminal/coordination cancellation, zero-accepted login failure, and owner-replacement precedence binary integration tests. | `5` (`4` parallel, `1` serial) | `0` |
| `test/integration/qualification` | Provider qualification isolation (`50`-case CLI/MCP matrix), missing executable isolation, blocked-artist PNG exclusion, adapter timer expiry, CLI/MCP login & heartbeat projection, prior-state continuations, cross-process provider-lock independence, and publication-lock cancellation. | `9` (`6` parallel, `3` serial) | `0` |
| `test/integration/cockpit` | Cockpit `--output aquarium-json` observation mode, observed live review, `runs list` and Haepari queue rows, explicit/ambient `context_refs` (`--project-root`), shared Haepari CLI/MCP serialization, inherited grant / provider-free exclusion, and `attribution/v1` lock attribution. | `9` (`6` parallel, `3` serial) | `0` |
| `test/e2e` | Purified external/live and build-tagged certification package (`live_e2e`, `live_e2e && live_grok`, `vm_qualification`, `haepari_evidence`, `readcost`), plus `live_helpers_test.go` (`13` pure-offline `TestLive*` unit tests co-located with `live_test.go` helpers for `make test-unit`). Declares **zero** `TestIntegration*` functions, so `Makefile` `test-int` excludes `test/e2e` automatically. | `0` | `13` unit + `12` tagged |

Key boundary rules for this split:

- **Guard, `Makefile`, and `test/vm` updates**:
  - Update [Makefile](../../Makefile) line `148` (`test-release`) and
    `TestMakefileReleaseGateSupportsTemporaryBaseWithSpaces`
    ([architecture_test.go](../../internal/architecture/architecture_test.go)
    line `952`) from `./test/e2e` to `./test/integration/releasefixture`,
    preserving the exact `9`-scenario `-run` regex and its negative check
    rejecting `TestIntegrationSelectiveRecoveryRetainsOwnedRequirements`
    (lines `959`–`976`).
  - Update [test/vm/prepare.py](../../test/vm/prepare.py) (`TASK-127`) via an
    explicit production-input path filter predicate (e.g.,
    `is_production_input(name)`) so `internal/testsupport/binaryfixture/**` is
    excluded from committed `production_inputs` and included alongside
    `test/e2e/**/*.go` in the working-tree `overlay` (mapped under
    `source/internal/testsupport/binaryfixture/**`), and update
    [test/vm/contract_test.py](../../test/vm/contract_test.py) (`lines 838–845`)
    to assert direct predicate exclusion of
    `internal/testsupport/binaryfixture/...` (verifiable even before `TASK-127`
    is committed, since `production_inputs` reads `git ls-tree`), absence of
    `internal/testsupport/binaryfixture/` from `receipt["production_inputs"]`,
    and staging of
    `source/internal/testsupport/binaryfixture/testdata/herdr/main.go` so
    `make test-vm-contract` remains green from `TASK-127` onward and test-only
    harness edits never invalidate `--reuse-prepared` production binaries.
  - Replace hardcoded depth-2 `../..` root resolution in `repositoryRoot`
    ([cli_integration_test.go](../../test/e2e/cli_integration_test.go) line
    `1952`) and `TestIntegrationIsolatedReleaseFixtureProjectContext`
    ([context_integration_test.go](../../test/e2e/context_integration_test.go)
    line `22`) with `binaryfixture.RepositoryRoot(t)` walking upward from
    `os.Getwd()` until `go.mod` is found so depth-3 `test/integration/<pkg>`
    packages resolve the module root reliably.
  - Keep `test-e2e` (`./test/e2e`, `architecture_test.go:593`), `test-grok`
    (`./test/e2e`, `architecture_test.go:636`),
    `TestE2ELiveFamilyCapabilityAndNoSkipContract` (`test/e2e/live_test.go`,
    `architecture_test.go:1205`), and `test-vm-driver-compile`
    (`Makefile:282`, `-tags=vm_qualification ./test/e2e`) unchanged on
    `./test/e2e`.
  - `Makefile` `test-int` (`lines 70–92`) discovers packages dynamically via
    `go list -json ./...` + `^func TestIntegration`, so removing all
    `TestIntegration*` functions from `test/e2e` automatically transitions
    `test-int` from `9` packages (`8` internal + `test/e2e`) to `12` packages
    (`8` internal: `internal/adapters/{filesystem,gittarget,process}`,
    `internal/app/{publication,review,reviewrun}`, `internal/composition`,
    `internal/entrypoint/mulgae` + `4` `test/integration/*`).
- **`TestAmbientContextAccessIsConfined` compliance (`context_refs_access_test.go:50-124`)**:
  `productionGoFiles(t)` scans every `.go` file in the repository whose name
  does not end in `_test.go` (including `internal/testsupport/binaryfixture/*.go`)
  and rejects any `"AQUARIUM_"` string literal or `AmbientContextVariable`
  reference outside `internal/entrypoint/mulgae/ambient_context.go` and
  `captureAmbientContext` in `internal/composition/run.go`. Therefore,
  non-`_test.go` files in `internal/testsupport/binaryfixture` **must never**
  contain `"AQUARIUM_"` literals or reference `AmbientContextVariable`; keep the
  tiny `withAmbient` subprocess-env helper inside `*_test.go` files in
  `test/integration/cockpit` and `test/e2e` (`haepari_evidence`).
- **`TestZCodeDesktopInternalsAreCompanionOwned` compliance (`architecture_test.go:21-57`)**:
  That guard scans only `internal/adapters/environment`,
  `internal/adapters/providercli`, `internal/app/reviewrun`,
  `internal/app/doctor`, and `internal/composition`, so seeding dummy
  `.zcode/v2/{setting,credentials}.json` once in
  `internal/testsupport/binaryfixture` violates no ownership check.

### 2. Eliminating 39 `buildMulgaeBinary` and 58 fake-Grok `go build` invocations without weakening `native_user.go`

#### A. Security and read-only enforcement for package-shared `nativeHome`

In [native_user.go](../../internal/adapters/environment/native_user.go)
(lines `19`–`56`), `InstalledUser()` intentionally ignores `HOME` and all other
caller environment variables, deriving `HomeDir` strictly from OS account
records (`user.LookupId`) or the compile-time linker variable
`buildNativeHomeOverride`. Adding an environment-variable override or a
test-only build tag to `InstalledUser()` is rejected so production binaries and
`test-int` binaries continue to exercise the identical compiled trust boundary.

Auditing production readers of `InstalledUser().HomeDir` across
`internal/composition/production_graph.go`,
`internal/adapters/environment/zcode_companion.go`, and
`internal/adapters/providercli/{namespace.go,reviewer_home_darwin.go}` alongside
current test helpers reveals two distinct facts:

1. **Production runtime behavior on `nativeHome` is concurrency-safe once credentials exist**:
   - Project `.mulgae/local.yaml` identity matching and fallback
     `<nativeHome>/.local/bin/herdr-zcode` lookup are strictly read-only.
   - Source credential projection reads
     `<nativeHome>/.zcode/v2/{setting,credentials}.json` and
     `<nativeHome>/.grok/auth.json` into per-run disposable namespaces under
     `/private/tmp/mulgae-provider-namespaces-<uid>/review-ns-*/` and verifies
     via `lease.ValidateForSpawn()` (`namespace.go:570`) that the source
     credential files have not drifted before spawn.
   - Neutral reviewer-home creation in
     [reviewer_home_darwin.go](../../internal/adapters/providercli/reviewer_home_darwin.go)
     (`lines 171–208`, `createReviewerGuide`) writes a random
     `.AGENTS-<16hex>` candidate and publishes `AGENTS.md` atomically via
     `unix.RenameatxNp(..., unix.RENAME_EXCL)`, returning `nil` without
     modifying `AGENTS.md` whenever a safe owner-only `Nlink == 1` regular file
     already exists. Pre-seeding `AGENTS.md` is therefore unnecessary—allowing
     the first `mulgae` subprocess to materialize `.mulgae/home/AGENTS.md`
     preserves black-box coverage of the `RENAME_EXCL` first-creation path.
2. **Two existing test helpers currently overwrite `nativeHome` credentials in place and must become read-only**:
   - `integrationNativeHome` (`test/e2e/cli_integration_test.go:1674`) calls
     `writeFakeZCodeAccountState` on every invocation, truncating
     `.zcode/v2/{setting,credentials}.json` in place (`os.WriteFile`).
   - `newQualificationIsolationFixture`
     (`test/e2e/qualification_fixture_test.go:43-47`) rewrites
     `.grok/auth.json` in place on every subtest.
   - Under `t.Parallel()` with a shared `nativeHome`, those repeated `O_TRUNC`
     writes would race concurrent `mulgae` processes and trip
     `ValidateForSpawn()` (`credential seed drift`). Beyond those two redundant
     helper rewrites, zero `TestIntegration*` scenarios intentionally mutate or
     corrupt `nativeHome` (all login, credential, and missing-executable
     scenarios vary per-fixture `.fixture.json` modes or project
     `.mulgae/local.yaml` paths).

Therefore, `internal/testsupport/binaryfixture` enforces one-time credential
seeding and read-only helper access:

- **`SharedBinary(t testing.TB) string` and `IntegrationNativeHome(t testing.TB, binary string) string`**:
  - When `MULGAE_E2E_BINARY` is set and non-empty (used by `make test-release`
    and optionally by prebuilt `-tags haepari_evidence` runs; `make test-e2e`
    and `make test-grok` continue using `requireLiveExecutable` against real
    `HOME`), `SharedBinary` verifies the executable file exists, requires its
    pre-existing companion directory `<binary>.native-home` to exist already
    (failing closed via `t.Fatalf` if missing—never creating the directory and
    never falling back to real `HOME`), seeds dummy
    `.zcode/v2/{setting,credentials}.json` (`0600`) and `.grok/auth.json`
    (`0600`) inside that companion directory **at most once** per package
    process via `sync.Once`, and returns that binary path.
  - Otherwise, initializes one package-level shared `mulgae` binary via
    `sync.Once` (`DF-029`: allocating a mode-`0700` process temp root via
    `os.MkdirTemp` without capturing any caller `*testing.T`, and removing it
    solely in `CleanupSharedAssets()` invoked from each package's `TestMain`),
    seeds `<sharedRoot>/mulgae.native-home` with
    `.zcode/v2/{setting,credentials}.json` (`0600`) and `.grok/auth.json`
    (`0600`) once before compilation returns, and stamps `-ldflags "-X github.com/irootkernel/mulgae/internal/adapters/environment.buildNativeHomeOverride=<sharedRoot>/mulgae.native-home"`.
  - `IntegrationNativeHome(t, binary)` and `NewQualificationIsolationFixture`
    perform **zero** writes to `nativeHome`, only verifying that
    `<binary>.native-home` and its seeded credential files exist.
  - Reduces `mulgae` binary link invocations in `make test-int` from **32 to 4**
    (one `sync.Once` build per `test/integration/*` package process), and in
    `-tags haepari_evidence` from **4 to 1**.
- **`BuildIsolatedBinary(t testing.TB) (binaryPath, nativeHome string)`**:
  - Preserves dedicated per-call isolated `go build` + dedicated seeded
    `<dir>/mulgae.native-home` strictly for
    `TestBuildHelpersReuseCompilerCacheAndIsolateMutableOutputs` (which tests
    the build helper's own `GOCACHE` reuse and mutable output isolation) and any
    future negative test that intentionally mutates `nativeHome`.

#### B. Eliminating 58 fake-Grok `go build` invocations via `.fixture.json` sidecar + `Nlink == 1` copy

Extend `testdata/grok/main.go` (relocated to
`internal/testsupport/binaryfixture/testdata/grok/main.go`) to mirror
`testdata/zcode/main.go` (`lines 34–46`):

- Before falling back to compile-time `qualificationMode` and `reviewMode`,
  inspect optional `<os.Executable()>.fixture.json`:
  `{"qualification_mode":"...","review_mode":"..."}`.
- **Seatbelt compatibility**: `--version` runs unsandboxed on the host, while
  qualification and review terminal sessions run inside Mulgae's outer macOS
  Seatbelt profile ([live_boundary_darwin.go](../../internal/adapters/process/live_boundary_darwin.go)),
  which begins from `(version 1)\n(allow default)\n` and denies only enumerated
  `CredentialRoots`, `ControlPlaneRoots`, secret roots, and `BashGate`
  `process-exec` targets. Reading `<providers>/bin/grok.fixture.json` next to
  the copied fake `grok` binary inside `t.TempDir()` is permitted under
  Seatbelt, identical to `herdr-zcode.fixture.json`.
- `EnsureFakeGrokMaster()` compiles `./internal/testsupport/binaryfixture/testdata/grok`
  once per package process via `sync.Once` (`DF-029`-compliant), and per-test
  fixtures install it via `CopyExecutableFile` (`Nlink == 1`, satisfying
  `validateLiveRootFileLinks`) plus a per-fixture `grok.fixture.json` (and
  `TestIntegrationSelectiveRecoveryRetainsArtistRasterObservation`'s pre-resume
  mode transition simply updates `grok.fixture.json` instead of re-running
  `go build`).
- Eliminates all **58** per-subtest fake-Grok `go build` invocations in
  `make test-int` (replaced by `1` `sync.Once` compile per consuming package).

### 3. Bounded intra-package `t.Parallel()` safety rules

Under Go's test runner, `-p 1` serializes execution **across packages** while
allowing tests marked `t.Parallel()` **within the same package** to run
concurrently. To prevent unbounded subprocess storms on high-core machines when
`50` qualification subtests each spawn `mulgae` + `hc` + fake providers + `git`,
`Makefile` `test-int` and `test-release` pass `-parallel 8` (placed after the
literal `test -p 1 ` prefix in `test-int` so `architecture_test.go:312,1272`
remains satisfied without modification).

A `TestIntegration*` test (and its independent subtests) is eligible for
`t.Parallel()` if and only if all four isolation invariants hold:

1. **Zero process-global environment or working-directory mutation**: neither
   the test nor any helper it calls invokes `t.Setenv`, `os.Setenv`,
   `os.Unsetenv`, `t.Chdir`, or `os.Chdir` (`RunMulgaeBinaryWithEnv` and
   `StartCoordinationMCP` pass explicit `cmd.Env` and `cmd.Dir` to child
   processes).
2. **Collision-free host-shared directories**:
   - Provider namespaces under `/private/tmp/mulgae-provider-namespaces-<uid>/`
     allocate unique `review-ns-<random>` child directories per invocation and
     drain only their owned namespace handles.
   - Isolated `herdr-core` sessions under `/private/tmp/mgh-<uid>/<16hex>/`
     allocate cryptographic-random 16-hex session directories and track only
     their own `{pid, process_start_time}` lock and labeled panes.
   - Each test allocates its own `CanonicalTestTempDir(t)` project repository
     and its own `haeparifixture` controller (`HAEPARI_HOME` Unix socket).
3. **Read-only shared `nativeHome`**: uses `SharedBinary(t)` and read-only
   `IntegrationNativeHome(t, binary)` with once-seeded dummy source credentials
   and `RENAME_EXCL`-safe `.mulgae/home/AGENTS.md`.
4. **No tight wall-clock race window, timer-expiry assertion, or fixed-sleep signal/settling loop**:
   tests that assert exact adapter timer expiry, `100ms` post-start `SIGINT` /
   `SIGTERM` delivery during `syscall.Flock` contention, `SIGKILL` + `250ms`
   tree-settling poll loops, live signal cancellation windows, or `20s`
   dual-process barrier overlap stay **serial** (omitting `t.Parallel()`) so Go
   runs all serial tests in the package before starting the `t.Parallel()`
   batch, avoiding CPU scheduler jitter.

Applying these four rules across all `32` `TestIntegration*` functions yields
**`24` parallel tests** (plus `t.Parallel()` on the `50` independent subtests
inside `TestIntegrationQualificationIsolationCLIAndMCP`, each constructing its
own `NewQualificationIsolationFixture`) and **`8` serial tests** (enumerated
1-to-1 in Table 1 below).

### 4. `make test-int` vs. `make test-release` 9-scenario overlap policy

Retain all `9` scenarios in `test/integration/releasefixture` in **both**
`make test-int` and `make test-release`, consistent with the `EPIC-015`
(`TASK-073`) [development verification policy](../implementation-tips/development-verification.md#integration-and-release-scenario-overlap-assessment-task-073):

- Removing `test/integration/releasefixture` from `make test-int` would mean
  contributors running `make test-offline` (`gaori run offline`) during routine
  development would never exercise black-box binary CLI/MCP execution for live
  selectors, project context, guarded admission, verified content/workflow,
  requirements, or selective-recovery checkpoints until `make test-release`.
- `make test-int` exercises those `9` contracts against an unstripped
  development binary under the `-race`-instrumented Go test harness (covering
  attached MCP client and `haeparifixture` goroutines; child `mulgae` binaries
  themselves are built without `-race`), whereas `make test-release` certifies
  them on a `-trimpath` binary stamped with real `RELEASE_VERSION` and
  `git rev-parse HEAD` via `MULGAE_E2E_BINARY`.
- With `SharedBinary(t)` (`1` build instead of `9`) and `t.Parallel()` (`-parallel 8`)
  on `8` of the `9` scenarios, running the `9` scenarios in both stages
  preserves standalone `make test-offline` completeness at ~`1m` rather than
  `6`–`7m`.

### 5. Separating `DF-028` and `-p 1` from `EPIC-025`

Keep `test -p 1 ` in `Makefile` `test-unit` and `test-int` untouched throughout
`EPIC-025` and leave `DF-028` open as a separate diagnostic track:

- `DF-028` (`TestIntegrationLiveSourceRejectsProtectedGitDirectory/{git,common}`
  in `internal/adapters/gittarget`, which shares a single `t.TempDir()` parent
  across external `gitdir`/`commondir` pointer worktrees and intermittently
  failed with `unsafe_source` under multi-package `-race` load—plus one
  serialized `-race` observation recorded during `TASK-065` with unknown cause)
  protects a fail-closed security boundary with an unestablished root cause.
- `test-int` (`25.4m`) is `2.35x` larger than `test-unit` (`10.8m`), and `80%`
  of `test-int` sits inside `test/e2e`, which gains bounded intra-package
  concurrency via `t.Parallel()` (`-parallel 8`) on completely independent
  per-test repositories **without** relaxing cross-package `-p 1`.
- Keeping `-p 1` preserves `TestMakefileContract` (`architecture_test.go:312`)
  and `TestMakefileTestIntPackageFilterFailsClosed` (`architecture_test.go:1272`)
  unchanged and avoids cross-package `-race` memory spikes during the split.
  If any `unsafe_source` failure occurs during `EPIC-025` verification, preserve
  its failure output and report it immediately under `DF-028` rather than
  dismissing it with a silent rerun (without adding a new `-count=N` gate).

### Summary of rejected alternatives

| Rejected alternative | Reason for rejection |
|---|---|
| Add a `MULGAE_TEST_NATIVE_HOME` environment-variable override to `environment.InstalledUser()` | Violates the core trust invariant in `native_user.go:19-56` that production binaries never trust caller environment variables to relocate `nativeHome`. |
| Add a test-only `-tags testnativehome` build shim for `test-int` | Causes `make test-int` to test a differently compiled binary surface than production builds and `make test-release`, while `SharedBinary` achieves 1 build per package with zero production code edits. |
| Pre-seed `.mulgae/home/AGENTS.md` inside `SharedBinary` | Unnecessary because `reviewer_home_darwin.go:198` publishes `AGENTS.md` atomically via `RENAME_EXCL`, and pre-seeding would hide first-run reviewer-home creation coverage. |
| Hardlink (`os.Link`) `sync.Once` fake `herdr-zcode` or fake `grok` binaries into fixture directories | Rejected by `herdr.ResolveZCodePackage` (`resolve_zcode_darwin.go:280`) and `validateLiveRootFileLinks` (`st_nlink != 1`); `CopyExecutableFile` (`Nlink == 1`) is mandatory. |
| Drop the `9` `releasefixture` scenarios from `make test-int` | Creates a black-box binary coverage gap in standalone `make test-offline` (`gaori run offline`) during routine development before `make test-release` runs. |
| Remove `-p 1` from `Makefile` `test-unit` / `test-int` inside `EPIC-025` | `DF-028` has an unresolved root cause (observed under cross-package `-race` load and once serially during `TASK-065`), and bounded intra-package `t.Parallel()` (`-parallel 8`) + shared binaries already targets the `20.2`–`24.2m` bottleneck directly. |
| Introduce wall-clock or percentage duration pass/fail gates in CI tests | Prohibited by `EPIC-015` development-verification policy; prove linker elimination deterministically via build/link work counters and record matched before/after timings as empirical evidence. |

## Repository guards and immutable constraints

Every Task in `EPIC-025` must keep these repository guards and contracts green:

| Guard / authority | Owner | Constraint in `EPIC-025` |
|---|---|---|
| Production `testsupport` isolation | `internal/architecture/historical_testsupport_test.go:13-26` (`TestTestSupportDependencyDirection`) | No non-`_test.go` file outside `internal/testsupport/**` may import `internal/testsupport/binaryfixture`; `*_test.go` files across `test/integration/**` and `test/e2e` may import it freely. |
| Sealed VM candidate vs test-overlay separation | `test/vm/prepare.py`, `test/vm/contract_test.py:816-850` (`make test-vm-contract`) | Exclude `internal/testsupport/binaryfixture/**` from `production_inputs` via `prepare.py`'s path filter predicate (asserted directly and on `receipt["production_inputs"]`) and stage it under `source/internal/testsupport/binaryfixture/**` in `test_overlay_files` in `TASK-127`. |
| Ambient context literal confinement | `internal/architecture/context_refs_access_test.go:50-124` (`TestAmbientContextAccessIsConfined`) | Non-`_test.go` files in `internal/testsupport/binaryfixture` must contain zero `"AQUARIUM_"` literals and zero `AmbientContextVariable` references. |
| ZCode Desktop internal decoupling | `internal/architecture/architecture_test.go:21-57` (`TestZCodeDesktopInternalsAreCompanionOwned`) | Keep `internal/adapters/{environment,providercli}`, `internal/app/{reviewrun,doctor}`, and `internal/composition` untouched. |
| Tier prefix naming | `internal/architecture/architecture_test.go:149-182` (`TestTestTierNaming`) | Every test containing `Integration` starts with `TestIntegration`; every test containing `E2E` starts with `TestE2E`. |
| Makefile `-p 1` serialization | `internal/architecture/architecture_test.go:310-315,1272` | Keep literal `test -p 1 ` in `Makefile` `test-unit` and `test-int` (placing `-parallel 8` after `test -p 1 `). |
| Release fixture target & 9-test selector | `Makefile:147-148`, `internal/architecture/architecture_test.go:946-976` | Update package argument from `./test/e2e` to `./test/integration/releasefixture` in `TASK-128` while keeping `buildNativeHomeOverride`, the exact `9` positive matches, and the negative `RetainsOwnedRequirements` check intact. |
| Live ZCode, Grok, Herdr, and VM targets | `Makefile:171-172,213-214,282`, `internal/architecture/architecture_test.go:593,636,1199-1245` | Keep `./test/e2e` for `test-e2e`, `test-grok`, `TestE2ELiveFamilyCapabilityAndNoSkipContract` (`test/e2e/live_test.go`), and `test-vm-driver-compile`. |
| Complete build-tag `go vet` matrix (`default` + `11` `-tags` sets) | `Makefile`, `docs/implementation-tips/README.md:524-527,764-772` | Verify untagged `./dev go vet ./...` plus all `11` build-tag combinations: `releasecheck`, `live_e2e`, `live_e2e live_grok`, `liveprovider`, `live_zcode_herdr`, `live_herdr`, `mcpclientcheck`, `mcpclientcheck requirementsclientcheck`, `vm_qualification`, `haepari_evidence`, and `readcost`. |
| Embedded asset checksums & wire schemas | `internal/builtin/assets/CHECKSUMS.sha256` | Must remain byte-identical (`57ecd3c8e036a12e38fe6c24ac8ca52af9e59f9a007e7a16623350612d9e7e58`); zero prompt, role, or schema changes. |
| Security & compatibility suites | `GATE-001` (`11`), `GATE-002` (`19`), historical corpus (`8` families) | Keep all `11` `GATE-001` tests, `19` `GATE-002` tests, and `8` historical corpus consumer families passing without modification. |
| `DF-029` `sync.Once` lifetime discipline | `docs/deferred-feedback/README.md` (`DF-029`) | `sync.Once` builders in `internal/testsupport/binaryfixture` must never capture a caller's `*testing.T` or register `t.Cleanup` on the first test; cleanup runs exclusively via `CleanupSharedAssets()` in each package's `TestMain`. |

## Complete 1-to-1 test preservation mapping

### Table 1: All 32 offline `TestIntegration*` functions (`test/e2e` -> `test/integration/*`)

Every `TestIntegration*` function currently in `test/e2e` moves 1-to-1 with zero
dropped subtests or assertions:

| # | Test function | Current file in `test/e2e/` | Target package & file | Binary builder | Execution mode | Isolation / serialization rationale |
|---|---|---|---|---|---|---|
| 01 | `TestIntegrationIsolatedReleaseFixtureLiveSelectors` | `live_selectors_integration_test.go` | `test/integration/releasefixture/live_selectors_integration_test.go` | `SharedBinary` | `Parallel` | Isolated temp Git repo, explicit subprocess env, per-run namespaces. |
| 02 | `TestIntegrationIsolatedReleaseFixtureCancelsLiveReviewWithoutReplay` | `failed_run_recovery_test.go` | `test/integration/releasefixture/failed_run_recovery_test.go` | `SharedBinary` | **Serial** | Sends live `SIGINT` inside an active provider barrier window and asserts no-replay cancellation state. |
| 03 | `TestIntegrationIsolatedReleaseFixtureProjectContext` | `context_integration_test.go` | `test/integration/releasefixture/context_integration_test.go` | `SharedBinary` | `Parallel` | Read-only `context` / `get_context` binding checks on isolated worktrees and aliases (switched from `filepath.Abs("../..")` to `binaryfixture.RepositoryRoot(t)`). |
| 04 | `TestIntegrationIsolatedReleaseFixtureGuardedAdmission` | `admission_integration_test.go` | `test/integration/releasefixture/admission_integration_test.go` | `SharedBinary` | `Parallel` | Guarded preflight/admission rejections before provider calls on isolated repos. |
| 05 | `TestIntegrationIsolatedReleaseFixtureVerifiedContent` | `content_integration_test.go` | `test/integration/releasefixture/content_integration_test.go` | `SharedBinary` | `Parallel` | Receipt-bound content/report/finding paging on isolated repo and fake ZCode copy. |
| 06 | `TestIntegrationIsolatedReleaseFixtureVerifiedWorkflow` | `verified_workflow_integration_test.go` | `test/integration/releasefixture/verified_workflow_integration_test.go` | `SharedBinary` | `Parallel` | Full CLI + attached-MCP verified workflow on isolated repo and `haeparifixture`. |
| 07 | `TestIntegrationIsolatedReleaseFixtureRequirements` | `requirements_integration_test.go` | `test/integration/releasefixture/requirements_integration_test.go` | `SharedBinary` | `Parallel` | Requirements-bearing CLI/MCP execution and verified reads on isolated repo. |
| 08 | `TestIntegrationSelectiveRecoveryCheckpoint` | `selective_recovery_checkpoint_test.go` | `test/integration/releasefixture/selective_recovery_checkpoint_test.go` | `SharedBinary` | `Parallel` | Version-only, mixed, and rate-limited selective resume checkpoints on isolated repo + copied fake Grok/ZCode (eliminating `2` fake-Grok `go build` calls). |
| 09 | `TestIntegrationSelectiveRecoveryRequirements` | `selective_recovery_requirements_test.go` | `test/integration/releasefixture/selective_recovery_requirements_test.go` | `SharedBinary` | `Parallel` | 4+2 staged CLI and attached-MCP requirements recovery with isolated `haeparifixture`. |
| 10 | `TestIntegrationSelectiveRecoveryRetainsOwnedRequirements` | `selective_recovery_checkpoint_test.go` | `test/integration/recovery/selective_recovery_owned_requirements_test.go` | `SharedBinary` | `Parallel` | Split out of `selective_recovery_checkpoint_test.go`; isolated repo and copied fake providers. |
| 11 | `TestIntegrationSelectiveRecoveryRetainsArtistRasterObservation` | `selective_recovery_raster_test.go` | `test/integration/recovery/selective_recovery_raster_test.go` | `SharedBinary` | `Parallel` | Uses copied `EnsureFakeGrokMaster` + `.fixture.json` for both initial setup and pre-resume transition (eliminating `2` `go build` calls); isolated repo. |
| 12 | `TestIntegrationSelectiveRecoveryTerminalAndCoordination` | `selective_recovery_terminal_test.go` | `test/integration/recovery/selective_recovery_terminal_test.go` | `SharedBinary` | **Serial** | Exercises terminal signal interruption, barrier coordination, and lock recovery windows. |
| 13 | `TestIntegrationSelectiveRecoveryZeroAcceptedProviderFailures` | `selective_recovery_terminal_test.go` | `test/integration/recovery/selective_recovery_terminal_test.go` | `SharedBinary` | `Parallel` | Deterministic exit-4 diagnostic-only login vs non-login precedence on isolated repos. |
| 14 | `TestIntegrationSelectiveRecoveryOwnerReplacementOutranksLogin` | `selective_recovery_terminal_test.go` | `test/integration/recovery/selective_recovery_terminal_test.go` | `SharedBinary` | `Parallel` | Deterministic owner-replacement security precedence (`exit 8`) on isolated repo. |
| 15 | `TestIntegrationQualificationIsolationCLIAndMCP` | `qualification_fixture_test.go` | `test/integration/qualification/qualification_fixture_test.go` | `SharedBinary` | `Parallel` (+ `50` parallel subtests) | Top-level test and all `50` table-driven subtests allocate independent `NewQualificationIsolationFixture` dirs with read-only `nativeHome` and copied `EnsureFakeGrokMaster` + `.fixture.json` (eliminating `50` `go build` calls). |
| 16 | `TestIntegrationMissingConfiguredExecutablePublishesHealthyRole` | `qualification_fixture_test.go` | `test/integration/qualification/qualification_fixture_test.go` | `SharedBinary` | `Parallel` | Missing executable path lives in per-test `.mulgae/local.yaml`, never mutating `nativeHome`. |
| 17 | `TestIntegrationQualificationBlockedArtistExcludesPNG` | `qualification_fixture_test.go` | `test/integration/qualification/qualification_fixture_test.go` | `SharedBinary` | `Parallel` | Isolated fixture with `2` copied fake-Grok `.fixture.json` setups (eliminating `2` `go build` calls). |
| 18 | `TestIntegrationQualificationAdapterTimer` | `qualification_fixture_test.go` | `test/integration/qualification/qualification_fixture_test.go` | `SharedBinary` | **Serial** | Asserts bounded adapter-owned qualification timer expiry (`timeout_ms`) sensitive to CPU contention. |
| 19 | `TestIntegrationReviewExecutionLoginCLIAndMCP` | `cli_integration_test.go` | `test/integration/qualification/cli_integration_test.go` | `SharedBinary` | `Parallel` | Login classification across CLI and attached MCP using per-fixture fake-ZCode `.fixture.json`. |
| 20 | `TestIntegrationZCodeQualificationAndHeartbeatLoginProjection` | `cli_integration_test.go` | `test/integration/qualification/cli_integration_test.go` | `SharedBinary` | `Parallel` | Qualification and `heartbeat --provider zcode` login reason projection on isolated fake ZCode. |
| 21 | `TestIntegrationPriorStateCLIAndMCP` | `cli_integration_test.go` | `test/integration/qualification/cli_integration_test.go` | `SharedBinary` | `Parallel` | Whole-report and role-report receipt continuations on isolated repo. |
| 22 | `TestIntegrationIndependentProcessesDoNotShareProviderLocks` | `cli_integration_test.go` | `test/integration/qualification/cli_integration_test.go` | `SharedBinary` | **Serial** | Spawns two concurrent `mulgae` processes and asserts active barrier overlap within a `20s` wall-clock window. |
| 23 | `TestIntegrationPublicationLockCancellationPreservesTypedFailureAndArtifacts` | `cli_integration_test.go` | `test/integration/qualification/cli_integration_test.go` | `SharedBinary` | **Serial** | Holds `syscall.Flock`, sleeps `100ms`, delivers `os.Interrupt`, and asserts lock-wait cancellation vs artifact preservation. |
| 24 | `TestIntegrationIsolatedReleaseFixtureObservationMode` | `observation_mode_integration_test.go` | `test/integration/cockpit/observation_mode_integration_test.go` | `SharedBinary` | **Serial** | Uses `holdStoreLock` (`Flock`) and `SIGTERM` delivery timing to verify `--output aquarium-json` error/observation states. |
| 25 | `TestIntegrationObservedReviewBinary` | `observed_review_integration_test.go` | `test/integration/cockpit/observed_review_integration_test.go` | `SharedBinary` | **Serial** | Coordinates live queued/running review observation across barrier and interrupt transitions. |
| 26 | `TestIntegrationIsolatedReleaseFixtureRunsList` | `runs_list_integration_test.go` | `test/integration/cockpit/runs_list_integration_test.go` | `SharedBinary` | **Serial** | Delivers `SIGINT` and `SIGKILL` (`interruptQueuedReview`, `killReviewAtBarrier`) and polls a `250ms` tree-settling loop on diagnostic-only rows. |
| 27 | `TestIntegrationIsolatedReleaseFixtureRunsListHaepariQueue` | `runs_list_integration_test.go` | `test/integration/cockpit/runs_list_integration_test.go` | `SharedBinary` | `Parallel` | Isolated `haeparifixture` controller + deterministic `controller.WaitFor` queue handshake. |
| 28 | `TestIntegrationContextRefsBinary` | `context_refs_integration_test.go` | `test/integration/cockpit/context_refs_integration_test.go` | `SharedBinary` | `Parallel` | Explicit `--context-ref`, child-env `AQUARIUM_CONTEXT` (`withAmbient` on `cmd.Env`, zero `t.Setenv`), MCP `context_refs`, and `--project-root` parity. |
| 29 | `TestIntegrationContextRefsResumeComposite` | `context_refs_integration_test.go` | `test/integration/cockpit/context_refs_integration_test.go` | `SharedBinary` | `Parallel` | Selective-resume composite `context_refs` and `RA-2` parent-run separation on isolated repo. |
| 30 | `TestIntegrationSharedHaepariInstallationSerializesCLIAndMCP` | `coordination_integration_test.go` | `test/integration/cockpit/coordination_integration_test.go` | `SharedBinary` | `Parallel` | Dedicated per-test `haeparifixture` Unix socket serializing one CLI and one attached MCP review. |
| 31 | `TestIntegrationCoordinationProviderFreeAndInheritedGrant` | `coordination_integration_test.go` | `test/integration/cockpit/coordination_integration_test.go` | `SharedBinary` | `Parallel` | Provider-free read/preflight exclusions and `HAEPARI_LOCK_GRANT` borrower path via explicit `cmd.Env`. |
| 32 | `TestIntegrationHaepariLockAttribution` | `haepari_lock_attribution_integration_test.go` | `test/integration/cockpit/haepari_lock_attribution_integration_test.go` | `SharedBinary` | `Parallel` | `attribution/v1` capability-gated `context_refs` export, replay, and count-only truncation on isolated `haeparifixture`. |

Totals across `make test-int`: **`32` `TestIntegration*` tests preserved (`9 + 5 + 9 + 9 = 32`; `24` parallel + `8` serial; `0` dropped)**.

### Table 2: All 18 offline unit `Test*` functions currently in `test/e2e` (`make test-unit`)

All `18` default-tag non-integration `Test*` functions currently in `test/e2e`
remain active under `make test-unit` (`-skip '^TestIntegration'`):

| # | Test function | Current file in `test/e2e/` | Target package & file | Notes |
|---|---|---|---|---|
| U01 | `TestBuildHelpersReuseCompilerCacheAndIsolateMutableOutputs` | `cli_integration_test.go` | `internal/testsupport/binaryfixture/build_helpers_test.go` | Serial (`t.Setenv("GOCACHE", ...)`). Exercises `BuildIsolatedBinary` twice to keep `EPIC-015` `TASK-072` compiler-cache reuse and `.native-home` output-isolation coverage intact, plus `SharedBinary` single-build reuse, fail-closed `MULGAE_E2E_BINARY` `.native-home` check, and `EnsureFakeGrokMaster` `Nlink == 1` unit controls. |
| U02 | `TestCurrentCommandResultContractAuthority` | `cli_integration_test.go` | `internal/testsupport/binaryfixture/build_helpers_test.go` | Verifies `CurrentCommandResultContractURI` authority against embedded catalog schemas. |
| U03 | `TestVerifiedConsumerAcceptsCurrentV22WithoutUpgradingHistoricalIdentity` | `verified_consumer_test.go` | `test/integration/releasefixture/verified_consumer_test.go` | Co-located with `verifyConsumerContent` and relocated `testdata/verified-consumer` in `releasefixture`; executed by `make test-unit`. |
| U04 | `TestVerifiedWorkflowFrozenConsumers` | `verified_consumer_test.go` | `test/integration/releasefixture/verified_consumer_test.go` | Co-located with `testdata/verified-consumer` in `releasefixture`; executed by `make test-unit`. |
| U05 | `TestVerifiedConsumerAcceptsCurrentEnvelopeWithoutUpgradingHistoricalIdentity` | `verified_consumer_test.go` | `test/integration/releasefixture/verified_consumer_test.go` | Co-located with `testdata/verified-consumer` in `releasefixture`; executed by `make test-unit`. |
| U06–U18 | `13` `TestLive*` offline helper unit tests (`TestLiveRetryableReasonRequiresMatchingCodeAndAuthority`, `TestLiveHeartbeatRetryableRequiresRetryableProviderStop`, `TestLivePrerequisitePathsFailClosed`, `TestLiveFixtureCommandEnvironmentCanonicalizesStartupPath`, `TestLiveUnavailableWorkflowStagesDoNotGainRetryAuthority`, `TestLiveChildWorkflowRequiresCommittedIdentity`, `TestLiveArtifactURINormalizationIsProjectBound`, `TestLiveTerminalProcessStateAcceptsCompletedProcesses`, `TestLiveZCodeLaunchCountMatching`, `TestLiveZCodeLaunchMetadataKeepsScenarioGraph`, `TestLiveGateEvidenceKeepsFailedAttemptWithoutPrivateProse`, `TestLiveScenarioProjectRootAllocation`, `TestLiveFailureDiagnosticsSummarizer`) | `live_helpers_test.go` | `test/e2e/live_helpers_test.go` (unchanged) | Remain in `test/e2e` alongside `live_test.go` and `live_zcode_certification_test.go` whose live-harness helpers they unit-test; executed by `make test-unit`. |

### Table 3: All 12 build-tagged external / evidence tests remaining in `test/e2e`

All build-tagged files remain in `test/e2e` and update shared helper calls to
`internal/testsupport/binaryfixture`:

| Build tag | Files in `test/e2e/` | Test functions (`12` total) | Gate / invocation |
|---|---|---|---|
| `darwin && arm64 && live_e2e` | `live_test.go`, `live_zcode_certification_test.go`, `live_coordination_test.go`, `native_controller_test.go` | `TestE2EZCodeGrokReviewAggregation`, `TestE2EZCodeIndexRequirementsInheritSessionSettings`, `TestE2EZCodeArtistAndSyntheticHeartbeat`, `TestLiveReviewCoordinationPreparesAndCleansController` (`4`) | `make test-e2e` (`gaori run e2e`, continues using `requireLiveExecutable`) |
| `darwin && arm64 && live_e2e && live_grok` | `grok_live_test.go` | `TestE2EGrokReleaseBinaryReview` (`1`) | `make test-grok` (continues using `requireLiveExecutable`) |
| `darwin && arm64 && vm_qualification` | `vm_qualification_test.go`, `vm_compatibility_qualification_test.go`, `vm_loss_qualification_test.go`, `vm_prior_active_qualification_test.go`, `vm_prior_state_test.go`, `vm_prior_zcode_fixture_test.go`, `vm_reconnect_qualification_test.go`, `native_controller_test.go` | `TestVMQualificationNative`, `TestVMOwnedReviewCleanupEarlyReturn` (`2`) | `make test-vm-driver-compile`, `make test-vm` |
| `darwin && arm64 && haepari_evidence` | `haepari_lock_attribution_evidence_test.go`, `haepari_queue_evidence_test.go`, `observed_review_evidence_test.go`, `native_controller_test.go` | `TestHaepariLockAttributionV012Evidence`, `TestHaepariLockAttributionV011Evidence`, `TestHaepariQueueEvidence`, `TestObservedReviewEvidence` (`4`, switched to `binaryfixture.SharedBinary`) | `-tags haepari_evidence` |
| `darwin && arm64 && readcost` | `read_cost_measure_test.go` | `TestReadCostMeasurement` (`1`, switched to `binaryfixture.SharedBinary`) | `./dev go test -tags readcost -v ./test/e2e` |

### Table 4: Cross-package helper ownership map

| Helper group (current file in `test/e2e/`) | Destination owner | Consuming packages |
|---|---|---|
| Binary & fake-provider builders (`buildMulgaeBinary` -> `SharedBinary` + `BuildIsolatedBinary`, `ensureFakeZCodeMaster`, `ensureFakeHerdrCoreMaster`, new `EnsureFakeGrokMaster`, `copyExecutableFile`, `goBuildEnv`, `testdata/{zcode,herdr,grok}`) (`main_test.go`, `cli_integration_test.go`, `testdata/{zcode,herdr,grok}`) | `internal/testsupport/binaryfixture` | `releasefixture`, `recovery`, `qualification`, `cockpit`, `test/e2e` (`vm_qualification`, `haepari_evidence`, `readcost`), `binaryfixture_test` |
| Process runner, Git repo & provider-install helpers (`BinaryResult`, `RunningBinary`, `RunMulgaeBinaryWithEnv`, `StartMulgaeBinaryWithEnv`, `WaitMulgaeBinary`, `RunTestCommand`, `CanonicalTestTempDir`, `go.mod`-walking `RepositoryRoot`, read-only `IntegrationNativeHome`, `IsolatedMulgaeEnv*`, `WithHaepariHome`, `MustWriteTestFile`, `SnapshotTestTreeMaterial`, `FakeZCodeAppPaths`, `BuildFakeZCode*`, `InstallFakeZCodeFixture`, `InitializeOfflineProvidersForRoles`, `InitializeReviewGitRepository`, `StartFakeZCodeObserver`, `ReadFakeZCodeObservations`, `FakeZCodeReviewObservations`, `FakeZCodeReportTemplate`, `ClearProviderBarrier`, `WaitForBarrier`, `ReleaseProviderBarrier`, `LogFakeProviderPanic`, `CommandEnvelope*`, `CurrentCommandResultContractURI`, `ReadE2EConfig`, `ReadRuntimeDiagnosticLog`, `AssertRuntimeDiagnosticStatus`, `DumpRuntimeDiagnostics`, `AssertNoProjectProviderLocks`, `AssertSuccessfulConcurrentReview`) (`cli_integration_test.go`, `runs_list_integration_test.go`) | `internal/testsupport/binaryfixture` | All `4` `test/integration/*` packages and `test/e2e` |
| `LiveEvidenceReport` (`live_evidence_fixture_test.go`) | `internal/testsupport/binaryfixture` | `releasefixture` (`verified_workflow_integration_test.go`), `cockpit` (`observation_mode_integration_test.go`) |
| Attached MCP session harness (`CoordinationMCP`, `StartCoordinationMCP`) (`coordination_integration_test.go`) | `internal/testsupport/binaryfixture` | `releasefixture`, `recovery`, `qualification`, `cockpit`, `test/e2e` (`vm_qualification`) |
| Qualification & ZCode login fixtures (`QualificationIsolationFixture`, read-only-home `NewQualificationIsolationFixture`, `ZCodeLoginFixture`, `NewZCodeLoginFixture`, `LoginFixtureCLI`, `HasFixtureReason`, `ReadReasonMessages`) (`qualification_fixture_test.go`, `cli_integration_test.go`) | `internal/testsupport/binaryfixture` | `qualification`, `recovery`, `releasefixture` |
| Cockpit runs, context-ref & observed-review helpers (`RunsFixture`, `RunsPathOnly`, `CommitReviewTarget`, `DecodeRuns`, `GitText`, `InterruptQueuedReview`, `KillReviewAtBarrier`, `AmbientDocument`, `ContextRefsFlags`, `ContextRefsReport`, `ContextRefsSentinel`, `ContextRefsSequence`, `ScanSentinels`, `ObservedReviewSetup`, `ObservedReviewScenario`) (`runs_list_integration_test.go`, `context_refs_integration_test.go`, `observed_review_integration_test.go`) | `internal/testsupport/binaryfixture` — **except** `withAmbient` (which sets `"AQUARIUM_CONTEXT"` and stays in `*_test.go` inside `test/integration/cockpit` and `test/e2e` `haepari_evidence` to satisfy `TestAmbientContextAccessIsConfined`) | `cockpit`, `test/e2e` (`haepari_evidence`, `readcost`) |
| Explicit-root masking helpers (`explicitRootMask`, `explicitRootReadArguments`, `explicitRootSameResult`) (`project_root_integration_test.go`) | `test/integration/cockpit/project_root_integration_test.go` | `cockpit` only |
| Release-fixture local helpers (`contextFixtureFiles`, `checkGuardedMCPReview`, `verifyConsumerContent`, `assertMixedBlockedResume`) | `test/integration/releasefixture/*_test.go` | `releasefixture` only |

## Task breakdown and acceptance checks

Execute `TASK-127` through `TASK-131` sequentially; each Task leaves the
repository compiling cleanly across all build tags and passing `make test-prepare`.

### `TASK-127`: Shared binary-fixture and parameterized fake-provider harness (`internal/testsupport/binaryfixture`)

- **Scope**:
  - Create `internal/testsupport/binaryfixture` (`//go:build darwin && arm64`)
    owning `SharedBinary(t)`, `BuildIsolatedBinary(t)`, `CleanupSharedAssets()`
    (`DF-029`-compliant `sync.Once` lifecycle without capturing caller
    `*testing.T`), once-seeded `.zcode/v2/{setting,credentials}.json` and
    `.grok/auth.json` inside `<binary>.native-home` (without pre-seeding
    `.mulgae/home/AGENTS.md`, and failing closed via `t.Fatalf` when
    `MULGAE_E2E_BINARY` lacks an existing `<binary>.native-home` directory),
    read-only `IntegrationNativeHome(t, binary)`, `go.mod`-walking
    `RepositoryRoot(t)`, `EnsureFakeZCodeMaster()`,
    `EnsureFakeHerdrCoreMaster()`, and new `EnsureFakeGrokMaster()` (`Nlink == 1`
    per-fixture copies).
  - Relocate `test/e2e/testdata/{zcode,herdr,grok}` to
    `internal/testsupport/binaryfixture/testdata/{zcode,herdr,grok}`, extending
    `testdata/grok/main.go` to read optional `<executable>.fixture.json`
    (`qualification_mode`, `review_mode`) before compile-time defaults, and
    remove the per-call `.grok/auth.json` write from
    `NewQualificationIsolationFixture`.
  - Update [test/vm/prepare.py](../../test/vm/prepare.py) (extracting the
    production-input path filter predicate so
    `internal/testsupport/binaryfixture/` is excluded from `production_inputs`,
    and adding `internal/testsupport/binaryfixture/**/*.go` to `overlay` and the
    `source/` target-path mapping) and
    [test/vm/contract_test.py](../../test/vm/contract_test.py) (asserting direct
    predicate exclusion of `internal/testsupport/binaryfixture/...`, absence
    from `receipt["production_inputs"]`, and staging of
    `source/internal/testsupport/binaryfixture/testdata/herdr/main.go`).
  - Export the shared subprocess, `CoordinationMCP`, qualification/login,
    `LiveEvidenceReport`, and cockpit runs/observation helpers from Table 4
    while keeping `"AQUARIUM_"` literals out of non-`_test.go` files
    (`TestAmbientContextAccessIsConfined`).
  - Move `TestBuildHelpersReuseCompilerCacheAndIsolateMutableOutputs` and
    `TestCurrentCommandResultContractAuthority` into
    `internal/testsupport/binaryfixture/build_helpers_test.go`, adding unit
    controls proving `SharedBinary` single-link reuse, fail-closed missing
    `<binary>.native-home` on `MULGAE_E2E_BINARY`, `EnsureFakeGrokMaster`
    `Nlink == 1` + `grok.fixture.json` mode switching, and `CleanupSharedAssets`
    temp-root removal.
  - Wire existing `test/e2e` callers onto `internal/testsupport/binaryfixture`
    as a thin drop-in delegation before moving scenario files in `TASK-128`–`TASK-130`.
- **Verification**:
  - `./dev go test -p 1 -race -count=1 ./internal/architecture ./internal/testsupport/binaryfixture`
  - Focused `-race` smoke checks in `./test/e2e` (`TestIntegrationSelectiveRecoveryRetainsArtistRasterObservation`, `TestIntegrationQualificationBlockedArtistExcludesPNG`)
  - `make test-vm-contract` and `make test-vm-driver-compile`
  - Untagged `./dev go vet ./...` plus all `11` `-tags` `go vet` sets (`releasecheck`, `live_e2e`, `live_e2e live_grok`, `liveprovider`, `live_zcode_herdr`, `live_herdr`, `mcpclientcheck`, `mcpclientcheck requirementsclientcheck`, `vm_qualification`, `haepari_evidence`, `readcost`) + `make fmt-check` + `golangci-lint` + `git diff --check`.

### `TASK-128`: Extract `test/integration/releasefixture` and `test/integration/recovery` and update `make test-release` guards

- **Scope**:
  - Create `test/integration/releasefixture` (`TestMain` calling
    `binaryfixture.CleanupSharedAssets()`) and move the `9` release-fixture
    `TestIntegration*` tests (`#01`–`#09` in Table 1, replacing
    `filepath.Abs("../..")` in `context_integration_test.go` with
    `binaryfixture.RepositoryRoot(t)`), the `3` `TestVerifiedConsumer*` unit
    tests (`#U03`–`#U05` in Table 2), the frozen
    `test/e2e/testdata/verified-consumer` fixtures (read via relative
    `testdata/verified-consumer/*.json`), and their local helpers. Enable
    `t.Parallel()` on the `8` eligible scenarios (`#01`, `#03`–`#09`), keeping
    `#02`
    (`TestIntegrationIsolatedReleaseFixtureCancelsLiveReviewWithoutReplay`)
    serial.
  - Create `test/integration/recovery` (`TestMain` calling
    `binaryfixture.CleanupSharedAssets()`) and move the `5` non-release
    selective-recovery `TestIntegration*` tests (`#10`–`#14` in Table 1,
    splitting `#10` `TestIntegrationSelectiveRecoveryRetainsOwnedRequirements`
    out of `selective_recovery_checkpoint_test.go` and replacing `#11`'s
    pre-resume `go build` with a `grok.fixture.json` update). Enable
    `t.Parallel()` on `#10`, `#11`, `#13`, and `#14`, keeping `#12`
    (`TestIntegrationSelectiveRecoveryTerminalAndCoordination`) serial.
  - Add `-parallel 8` to [Makefile](../../Makefile) `test-int` (placed after
    `test -p 1 `) and `test-release`, update `Makefile` line `148`
    (`test-release`) and
    `TestMakefileReleaseGateSupportsTemporaryBaseWithSpaces`
    ([architecture_test.go](../../internal/architecture/architecture_test.go)
    line `952`) from `./test/e2e` to `./test/integration/releasefixture`
    (retaining the exact `9`-scenario `-run` regex and its negative check
    against `TestIntegrationSelectiveRecoveryRetainsOwnedRequirements`), and
    update focused command/path references for the moved `releasefixture` tests
    and `testdata/verified-consumer/` in
    [implementation-tips/README.md](../implementation-tips/README.md)
    (`TestIntegrationIsolatedReleaseFixtureGuardedAdmission`,
    `TestVerifiedWorkflowFrozenConsumers`).
- **Verification**:
  - Temporary red-check control confirming `TestMakefileReleaseGateSupportsTemporaryBaseWithSpaces` fails if `./test/integration/releasefixture` or any of the `9` scenario names drifts.
  - `./dev go test -p 1 -parallel 8 -race -count=1 ./internal/architecture ./test/integration/releasefixture ./test/integration/recovery`
  - `make test-release` (verifying `internal/releasecheck` + all `9` scenarios via `MULGAE_E2E_BINARY` against `./test/integration/releasefixture`)
  - `make fmt-check` + `golangci-lint` + `git diff --check`.

### `TASK-129`: Extract `test/integration/qualification` with parameterized fake-Grok reuse and 50-subtest parallelism

- **Scope**:
  - Create `test/integration/qualification` (`TestMain` calling
    `binaryfixture.CleanupSharedAssets()`) and move the `9` qualification,
    login, heartbeat, prior-state, and lock-contention `TestIntegration*` tests
    (`#15`–`#23` in Table 1) from `qualification_fixture_test.go` and
    `cli_integration_test.go`.
  - Ensure `NewQualificationIsolationFixture` uses `SharedBinary(t)`, read-only
    `IntegrationNativeHome(t, binary)` (with zero `.grok/auth.json` writes), and
    copied `EnsureFakeGrokMaster()` + `grok.fixture.json` (eliminating all `54`
    fake-Grok `go build` calls in this package).
  - Enable `t.Parallel()` on the `6` eligible top-level tests (`#15`, `#16`,
    `#17`, `#19`, `#20`, `#21`) and on all `50` independent subtests inside
    `TestIntegrationQualificationIsolationCLIAndMCP` (`#15`, keeping per-subtest
    `NewQualificationIsolationFixture` isolation under `-parallel 8`), while
    keeping `#18` (`TestIntegrationQualificationAdapterTimer`), `#22`
    (`TestIntegrationIndependentProcessesDoNotShareProviderLocks`), and `#23`
    (`TestIntegrationPublicationLockCancellationPreservesTypedFailureAndArtifacts`)
    serial, and update the focused `TestIntegrationPriorStateCLIAndMCP` command
    example in [implementation-tips/README.md](../implementation-tips/README.md)
    to `./test/integration/qualification`.
- **Verification**:
  - Deterministic build-counter proof in `binaryfixture` / `qualification` confirming `1` `mulgae` build and `1` fake-Grok master build across the package run.
  - `./dev go test -p 1 -parallel 8 -v -race -count=1 ./test/integration/qualification`
  - `./dev go test -p 1 -race -count=1 ./internal/architecture` + `make fmt-check` + `golangci-lint` + `git diff --check`.

### `TASK-130`: Extract `test/integration/cockpit` and purify `test/e2e` as the live / external-gate package

- **Scope**:
  - Create `test/integration/cockpit` (`TestMain` calling
    `binaryfixture.CleanupSharedAssets()`) and move the remaining `9` offline
    `TestIntegration*` tests (`#24`–`#32` in Table 1) plus
    `project_root_integration_test.go`. Enable `t.Parallel()` on the `6`
    eligible tests (`#27`–`#32`), keeping `#24`
    (`TestIntegrationIsolatedReleaseFixtureObservationMode`), `#25`
    (`TestIntegrationObservedReviewBinary`), and `#26`
    (`TestIntegrationIsolatedReleaseFixtureRunsList`) serial, and keeping
    `withAmbient` inside `*_test.go` (`cockpit` and `test/e2e`
    `haepari_evidence`).
  - Purify `test/e2e`: verify zero `func TestIntegration` declarations remain
    in `test/e2e`, keep `live_helpers_test.go` (`13` `TestLive*` unit tests)
    and all `12` build-tagged live/VM/evidence/readcost tests (`Table 3`) intact
    in `test/e2e` wired to `internal/testsupport/binaryfixture`.
  - Add an architecture guard in `internal/architecture/architecture_test.go`
    asserting that `test/e2e` declares zero `TestIntegration*` functions in
    untagged files so offline binary integration tests cannot silently regress
    back into `test/e2e`, and update the remaining focused offline command
    examples in [implementation-tips/README.md](../implementation-tips/README.md)
    (`TestIntegrationIsolatedReleaseFixtureObservationMode`,
    `TestIntegrationContextRefsBinary`, `TestIntegrationHaepariLockAttribution`)
    from `./test/e2e` to `./test/integration/cockpit`.
- **Verification**:
  - Confirm `Makefile` `test-int` `go list` filter selects the exact `12`
    packages (`8` internal: `internal/adapters/{filesystem,gittarget,process}`,
    `internal/app/{publication,review,reviewrun}`, `internal/composition`,
    `internal/entrypoint/mulgae` + `4` `test/integration/*`) and excludes
    `github.com/irootkernel/mulgae/test/e2e`.
  - `./dev go test -p 1 -parallel 8 -v -race -count=1 ./internal/architecture ./test/integration/cockpit ./test/e2e`
  - Untagged `./dev go vet ./...` plus all `11` `-tags` `go vet` sets (`releasecheck`, `live_e2e`, `live_e2e live_grok`, `liveprovider`, `live_zcode_herdr`, `live_herdr`, `mcpclientcheck`, `mcpclientcheck requirementsclientcheck`, `vm_qualification`, `haepari_evidence`, `readcost`) + `make test-vm-driver-compile` + `make test-vm-contract` + `./dev go test -tags readcost -count=1 ./test/e2e -run '^$'` + `./dev go test -tags haepari_evidence -count=1 ./test/e2e -run '^$'`
  - `make fmt-check` + `golangci-lint` + `git diff --check`.

### `TASK-131`: Integrated candidate verification, timing evidence, documentation promotion, and dossier closeout prep

- **Scope**:
  - Execute the complete deterministic and release verification matrix on the
    integrated candidate:
    - `gaori run offline` (`make test-offline`: `test-prepare`, `test-unit`,
      `test-int` across all `12` integration packages under `-parallel 8`)
    - `gaori run release` (`make test-release`)
    - `./dev go test -tags readcost -v -count=1 ./test/e2e` (`DF-034` observer
      CPU budget check unaffected)
    - `make test-vm-driver-compile` and `make test-vm-contract`
    - All `11` `GATE-001` tests, all `19` `GATE-002` tests, all `8` historical
      compatibility corpus families (inherited `TMPDIR` and symlinked parent),
      unchanged `internal/builtin/assets/CHECKSUMS.sha256`
      (`57ecd3c8e036a12e38fe6c24ac8ca52af9e59f9a007e7a16623350612d9e7e58`), and
      untagged `./dev go vet ./...` plus all `11` `-tags` `go vet` sets and
      `golangci-lint`.
    - Verify post-run host cleanliness (`ps` check for zero stray `mulgae` or
      test `herdr-core` processes, untouched operator `default` `herdr-core`,
      and zero leaked `review-ns-*` or `/private/tmp/mgh-<uid>/*` directories).
    - Because `EPIC-025` is a pure test-harness and package-boundary refactor
      with zero production runtime changes, live-provider campaigns
      (`make test-e2e`, `make test-grok`, `make test-mcp-clients`) follow the
      `EPIC-015` development-verification policy (execute `make test-e2e` only
      if explicitly authorized by Master, and disclose any unexecuted live
      gates transparently without claiming new live-provider certification).
  - Record matched before/after stage and per-package timings (`make test-offline`,
    `test-unit`, `test-int` per package, `make test-release`), package layout,
    read-only `SharedBinary` `nativeHome` rules, `.fixture.json` fake-Grok
    rules, `t.Parallel()` (`-parallel 8`) vs serial criteria, and `DF-028` /
    `-p 1` boundary in
    [development-verification.md](../implementation-tips/development-verification.md),
    [implementation-tips/README.md](../implementation-tips/README.md)
    (verifying all focused `test/integration/*` and `testdata/verified-consumer`
    command/path references updated in `TASK-128`–`TASK-130`), and
    [architecture/README.md](../architecture/README.md) (`Package map` split
    between `test/integration/*` and `test/e2e`).
  - Prepare `EPIC-025` handoff for Master's explicit acceptance (holding final
    dossier deletion and `Completed` status transition until Master's explicit
    Epic acceptance per `AGENTS.md` and roadmap rules).
- **Verification**:
  - `gaori run offline` (`exit 0`), `gaori run release` (`exit 0`), `-tags readcost` (`exit 0`), `make test-vm-driver-compile` (`exit 0`), `make test-vm-contract` (`exit 0`), untagged + `11`-tag `go vet` matrix (`exit 0`), Markdown relative-link & heading-anchor check (`0` errors), and `git diff --check` (`exit 0`).
