# Implementation and release guidance

## Requirements

- macOS on Apple silicon for the complete release gate
- The exact development Go and Python versions in `tools/toolchains.env`
- Git
- a ZCode app bundle with a current Z.AI Individual Coding Plan connection for
  the mandatory live tests, plus an authenticated Grok installation for
  `make test-grok`

Grok provider execution requires CLI 1.0.89 or newer and an available
`herdr-core` (`hc` / `herdr-core`) runtime. Version 1.0.89 is the minimum and
latest release verified for Mulgae's isolated `herdr-core` terminal runtime
contract; later versions remain eligible as `newer_than_verified` and require
current qualification.

ZCode uses `herdr-zcode` 0.2.0 or newer with `herdr-core` and Desktop
3.18.2 or newer. The verified companion and Desktop releases are 0.2.0 and
4.0.0. Later versions remain eligible as `newer_than_verified` and require
current qualification.

See [development toolchains](toolchains.md) for explicit installation, executable
selection, command usage and version upgrades. Run `make toolchain-check` before
verification.

## Verification simplification

[EPIC-015](../roadmap/README.md#epic-015-development-verification-simplification),
[EPIC-024](../roadmap/README.md#epic-024-test-pyramid-realignment-production-seams-and-live-e2e-hardening),
and [EPIC-025](../roadmap/README.md#epic-025-offline-integration-package-splitting-shared-fixture-binaries-and-bounded-parallelization)
delivered the [development verification policy](development-verification.md),
subsequently aligned with the unified two-axis [`TESTING.md`](../../TESTING.md)
contract (`make test` and `make test-deploy`, retiring `make test-offline`),
proportional verification guidance, shared immutable CLI test assets, lazy
per-schema JSON Schema compilation (`DF-034`), internal `composition` in-process
testing seams, `internal/testsupport/binaryfixture` package-shared `mulgae` and
`.fixture.json`-parameterized fake-provider binaries, the four domain
`./test/integration/{releasefixture,recovery,qualification,cockpit}` packages
with bounded intra-package `t.Parallel()` (`-parallel 8` alongside `-p 1`),
`DF-037` live scenario failure preservation, and assertion simplification.
`./test/e2e` retains only offline `TestLive*` unit tests and build-tagged
live, VM, evidence, and read-cost gates.

## Local checks

The routine complete development gate is:

```bash
make test
```

It runs `test-prepare` (strictly read-only on tracked files: `test-toolchain`,
`make fmt-check`, `go mod verify`, `golangci-lint --allow-parallel-runners`,
default plus 10 build-tagged `go vet` configurations, and `internal/architecture`
guardrails), hermetic network-free `test-unit` and `test-int` (`NO_NETWORK_ENV`),
and `test-e2e` (`test-e2e-system`: `make test-release`, VM contract and driver
compilation checks, live Haepari review-coordination check, independent live
ZCode capability certification, and one core exact-binary two-role live review
`TestE2EZCodeGrokReviewAggregation` for ZCode). The live review routes `logic`
and `security` to ZCode concurrently, accepts one Markdown report from each role
without repair or structured extraction, and requires Mulgae to publish one
complete reports-only review. Each role must reproduce a fresh marker stored
only in its original source file, never the objective, so a report that merely
claims it could not read the target does not certify original-source access.

At Epic or Initiative closeout and version release verification, run the
disjoint heavy deploy gate after `make test`:

```bash
make test-deploy
```

`make test-deploy` runs `test-deploy-int` (`TestReadCostMeasurement` under
`-tags=readcost` and `NO_NETWORK_ENV`) followed by `test-deploy-e2e`
(`test-zcode-extended`, `test-grok` including `test-herdr`, and
`test-mcp-clients`) serially in `unit -> int -> e2e` order.

Live CLI fixtures resolve startup `PATH` entries to physical directories,
drop unusable entries, and keep the first occurrence of each directory in
lookup order. The ZCode prerequisite check uses the same path preparation
as the Mulgae subprocesses.

`make test` and `make test-deploy` reject `MULGAE_TEST_INSTALLED_BINARY`,
`MULGAE_TEST_SOURCE_COMMIT` and `MULGAE_TEST_PREPARED_MANIFEST` overrides.
Separately authorized [sealed guest owning targets](../../test/vm/README.md)
require all three together and record the supplied source label plus executable
and manifest SHA-256. A source label alone cannot relabel a worktree build;
the sealed request remains responsible for candidate provenance.

`test-prepare` never mutates tracked files: use `make generate` explicitly when
updating canonical embedded assets and `make fmt` to format Go files (`make fmt-check`
checks formatting without rewriting files).

The mandatory live gate uses its existing bounded whole-review retry helper.
The separately authorized EPIC-008 requirements demonstration must use one
start outside that helper and outside Make's `^Test(E2E|Live)` selection. Persist
its exact request, binary/source/input identity and admitted budget before the
native effect; an uncertain result permits only reconciliation of that operation.

For task-owned verification, `MULGAE_E2E_FUNCTIONAL_EVIDENCE_DIR` may name an
existing canonical mode-`0700` directory. The mandatory helper writes exclusive
per-attempt start, terminal and, when P2 exists, publication metadata there,
preserving failed attempts, actual exits, typed reasons, source/binary digests
and invocation counts.
It exports no objective, provider transcript or diagnostic prose. With the
variable unset, the helper's execution and retry policy is unchanged.

Live E2E scenarios preserve per-scenario mode-`0700` project directories under
`MULGAE_E2E_PROJECT_ROOT` (`<seq>-<sanitized-test-name>`) or under a temporary
root that `t.Cleanup` removes only when `!t.Failed()`, logging the preserved
path and a credential- and prose-screened `.mulgae/` failure summary on
requirement verdict failures (`DF-037`). See
[development verification policy](development-verification.md#live-e2e-failure-preservation-and-offline-helper-contract-df-037).

Vulnerability scanning is separate from `make test` and `make test-prepare`.
Run it manually with the module's declared tool:

```bash
make vuln-check
```

The scan reports findings independently of the test gate. Passing `make test`
does not establish that the vulnerability scan passes.

Independent live capability certification failures preserve the exact request,
nonempty version/capability stdout and stderr, and process exit metadata in a
private `mulgae-capability-failure-<family>-*` temporary directory. The failure
log prints that directory; the secure writer drops credential-bearing streams.
These diagnostics survive fixture cleanup and are local evidence, not published
review artifacts. `launches=2` means version plus capability, not two retries.
Inspect this evidence before attributing a binding mismatch to provider load or
to a Mulgae decoder defect; successful reruns alone do not establish stability.
The mandatory `make test-e2e` capability filter also runs the offline checks for
private evidence permissions, credential screening, and failure guidance.

Smaller targets are available while iterating:

```bash
make test-prepare
make test-unit
make test-int
make test-release
make test-e2e
make test-e2e-system
make test-deploy-int
make test-deploy-e2e
make test-zcode-extended
make test-herdr
make test-grok
make test-mcp-clients
```

`make test-release` first installs the production binary with only the public
version and revision link flags and checks that exact installed artifact through
`internal/releasecheck`. It separately builds an isolated live-source
fixture with the test-only native-home override. The fixture exercises original-source admission, lifecycle and verified reads
with read-only CLI/MCP project-context parity without reading the operator's real
home; it is not the installed release
artifact and does not replace the releasecheck evidence.

For guarded-admission changes, run
`TestIntegrationIsolatedReleaseFixtureGuardedAdmission` in `./test/integration/releasefixture` against
the isolated release fixture. It checks independent CLI/MCP project binding,
provider-free preflight and no-change, guarded foreground and start/await
execution, distinct repeated starts, rejection of retired selectors/guards
before providers, and integrity failures after a process restart.
`make test-release` includes this fixture. It uses a fake provider and does not
replace mandatory live gates.

`TestIntegrationSelectiveRecoveryRequirements` uses the same isolated binary to
publish an incomplete staged review with six requirements, then resume only the
two failed roles through CLI and attached MCP. It checks provider-free preflight,
the exact inherited input, attempt lineage, and matching public requirement
content. Scripted provider failures exercise recovery without live accounts.

`make test-herdr` runs the live isolated `herdr-core` terminal runtime
verification suite (`-tags=live_herdr ./internal/adapters/herdr`) against a
temporary Mulgae-owned `herdr-core` session without ever contacting the
operator's `default` `herdr-core` daemon.

`make test-grok` builds the exact current release binary, runs `make test-herdr`
and independent live Grok capability certification, and runs the release-binary
Grok review suite (`TestE2EGrokReleaseBinaryReview`) through the isolated
`herdr-core` terminal runtime. It verifies `--workspace` review with same-provider
shell-free structured extraction, `--stage` (index) and `--commit` reviews under
all five `B-1` Bash-gate controls, retained-error/interrupt immediate
`herdr-core` teardown, and long-lived MCP-mode (`mulgae mcp`) teardown while the
MCP server stays alive. Source markers, original source/Git, `~/.grok/auth.json`
and executable SHA-256 digests, empty `/private/tmp/mgh-<uid>`, removed runtime
roots, and `/bin/ps -axww -E` snapshots prove zero leaked Mulgae daemons/holders/
watchdogs/panes and untouched operator `default` `herdr-core` processes. The
target retains a private physical temporary directory so a failure cannot erase
an uncertain process's protection files. It uses `MULGAE_E2E_GROK_EXECUTABLE`
when set and otherwise discovers `grok` on `PATH`. The target requires an
already authenticated installation and `herdr-core`, does not modify native Grok
configuration, and is the standalone Grok live provider gate outside
`make test-e2e`.

`make test-mcp-clients` is a registration-only local compatibility check and is
not part of `make test`. It builds the exact current Mulgae binary, isolates client
configuration in temporary directories, verifies that installed Codex can
initialize Mulgae as a required MCP server, validates the observable Codex
`mcp get mulgae --json` fields, and verifies that installed Claude Code reports
the server as connected. The Codex check preserves an absent `required` field
as unobserved rather than interpreting it as `false`. Override client paths with
`MULGAE_MCP_CODEX_BINARY` and `MULGAE_MCP_CLAUDE_BINARY`. The installed-client
check does not expose or assert either client's discovered tool catalog. It also
does not invoke a model or provider, mutate user client configuration, or prove
a live review; deterministic MCP tests cover tool discovery, calls, resources,
progress, and cancellation.

`make test-mcp-requirements-clients` is the separate opt-in public-read check.
It reuses that build recipe with both `mcpclientcheck` and
`requirementsclientcheck` tags. Codex uses its native app-server MCP tool/resource
APIs on an ephemeral thread without starting a model turn. Claude uses existing
authentication and its configured default model to call only the allowed public
context/inspection/page tools; the invocation supplies no model or effort
override and permits no Mulgae review/start/cancel/preflight call. It therefore
has model/client effects even though its Mulgae reads call no provider.

The check compares every requirement page and its receipt/counts/origins with
independent CLI reads. Codex resource bodies must also match each CLI-verified
item's declared content digest and byte length. Claude's native event stream
must correlate each permitted tool use with its real public result; final model
text alone is insufficient. The selected Claude route certifies metadata pages,
not native resource reads. Neither route certifies a long await or a release
lifecycle. The preliminary paths were exercised with Codex 0.164.0 and Claude
Code 2.1.312; connection minimums do not promise these client-specific APIs.

By default the new check creates isolated provider-free no-change publications.
For the authorized same-result certification, `MULGAE_MCP_REQUIREMENTS_FIXTURE`
may name a private JSON pointer containing `project_root`, `run_id`,
`project_binding` and `publication_receipt` for the existing publication.
With that pointer, the check only reads the existing publication.
`MULGAE_MCP_CLIENT_EVIDENCE_DIR` retains compact native
call/page metadata when requested; it contains no client transcript. Keep all
fixtures and outputs task-owned and remove unused builds after their last reader.

Release evidence for the lifecycle workflow additionally requires separately
authorized, exact-client model runs against an isolated or read-only project
target. Each supported client must discover all three lifecycle tools, call one
`start_review`, keep one `await_review` pending through a meaningfully long live
review, and inspect the exact terminal run. The client event stream must show no
assistant/model message or second tool call between the await start and its
terminal result. Host-rendered progress events are permitted observation and do
not count as model turns. Record client versions, target SHA-256, invocation and
run identities, elapsed await behavior, publication/coverage state, and finding
count without committing client transcripts or `.mulgae/` artifacts.

The integrated review fixture uses independently maintained consumer
decoders and frozen response projections under `test/integration/releasefixture/testdata/verified-consumer/`.
Keep these fixtures outside the producer generators: changing a public envelope
must require a deliberate consumer compatibility decision. The release fixture
connects project lookup, original-source admission, one start/await pair,
coherent inspection and complete report/evidence reads. It checks no-change
provenance, source selection identity and absence of source archives. Frozen
historical projections preserve their original envelopes; the owning query
tests establish historical artifact integrity. Current envelopes pass through
an independently updated consumer, including command-result v27, preflight v14
and live-source/source-evidence capabilities.

For actual client checks, use invocation-only MCP configuration and existing
authentication with a disposable project. A transparent stdio recorder may
capture discovery and request/response boundaries without changing messages.
Combine that protocol evidence with the client's own timestamped event stream;
protocol logs alone cannot prove that the model remained idle during await.
Record resource access separately when a client exposes tools but no resource
reader. The native CLI fallback does not certify that client's resource support.

### Optional Gaori evidence compression

Gaori can wrap long or noisy local test commands so coding agents and developers
can inspect bounded summaries before opening complete logs. It does not replace
the Make targets above or change their pass/fail result.

Use the locally installed Gaori without enforcing a specific version. Portable
configuration lives in the tracked `.gaori/tester.yaml`; evidence and
machine-local state remain ignored below `.gaori/`. The repository configuration
defines these commands:

| Command ID | Wrapped command | Parser | Tags | Timeout |
|---|---|---|---|---:|
| `prepare` | `make test-prepare` | `generic` | `go`, `prepare`, `static`, `test` | 3,600s |
| `unit` | `make test-unit` | `go-test` | `go`, `test`, `unit` | 6,000s |
| `integration` | `make test-int` | `go-test` | `go`, `integration`, `test` | 6,000s |
| `release` | `make test-release` | `generic` | `go`, `release`, `test` | 1,800s |
| `e2e-system` | `make test-e2e-system` | `generic` | `e2e`, `go`, `live`, `system`, `test` | 7,200s |
| `e2e` | `make test-e2e` | `generic` | `e2e`, `go`, `live`, `test` | 7,200s |
| `full` | `make test` | `generic` | `full`, `go`, `live`, `test` | 25,200s |
| `zcode-extended` | `make test-zcode-extended` | `go-test` | `deploy`, `e2e`, `go`, `live`, `test`, `zcode` | 7,200s |
| `grok` | `make test-grok` | `go-test` | `deploy`, `e2e`, `go`, `grok`, `live`, `test` | 6,000s |
| `mcp-clients` | `make test-mcp-clients` | `go-test` | `deploy`, `e2e`, `go`, `mcp`, `test` | 1,800s |
| `deploy-int` | `make test-deploy-int` | `go-test` | `deploy`, `go`, `integration`, `test` | 3,600s |
| `deploy-e2e` | `make test-deploy-e2e` | `generic` | `deploy`, `e2e`, `go`, `live`, `test` | 15,000s |
| `deploy` | `make test-deploy` | `generic` | `deploy`, `full`, `go`, `live`, `test` | 18,600s |
| `diff-check` | `git diff --check` | `generic` | `git`, `quality` | 60s |

Use argv arrays for the wrapped commands and configure these RE2 redaction
patterns for derived evidence:

```yaml
redaction:
  patterns:
    - name: credential-assignment
      regex: '(?i)\b(authorization|api[_-]?key|token|secret|password)=\S+'
      replace: '$1=<redacted>'
    - name: bearer-token
      regex: '(?i)(Bearer)\s+\S+'
      replace: '$1 <redacted>'
```

Run a configured command from the repository root, for example:

```bash
gaori run unit
```

For a focused Go test that is not configured, select the parser explicitly:

```bash
gaori run --parser go-test --tag go --tag unit -- \
  ./dev go test -count=1 ./internal/app/reviewrun -run '^TestQualifiedPlanner'
```

Gaori emits no running heartbeat. A long period without console output can be
normal for the serialized race and live-provider targets. After a pass, use the
compact status and do not open logs by default. After a failure, inspect the
Markdown summary, structured summary, and bounded excerpts in that order. Open
only the necessary portion of the raw log when extraction is insufficient or
degraded: raw logs are preserved without redaction and may contain secrets.

If Gaori is unavailable, run the corresponding Make target directly and report
that evidence compression was unavailable. Never skip a required check because
its optional wrapper is unavailable.

## Review request compatibility controls

The request characterization tests keep literal expectations for CLI and MCP
behavior. They cover the 12,000-byte CLI and 4,096-byte MCP objective limits,
multibyte input, omitted and explicit roles, and competing invalid inputs.
Ordinary MCP admission checks the selector, requirements path, objective
encoding and byte count, and roles before parsing the binding. The backend
then checks ordinary objective controls and selector operands. Resume
admission checks objective encoding, byte count and controls before parsing
the binding. Raw UTF-8 validation applies to the objective field, so malformed
binding strings still produce `guard_invalid`.

Call counts distinguish tool admission failures from backend mapping errors.
Check asynchronous binding failures at `await_review` after the
`start_review` acknowledgement. Startup lease revalidation must precede
comparison with the caller's binding for both ordinary and resume requests.

`reviewrun.TestReviewRequestAdmissionCompatibility` checks configured selection,
artist defaults and overrides, repeated automatic selection, and ownership of
mutable input slices. Existing live-service no-change tests retain admission
and publication checks with zero provider qualification or review calls.
The startup and rejected-init controls cover incomplete tool configuration and
unambiguous JSON intent, including duplicate and mixed output flags. MCP identity
and lifecycle controls check the actual SDK-facing errors; result controls
measure encoded envelopes at, below and above both output limits.

The frozen verified-consumer fixtures remain independent decoder compatibility
samples. They do not freeze complete producer failure envelopes. Preserve those
fixtures and run the request/output controls alongside them. Characterization
establishes current behavior before movement; an intentionally changed behavior
needs a separately identified regression and its intended-behavior source.

Run each focused command on one physical line:

```sh
./dev go test -count=1 ./internal/entrypoint/mulgae -run '^TestReviewRequestTransportCharacterization$'
./dev go test -count=1 ./internal/entrypoint/mulgae -run '^TestReviewPolicyRepeatedResolutionCharacterization$'
./dev go test -count=1 ./internal/entrypoint/mulgae -run '^TestRejectedInitOutputModes$'
./dev go test -count=1 ./internal/entrypoint/mcp -run '^TestReviewToolTransportCharacterization$'
./dev go test -count=1 ./internal/entrypoint/mcp -run '^TestServePartialToolConfiguration$'
./dev go test -count=1 ./internal/entrypoint/mcp -run '^TestMCPRequestIdentityAdmission$'
./dev go test -count=1 ./internal/entrypoint/mcp -run '^TestMCPLifecycleAndResultBounds$'
./dev go test -count=1 ./internal/entrypoint/mcp -run '^TestReviewMappingDirectCompatibility$'
./dev go test -count=1 ./internal/composition -run '^TestMCPReviewRequestMappingCompatibility$'
./dev go test -count=1 ./internal/app/reviewrun -run '^TestReviewRequestAdmissionCompatibility$'
./dev go test -count=1 ./test/integration/releasefixture -run '^TestVerifiedWorkflowFrozenConsumers$'
./dev go test -count=1 ./internal/entrypoint/mulgae -run '^TestIntegrationHistoricalCorpusConsumers$'
```

## Status acquisition and failure selection controls

`runstatus.Service` acquires publication status before diagnostics. Test exact
root/run scope, original error identity, diagnostic-only fallback, unavailable
status, best-effort same-run coordination enrichment of committed reads, and
session-bound summary merging. Missing, corrupt, unsupported, unreadable or
mismatched supplementary diagnostics must not fail a valid committed P2 read.
Diagnostic projection eligibility remains a transport decision: CLI
accepts pending/running diagnostic-only status; MCP requires a completed failed
or cancelled record. A shared use case must not narrow CLI or widen MCP.

The literal operational precedence oracle is:

| Rank | Classes |
|---|---|
| 7 | internal |
| 6 | security policy |
| 5 | artifact |
| 4 | cancellation |
| 3 | configuration |
| 2 | provider unavailable, timeout, authentication, quota, rate limit |
| 1 | invalid provider output |
| 0 | unknown/default |

Use this literal ordering for all unequal-class pairs in both orders and retain
the first observation for equal-ranked ties. Do not calculate expected ranks
through the reducer being tested. Include parent-before-cause ties, nested
joins, ordinary/typed wrappers, raw leaves, empty multi-unwrap and nil
single-unwrap. CLI raw fallback is suppressed beneath a typed single cause;
each joined child is independent. MCP ignores raw leaves. Preparation,
diagnostic-persistence and invocation lifecycle controls must still exercise
their specialized public projections.

CLI status uses missing-only semantics at all three branches: publication
absence before diagnostic fallback, diagnostic absence after sole publication
absence, and session diagnostic absence during noncommitted status enrichment.
Ordinary and typed artifact wrappers around a sole missing cause, single-child
joins and missing-only joins remain eligible. For each branch, test both join
orders with artifact/security/internal, raw, cancellation and deadline siblings.
Assert the complete JSON output and reasons, human stdout/stderr, exit, and
both diagnostic lookup counts. Preserve original causes in application tests.

The authorized correction intentionally changes these public outcomes:

- Every mixed publication error now preserves the original publication error
  without any diagnostic lookup. This replaces the earlier diagnostic success,
  diagnostic failure or diagnostic projection failure. Error-to-error changes
  can alter human output and public JSON failure fields: publication absence
  joined with security, followed by diagnostic artifact failure, changes from
  artifact/exit 7 to security/exit 8; publication absence joined with artifact,
  followed by diagnostic security failure, changes from security/exit 8 to
  artifact/exit 7.
- After sole publication absence, mixed diagnostic failure now reports that
  diagnostic error instead of the earlier publication error. Reasons and exits
  may change, including artifact 7 to security 8 or internal 10.
- Mixed session diagnostic enrichment failure now returns status_failed or
  human failure instead of successful status_read/exit 0.
- Some mixed cases keep identical sanitized output and exit despite corrected
  causal handling. A cancellation sibling does not universally mean exit 9:
  raw missing leaves, typed artifact wrappers and protected siblings still
  participate in the existing precedence reducer.

`TestStatusMissingErrorCharacterization` recorded the previous three CLI
branches before extraction. Its mixed-security expectations changed under the
approved correction; the pre-change execution remains separate evidence.
`TestStatusStrictMissingOnlyRegression` was written and failed before repair,
then passed with the shared missing-only policy. Keep its pure-wrapper and
single-join controls. `TestStatusMixedPublicationFailureRegression` separately
covers both join orders when bypassed diagnostics would fail or return a valid
record for the wrong run ID. It checks the complete JSON/human output, exit and
zero diagnostic lookups against the predecessor's observed error-to-error
transitions. The correction preserves legitimate success, committed reads, MCP
behavior and the frozen verified-consumer fixtures.

DF-024 controls exercise malformed await/cancel IDs while a real session-local
invocation remains active, followed by a valid cancellation control. Generated
request-ID failures remain JSON-RPC internal errors before backend activity.
Encoded tool results exercise limit-1, limit and limit+1 directly and through
the actual SDK: 1 MiB normally, 32 MiB for inspect_review/list_findings. Every
SDK size invokes the backend once; oversized output fails after production.
Argument and incoming-frame limits remain separate.

Run each focused command on one physical line:

```sh
./dev go test -count=1 ./internal/entrypoint/mulgae -run '^TestStatusMissingErrorCharacterization$'
./dev go test -count=1 ./internal/entrypoint/mulgae -run '^TestStatusStrictMissingOnlyRegression$'
./dev go test -count=1 ./internal/entrypoint/mulgae -run '^TestStatusMixedPublicationFailureRegression$'
./dev go test -count=1 ./internal/entrypoint/mulgae -run '^TestG006OperationalFailureExitPrecedence$'
./dev go test -count=1 ./internal/app -run '^TestFailurePrecedenceIsExactAndClosed$'
./dev go test -count=1 ./internal/app -run '^TestFailureSelectionCompatibility$'
./dev go test -count=1 ./internal/app/runstatus -run '^TestStatusAcquisitionCompatibility$'
./dev go test -count=1 ./internal/app/reviewrun -run '^TestReviewPreparationClassificationDefersToDiagnosticPersistenceFailure$'
./dev go test -count=1 ./internal/composition -run '^TestMCPBackendGetRunFallsBackOnlyToSafeDiagnosticStatus$'
./dev go test -count=1 ./internal/composition -run '^TestMCPBackendGetRunMergesSessionBoundDiagnosticSummary$'
./dev go test -count=1 ./internal/composition -run '^TestMCPBackendGetRunReportsUnavailableDiagnosticIdentity$'
./dev go test -count=1 ./internal/composition -run '^TestMCPBackendGetRunPreservesSoleDiagnosticCancellation$'
./dev go test -count=1 ./internal/entrypoint/mulgae -run '^TestStatusDiagnosticEligibilityCompatibility$'
./dev go test -count=1 ./internal/entrypoint/mcp -run '^TestMCPLifecycleAndResultBounds$'
./dev go test -count=1 ./internal/entrypoint/mcp -run '^TestPublicToolErrorUsesFailurePrecedenceBeforeCancellation$'
./dev go test -count=1 ./internal/entrypoint/mcp -run '^TestMCPStatusFailureCharacterization$'
./dev go test -count=1 ./internal/composition -run '^TestMCPStatusAcquisitionCharacterization$'
./dev go test -race -count=1 ./internal/architecture -run '^TestProductionDependencyDirection$'
./dev go test -race -count=1 ./internal/architecture -run '^TestMCPContractProjectionOwnership$'
./dev go test -race -count=1 ./internal/architecture -run '^TestWireLeafDependencyDirection$'
```

Inspect new application imports directly for forbidden entrypoint, adapter and
OS dependencies. Current architecture tests complement this inspection; they
do not replace it. Keep both shared-leaf import allowlists and the historical
corpus unchanged.

## Cockpit observation read cost

`TASK-112` measured the reads that a cockpit observer polls. The harness is
`test/e2e/read_cost_measure_test.go` (build tag `readcost`):

```bash
env -u HAEPARI_HOME -u HAEPARI_LOCK_GRANT -u HAEPARI_PARENT_CONTEXT \
  PATH="<isolated haepari dir>:$PATH" \
  ./dev go test -tags readcost -timeout 60m -count=1 \
  -run '^TestReadCostMeasurement$' -v ./test/e2e
```

Each invocation runs the built binary under `env -i PATH=/usr/bin:/bin` from a
new temporary directory with `--project-root`. Each gets five warm-up runs and
thirty measured runs. CPU is the child's `ru_utime + ru_stime`. Percentiles are
nearest-rank.

- Population A: 120 offline reviews through the fake ZCode provider and the
  Haepari fixture. It has 95 committed runs across every target kind (5 of them
  incomplete), 5 live composites, and 10 failed, 5 cancelled, and 5 stale
  running diagnostic-only runs.
- Population B: A plus 1,000 older failed diagnostic-only runs written through
  the production runtime-diagnostics writer.
- Population C0: the `composite-legacy-v1` corpus case, which has a historical
  composite, a rerun child, and their source.
- Population C: C0 plus 1,000 empty valid publication sessions.

Context: Apple M5 Pro, macOS 27.0.1, APFS on an internal case-insensitive
volume, and the binary built from the `TASK-112` candidate. The machine was
shared, with load averages of about 9 to 13 before and after each population.
Fake-provider artifacts average 42,833 bytes per row. Verification cost grows
with artifact bytes, so real reviews cost more per row.

| Invocation | A CPU p50 / p95 ms | B CPU p50 / p95 ms | A wall p50 / p95 ms |
|---|---|---|---|
| `runs list`, project without `.mulgae` (fixed cost) | 1,227 / 1,749 | n/a | 898 / 1,568 |
| `status --run`, committed | 1,435 / 1,551 | 1,307 / 1,427 | 1,041 / 1,259 |
| `status --run`, live composite | 1,366 / 1,493 | 1,365 / 1,477 | 973 / 1,107 |
| `status --run`, running diagnostic | 1,335 / 1,409 | 1,375 / 1,485 | 935 / 1,068 |
| `runs list --limit 20`, first page | 1,389 / 1,561 | 1,456 / 1,641 | 1,003 / 1,229 |
| `runs list --limit 20`, cursor page | 1,558 / 1,689 | 1,787 / 1,937 | 1,162 / 1,362 |
| `runs list --limit 100` | 2,295 / 2,423 | 2,591 / 2,987 | 1,801 / 1,946 |
| `runs list --context-ref` (no match, reads every candidate) | 2,692 / 3,104 | 2,925 / 3,224 | 2,206 / 2,760 |

- Under the `TASK-112` baseline, every Mulgae read process spent about 1.2
  seconds of CPU before reading a run. `context` on an empty Git root cost the
  same, and `version` cost 12 ms, so the cost lay in the read commands' shared
  setup, not in the listing. (Replaced by `EPIC-024`'s lazy per-schema
  compilation below.)
- Above that fixed cost, one verified publication row costs 11.3 ms (A,
  `--limit 100` minus `--limit 20`, p50). Enumeration costs 66.8 ms per 1,000
  entries (B minus A, first page, p50). A non-matching `--context-ref` filter
  reads every candidate.
- On C, a `status` lineage hop scans every session. One hop costs 8.4 ms of CPU
  per 1,000 sessions (the source run, C minus C0, p50). The historical
  composite's `status` gained 203 ms (about 24 hops) and the rerun child's 152
  ms (about 18 hops). `runs list --limit 100` on C gained 101 ms for its three
  rows, and its p95 was 1,303 ms wall and 1,618 ms CPU.
- `status --run` on a live composite exited 10 when these figures were
  measured, because output validation rejected the `composite_attempts` member
  that only the committed v27 branch declared. Since `TASK-113` the read exits
  0, as a recorded defect correction. The read ran in full before validation,
  so its cost stands.

The budget allows one poll at most 2% of one core at its cadence: `status` at
most 200 ms at 10 seconds, and `runs list` at most 600 ms at 30 seconds. Under
the `TASK-112` baseline, every measured read exceeded its budget at A (N = 120)
because eager 118-schema compilation burned ~1.2 s of fixed setup CPU.

`EPIC-024` (`TASK-123` lazy per-schema compilation + `TASK-126` measurement
with `status` live-composite exit `0`) re-ran `TestReadCostMeasurement` on the
same hardware class (Apple M5 Pro, macOS 27.0.1, APFS internal case-insensitive
volume, load average 7.6–17.4, 43,018 artifact bytes per row):

| Invocation | A CPU p50 / p95 ms | B CPU p50 / p95 ms | A wall p50 / p95 ms |
|---|---|---|---|
| `runs list`, project without `.mulgae` (fixed cost) | 168.9 / 183.1 | n/a | 119.4 / 140.1 |
| `status --run`, committed | 196.2 / 209.5 | 206.2 / 241.0 | 144.1 / 173.3 |
| `status --run`, live composite (exit `0`) | 256.8 / 295.9 | 253.8 / 298.7 | 202.5 / 253.3 |
| `status --run`, running diagnostic | 198.8 / 236.6 | 237.8 / 278.8 | 162.0 / 207.2 |
| `runs list --limit 20`, first page | 253.2 / 289.5 | 306.8 / 373.2 | 211.3 / 277.0 |
| `runs list --limit 20`, cursor page | 394.3 / 473.5 | 490.6 / 576.9 | 321.3 / 442.3 |
| `runs list --limit 100` | 1,110.8 / 1,377.6 | 1,144.2 / 1,256.5 | 971.0 / 1,380.6 |
| `runs list --context-ref` (no match, reads every candidate) | 1,464.8 / 2,021.9 | 1,619.5 / 1,734.9 | 1,310.7 / 2,084.2 |

- Fixed read-command setup CPU dropped by `86.2%` (`1,227 ms` → `168.9 ms` p50;
  `1,749 ms` → `183.1 ms` p95).
- Unfiltered `runs list --limit 20` is now well within the `600 ms` budget at
  both A (`289.5 ms` p95) and B (`373.2 ms` p95, crossing extrapolated at
  `N ≈ 3,831`), as are cursor pages (`473.5 ms` A, `576.9 ms` B) and lineage
  `C runs list --limit 100` (`303.9 ms` p95 CPU, `273.1 ms` p95 wall).
- Per-row verified-read CPU is `10.7 ms` (A, `--limit 100` minus `--limit 20`,
  p50) and enumeration CPU is `53.6 ms` per 1,000 entries (B minus A, first
  page, p50).
- `status --run` dropped by ~7x (Population A committed `196.2 ms` p50 and
  running `198.8 ms` p50 are `<= 200 ms`, while four of six p50 cases reach
  `206.2`–`256.8 ms` and p95 reaches `209.5`–`298.7 ms` across A/B); high-limit
  `runs list --limit 100` (`1,110.8 ms` A p50) and non-matching
  `--context-ref` (`1,464.8 ms` A p50) also exceed the `600 ms` listing budget
  due to ~`169 ms` remaining fixed process startup CPU plus per-row verified
  reads (`10.7 ms/row`) ([DF-034](../deferred-feedback/README.md#deferred-feedback)).

### Haepari queue and holder join

A review allocates its run and opens runtime diagnostics with `running` before
it requests the Haepari review lock. While it is queued, `runs list` shows it
as a diagnostic row with `run_state: running`, `role_path_total`,
`role_path_completed`, and `role_path_failed` of 0, and `last_seq` 0. The row
cannot tell a queued review from an executing one. Only the holder join can:
Gul matches a queued Haepari request to a row by
`holder == "mulgae:" + session_id + ":" + run_id`. The holder is fixed when
the request is created and kept through replay and controller restart.
`TestIntegrationIsolatedReleaseFixtureRunsListHaepariQueue` checks it with the
Haepari fixture, and the `haepari_evidence` harness
(`TestHaepariQueueEvidence`) records it against an isolated Haepari v0.1.1
controller.

### Observed review scenario

`TestIntegrationObservedReviewBinary` observes a CLI review and an attached MCP
review, each with one explicit context ref, from new temporary directories
with only `PATH` set. A holder review on a second project, whose fake ZCode
provider waits until it is cancelled, keeps the `mulgae-review` lock, so each
observed review stays queued behind it: its row and status show
`run_state: running` and `last_seq` 0. The hold lasts until the test interrupts
the holder or the holder's run ends. Its provider waits until
cancelled, so without an interrupt its first invocation reaches the
60-minute provider timeout that `init` writes and the role fails
closed. Mulgae refuses a grant whose maximum hold does not exceed the
run deadline, which it derives from that timeout, plus the coordination
drain, so the grant outlasts the run. Both are far above the
observer cadence. The test then interrupts the holder, follows `status` to the
committed terminal document, takes the receipt from `inspect` because a status
document carries none, and checks that the terminal `source.revision` equals it.
It also checks the ref filters, the committed row, the MCP result frames, and
Gul's 12 consumer bodies on the root with two committed runs. It runs in
`make test-int` with the Haepari fixture and no cadence floors.

`TestObservedReviewEvidence` runs the same scenario under the
`haepari_evidence` tag against an isolated Haepari v0.1.1 controller, at the
observer cadence: `status` every 10 seconds and `runs list` every 30 seconds.
It checks the Haepari build's SHA-256, logs the scenario binary's SHA-256 and
`go version -m`, and logs each lock document, including the holder grant's
`max_hold_seconds` and `liveness_seconds`. `MULGAE_E2E_BINARY` selects a
prebuilt binary, which needs the `<binary>.native-home` directory and the
release-fixture native-home override that `make test-release` uses; without
it, the test builds one.

```bash
env -u HAEPARI_HOME -u HAEPARI_LOCK_GRANT -u HAEPARI_PARENT_CONTEXT -u AQUARIUM_CONTEXT \
  MULGAE_EVIDENCE_HAEPARI=<private Haepari v0.1.1 copy> \
  PATH="<isolated haepari dir>:$PATH" \
  ./dev go test -tags haepari_evidence -count=1 \
  -run '^TestObservedReviewEvidence$' -v ./test/e2e
```

Keep `TMPDIR` and `GOTMPDIR` at their defaults, or on a directory with no
group- or world-writable ancestor. The fake ZCode fixture verifies the
companion it builds and fails closed otherwise, as it does with either one
under `/private/tmp`.

### Observation output mode

`TestIntegrationIsolatedReleaseFixtureObservationMode` builds the binary and
runs every observation read as Gul runs it:
`env -i PATH=/usr/bin:/bin <binary> <read> --output aquarium-json --project-root <root>`
from a new temporary directory. It validates each document against its schema
and compares stdout with the run from the root. It replays Gul's 12 consumer
requests, and checks the verified-read order, usage failures, an unavailable
working directory, and `unsafe_source` at a non-Git root with mode 0311. For
SIGTERM, the test holds `LOCK_EX` on `.mulgae/store/locks/store.lock`, waits
until `lsof -p` shows the child holding the file open, and sends the signal.
`status`, `inspect`, `findings`, and `runs list` must write `request_cancelled`
and exit 9 within 3 seconds, while native `--output json` under the same
contention exits 7. The same lock shows each read that declares `["lock"]`
waiting and `context` completing.

```bash
env -u HAEPARI_HOME -u HAEPARI_LOCK_GRANT -u HAEPARI_PARENT_CONTEXT \
  PATH="<isolated haepari dir>:$PATH" \
  ./dev go test -count=1 \
  -run '^TestIntegrationIsolatedReleaseFixtureObservationMode$' ./test/integration/cockpit
```

`TestIntegrationObservationCorpus` and `TestIntegrationObservationCursors` in
`internal/composition` compare both output modes in process over the
historical corpus. The schema drift and allowlist walk tests are in
`internal/adapters/cli`.

### Context ref tests

Caller refs carry a sentinel token, so a scan can prove where they never
appear. `TestIntegrationContextRefsBinary` in `test/integration/cockpit` drives the built
binary with fake ZCode through the explicit, ambient, and MCP vectors. It
scans native JSON, human output, stderr, MCP results, and export members for
the sentinel, compares every read with `AQUARIUM_CONTEXT` unset, valid, and
malformed, and checks that refs persist only in run manifest v7, composite
run manifest v4, and runtime run status v5. The fake ZCode records
`aquarium_context_present`, which must stay false for every provider process.
Run it in the Haepari-isolated shell shown above.

The process seam has its own tests in `internal/composition`:
`TestCaptureAmbientContext` and `TestRunUnsetsAmbientContext` check that the
variable is gone after entry for every command, and
`TestAmbientContextAbsentFromInheritingSpawn` starts a child through the one
adapter path that inherits the parent environment.
`TestByteIdenticalReviewWithContextRefs` compares the committed review,
preflight, MCP, and version goldens with refs and the variable present; it
reads the goldens and never captures them. In `internal/architecture`,
`TestAmbientContextAccessIsConfined` limits the variable name to its
declaration, the capture seam, and the diagnostic renderer, and
`TestContextRefRawAccessIsConfined` limits raw ref access to the persistence
and observation-projection files.

When a change moves a manifest or status version, rerun the residual search
and give every hit a class: a constant definition, a predicate body, a reader
of or fixture for an older version, a kept embedded asset, or historical
documentation:

```bash
grep -rnE 'run-manifest\.v6|composite-run-manifest\.v3|run-status\.v4|RunManifestV6|CompositeRunManifestV3|RuntimeDiagnosticRunStatusSchema' \
  --exclude-dir=.git --exclude-dir=.mulgae --exclude-dir=.gaori --exclude-dir=.podway .
```

Then vet every build tag set, because tagged files are invisible to the
default build:

```bash
for tags in live_e2e 'live_e2e live_grok' liveprovider live_zcode_herdr live_herdr \
  vm_qualification haepari_evidence readcost releasecheck 'mcpclientcheck requirementsclientcheck'; do
  ./dev go vet -tags "$tags" ./... || exit 1
done
```

### EPIC-021 requirement evidence

Each EPIC-021 requirement in the
[contract specification](../specs/contracts.md#planned-cockpit-observation-and-correlation-epic-021)
and the
[security specification](../specs/security.md#planned-cockpit-observation-boundary-epic-021)
maps to the commits that delivered it and the committed tests that check it.
The commits delivered the behavior; a listed test may have been introduced or
extended in another commit.

| Requirement | Delivering commits | Committed tests |
|---|---|---|
| COC-001 | `44bf54a` | `TestParseReadCommandsAcceptExplicitProjectRoot`, `TestApplicationAdmitsOnlyCanonicalExplicitProjectRoot`, `TestByteIdenticalReadGoldensWithExplicitProjectRoot`, `TestIntegrationContextRefsBinary`, `TestIntegrationObservedReviewBinary` |
| COC-002 | `d7309ee` | `TestIntegrationRunsListWiring`, `TestIntegrationRunsListHistoricalCorpus`, `TestIntegrationRunsListPublicationStates`, `TestIntegrationRunsListMatchesStatus`, `TestRunsCursorRoundTrip`, `TestRunsCursorDecodeOrder`, `TestIntegrationObservedReviewBinary` |
| COC-003 | `1b70ed3` | `TestObservationDocuments`, `TestObservationErrorTable`, `TestObservationFailureReachability`, `TestObservationStartupFailure`, `TestIntegrationObservationCorpus`, `TestIntegrationIsolatedReleaseFixtureObservationMode` |
| COC-004 | `1b70ed3` | `TestObservationHandshakeSchemas`, `TestVersionOutputDoesNotRequireProjectOrReleaseMetadata`, `TestInstalledRootModuleContract` (tag `releasecheck`; strict handshake decode) |
| COC-005 | `887f33c` | `TestReviewToolContextRefsAdmission`, `TestReviewToolContextRefsReachBackend`, `TestCaptureAmbientContext`, `TestContextRefsOrdinaryManifest`, `TestIntegrationContextRefsCompositeWriter`, `TestContextRefsRowAndStatusParity`, `TestRunsFilterRedactionAlteredIsUsage`, `TestIntegrationContextRefsBinary`, `TestIntegrationContextRefsResumeComposite`, `TestIntegrationObservedReviewBinary` |
| COC-006 | `44bf54a`, `d7309ee`, `1b70ed3`, `887f33c` | `TestByteIdenticalReadGoldens`, `TestByteIdenticalReviewGoldens`, `TestMCPListRunsBaseline`, `TestRunsHumanOutputBytes`, `TestByteIdenticalReviewWithContextRefs`, `TestContextRefsLeaveRowWireUnchanged` |
| COC-007 | `d7309ee`, `887f33c` | `TestRunsCursorPayloadHoldsNoPathOrRef`, `TestObservationRevision`, `TestIntegrationContextRefsIdentityOrdinary`, `TestIntegrationContextRefsIdentityResume`, `TestIntegrationContextRefsNoChangeRecordsRefs`, `TestIntegrationContextRefsV7WithoutRefsEqualsV6`, `TestIntegrationContextRefsCleanPlanning` |
| COC-008 | `44bf54a`, `d7309ee`, `1b70ed3` | `TestIntegrationContextRefsBinary`, `TestIntegrationIsolatedReleaseFixtureObservationMode`, `TestIntegrationObservedReviewBinary`. Limitation: the subtest "usage and unavailable roots" of `TestIntegrationIsolatedReleaseFixtureObservationMode` shows exit 10 with `--project-root` from a removed working directory; `TestObservationStartupFromUnavailableDirectory` covers it without the flag |
| COC-009 | `b5ea848` | Documentation requirement, no test: the contracts "Ref storage, identity exclusions, and polling" polling paragraph; README "Observe runs and attach context refs"; help topic `workflows`; `skills/use-mulgae/SKILL.md` waiting rule; `skills/use-mulgae/references/verified-reads.md` "Observer cadence" |
| COC-S01 | `d7309ee`, `887f33c` | `TestMCPContextRefsLeakScan`, `TestContextRefFormattingSafety`, `TestAmbientContextFormattingSafety`, `TestContextRefRawAccessIsConfined`, `TestRunsCursorPayloadHoldsNoPathOrRef`, `TestObservationRevision`, `TestIntegrationContextRefsIdentityOrdinary`, `TestIntegrationContextRefsIdentityResume` (packet ref scan), `TestIntegrationContextRefsExportV7WithoutRefsEqualsV6`, `TestIntegrationObservedReviewBinary` |
| COC-S02 | `1b70ed3` | `TestObservationRemoteAllowlist`, `TestObservationSchemaSemantics` |
| COC-S03 | `1b70ed3` | `TestVersionOutputDoesNotRequireProjectOrReleaseMetadata` (exact handshake bytes, `remote: false` on `read-finding` and `read-report`), `TestObservationRemoteAllowlist` (finding-content and report-content classes) |
| COC-S04 | `44bf54a`, `d7309ee`, `1b70ed3` | `TestIntegrationContextRefsBinary`, `TestIntegrationIsolatedReleaseFixtureObservationMode`, `TestIntegrationObservedReviewBinary` |
| COC-S05 | `887f33c` | `TestRunUnsetsAmbientContext`, `TestAmbientContextAbsentFromInheritingSpawn`, `TestAmbientContextAccessIsConfined` |

`TestIntegrationObservedReviewBinary` and `TestObservedReviewEvidence` came
with the TASK-116 commit, which added tests and documentation only.

## Ownership checks

The architecture checks cover dependency direction, the canonical request
alias, and the MCP import boundary. The controls exercise import aliases,
namespace matching, inactive files, and inspection failures.

```sh
./dev go test -p 1 -race -count=1 ./internal/architecture -run '^(TestEstablishedOwnershipDependencyDirection|TestTypedReviewRequestOwnership|TestMCPCLIImportOwnership|TestEstablishedOwnershipDependencyControls|TestTypedReviewRequestOwnershipControls|TestMCPCLIImportControls|TestProductionDependencyDirection|TestOwnershipInspectionFailures|TestTestSupportDependencyControls|TestTestSupportDependencyDirection)$'
```

### Shared review workflow and CLI grammar

```sh
./dev go test -p 1 -race -count=1 ./internal/app/reviewrun -run '^(TestSharedReviewEntrypointAvailabilityGuards|TestSharedReviewWorkflowPreservesPreparationAndValidationFailures|TestResolvedReviewRunRequestValidation|TestPolicyReviewRunServiceUsesProjectDefaultOrExactExplicitSubset|TestPolicyReviewRunServiceResolvesArtistOverridesAgainstConfigV1Defaults)$'
./dev go test -p 1 -race -count=1 ./internal/composition -run '^TestTypedReviewWorkflowCLIAndMCP$'
./dev go test -p 1 -race -count=1 ./internal/entrypoint/mulgae -run '^TestParseLiveReviewSelectorsAndIndependentBinding$'
```

## Changing embedded assets

Runtime assets live in `internal/builtin/assets` and are embedded directly.
There is no `assets.zip` build product. The role document is the one exception
to the location: `assets/roles.yaml` sits at the repository root so the tunable
role defaults are discoverable, and is embedded by the root `assets` package
because a `go:embed` pattern cannot escape its own package directory.

The checksum generator follows the `go:embed assets` directory rule: files and
directories whose names start with `.` or `_` are excluded at every depth.
Excluded directories are not traversed, so local tool state inside them cannot
enter the checksum inventory. Included assets must remain regular files; symbolic
links and other non-regular entries are rejected.

```bash
./dev go generate ./internal/app/init
./dev go generate ./internal/builtin
```

The first generator maintains init schema sections and golden data. The second
validates the role document and regenerates `CHECKSUMS.sha256`, which covers the
embedded tree *and* the root role document. The order matters: the first writes
into the tree the second checksums. Running both twice must leave the worktree
unchanged. Every schema needs exactly one paired valid example, plus semantic
tests in the owning application package.

## Contribution checklist

- Keep dependency direction intact; external behavior belongs behind a port.
- Preserve project-local and provider isolation boundaries.
- For provider-concurrency changes, prove overlap with separate coordinators
  and registries and with two release-binary processes sharing the applicable
  runtime environment. Cover both legacy runtime-root discovery branches when
  proving that the removed global filesystem namespace is not recreated.
- Keep publication tests separate from provider-execution concurrency: prove
  different project roots publish independently and a same-root filesystem-lock
  waiter honors cancellation or deadline without mutating committed artifacts.
- Preserve canonical failure precedence in cancellation tests; test pure
  cancellation independently from cancellation joined with artifact, security,
  or internal failures.
- Add negative fail-closed tests, not only success tests.
- Update affected versioned contracts and docs with user-visible behavior.
- Keep unrelated changes out of the commit.
- Run the complete gate before release.

## Verification for the adopted review Epics

Native boundary fixtures require canonical directory paths. Resolve owned
`t.TempDir` and `os.MkdirTemp` roots with `filepath.EvalSymlinks` before passing
them into descriptor admission; the default macOS `TMPDIR` commonly traverses
the `/var` alias. After changing these fixtures, check the affected tests with
the inherited `TMPDIR` and a custom symlinked temporary parent, then run the
complete gate. A pass using only a short canonical `TMPDIR` does not verify the
default environment.

Keep `TestProtocolDiagnosticIdentifierGrammar` alongside family tests.
Diagnostic grammar checks cover byte and Unicode boundaries. Command and
path checks preserve family normalization, original errors and admission
counts. Native admission reads no source file bodies. Evidence reads still
validate content. Run focused checks and completion gates serially with the
pinned native toolchain. Scripted and compile-only checks do not certify live
provider behavior.

EPIC-013 proves its reuse rules with deterministic counts and call traces,
never timing. Count digest, defensive-copy, construction and whole-support
traversal work through the disabled-by-default in-package seams
(`beginVerificationCounting` in `internal/ports`, `beginPublicationCounting`
in `internal/app/publication`) or through a package's own port fakes and
counting helpers, such as `supportIndexReads`, `liveCommandCount`,
`executionConfigParses` and `countingLiveSource`. Do not export test-only API
to read another package's seam, and recheck count-armed tests whenever a
change alters a count they assert. Resolve each task-owned temporary root
once, at creation, through one helper such as `canonicalTestRoot`. A
concurrency control first proves that the code under test ran, for example
with synchronized rounds before a racing `Close`; it proves overlap with
barriers that have bounded escapes, and mutual exclusion with a deliberately
unsynchronized cell inside the guarded section, which `-race` reports if two
guarded sections overlap. Benchmarks, percentiles, speedup estimates and
memory-peak gates are not acceptance evidence. Cross-version certification
runs the baseline and the candidate binary against the same frozen harness
and fixtures and compares normalized public outputs, stored members and
recovery outcomes.

EPIC-009's internal neutral execution fixtures live in
`internal/adapters/providercli` under the `liveprovider` build tag. The focused
groups `TestLiveNeutralReviewReports`, `TestLiveNeutralExtractionReports`,
`TestLiveNeutralReviewConcurrentCancellation`,
`TestLiveNeutralCredentialBoundary`,
and `TestLiveGrokNeutralKernelProtection` exercise actual native providers in
disposable source and reviewer-home fixtures. Select an exact
group with an anchored `-run` expression and an explicit package. Never use the
operator's project or provider state as the disposable target.

Run the complete focused set explicitly:

```bash
./dev go test -count=1 -tags=liveprovider ./internal/adapters/providercli \
  -run '^TestLive(Neutral(ReviewReports|ExtractionReports|ReviewConcurrentCancellation|CredentialBoundary)|GrokNeutralKernelProtection)$' -v
```

Credential fixtures contain generated test text. The ZCode spike records
workspace shell-free review and the shared index/commit Bash boundary. The
offline Darwin kernel test checks managed namespace separation across Grok and
ZCode panes. The integrated release gate exercises the production transport.

Grok runs through its isolated `herdr-core` terminal runtime under the outer
Seatbelt `PaneTTY` guard: workspace review, extraction, and qualification run
shell-free while stage and commit reviews enable `Bash` only under all five
`B-1` controls. Live credential and kernel-protection checks execute a
deterministic non-model Seatbelt kernel probe inside the exact compiled
production boundary (verifying direct and symlink-alias `CredentialRoots`
denial, write denials, and positive source/Git/guide reads plus owned scratch
writes) alongside the live Grok review turn, and
`TestLiveGrokTerminalCancellationDrainsOnlyItsProcessGroup` verifies bounded
process-group teardown without disturbing unrelated processes. Model refusal or
reported denial alone does not prove kernel enforcement. The process-adapter
tests separately cover hard links, protected ancestors, writable-root overlap
and rejected root aliases.
Credential and writable-root admission tests reject existing regular-file
hardlink aliases before spawn; source hardlinks remain supported. Runner tests
cover descriptor cleanup on early returns and cancellation during admission.
Unix socket fixtures check direct and symlink-alias denial at protected source
and credential paths while an owned invocation socket remains reachable.
These focused fixtures do not replace the complete integrated `make test`
gate.

The [verified review contracts](../specs/verified-review-contracts.md) and their
[roadmap outcomes](../roadmap/README.md#epic-007-verified-review-contracts)
retain EPIC-007's historical requirements and verification. The
[requirements assessment specification](../specs/review-completeness-and-iteration.md)
defines the implemented reduced scope. All five member Tasks are complete.
The [roadmap](../roadmap/README.md#adopted-execution-order) owns their order:
TASK-026, TASK-027, TASK-028, TASK-029, TASK-033.

Read current code and the nearest contract before each implementation Task.
Add focused behavior and negative checks using explicit Go packages and
anchored test names, then run the applicable Make targets. Contract foundations
need paired schema examples and semantic tests before production wiring.
TASK-027 exposes admission/preflight only. TASK-028 tests internal execution and
publication. TASK-029 enables public requirements-bearing execution and its
existing capability advertisement together with verified CLI/MCP reads.
Requirements-bearing execution remains unavailable before that point;
objective-only execution stays available throughout. Add no general feature flags.

Use provider/writer spies and exact-binary fixtures for the provider-free
guarantees. Preserve original-source sides, native project binding, current
provider-call ceilings and historical consumer fixtures independent of producer
generation. Embedded asset changes retain the two-pass generator requirement.

| Group | Required EPIC-008 checks |
|---|---|
| Input and assignment | Optional requirements with/without the objective; strict JSON/Unicode/IDs/owners; safe paths; safe untracked local requirements with staged/committed code differing from the working tree; admitted input bytes reused by prompts/publication; invalid input fails before qualification or no-change publication. |
| Extraction availability | Valid initial structured assessments with extraction disabled; reports preserved with explicit unverified reasons when extraction is disabled, its allowance is consumed or content is missing/invalid; no extra call/config/provider change. Preflight describes known policy, not future allowance consumption. |
| Assessment independence | Valid findings/invalid assessment and valid assessment/invalid findings retain their valid sections and primary report; omitted/duplicate/unknown/wrong-owner IDs; whole-response invalid JSON supplies no independently validated section; protected failures deny publication. |
| Counts and origin | One met, one valid provider unverified and one missing answer yield selected_count = 3 and evaluated_count = 2. Keep placeholders distinct, unknown historical counts unavailable and requirements visible through finding severity filters. |
| No-change evaluation | Every existing admitted no-change case, including empty-tree HEAD, with/without requirements; zero provider calls/attempts/reports/evaluated count; persistent unverified/no_change_target rows; invalid input still fails and an explicit new target remains separate. |
| Verified results and compatibility | No public requirements-bearing execution before TASK-029; execution/read/capability activation together; restart, receipt-bound paging, support tamper, CLI/MCP count/origin/availability parity, no current-source reconstruction, export/cleanup privacy and unchanged exits. |

TASK-026 freezes the contracts, TASK-027 admits input and preflight,
TASK-028 validates/publishes internally, TASK-029 activates execution with
verified reads and TASK-033 certifies the integrated feature. Use existing
no-change publication and historical read fixtures as compatibility anchors.
Do not restore retired
dirty/patch/stdin selectors, full capture identity, batch execution or comparison.

Run the current complete `make test` gate before EPIC-008 integrated acceptance.
Its mandatory live checks use ZCode (the historical Codex opt-in target
`make test-e2e-opt-in` was retired in `v0.1.28` with the Codex review provider).
Other provider campaigns need their applicable authority. Registration
inspection alone is not supported-client execution proof. Distinguish
deterministic, exact-binary, actual-client and live-provider evidence.

EPIC-008 additionally needs one explicitly authorized bounded live
requirements-bearing review through existing routes. Reuse that result for
provider-free assessment inspection. Mulgae-derived unverified placeholders alone
do not establish structured coverage. Missing structured coverage is an evidence
gap, not a successful demonstration or permission for unlimited retries.
No batch recheck, comparison demonstration, provider migration or installation
is required.

For a documentation-only scope revision, read back changed files, validate
links, IDs, membership, dependencies and requirement ownership, apply the
required final prose pass, and run `git diff --check`. No runtime gate or
provider call is needed. Planning approval establishes Planned work without
marking implementation requirements or Tasks complete.

At eventual Epic closeout, promote durable outcomes, replace Detailed SOT with
Canonical Outcomes, remove the temporary dossier and its TODO entry, repair
links and obtain explicit Epic acceptance.

Under Master's quota-preservation decision for `EPIC-012` through `EPIC-014`,
development and Epic certification run the deterministic Make gates
(`make test-prepare`, `make test-unit`, `make test-int`, and
`make test-release`), `make test-mcp-clients` when MCP consumer paths change,
and ZCode-only live verification (`make test-e2e`, which runs
`TestLiveZCodeCapability`, the synthetic cipher fixtures, and the two-role ZCode live review), while live
provider gates for Grok (`make test-grok`), Cursor (`make test-cursor`), AGY
(`make test-agy`), and Codex (`MULGAE_E2E_OPT_IN=1 make test-e2e-opt-in`) were
explicitly deferred to the historical `v0.1.26` five-provider release gate
(Cursor, Codex, and AGY review providers and their live targets were
subsequently retired in `v0.1.28`, leaving the active two-provider portfolio
`zcode` and `grok`).

### Tagged compilation and native execution

Default test selections omit files behind additional build tags. Check the
supported tagged sets from the repository root:

```sh
./dev go vet -tags=liveprovider ./...
./dev go vet -tags=live_herdr ./internal/adapters/herdr
./dev go vet -tags=live_e2e ./test/e2e
./dev go vet -tags="live_e2e live_grok" ./test/e2e
./dev go vet -tags=releasecheck ./internal/releasecheck
./dev go vet -tags=mcpclientcheck ./internal/mcpclientcheck
./dev go vet -tags="mcpclientcheck requirementsclientcheck" ./internal/mcpclientcheck
./dev go vet -tags=vm_qualification ./test/e2e
```

These commands compile and type-check the tagged source without running live
providers. They supplement the Make gates and confer no live certification.
Run native boundary checks outside nested agent sandboxes with the inherited
macOS `TMPDIR` and default build environment. Serialize gate members and all
`go test` processes (DF-028). Run each member separately, retain every exit and
continue with later members after a failure. If a recipe stops internally,
complete its remaining mandatory cases on the same frozen candidate before
correcting it.

`TestIntegrationPublicationAcceptsTenMiBRoleReport` in
`internal/app/publication/integration_darwin_test.go` publishes and reads exact
10 MiB role-report bytes with publication and query services configured at
8 MiB, then rejects same-length tampering without exposing a verified report
URI. Preserve this integrity control and the provider-content policy without a
product byte ceiling.

## Shared configuration admission controls

`internal/app/config/admission.go` owns the shared source, attestor, source
confirmation and account comparisons. Tests assert early-stop order and exact
error identity, including cancellation, and preserve the existing account
acceptance and rejection messages. Composition supplies the source, codec,
account and locality capabilities; OS lookup and `.git` inspection stay in
adapters. Application production files, including files behind build tags,
must not import OS account, filesystem or process implementations. Inspect their
imports directly as well as running the architecture guard.

Run the focused controls on one physical line per command. Keep the doctor
compatibility commands below alongside these checks: they pin the unchanged
outputs and effects while admission ownership moves. The separate Q1/Q3 controls
below cover the approved conformance corrections; no control certifies live
providers.

```sh
./dev go test -count=1 -v ./internal/app/config -run '^(TestLocalityAdmissionSequence|TestNativeAccountAdmissionCompatibility|TestServiceResolvesCanonicalConfigV2Pair|TestBundleSHA256BindsAuthorityOrderAndBoundaries)$'
./dev go test -count=1 -v ./internal/app/init -run '^(TestInitializeProjectRejectsExistingConfigBeforeDiscovery|TestInitializeProjectPrevalidationFailureDoesNotMutateFilesystem|TestInitializeProjectRejectsSameByteConfigIdentitySubstitution|TestInitializeProjectRequiresTerminalLocalityRevalidation|TestInitializeProjectRejectsConfigMutationAfterTerminalAttestation)$'
./dev go test -count=1 -v ./internal/entrypoint/mulgae -run '^(TestAdmissionSequenceCharacterization|TestDoctorProvidersConformanceCompatibility|TestApplicationConfigRejectsNativeAccountAndIdentityMismatch|TestApplicationNativeHomeCancellationUsesExitNine|TestRejectedInitOutputModes)$'
./dev go test -count=1 -v ./internal/composition -run '^(TestProductionLivePreflightPreservesIndependentBindingAndConfigIdentity|TestProductionConfigCredentialFailuresRemainSecurityFailures|TestProviderSpawnRejectsConfigMutationAfterLocalityAttestation)$'
./dev go test -count=1 -v ./internal/architecture -run '^TestProductionDependencyDirection$'
```

## Doctor admission compatibility controls

`internal/entrypoint/mulgae/doctor_characterization_test.go` and its fixed
`testdata/task063-doctor-before.json` capture the production behavior at
`41ad32adae32bca48b898b25478368e2ea5d33c8` before TASK-063 moves admission
policy. The snapshots preserve complete command JSON, human stdout/stderr,
process exits and ordered capability callbacks. They include provider listing
with and without unverified profiles and recorded evidence.

The fixture fixes the clock, request ID, provider identities and locality
observations. Only the request's temporary project root and the doctor
configuration digest are normalized. The test checks that digest against the
admitted local file bytes before replacing it. Schema validation still receives
the original output. Expected outputs are fixed files with no update mode.

The trace records injected locality, native-home, executable, version and
recorded-diagnosis observations. Same-byte replacement around locality callbacks
checks the surrounding source confirmations through real configuration files.
These traces do not claim to instrument the concrete source's internal reads or
OS account lookup. Keep the existing native-account comparison tests alongside
the snapshots. Review composition separately checks static, preflight, target
and spawn locality order using the real configuration source.

Two groups of immutable predecessor snapshots record the defects corrected in
TASK-063. Final native-home replacement originally requested an internal exit
10, projected by doctor and providers to exit 7. Doctor JSON lost the inline
diagnosis. `task063-doctor-before.json` retains those immutable predecessor
bytes. Other characterization cases continue to compare with that file after
projecting the current two-provider v9 contract onto the fixture.

`task063-doctor-corrected.json` retains the fixed TASK-063 Q1/Q3 expectations;
`TestDoctorProvidersConformanceCompatibility` compares the active Q1 public
outputs and effects against it after projecting the current two-provider v9
contract (historical Q3 Cursor cases and retired Codex/AGY provider rows were
retired alongside those provider families). These controls require a complete unsafe diagnosis after final
native-home mismatch, replacing the predecessor defect assertions. The Q1
regression checks the complete unsafe projection, both providers filtering
modes and the earlier version observation plus independent later evidence
reads.

`doctor.LocalService` owns local diagnosis and reduction. Its focused tests
trace source, locality, codec, account, native-home and version calls, including
both source confirmations around every locality confirmation. No final config
confirmation is added after provider observation. Record red regressions before
repair, green corrections before the policy move, and the same green controls
afterward. Keep the original predecessor JSON immutable. DF-027 remains open;
unsupported configuration versions retain `config_yaml_invalid`.

Native-home cancellation preserves its original cause in LocalService. Doctor
projects it to public exit 9. Providers retains its existing command envelope
restriction: requested cancellation projects to public exit 7. The exit-9 CLI
controls cover init, config and doctor, and do not include providers.

Run each command on one physical line, and confirm that every named test runs:

```sh
./dev go test -count=1 -v ./internal/entrypoint/mulgae -run '^(TestDoctorV7Characterization|TestAdmissionSequenceCharacterization|TestDoctorProvidersConformanceCompatibility|TestProvidersCharacterization|TestAdmitConfiguredNativeAccount|TestApplicationNativeHomeCancellationUsesExitNine|TestApplicationNativeHomeCancellationHumanOutput)$'
./dev go test -count=1 -v ./internal/adapters/environment -run '^(TestProviderVersionObserverFailureDriftPrecedence|TestProviderVersionObserverRejectsIdentityMismatchBeforeExecution|TestObserveNativeHomeIdentityCapturesDescriptorAndDetectsReplacement|TestProviderVersionObserverClassifiesLocalVersionCommandOutcomes)$'
./dev go test -count=1 -v ./internal/composition -run '^TestReviewAdmissionSequenceCharacterization$'
```

Use the standard checks after focused verification. Tagged compilation does
not certify live provider behavior. Under the historical `v0.1.26` gate policy,
Grok, Cursor, AGY, and opt-in Codex live certification were deferred to the
five-provider release gate (Cursor, Codex, and AGY review providers were
subsequently retired in `v0.1.28`).

## Local doctor correction and extraction controls

Run every command on one physical line. These controls cover Q1 and the
shared LocalService used by doctor and providers; keep the earlier M1/M2
commands alongside them.

```sh
./dev go test -count=1 -v ./internal/entrypoint/mulgae -run '^(TestDoctorProvidersNativeHomeReplacementRegression|TestDoctorProvidersNativeHomeCancellationProjection)$'
./dev go test -count=1 -v ./internal/app/doctor -run '^(TestLocalDoctorAdmissionSequence|TestLocalDoctorReadinessCompatibility|TestLocalDoctorRejectsNativeHomeReplacement|TestLocalDoctorCancellationAndEffects)$'
./dev go test -count=1 -v ./internal/entrypoint/mulgae -run '^(TestDoctorV7Characterization|TestDoctorProvidersConformanceCompatibility|TestApplicationDoctorReportsStableBinaryAvailabilityReasons|TestApplicationDoctorClassifiesProviderCLIVersionOutcomes|TestApplicationDoctorNeverInvokesLiveHeartbeatService|TestApplicationProvidersKeepsOfflineReadinessWhenStaticEvidenceRejectsEveryProfile|TestApplicationNativeHomeCancellationUsesExitNine|TestApplicationNativeHomeCancellationHumanOutput)$'
./dev go test -count=1 -v ./internal/adapters/environment -run '^(TestProviderVersionObserverFailureDriftPrecedence|TestGenericVersionObserverRejectsZCodeLaunch|TestProviderVersionObserverClassifiesLocalVersionCommandOutcomes|TestProviderVersionObserverRejectsRetiredAgyAndCodexFamilies|TestProviderVersionObserverRejectsIdentityMismatchBeforeExecution|TestSpawnVerifierRejectsZCodeCompanionExecutableDrift|TestReadableFileIdentityIsDistinctFromExecutableIdentity)$'
./dev go test -count=1 -v ./internal/app/reviewrun -run '^TestClassifyVersion$'
./dev go test -count=1 -v ./internal/architecture -run '^TestProductionDependencyDirection$'
```

## Runtime wire compatibility controls

`internal/app/{query,report}/strict_object_compatibility_test.go` compares fixed
pre-move outcomes for synthetic destinations. Query also covers the actual M1
runtime/support DTOs and containing final and manifest destinations; report
covers its final projection.
The owner-local `testdata/m1-strict-before.json` files preserve accepted values,
concrete error types, complete messages, offsets and JSON field paths.

The snapshots were captured once from production sources at `58bbc89` before
the M1 DTO moves, using temporary overlay tests. No capture tool or update mode
is retained. `testdata/m1-strict-diagnostic-moves.json` records the exact allowed
Go struct/type-name changes caused by the moves. Its assertions permit only
those mechanical names and the corresponding raw message substitutions;
failure classes, reasons, repair authority and other decoder details retain
their existing contracts.

Publication and filesystem `TestSupportIndexDecoderDiagnostics` cases also
freeze their support-index decoder names in owner-local
`testdata/m1-support-diagnostics.json` files. The publication baseline uses
`58bbc89`'s serializer types; the cleanup baseline uses its original anonymous
destination. Both retain exact before/after messages and require every
non-name diagnostic field to match. Cleanup reduces these errors to a corrupt
observation, and publication retains its typed artifact-failure envelope.

`internal/app/publication/testdata/m1-runtime-wire.json` freezes literal writer
bytes from the same pre-move source. It covers field order, optional presence,
null/empty collections, Unicode, HTML escaping, CRLF and terminal LF, plus historical
runtime artifact outputs and support-index v1/v2/v3 selection. Expected
bytes are loaded from the fixed file. `TestRetainedRuntimeWireBytes` exercises
the retained DTO encoders and support-index construction. Retired runtime-writer
rows keep their original expectations and explicit historical-consumer owners in
`TestRetainedGoldenInventory`. DF-013 cases in the owning review and
followup parsers reject lone surrogates and accept a valid pair as the exact
Unicode scalar, while preserving validation and repair outcomes.

The M2 `publication_object_compatibility_test.go` controls in query, report,
publication and filesystem exercise the actual shared components and containing
roots. Query also covers receipt and cursor destinations; their existing caller
checks retain canonical encoding, identity and sentinel behavior. The fixed
`testdata/m2-object-before.json` inputs and outcomes come from M1C1's unchanged
production implementation. `m2-object-diagnostic-moves.json` lists each exact
allowed name change. Assertions allow only declared Go name relocations and
preserve every other error detail and caller prefix.

`TestRetainedPublicationDTOBytes` and `TestRetainedLiveGoldenBytes` load
`testdata/m2-publication-wire.json`, captured before the DTO moves. They compare
retained DTO and historical live v3 wire bytes, including live omission/order,
lifecycle journal/status variants, corruption diagnostics and composite DTO
serialization. At the TASK-029 cutover, legacy version-bound records round-trip
through their retained DTO encoders while unchanged support bytes remain exact.
Current Build checks require ordinary v6 final and manifest records, a v5
support index, explicit empty qualification blocks when every route qualifies,
and explicit null requirements support when the input is absent.
Historical formats remain reader-only.
Historical captured/followup/composite creation rows remain fixed and explicitly
classified; actual reader/recovery tests carry their retained properties.
`TestCompositeRecoveryReencodesFrozenCanonicalManifest` invokes the real canonical
recovery encoder against fixed v1/v2 expectations. Binary support bytes use a literal hex
representation so JSON cannot replace invalid UTF-8. The fixtures have no update
mode. The path controls compare fixed pre-move owner vectors and direct leaf
spellings; ports and recovery tests retain rejection and precedence checks.
`TestCorruptionDiagnosticWireTypeIdentity` preserves the raw diagnostic decoder
name at the ports boundary.

`internal/strictjson/TestDecodeObjectCompatibility` uses the same 42 fixed
synthetic inputs and outcomes previously verified through both query/report
helpers. The full owner matrices still exercise their actual destinations and
caller wrappers through `strictjson.DecodeObject`. Extraction preserves error
text, concrete types, offsets, JSON field paths and ordering; it introduces no
new diagnostic-name allowance. Keep the M1/M2 snapshots and name maps fixed.
The shared helper does not replace provider or schema-adapter parsing. DF-013's
owning review/followup parser cases retain exact scalar and repair assertions.

Run each command on one physical line:

```sh
./dev go test -race -count=1 ./internal/app/validation -run '^TestProviderJSONSurrogateCompatibility$'
./dev go test -race -count=1 ./internal/app/query -run '^TestStrictObjectCompatibility$'
./dev go test -race -count=1 ./internal/app/report -run '^TestStrictObjectCompatibility$'
./dev go test -race -count=1 ./internal/app/publication -run '^(TestRetainedGoldenInventory|TestRetainedRuntimeWireBytes)$'
./dev go test -race -count=1 ./internal/app/publication -run '^TestSupportIndexDecoderDiagnostics$'
./dev go test -race -count=1 ./internal/adapters/filesystem -run '^TestSupportIndexDecoderDiagnostics$'
./dev go test -race -count=1 ./internal/app/query -run '^(TestRuntimeTargetRetainsArtistPresenceAndConfiguredLargeBriefBytes|TestReadRuntimeTargetLegacyArchiveControls)$'
./dev go test -race -count=1 ./internal/app/publication -run '^(TestRetainedPublicationDTOBytes|TestRetainedLiveGoldenBytes|TestM2PublicationObjectCompatibility|TestM2DiagnosticMoveRejectsNonNameChanges)$'
./dev go test -race -count=1 ./internal/adapters/filesystem -run '^(TestM2PublicationObjectCompatibility|TestM2DiagnosticMoveRejectsNonNameChanges|TestPublicationJournalWireRejectsDuplicateUnknownAndTrailingJSON)$'
./dev go test -race -count=1 ./internal/artifactwire -run '^TestArtifactPathGrammarCompatibility$'
./dev go test -race -count=1 ./internal/ports -run '^(TestPublicationPathContractCompatibility|TestCorruptionDiagnosticWireTypeIdentity|TestClassifyRunSupportArtifactPathRequiresCanonicalRecoveryArtifacts|TestClassifyLiveSupportArtifactPaths)$'
./dev go test -race -count=1 ./internal/app/publication -run '^(TestPreparedCandidateBuildDeterministicPublicationBundle|TestRetainedLiveManifestRoleReportRecordsTransport|TestRetainedLiveRecoverCorruptionDiagnosticIsIdempotentByEpochAndBytes)$'
./dev go test -race -count=1 ./internal/app/publication -run '^(TestLivePublicationConstructsSharedSupportOnce|TestBuildAbsentLiveRefusalPreservesProloguePrecedence|TestLiveFirstBindingProloguePrecedenceMatchesBuild|TestLiveBindingMemberPrecedenceMatchesBuild)$'
./dev go test -race -count=1 ./internal/app/publication -run '^(TestRunSupportContractAcceptsOnlyCanonicalRuntimeInventoryPaths|TestPublicationVariableSizedSupportPathsUseCanonicalKindPolicy)$'
./dev go test -race -count=1 ./internal/strictjson -run '^TestDecodeObjectCompatibility$'
./dev go test -race -count=1 ./internal/app/query -run '^(TestDecodeFinalDTORejectsDuplicateUnknownAndTrailingJSON|TestPublicationReceiptBindsOneCompleteObservation|TestFindingCursorRejectsCrossSnapshotQueryAndNoncanonicalValues)$'
./dev go test -race -count=1 ./internal/app/report -run '^(TestDecodeReportFinalAcceptsRerunSourceAttempt|TestReportFailureReductionUsesOperationalPrecedenceInBothJoinOrders)$'
./dev go test -race -count=1 ./internal/adapters/jsonschema -run '^(TestValidatorAcceptsExactAuthoritativePairs|TestValidatorStrictJSONDecodeRejectsAmbiguity|TestStrictJSONDecoderDepthUnicodeAndEquivalentKeys)$'
./dev go test -race -count=1 ./internal/architecture -run '^(TestWireLeafDependencyDirection|TestProductionDependencyDirection|TestTestSupportDependencyDirection)$'
```

Run the historical corpus consumers below after each migrated writer/reader
pair and after shared strict-object changes. Keep the corpus, its tests and
provenance unchanged. The extracted query/report mechanics preserve their
acceptance sets; other parsers and provider protocol tolerance are unchanged.

For the ordinary recovery checkpoint, exercise workspace count, stage index
and resolved-object comparisons with isolated Git fixtures. Cover a visible
epoch without post-sync evidence and a prepared or visible v6 tuple with
invalid recovery support. Use the attached MCP and CLI fixtures to check
request discovery and rejection at this checkpoint. Compile the live-tagged
fixtures with `./dev go vet -tags live_e2e ./test/e2e`.

## Historical compatibility corpus

`internal/testsupport/historical/testdata/corpus.json` records synthetic, fixed
artifact bytes under `testdata/bytes/`. Each case maps logical store paths to
content-addressed files and records format versions, operation results and
integrity bindings. The loader checks every file's length and SHA-256 before a
consumer sees it. No committed directory is a runtime store or has a `.mulgae`
path segment. Inputs contain no copied source archive, transcript, credential
or real review.

| Cases | Preserved behavior |
|---|---|
| Ordinary archive v1/v2 | Real-schema reads, reports, exports, exact non-minified v1 bytes and v2 transport reconstruction |
| No-change and artist | Empty findings/skipped roles; exact Unicode, CRLF brief and binary visual identities |
| Committed attempts in ordinary and child runs | Fixed IDs, role/provider selectors, prompt/template/stdin identities and exact stdin bytes; missing, tampered, prompt-binding and complete-stdin negatives |
| Exact/recomposed rerun, delta and four followup resolutions | Historical lineage, outcomes and source/current evidence identities |
| Ordinary review/manifest v2 | Failed-recovery source identity without an invented source review ID |
| Legacy composite v1 | Support-index v1 and explicit evidence unavailability |
| Copied composite v1/v2 | Published and failed-root source receipts, copied evidence, local reads after permitted source cleanup and private-copy export exclusion |
| Failed recovery and exact failed-rerun lineage | Verified retry inventories, ancestor binding and cleanup protection without P2 report/export authority |
| Retired Kimi and integrity controls | Retained rejection, missing/tampered support, hash-consistent rebound/cross-run paths and wrong lineage |

Archive v1/v2, ordinary review/manifest v1/v2 and composite v1/v2 are separate
version axes. A legacy composite without copied support uses support-index v1;
support-index v2 requires `support/composite.json`. Explicitly unavailable
evidence remains distinct from a missing bound copy.

The one-time historical provenance (`internal/testsupport/historical`, retired in `EPIC-026`)
was recorded alongside the former synthetic compatibility corpus.
Expected report/export digests and reconstructed-archive digests come from
baseline consumer reads. Tests load these fixed expectations; they have no
update mode and invoke no historical producer to reconstruct their inputs.
TASK-061 uses the same bytes for wire/parser changes. TASK-065 replaced the
producer-backed setup before removing the retired writer halves. Their retained
properties now run through live owners, fixed historical readers and actual
recovery. Keep `ports.MarshalCapturedReviewMaterial`: runtime-target reads use it to reconstruct
v2 archives, so it is a retained reader dependency.

Keep the capture manifest tests in `internal/app/capture`; the former
`reviewrun` facade is gone. Fresh prompt compilation and its reservation maps
remain active, while replay issuance methods and the v1 production fixture
encoder are removed. Legacy query-only synthetic input stays in `_test.go`;
the corpus supplies independent fixed v1 expectations. Do not regenerate corpus,
golden files or inline vectors to accommodate a changed implementation.

Run the focused checks with explicit packages:

```sh
./dev go test -race -count=1 ./internal/testsupport/historical -run '^TestHistoricalCorpus(Records|RejectsChecksumMutation)$'
./dev go test -race -count=1 ./internal/app/query -run '^TestHistoricalCorpus(Read|Recovery|Attempts)$'
./dev go test -race -count=1 ./internal/entrypoint/mulgae -run '^TestIntegrationHistoricalCorpus(Consumers|Recovery|Cleanup)$'
./dev go test -race -count=1 ./internal/architecture -run '^TestTestSupportDependencyDirection$'
```

The loader and in-memory checks belong to the unit tier. The filesystem,
publication reconciliation, report/export and cleanup consumers belong to the
integration tier. They materialize only frozen files beneath owned temporary
roots and exercise the retained application services with real schema and
filesystem adapters. Run them with inherited `TMPDIR` and a symlinked temporary
parent; resolve each owned root with `filepath.EvalSymlinks` before admission.
After any consumer run, verify the complete corpus is byte-unchanged. Changing
shared corpus bytes requires the applicable complete candidate gate in addition
to these focused checks.

## Composite support verification

For changes to self-contained composite support, cover published P2 sources and
retained failed-run recovery sources separately. Verify original finding copies,
ID remapping, every evidence index, copied retirement provenance and per-source
capture reconstruction. A common capture requires all selected roles to agree,
including roles without findings; missing historical capture remains unavailable.

Exercise missing, corrupt and unlisted support artifacts, interrupted stored-state
recovery, and reads of a legacy P2 composite without rewriting it. Keep all six
interrupted-copy read refusals, the 19 historical provenance mutations, the three
effect boundaries crossed with four unreadable-support cases, and repaired/failed
attempt initial-prompt selection. Verify
receipt-bound detail, report and evidence reads using only composite-local copies
after source cleanup permitted by native policy. Keep failed-recovery roots
protected and check that the export allowlist omits the additional private copies.

Use the focused application tests while iterating, then the applicable Make
integration and release-binary gates. TASK-025 separately owns the exact supported
client workflow and complete `make test` gate; TASK-024 support fixtures do not
establish that integrated acceptance.

## Manual release

The repository intentionally has no GitHub Actions release workflow:

1. start from a clean commit on `main`;
2. replace the current changelog section's `Unreleased` marker with the release
   date;
3. commit the release metadata and require a clean candidate on `main`;
4. run `make test` against that exact candidate;
5. verify module installation in a temporary `GOBIN`;
6. verify `mulgae version`, `mulgae --help`, and project initialization;
7. tag the exact verified commit;
8. push the commit and tag as a separate explicit operation;
9. create and publish the GitHub Release for that exact tag as a separate
   explicit operation, using the settled changelog entries;
10. after verifying the hosted Release, immediately open the next planned
    release cycle in a separate change by advancing `RELEASE_VERSION` in
    `Makefile` and prepending an empty `Unreleased` changelog section
    (`TestMakefileContract` checks the `RELEASE_VERSION` declaration format and
    `MULGAE_RELEASE_VERSION` wiring, while `make test-release` verifies the
    installed binary version).

During development, record concise user-visible outcomes under `Added`,
`Changed`, or `Fixed` in the current `Unreleased` section.

Never tag a dirty tree or a different commit from the one exercised by the
release gate.

## Requirements-assessment contract foundations

Use the [frozen contract](../specs/review-completeness-and-iteration.md#frozen-requirements-assessment-contracts)
when wiring the later Tasks. Requirement input and per-item content use their
strict prose-bearing decoders without the structured-envelope byte ceiling.
Keep support/read metadata bounded and use existing publication/digest-bound
content chunks for large prose. Foundation checks do not establish filesystem
admission, provider execution, publication or public read availability.

TASK-027 admission checks use ordinary project files and the existing live root
lease, not private artifact-directory permission rules. Exercise untracked local
input with staged/committed code, malformed input on every no-change selector,
independent project binding, and zero provider/private-writer calls. Verify both
the original preflight v10 and command-result v22, including failed preflight. Keep prose out
of the bounded metadata projection and preserve the original v9/v21 assets.

TASK-028 exercises the internal requirements producer through isolated live-source
readers and the production runtime/publication owners. Cover complete and partial
sections, available-section reason priority, shared retry/repair/extraction slots,
protected joined failures, honest parse states and one normalized row per selected
item. Verify distinct local/index/commit bytes at the same input path, exact input
retention and unbounded rationale/limitations through v4 publication. Restart and
corruption checks must work from retained support with the source unavailable.
The trusted normalized provider-v3 composition needs both a small serialized-shape
assertion and a production serialization beyond the generic envelope bound.

Settle paired assets and exact catalog inventory before package-wide checks.
Run focused owning tests, `make test-prepare`, scoped owning-package race units and
`make test-int` for this internal execution/publication boundary. The complete
`make test`, exact release binary, actual-client and live provider evidence remain
TASK-033 obligations. No synthetic provider fixture establishes live certification.

TASK-029 verified the public cutover to command-result v23, preflight v11,
artifact and manifest v4, and support index v4, including explicit-null
no-input records. TASK-102 advances the review artifact and manifest to v5
to record qualification blocks. Preserve released schemas and examples when
extending the generated inventory. Requirements execution needs the existing verified Git
binding; test non-Git CLI/MCP rejection before writer/qualification effects,
honest unavailable preflight and objective-only non-Git compatibility.

Verify whole selected-set count/order/owner/origin/input/content integrity before
paging and final publication confirmation after reads. Exercise old unknown/null
counts, new no-input zero counts, no-change zero evaluated rows, provider
unverified versus derived placeholders, reports-only/missing answers, large prose,
receipt changes, tamper and concurrent cleanup. Reuse the existing 16 KiB content
chunk owner; never feed full requirement prose through the 8 MiB schema adapter.
Keep the existing 8 MiB bound on legacy `report --output-path` file export; it
does not limit retained prose, rendering or read-only report continuation.
Keep finding filters, extraction, role coverage, assessment availability and exits
independent. Export excludes private requirement bodies; cleanup preserves the
original invocation file.

`make test-release` explicitly selects
`TestIntegrationIsolatedReleaseFixtureRequirements` alongside the established
exact-binary fixtures. It exercises public execution, CLI and stdio MCP tools and
resources, receipt-bound pages/content, rendered reports, export privacy and
cleanup. Run the applicable owning-package race units, `make test-prepare`,
`make test-int` and `make test-release` for this cutover. These fixture gates
use isolated fake providers; complete `make test`, mandatory live ZCode,
supported-client certification and a bounded live requirements demo remain
TASK-033 obligations. Do not present fixture success as live-provider evidence.

## Haepari integration verification

The [coordination specification](../specs/haepari-review-coordination.md) owns
owner and borrower behavior, migration and qualification requirements. The
[EPIC-016 release record](../roadmap/README.md#epic-016-native-haepari-review-coordination-and-release-qualification)
describes the checks performed for v0.1.27 and the limits of those results.

Start with focused Go behavior checks for affected native adapter, application
lifecycle and CLI/MCP paths. Run each `TASK-076` foundation check on one
physical line:

```sh
./dev go test -race -count=1 ./internal/artifactwire -run '^TestArtifactPathGrammarCompatibility$'
./dev go test -race -count=1 ./internal/ports -run '^TestReview(Lock|Coordination)'
./dev go test -race -count=1 ./internal/adapters/filesystem -run '^TestCoordinationIntentStore'
./dev go test -race -count=1 ./internal/adapters/haepari -run '^Test(ResolveStateRoot|Client)'
./dev go test -race -count=1 ./internal/app/reviewrun -run '^TestReviewCoordinator'
./dev go test -race -count=1 ./internal/architecture -run '^(TestWireLeafDependencyDirection|TestProductionDependencyDirection|TestEstablishedOwnershipDependencyDirection|TestTestTierNaming)$'
```

Owner and borrower lifecycle tests use an isolated Unix controller under a short
physical 0700 temporary root and never the host Installation. Shared Installation
tests serialize CLI, foreground MCP and async start/await/cancel across project
roots and verify read-only child execution under `HAEPARI_LOCK_GRANT` without
mutating parent lock state; the existing provider barrier test uses separate
Installations to retain overlap. Controlled timers cover stalled renewal and
stalled borrowed `locks.list` polls independently from their deadline guards,
multi-page borrowed lookup beyond 64 pages using same-page `now`, and partial-role
preservation without cross-run coverage. Private intent v2 and v3 tests cover
legacy unknown proof, owned and borrowed local-state transitions and
linked/unlinked cleanup drift. Committed-status tests cover best-effort
supplement failure without weakening independent P2 verification.

Paired-skill and prior-state candidate checks use the released v0.1.26
configuration examples pinned at `c422590155f62380709c8f6fd08c9ad423badaaa`
under `internal/entrypoint/mulgae/testdata/coordination-upgrade/`. Their source
hashes cover the original example bytes after the provenance comments. These
Config v5 inputs need preservation rather than an invented schema conversion.
The historical corpus retains its separate producer provenance.

```sh
./dev go test -race -count=1 ./internal/entrypoint/mulgae -run '^TestIntegrationPreExistingProjectMigrationAndHistoryCoexistence$'
./dev go test -race -count=1 ./test/integration/qualification -run '^TestIntegrationPriorStateCLIAndMCP$'
./dev go test -tags=releasecheck -race -count=1 ./internal/releasecheck -run '^TestTrackedReleaseSurface$'
```

The first case compares historical publication and failed-recovery identities,
bytes and modes while preserving custom routing, timeouts and credential
bindings. Actual cleanup retains legacy unknown proof, unsupported records and
unverified owned/borrowed intent, while deleting an eligible diagnostic. The
second seeds the prior configuration without init and retains a real
provider-free requirements publication across a controller-admission failure
and one nonempty CLI, foreground MCP and asynchronous MCP review each. It checks
native requirements results, receipt-bound CLI/MCP content, distinct run IDs,
unchanged inputs and settled grants using isolated stub providers. The initial
requirements publication is current fixture output, not v0.1.26 execution.
The tracked-surface check is packaging policy, not skill behavior or discovery.

Read the full six-file `skills/use-mulgae/` tree against the supported
CLI/MCP contracts and bind every path, byte count and SHA256 to the tested
candidate and eventual committed Git tree/blobs. For candidate discovery, copy
that exact tree into an isolated Git project's supported skill scope and start
a fresh native agent session. Installed AGY documents `.agents/skills/` as
project scope. Observe native discovery/loading and its source path; explicit
file reading, an older global skill, or a synthetic loader is insufficient.
Keep the probe read-only and exclude review execution, host installation and
configuration changes. Record the observed harness and any unsupported route;
candidate AGY discovery does not qualify installed Codex/Claude consumers.
Requalify the actual released full tree under the release/guest requirements.

Use `make test-prepare` once on the frozen member candidate. Native
`make test-mcp-clients` checks client registration and server connectivity;
it does not load this skill or run the separate requirements-client checks. Reuse unchanged
runtime evidence and refresh only checks whose inputs or assumptions changed.
Use `make test-prepare`, `make test-unit`, and `make test-int` while iterating on
the integrated candidate, `make test-release` for the installed-binary surface,
and `make test-mcp-clients` for changed MCP consumers. Release readiness requires
the applicable exact-commit `make test` and `make test-deploy` gates under the
repository's release policy. A runtime feature cannot use the patch-only version-increment waiver.
Live-provider checks retain separate execution authority and cannot be replaced
with fixture success. `make test-e2e` and `make test-grok` reuse an explicitly selected
usable `HAEPARI_HOME`. For standalone runs without a selected Installation or
inherited Haepari context, the shared live fixture starts the installed `haepari`
from `PATH` in a private temporary root, registers its capacity-one `mulgae-review`
resource, and stops and removes that controller during test cleanup. It never
changes an existing Installation or resource policy. Inherited Haepari context
still requires its matching explicit `HAEPARI_HOME`; missing or invalid selected
prerequisites fail closed.

Run installation and fault/contention scenarios in the dedicated utm-macos
guest, with approved shared VM occupancy once at the outer boundary. Synthetic
guest targets use an isolated controller/resource and stub providers; they must
not reacquire the parent's occupied VM or justify concurrent production-account
calls. Compare meaningful prior configuration/history/retry/active-work state
with the candidate, then requalify the actual released binary and full skill.

Freeze admitted source, binary/archive, complete skill tree and profile digests
before submission. Keep pre-submission inputs distinct from returned native Job
identity/revision and exported results. Automatic recipe cleanup and inventory
finish before workload exit. Manual operators stage evidence and complete
cleanup/inventory while awaiting_manual, before manual complete starts native
collection. Export follows consumer cleanup. Retain the tested combination when
the scenario requires it and verify the declared reusable guest inventory.

Record original per-case negatives, manual observations and unknowns separately
from Job success, evidence completeness, native and consumer cleanup, capacity,
review publication and assessment. Runtime evidence remains with its tool owner;
promote only a separately approved bounded package when downstream retention
requires it. No local runtime path or identity becomes canonical evidence.

### Owned lock attribution verification (EPIC-022)

Deterministic offline integration checks run in `make test-int` through
`TestIntegrationHaepariLockAttribution` in
`test/integration/cockpit/haepari_lock_attribution_integration_test.go`, alongside unit tests in
`internal/domain`, `internal/ports`, `internal/adapters/filesystem`,
`internal/adapters/haepari`, and `internal/app/reviewrun`. They verify
capability-gated `context_refs` export on `POST /v1/locks/acquire`,
byte-identical four-field legacy requests without `attribution/v1`, symlink
`project_ref` parity with `mulgae runs list`, 0/14/16 caller refs, single
count-only stderr truncation warnings, `RA-2` selective-resume `parent_run_ref`
exclusion, non-Git roots, provider-free no-change reviews, borrowed `v3` grants,
replay under capability gain and capability loss (`R4-10`), earlier `v1`/`v2`/
`v3` intent compatibility, and zero sentinel leakage across native JSON, human
output, MCP results, and coordination errors.

Real-controller qualification uses `TestHaepariLockAttributionV012Evidence` and
`TestHaepariLockAttributionV011Evidence` in
`test/e2e/haepari_lock_attribution_evidence_test.go` under the
`haepari_evidence` build tag against isolated `/tmp` `HAEPARI_HOME` roots
(`control.sock <= 103` bytes), never reading or mutating host `~/.haepari*`:

```bash
env -u HAEPARI_HOME -u HAEPARI_LOCK_GRANT -u HAEPARI_PARENT_CONTEXT -u AQUARIUM_CONTEXT \
  MULGAE_EVIDENCE_HAEPARI_V012=<pinned Haepari v0.1.2 binary> \
  MULGAE_EVIDENCE_HAEPARI_V011=<pinned Haepari v0.1.1 binary> \
  MULGAE_EVIDENCE_PRIOR_MULGAE=<pre-EPIC-022 Mulgae binary> \
  ./dev go test -tags haepari_evidence -count=1 -v \
  -run '^TestHaepariLockAttributionV01[12]Evidence$' ./test/e2e
```

For `EPIC-022` `TASK-119`, both tests passed against pinned official Haepari
`v0.1.2` (`ddea3fc`, binary SHA-256
`cfd557f6182adcc11bba7e1f132b934aa22363c0c3b37f81937d323a68db4cc5`), prior
Haepari `v0.1.1` (`cc50d76`, binary SHA-256
`c63794dff088d05e6236d45a42a69ba70cd1b461b315b56a1ad36d7a9bd727d1`), and
pre-EPIC-022 Mulgae (`e29db95`, binary SHA-256
`56f63b4a2ff38741e0ce87f1e43ffa525172d5476465c4f05a884b17ed21adec`) across CLI,
foreground MCP (`run_review`), and asynchronous MCP (`start_review` /
`await_review`). Against `v0.1.2`, they verified opted-in
`GET /v1/locks?lock=mulgae-review&attribution=1` returning
`[project_ref, aq:mulgae:run:<run-id>, ...]` matching `mulgae runs list`,
unopted `GET /v1/locks?lock=mulgae-review` omitting `context_refs`, all 14 real
`LockReply.current` responses omitting `context_refs`, single count-only stderr
truncation on admission (>16 candidates) and zero warnings on real-controller
replay or 0-dropped admission with zero sentinel leakage, and `R4-01`
prior-release borrower compatibility (`e29db95` decoding a mixed attributed and
unattributed 7-row `v0.1.2` lock page cleanly with 3 read-only calls, 0
mutations, and parent attribution intact). Against `v0.1.1`, they verified
byte-identical four-field legacy acquires and clean releases across CLI (even
with 16 caller refs), foreground MCP, and asynchronous MCP with zero truncation
diagnostics.
