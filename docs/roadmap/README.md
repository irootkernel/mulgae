# Mulgae roadmap

This roadmap owns the status and ordering of planned Mulgae work. Current
runtime behavior remains authoritative in source, tests, embedded contracts,
and the contributor documents linked from the [documentation index](../README.md).

## Status vocabulary

- `Planned`: adopted but not started.
- `In Progress`: implementation is active.
- `In Review`: implementation is complete and acceptance is being verified.
- `Completed`: explicit epic or task acceptance is complete.
- `Deferred`: intentionally postponed pending a stated prerequisite or decision.
- `Blocked`: progress cannot continue until a stated blocker is resolved.

Epic status is independent of child task status. Completing every child does
not complete an epic without explicit epic acceptance.

## Epic summary

| Epic | Status | Goal |
|---|---|---|
| [EPIC-001](#epic-001-token-efficient-review-waiting) | Completed | Let attached agents await long reviews without repeated model turns while preserving exact lifecycle and publication authority. |
| [EPIC-002](#epic-002-composite-recovery-for-incomplete-multi-role-reviews) | Completed | Recover missing required-role coverage by composing exact same-target rerun results into one authoritative immutable review. |
| [EPIC-003](#epic-003-zcode-app-server-provider-transport) | Completed | Drive ZCode review and qualification through the ZCode app-server wire protocol instead of one-shot print invocations. |
| [EPIC-004](#epic-004-zcode-first-review-with-grok-recovery) | Completed | Make ZCode the default review provider, add Grok as an explicit recovery provider, retain Codex for selective use, and retire Kimi and AGY. |
| [EPIC-005](#epic-005-codex-app-server-provider-transport) | Completed | Move Codex review and qualification from one-shot exec to an isolated app-server conversation. |
| [EPIC-006](#epic-006-configurable-grok-model-and-reasoning-policy) | Completed | Let projects select one shared Grok model and reasoning effort while preserving provider defaults and exact qualification identity. |
| [EPIC-007](#epic-007-verified-review-contracts) | Completed | Bind requested project and preflight input to native execution, then expose coherent verified results and self-contained composite evidence through CLI and MCP. |
| [EPIC-008](#epic-008-review-completeness-and-iteration) | Completed | Add optional explicit requirements assessment to one ordinary review and expose its results through existing verified reads. |
| [EPIC-009](#epic-009-live-workspace-and-git-review) | Completed | Review original workspace and Git targets without source snapshots, using neutral reviewer execution and preserving historical results. |
| [EPIC-010](#epic-010-cursor-acp-review-provider) | Completed | Add Cursor as an explicitly selected text-role provider through an ACP stdio adapter, without changing the ZCode, Grok, or Codex routes. |
| [EPIC-011](#epic-011-agy-stream-json-review-provider) | Completed | Re-admit AGY over its bidirectional `stream-json` stdio wire protocol with one account and make AGY the default `documentation` provider. |
| [EPIC-012](#epic-012-correctness-and-historical-compatibility) | Completed | Repair normalization, teardown/framing, epoch allocation and retained artist reads while preserving the current trust model. |
| [EPIC-013](#epic-013-verified-operation-reuse) | Completed | Remove repeated construction, source parsing and whole-support reads within verified operation lifetimes. |
| [EPIC-014](#epic-014-application-and-contract-ownership) | Completed | Consolidate application and wire-contract ownership, then remove proven retired writers under historical compatibility tests. |
| [EPIC-015](#epic-015-development-verification-simplification) | Completed | Reduce repeated test preparation and brittle assertions, and separate development verification from release certification. |
| [EPIC-016](#epic-016-native-haepari-review-coordination-and-release-qualification) | Completed | Coordinate CLI/MCP live reviews through one native Haepari advisory grant and qualify the released binary, complete paired skill and migration in the dedicated guest. |
| [EPIC-017](#epic-017-herdr-core-terminal-runtime-and-grok-migration) | Completed | Build a reusable isolated `herdr-core` terminal runtime with shared outer macOS Seatbelt and scratch-file delivery, and migrate Grok CLI (`FamilyGrok`) onto it first. |
| [EPIC-018](#epic-018-live-review-reliability-extraction-fidelity-and-zcode-efficiency) | Completed | Eliminate live-review timeout/requirements run-loss crashes, align extraction prompts and lossless read-plan compaction, enable same-profile ZCode qualification sharing and Git-scope tool hygiene, harden readiness probe wording, and remove the coordinator wave barrier. |
| [EPIC-019](#epic-019-zcode-herdr-core-terminal-runtime-migration-via-herdr-zcode) | Completed | Migrate ZCode (`FamilyZcode`) onto Mulgae's shared isolated `herdr-core` terminal runtime via `herdr-zcode`'s `core` runtime, retiring Go-side ZCode Desktop coupling while defaulting new projects to `GLM-5.4` / `max` and preserving ZCode's current model when omitted. |
| [EPIC-020](#epic-020-review-failure-isolation-selective-recovery-and-maintenance) | Completed | Preserve verified results on partial role failure, resume only the missing roles, and simplify review execution and maintenance. |
| [EPIC-021](#epic-021-cockpit-observation-reads-and-correlation-context) | Completed | Let a local cockpit list and observe reviews through an explicit project root, an additive observation output mode, and recorded context refs, while the existing JSON contract keeps its shape. |
| [EPIC-022](#epic-022-haepari-lock-attribution) | Completed | Attribute each owned `mulgae-review` lock request to its project, run, and context refs when Haepari advertises `attribution/v1`. |
| [EPIC-023](#epic-023-live-review-severity-calibration-proportional-supporting-read-bounds-and-requirement-verdict-semantics) | Completed | Calibrate embedded live-review severity thresholds, proportional supporting-read stopping rules, role false-positive bounds, and explicit `met` versus `partially_met` requirement assessment semantics without changing wire schemas or trust boundaries. |
| [EPIC-024](#epic-024-test-pyramid-realignment-production-seams-and-live-e2e-hardening) | Completed | Eliminate eager 118-schema startup compilation (`DF-034`), add internal `composition` boundary and ambient-state seams for parallel in-process testing, realign unit/integration/E2E tiers onto port fakes without cross-tier duplication, and harden `DF-037` live ZCode E2E evidence preservation and scenario isolation. |
| [EPIC-025](#epic-025-offline-integration-package-splitting-shared-fixture-binaries-and-bounded-parallelization) | Completed | Split the 32 offline black-box `TestIntegration*` tests out of `test/e2e` into four domain `test/integration/*` packages backed by package-shared `mulgae` and parameterized fake-Grok mutex-guarded once-per-package binaries (`internal/testsupport/binaryfixture`) and bounded intra-package `t.Parallel()` without changing production trust boundaries or `-p 1`. |
| [EPIC-026](#epic-026-runtime-slimming-legacy-purge-and-same-uid-trust-boundary-realignment) | Completed | Purge retired review providers (`agy`, `codex`, `cursor`, `kimi`), historical artifact readers, and 74 superseded/captured JSON Schemas (`118 -> 44`); eliminate pre-launch credential-root directory walks and per-review live LLM qualification turns; recalibrate same-UID filesystem/publication storage onto one atomic `manifest.json` commit boundary; slim `internal/ports`; and prune redundant test weight while preserving 100% of active CLI, MCP, Gul cockpit, Haepari coordination, and kernel Seatbelt contracts. |

## Adopted execution order

EPIC-007, EPIC-009, EPIC-010 and EPIC-011 are complete.
EPIC-010 and EPIC-011 both depend on completed EPIC-009 and do not depend on
each other. Master approved EPIC-008's reduced requirements-assessment scope on
2026-10-27. Its five member Tasks execute as TASK-026, TASK-027, TASK-028,
TASK-029 and TASK-033. TASK-026 through TASK-029 are complete;
this work does not reopen EPIC-007 or block another Epic.

EPIC-012 is complete: TASK-046 through TASK-052 are completed and certified,
and Master accepted the completed Epic result on 2026-10-22.
EPIC-013 is complete: TASK-053 through TASK-059 are completed and certified,
and Master accepted the completed Epic result on 2026-10-24.
EPIC-014's original scope is complete: TASK-060 through TASK-067 are completed
and certified, and Master accepted that result. On 2026-10-27, Master adopted
TASK-068 and TASK-069 as follow-ups for AGY and Grok CLI compatibility
failures found during the deferred live certification. Both Tasks are complete,
and Master accepted the follow-up scope after integrated verification. The
original acceptance and completed Tasks remain recorded. Its prerequisite, explicit
acceptance of EPIC-013, was satisfied; it does not depend on EPIC-008. Under
Master's quota-preservation decision, development and Epic acceptance of
EPIC-014 used the
deterministic gates (`make test-prepare`, `make test-unit`, `make test-int`,
and `make test-release`), `make test-mcp-clients` when MCP consumer paths
change, and ZCode-only live verification (`TestLiveZCodeCapability` and
ZCode-only live review checks). Live provider gates for Grok, Cursor, AGY, and
Codex (`make test-grok`, `make test-cursor`, `make test-agy`, and
`MULGAE_E2E_OPT_IN=1 make test-e2e-opt-in`)
are explicitly deferred to the `v0.1.26` release gate (`release-handler`),
where all five providers (`zcode`, `grok`, `cursor`, `agy`, and `codex`) must
pass on the release candidate. Record those deferred non-ZCode live checks
explicitly at each epic handoff without claiming live coverage for unexercised
providers. Master requested EPIC-013 execution on 2026-10-22 and EPIC-014
execution on 2026-10-24.

Master adopted EPIC-015's development verification simplification on
2026-10-29, and EPIC-015 is complete following completed EPIC-014.
TASK-070 through TASK-074 and the suite-wide fixture-reuse follow-up are
complete: `make test-offline` and `gaori run offline` are active, CLI and
bottleneck suite helpers reuse shared immutable Catalog and compiled Schema
assets, ordinary Mulgae and fake-ZCode integration builds reuse compiler
caches, brittle implementation-spelling and ordinary-prose assertions are
simplified, the integrated candidate passed `make test-offline` (`2357.1s` ->
`909.0s`), `make test-release` (`166.0s`), and `make test`, the temporary
execution dossier is retired, durable outcomes are promoted to the
[development verification policy](../implementation-tips/development-verification.md),
and Master accepted the completed Epic result on 2026-10-31.

EPIC-016 followed EPIC-015 and preserved TASK-075's requirements/extraction
correction. TASK-076 through TASK-081 are complete.

EPIC-017 is complete with no dependency on EPIC-016, preceded by standalone
maintenance TASK-083 (`5ae1105`, Grok version-channel parsing and heartbeat
`grok-logic` registration). TASK-084 through TASK-087 (`754c452`, `ff2d65f`,
`9903a3d`, `5790c80`), the pre-cutover 12-item Grok `1.0.89` live spike, and
cold whole-Epic validation remediation (`a6ff96d`) are complete; the integrated
candidate passed `make test-offline` (`945.0s`), `make test-release` (`95.1s`),
`make test-herdr` (`16.6s`), mandatory ZCode regression `make test-e2e`
(`150.0s`), and live Grok `1.0.89` certification (`make test-grok` `895.4s` +
6-test `liveprovider` Grok suite `136.2s`); the temporary execution dossier is
retired; and durable outcomes are promoted to the canonical specifications,
architecture, gating rules, implementation guidance, embedded help assets,
accepted [herdr-core terminal transport ADR](../architecture-decision-records/herdr-core-terminal-transport.md),
and `DF-030` in [deferred feedback](../deferred-feedback/README.md); Master
accepted the completed Epic result on 2026-11-21. Remaining
interactive provider migrations (Codex, Cursor, AGY) and Config v5 changes stay
outside EPIC-017 and belong to separate future Epics. Release, installation,
commit, push, and external-effect authority remain separate.

EPIC-018 is complete following completed EPIC-017 with no dependency on
EPIC-016. TASK-088 through TASK-093 (`a8f80e1`, `7181c91`, `545a760`,
`fcbf2d3`, `9f5d3a4`, `6178835`) and cold whole-Epic validation are complete;
the integrated candidate passed `make test-offline` (`989.8s`),
`make test-release` (`103.5s`), Master-authorized live `make test-agy`
(`545a760`, 7/7 controls including `"templated"` + E2E), mandatory live ZCode
`make test-e2e` (`125.5s`), live ZCode multi-role `--stage` + `--requirements`
verification (`336s`, 1 shared `v4` probe, compact prompts, 0 `Grep`/`Glob`,
`2/2` verified-evidence provider `met` verdicts), and Master's `make test`
check, while non-ZCode `TASK-092` live readiness probes (`grok`, `codex`, `agy`)
remain explicitly deferred to the release gate per EPIC-014 quota policy; the
temporary execution dossier is retired; durable outcomes are promoted to the
canonical specifications, architecture, provider ADRs, implementation guidance,
and embedded prompt assets; and Master accepted the completed Epic result on
2026-11-23. Gradual ZCode outer Seatbelt hardening (`DF-030`), Config v5 schema
changes, per-item findings isolation, and ZCode non-extraction narration
filtering remain outside EPIC-018. Release, installation, commit, push, and
external-effect authority remain separate.

EPIC-019 completed after EPIC-017 and EPIC-018 with no dependency on EPIC-016.
Its five Tasks (`TASK-094` through `TASK-098`) migrated ZCode to the shared
isolated terminal runtime and certified the integrated candidate on native
Apple Silicon macOS. The [accepted transport ADR](../architecture-decision-records/zcode-herdr-core-transport.md)
records the companion prerequisite and native checks.

EPIC-020 follows the completed live-source and active-provider work. Its Tasks
run in order from TASK-099 through TASK-109, starting with peer-result
publication and proceeding through selective recovery, maintenance, and
integrated verification.

EPIC-021 and EPIC-022 register Mulgae's part of the Aquarium cockpit direction,
under Master's decisions of 2026-11-28 and 2026-11-29. Both depended on
explicit acceptance of EPIC-020, which Master gave on 2026-11-29. EPIC-021
completed TASK-110 through TASK-116, then TASK-120. With EPIC-021 complete and
Haepari `v0.1.2` (`ddea3fc`, `haepari:EPIC-011`) officially released with
`attribution/v1`, EPIC-022 completed TASK-117 through TASK-119 in order under
D46 whole-Epic ordering. Gul stays read-only toward Mulgae throughout.

EPIC-023 follows completed EPIC-020 and EPIC-022 ahead of the `v0.1.29` release
gate. Its two Tasks execute in order as TASK-121 and TASK-122 to calibrate
embedded live-review severity thresholds, proportional supporting-read
traversal, role false-positive bounds, and explicit `met` versus
`partially_met` requirement assessment semantics while keeping all JSON wire
schemas, objective lint rules, and trust boundaries unchanged. Master accepted
the completed EPIC-023 result on 2026-12-22.

EPIC-024 follows completed EPIC-023 ahead of the `v0.1.29` release gate. Its
four Tasks (`TASK-123` through `TASK-126`) and post-certification Epic
remediations (`e381e1f`, `476bb57`) are complete: `jsonschema.Validator` uses
concurrency-safe per-schema lazy compilation (`DF-034` resolved for fixed read
setup), package-internal `composition` seams and `t.Parallel()` realign offline
tests alongside copied `sync.Once` fake-provider binaries and template Git
cloning, `DF-037` live ZCode failure preservation and diagnostics are certified,
the integrated candidate passed `make test-offline`, `make test-release`,
`-tags readcost`, the 10-tag `go vet` matrix, and full `make test`, the
temporary dossier is retired, and Master accepted the completed EPIC-024 result
on 2026-12-22.

EPIC-025 (`TASK-127` through `TASK-131`) is complete ahead of the `v0.1.29`
release gate. Its five Tasks extracted `internal/testsupport/binaryfixture`
with mutex-guarded (`sharedFixtureMu`) once-per-package read-only-home `mulgae`
binaries and copied (`Nlink == 1`) `.fixture.json`-parameterized fake-Grok
masters, staged `binaryfixture` in the `test/vm` working-tree test overlay so
`make test-vm-contract` stayed green, split all 32 offline `TestIntegration*`
suites out of `test/e2e` into four domain `test/integration/*` packages while
keeping `test/e2e` scoped to live and build-tagged external gates, enabled
bounded intra-package `t.Parallel()` (`-parallel 8`) across the 24 isolated
scenarios (plus 50 qualification subtests) while keeping the 8
timer/signal/flock/settling-sensitive scenarios serial, retained all 9
`releasefixture` scenarios across both `make test-int` and `make test-release`,
and kept `Makefile` `-p 1` intact separate from `DF-028`. The integrated
candidate passed `gaori run offline`, `gaori run release`, `-tags readcost`,
the 12x `go vet` matrix, and Master's full `make test` check (after fixing the
pre-existing `dev` `probe()` timeout livelock in `016a247`), the temporary
dossier is retired, and Master accepted the completed EPIC-025 result on
2026-12-22.

Master adopted EPIC-026 (`TASK-132` through `TASK-136`) on 2026-12-23 on top of
completed EPIC-025 and baseline stabilization commit `6f188b8`, and EPIC-026 is
complete. All five sequential Tasks (`TASK-132` `a7f502f1`, `TASK-133`
`681176fd`, `TASK-134` `4586c82c`, `TASK-135` `0cfb6537`, and `TASK-136`
`f9243d17`, plus post-closeout follow-up fixes `34f16f49`, `fac2c99c`,
`c03c38a7`, `569ff936`, `00122358`, and `6b1a17a0`) are implemented (`888 ->
679` Go files, `155,438 -> 128,472` production LOC with `internal/ports` cut
from `15,897` to `7,575` LOC across `10` idiomatic files, `200,397 -> 100,845`
test LOC, and `118 -> 44` embedded JSON Schemas), durable outcomes are promoted
to the canonical specifications, architecture, and ADRs, the temporary dossier
is retired, the two-gate `Makefile` / `.gaori/tester.yaml` test hierarchy is
aligned (`make test-binary-fixture` / `gaori run binary-fixture`, `gaori run int`),
outer-host and live Gaori certification passed on 2026-12-25 (`gaori run mcp-clients`
`20261225T103109` at `fac2c99c`, followed by stabilization commits `c03c38a7`,
`569ff936`, `00122358`, and `6b1a17a0`, and then `gaori run grok` `20261225T120451`,
`gaori run full` `20261225T120823`, and `gaori run deploy` `20261225T122304` [rerunning
`test-mcp-clients`] all passing with `exit 0` at `6b1a17a0`), and
Master explicitly accepted the completed EPIC-026 result on 2026-12-26.

Within an executable Epic, run Tasks in table order as independent sequential
goals; each Task depends on the preceding Task. EPIC-009, EPIC-010, and
EPIC-011 have no EPIC-008 dependency. Deferred TASK-004 is not a prerequisite
and remains unchanged.

Planned records an approved work definition; active and completed Task/Epic
states require implementation and evidence. The specs'
requirement checkboxes track verified requirements only and do not create a
second status authority. Completion does not authorize configuration,
credential, installation, or release changes.

## Maintenance tasks

Standalone maintenance tasks sit outside the Epics.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-018 | Completed | Bind `use-mulgae` execution to the requested canonical root before provider transmission; use the native CLI when the attached MCP root cannot be proven, and carry the complete Review Brief within native input limits. Clarify CLI cancellation and audit result-field guidance. | Rehearse wrong-root and equal-content roots without provider execution; check same-root selection, objective boundaries, and timeout behavior; validate skill references and run the complete `make test` gate. |
| TASK-075 | Completed | Reconciled assigned requirements output across initial review, extraction and reformat repair, specified assessment field types, and preserved original role reports, independent findings, source restrictions and invocation budgets. Aquarium's consumer workaround retirement remains dependent on a verified stable release. | The original composer fails the precedence regression for all five source selectors; the correction passes. Focused race checks, reformat integration, idempotent generators, final `make test-offline` and `make test-release` pass. An initial isolated Codex review rejected array-valued scope; after clarifying the contract, a new review retained its Markdown byte-for-byte across exactly two invocations and published all four provider verdicts with selected/evaluated counts of 4/4 and verified content reads. Release, installation and consumer requalification remain separate. |
| TASK-082 | Completed | Restore ZCode 3.18.2 review and qualification with macOS Keychain credentials. Preserve legacy credential decoding, account binding, and reviewer isolation. | Cover selected-account reads, account drift, and unsupported encrypted formats. Run `make test-offline`, `make test-release`, and `make test-e2e` with ZCode 3.18.2 and launcher 0.17.1. |
| TASK-083 | Completed | Accepted optional release-channel tags (`(?: \[[A-Za-z0-9._-]+\])?$`) in `grokVersionOutput` (`internal/adapters/providercli/qualifier.go`) for Grok 1.0.89 and future releases (`1.0.90+`), updated Grok banner unit tests and reconciled `docs/specs/contracts.md`, and extracted `productionInstanceFamilies` in `internal/composition/production_graph.go` to register synthetic `grok-logic` for `mulgae heartbeat --provider grok` (projecting `~/.grok/auth.json` lazily only on acquisition). Kept `VerifiedLatest` at `1.0.40` so frozen doctor goldens remain intact and unverified ACP 1.0.89 support is not claimed. | Focused `-race` tests pass across `internal/adapters/providercli`, `internal/adapters/environment`, `internal/app/reviewrun`, `internal/composition`, `internal/entrypoint/mulgae`, `internal/app/doctor`, and `internal/architecture`, alongside `go vet`, `golangci-lint`, `gofmt`, and `git diff --check`, proving tagged (`[stable]`, `[beta]`) and untagged Grok version strings, `1.0.89`/`1.0.90` yellow/`newer_than_verified` eligibility, untouched doctor goldens, and lazy synthetic `grok-logic` heartbeat registration. |
| TASK-137 | Completed | Synchronize Mulgae's `herdr-zcode` companion runtime file manifest (`zcodeRuntimeFiles` in `internal/adapters/herdr/resolve_zcode_darwin.go`) in lockstep with `herdr-zcode v0.2.0` (`herdr-zcode:EPIC-005`) from `20` to `19` entries by removing retired `"lib/herdr-reporter.mjs"` while preserving `ObserveZCodeCompanion` checks for runtime `"core"` and capabilities `["core", "osc7501", "catalogFile", "prepareIsolated", "checkDesktop"]`; update affected unit, integration, and binary-fixture companion fake/hash expectations, `docs/specs/{contracts,security}.md`, `docs/architecture-decision-records/zcode-herdr-core-transport.md`, and `CHANGELOG.md` (`v0.1.29 - Unreleased`) ahead of Window 0 `mulgae v0.1.29` release (`$aquarium:release-handler`, deferring host `~/.local/bin` upgrade to Sync Window 1). | Focused `-race` suites across `internal/adapters/{herdr,environment,providercli}`, `internal/app/{doctor,reviewrun}`, `internal/composition`, and `test/integration/...`, `make test-prepare`, Master-verified `make test` and `make test-deploy`, report-only `herdr-review` (`codex`, `gpt-6.3-astra`, `high`, `APPROVE`, 0 findings), and disposable `$TMPDIR` `MULGAE_HERDR_ZCODE_BIN` manual E2E verification against a staged 19-file `herdr-zcode v0.2.0` installation (live ZCode `--stage --roles logic` review + 18-file fail-closed `doctor` exit 8) passed with `git diff --check` clean and host `~/.local/bin/{herdr-zcode,mulgae}` untouched while `Gul INIT-08` is active. |
| TASK-138 | Completed | Raise Mulgae's Grok CLI minimum and verified-latest version to `2.0.25` (`internal/app/reviewrun/qualification.go` and `internal/adapters/providercli/qualifier.go`), retiring Grok `1.x` compatibility while keeping `ParseGrokVersionBanner` `1.x` semver extraction so legacy `1.x` binaries classify as `provider_cli_version_below_minimum` (exit `4`) rather than `malformed`; harden Grok `2.x` isolation in `internal/adapters/providercli/{grok_terminal.go,policy.go}` by adding `--no-memory` to `grokTerminalBaseArgv`, setting `sessions = false` under `[compat.{claude,codex,cursor}]` in `grokMinimalDisposableRequirementsTOML` (without adding unrecognized `[features]` keys), and advancing Grok's `RuntimeSafetyPolicy` `requirements_toml` identifier to `minimal-disposable-v2`; eliminate repeated ~328 MB `agent-host` runtime re-unpacking by caching and reusing one descriptor-anchored, Seatbelt-read-only `/private/tmp/mulgae-grok-rt-<uid>/<16hex>/rt` (`GROK_AGENT_HOST_RUNTIME_DIR`) per `namespaceLease` (`lease.ensureGrokUnpackedRuntime` in `internal/adapters/providercli/{grok_terminal.go,live_execution.go,namespace.go}`) across all Grok terminal purposes (`review` [workspace and `B-1` Git], `extraction`, and `qualification`/`heartbeat`), restricting empty-runtime `("", nil, nil)` passthrough strictly to non-Mach-O test stubs (`!isGrokMachOBinary`) while failing closed with a typed `grok terminal` error on any Mach-O Grok `2.x` unpack timeout/failure or `verifyUnpackedGrokRuntimeDir` validation failure, revalidating executable SHA-256, descriptor identity, and `verifyUnpackedGrokRuntimeDir` on reuse, and draining `grokUnpackedRuntimeOwner` deterministically in `drainTerminalEffects`; harden in-flight `herdr-core` `terminal.run` cancellation and unanswered-nonce settle draining (`internal/adapters/herdr/{rpc.go,runner_darwin.go}`) so mid-spawn `SIGINT` interrupts tear down cleanly without false `security_violation` classification or undrained provider namespace leaks; and update fake-Grok fixtures (`internal/testsupport/binaryfixture/testdata/grok/main.go` and `build_helpers_test.go`: `grok 2.0.25 (abcdef123456, public 1.0.116) [unified]` default, `grok 1.0.116 (abcdef123456) [stable]` below-minimum, plus an `agent-host run` unpack-probe handler materializing `<64hex>/{.unpacked,node/bin/node}` under `GROK_AGENT_HOST_RUNTIME_DIR` with unpack-count tracking), affected unit/integration version stubs, `test/e2e/grok_live_test.go` (`provider_cli_version_supported` readiness check and pre-test snapshot-diff assertions in `assertGrokRuntimeClean` proving zero newly leaked `/private/tmp/mulgae-grok{,-rt}-<uid>` entries relative to pre-existing host entries), embedded help/examples (`internal/builtin/assets/{help/providers.md,examples/*.json}`, recomputing cross-referenced `review-artifact.v6.valid.json` SHA-256 digests in `run-manifest.v7.valid.json` and `composite-run-manifest.v4.valid.json` before double-idempotent `make generate` `CHECKSUMS.sha256`), `CHANGELOG.md` (`v0.1.29 - Unreleased`), `README.md`, and canonical docs (`docs/specs/{contracts,security,live-workspace-and-git-review}.md`, `docs/architecture/README.md`, `docs/architecture-decision-records/final-provider-portfolio.md`, `docs/implementation-tips/README.md`) ahead of Window 0 `mulgae v0.1.29` release (`$aquarium:release-handler`, deferring host `~/.local/bin` cutover and stale `~/go/bin/mulgae` cleanup to Sync Window 1). | Double-run `make generate` zero-diff idempotence (with cross-referenced example manifest SHA-256 digests reconciled), `make test-prepare` (`0` lint issues, 11/11 `go vet` matrices, `TestMarkdownLinksAndAnchors`), focused `-race` suites across `internal/adapters/{herdr,providercli,environment}`, `internal/app/{doctor,reviewrun,review,report}`, `internal/composition`, `internal/entrypoint/mulgae`, `internal/testsupport/binaryfixture`, and `test/integration/...` (proving `1.x` `provider_cli_version_below_minimum` reason code and exit `4`, `--no-memory` and `compat.*.sessions = false` lockdown, unpack count `== 1` and identical `GROK_AGENT_HOST_RUNTIME_DIR` reuse across `review` -> `extraction` on one `namespaceLease`, fail-closed typed error on Mach-O unpack failure or SHA-256/descriptor/runtime-dir drift, mid-launch `terminal.run` cancellation/unanswered-nonce settle drain, and complete `DrainTerminal` cleanup), `make test-herdr` (including cold-session mid-spawn cancellation), standalone `herdr-review` + `herdr-review-repeat` (`AGREED`), `3/3` consecutive `TestE2EGrokReleaseBinaryReview/retained_error_stops_herdr_immediately` runs, and Master-verified `make test` and `make test-deploy` (`make test-grok` against live `grok 2.0.25` with zero newly leaked `/private/tmp/mulgae-grok{,-rt}-<uid>` entries) passed with `git diff --check` clean and host `~/.local/bin/{herdr-zcode,mulgae}` untouched until Sync Window 1. |
| TASK-139 | Completed | Raise Mulgae's `herdr-zcode` companion minimum and verified-latest version to `0.2.1` and ZCode Desktop (`zcodeApplicationGuidance`) minimum and verified-latest version to `4.2.1` (`internal/app/reviewrun/qualification.go` and `internal/adapters/providercli/qualifier.go` across `AdmitOffline` and `QualifyCurrent`), aligning offline `doctor` and review/heartbeat qualification `VersionGreen` floors (`provider_cli_version_supported` and `zcode_application_version_supported`) with officially released `herdr-zcode v0.2.1` (`minZcodeAppVersion: "4.2.1"`, `19`-file single-`herdr-core` runtime) while classifying `0.2.0` companions as `provider_cli_version_below_minimum` (exit `4`) / `version_incompatible` and pre-`4.2.1` Desktop bundles as `zcode_application_version_below_minimum` (exit `4`); update the fake-ZCode companion binary fixture (`internal/testsupport/binaryfixture/testdata/zcode/main.go`), unit/integration/live-capability companion stubs and dedicated `doctor`/`providercli` below-minimum rejection tests (`internal/app/{reviewrun,doctor,init}`, `internal/adapters/{environment,herdr,providercli}`, `internal/entrypoint/mulgae`), embedded `providers` help (`internal/builtin/assets/help/providers.md` with double-idempotent `make generate` `CHECKSUMS.sha256`), `CHANGELOG.md` (`v0.1.29 - Unreleased`), `README.md`, and canonical docs (`docs/specs/contracts.md`, `docs/implementation-tips/README.md`, `docs/architecture-decision-records/zcode-herdr-core-transport.md`) ahead of Window 0 `mulgae v0.1.29` release (`$aquarium:release-handler`, holding host `~/.local/bin` overwrite until Sync Window 1 `Aquarium v0.1.25` cutover). | Double-run `make generate` zero-diff idempotence, `make test-prepare` (`0` lint issues, 11/11 `go vet` matrices, `TestMarkdownLinksAndAnchors`), focused `-race` suites across `internal/app/{reviewrun,doctor,init}`, `internal/adapters/{herdr,environment,providercli}`, `internal/entrypoint/mulgae`, `internal/composition`, `internal/testsupport/binaryfixture`, `make test-int`, and `make test-binary-fixture` (proving `0.2.1`/`4.2.1` `VersionGreen` eligibility, `0.2.0` companion `provider_cli_version_below_minimum` [exit `4`] and `AdmitOffline`/`QualifyCurrent` `version_incompatible` rejection, and `4.2.0` ZCode Desktop `zcode_application_version_below_minimum` [exit `4`] rejection with untouched frozen doctor/read goldens), plus isolated `$TMPDIR` `MULGAE_HERDR_ZCODE_BIN` live E2E verification against staged `19`-file `herdr-zcode v0.2.1` (`6e53f3b`) and `ZCode.app 4.2.1` (`doctor` `0.2.1`/`4.2.1` exit `0` vs. host `herdr-zcode 0.2.0` exit `4` `provider_cli_version_below_minimum`, `TestLiveZCodeCapability`, `TestE2EZCodeGrokReviewAggregation`, `TestLiveReviewCoordinationPreparesAndCleansController`, and `make test-zcode-extended` without overwriting host `~/.local/bin/{herdr-zcode,mulgae}`) and `git diff --check` passed. |

## EPIC-001: Token-efficient review waiting

Status: Completed

Canonical Outcomes: [product boundaries](../specs/goals.md), [architecture](../architecture/README.md), [public contracts](../specs/contracts.md), [security requirements](../specs/security.md), and the accepted [review-await decision](../architecture-decision-records/review-await.md)

Goal: let an attached coding agent wait for a long Mulgae review without
repeated model turns while preserving exact run identity, explicit
cancellation, and fail-closed publication.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-001 | Completed | Guide attached clients to keep one foreground `run_review` pending and wait on the same deferred handle for up to five minutes at a time. | Validate `skills/use-mulgae`; read back the guidance; run `git diff --check`. |
| TASK-002 | Completed | Add a session-local MCP invocation registry that owns review execution independently of an individual wait request. | Prove monotonic lifecycle state, single execution ownership, bounded shutdown drain, and no restart recovery. |
| TASK-003 | Completed | Add `start_review`, `await_review`, and `cancel_review`, retain foreground compatibility, update the source-distributed skill to prefer the new workflow, and certify supported Codex and Claude clients. | Prove wait cancellation isolation, explicit execution cancellation, repeatable await, exact final identity, unchanged publication authority, legacy fallback, effective tool timeout behavior, and no repeated model turn during one await. |
| TASK-004 | Deferred | After MCP Tasks receives a stable protocol release, replace the custom session-local lifecycle when the Go SDK and supported Codex and Claude clients implement the released contract. | Confirm the stable specification and compatible SDK/client versions, preserve TASK-003 behavior and fallback guarantees, and record exact-client protocol evidence for the standard task surface. |

TASK-002 and TASK-003 share the accepted
[review-await decision](../architecture-decision-records/review-await.md).
TASK-004 begins only after both are complete and MCP Tasks is no longer
experimental. Until then it is the deferred final goal of this epic. TASK-003
delivers the supported custom start/await workflow; it does not promote
TASK-004 or claim the stable MCP Tasks contract. EPIC-001 is complete with
TASK-004 retained as Deferred until the stable MCP Tasks contract and required
SDK and client support are released.

## EPIC-002: Composite recovery for incomplete multi-role reviews

Status: Completed

Canonical Outcomes: [product boundaries](../specs/goals.md), [architecture](../architecture/README.md), [public contracts](../specs/contracts.md), [security requirements](../specs/security.md), and the accepted [composite recovery decision](../architecture-decision-records/composite-review-recovery.md)

Goal: recover one or more missing required-role results against the same
immutable captured target without rerunning successful roles, then publish one
integrity-checked composite authority with complete CLI and MCP projections.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-005 | Completed | Define composite domain values, trusted provenance, stable reason codes, and versioned public schemas without changing the meaning of existing normal or rerun artifacts. | Prove schema examples, semantic validation, backward readability, trusted-field ownership, and deterministic composite identity. |
| TASK-006 | Completed | Add an application composition use case that admits exact root and recovery identities, verifies same-target lineage and ordinary result integrity, and recomputes the effective review from the root policy. | Prove multi-role recovery, exact selection, digest and lineage rejection, validation failures, finding-ID collision handling, and idempotent replay. |
| TASK-007 | Completed | Publish each composite as a self-contained immutable run with atomic recovery, exact query support, and lifecycle-safe cleanup while preserving every source artifact. | Prove durable-write failure recovery, no partial publication authority, source immutability, exact status and findings reads, and dependency-safe cleaning. |
| TASK-008 | Completed | Expose explicit `mulgae compose` and MCP `compose_review` mutations, align CLI and MCP projections, update public documentation, and certify the complete supported workflow. | Prove CLI/MCP parity, no-blind-retry reconciliation, exact composite selection, release-binary behavior, mandatory live-provider compatibility, and the complete `make test` gate. |

TASK-005 through TASK-008 are sequential because each task establishes the
contract required by the next. Native Mulgae composition is the boundary of
this epic. Aquarium consumption of the resulting public authority is separate
follow-up work in the Aquarium repository.

## EPIC-003: ZCode app-server provider transport

Status: Completed

Canonical Outcomes: [product boundaries](../specs/goals.md), [architecture](../architecture/README.md), [public contracts](../specs/contracts.md), [security requirements](../specs/security.md), and the retired ZCode app-server transport ADR

Goal: replace the ZCode family's one-shot print-mode CLI invocation with the
ZCode app-server stdio wire protocol while keeping the staged-file report
transport, sealed workspace capture, disposable credential namespaces, bounded
execution, and fail-closed failure handling unchanged.

Design decisions accepted at design time: the role report keeps arriving
through the staged-file transport with the existing prompt layer and staging
validation, and the print invocation path is fully replaced without a
fallback.

Non-goals: no change to the AGY, Kimi, or Codex transports; no event-derived
report extraction; no new user-facing transport configuration (transport
stays adapter-owned); no persistent multi-turn provider sessions.

Failure behavior: protocol parse errors, unrequested server interaction
requests, missing turn completion, and protocol-reported provider failures
fail closed through typed classification; stderr token classification remains
the fallback.

Migration and rollout boundary: the qualification version floor rises to the
first locally verified app-server-capable ZCode release; there is no
compatibility layer or print fallback, so the cutover ships as one atomic
change.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-009 | Completed | Add an additive protocol packet channel, driver session interface, and process-runner conversation mode (line-oriented exchange, tee-spooled stdout, reused timeout, process-group termination, and classification) with no production caller. | Unit and integration tests against a scripted fake protocol child; `make test-prepare`, `make test-unit`, and `make test-int`. |
| TASK-010 | Completed | Pin the installed app-server wire shapes in a live spike (go/no-go gate), then atomically move ZCode review and qualification invocations onto the protocol, remove the print path and `zcodeContent`, add protocol-native failure classification, raise the version floor, and update contracts, security documentation, and one new ADR. | Focused tests, live spike evidence, updated argv and e2e pins, and the complete `make test` gate including mandatory live ZCode certification. |

TASK-009 lands the dark capability first because it changes no runtime
behavior. TASK-010 is a single atomic cutover: review execution, the
qualification capability probe, and shareable-profile identity must switch
together so a certified route never diverges from the executed route.
TASK-010 begins with a live wire-shape spike that may stop the epic with a
concrete blocker instead of forcing the migration.

## EPIC-004: ZCode-first review with Grok recovery

Status: Completed

Canonical Outcomes: [provider contracts](../specs/contracts.md),
[security boundary](../specs/security.md),
[implementation and release guidance](../implementation-tips/README.md), and
[final provider portfolio decision](../architecture-decision-records/final-provider-portfolio.md)

Goal: make ZCode the default provider for every role, add Grok as an explicit
operator-selected text-role recovery provider over its ACP stdio surface,
retain Codex for selective use, and remove Kimi and AGY without automatic
provider substitution.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-011 | Completed | Unify every protocol invocation purpose behind one channel-plus-driver authority, resolve `DF-001`, and turn the verified Grok CLI 1.0.30 and ACP v1 planning baseline into deterministic protocol, permission, isolation, and lifecycle contracts. | Preserved the named ZCode protocol regressions and proved exact ACP correlation and write authorization, project-policy suppression, cancellation, timeout, process-tree cleanup, and the isolated live matrix. |
| TASK-012 | Completed | Add Grok as an explicitly selectable text-role provider beside Kimi, ZCode, AGY, and Codex, reusing Mulgae's workspace, namespace, credential, and staged-output authorities. Reject Grok artist assignments before execution. | Published the five-provider contract and verified configuration, CLI/MCP projection, exact ACP permission and staged output, typed failures, text-role recovery, artist preflight rejection, and an authorized exact-binary live Grok review. |
| TASK-013 | Completed | Published the final ZCode/Grok/Codex portfolio with typed transitive retirement, cleanup-only structural inspection, ZCode-first defaults, mandatory ZCode/Grok live certification, and opt-in Codex live certification. | Proved retirement and historical-read boundaries, safe cleanup, retained deterministic Codex coverage, schema and documentation conformance, generator idempotence, and the complete `make test` gate; Codex live testing remains an explicit opt-in. |

The tasks were completed sequentially. TASK-011 established the shared protocol
driver authority, TASK-012 introduced the Grok route, and TASK-013 completed the
three-provider cutover across runtime behavior, contracts, documentation, and
release evidence.

## EPIC-005: Codex app-server provider transport

Status: Completed

Goal: move Codex review, extraction, and qualification to one ephemeral
app-server thread and turn per invocation, retaining immutable capture,
read-only permissions, credential isolation, and the `stdout` role-report
contract. Codex stays an explicitly selected provider.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-014 | Completed | Pin Codex 0.154.0 app-server wire behavior and prove that the isolated configuration, read-only workspace, and credential boundary survive the change. Stop the cutover if the boundary cannot be certified. | Isolated handshake and turn probe, actual capability response, exact-binary review, workspace and credential checks. |
| TASK-015 | Completed | Switch the Codex family and profile projection to the protocol driver in one change; remove exec-only arguments, retain final assistant text as the report, and update tests, contracts, help, and the transport decision record. | Scripted protocol failures and success, qualification and role-route tests, generator idempotence, `make test`, and the opt-in two-profile Codex E2E. |

TASK-014 establishes the installed protocol and permission facts used by
TASK-015. The Codex provider minimum rises to the verified 0.154.0 release;
the separate Codex MCP client minimum is unchanged. The complete `make test`
gate retains optional Codex execution, but this epic requires one actual Codex
capability probe and two-profile exact-binary review before acceptance.

## EPIC-006: Configurable Grok model and reasoning policy

Status: Completed

Goal: allow projects to select one Git-shareable Grok model and reasoning
effort for every Grok role and invocation purpose, preserve provider defaults
for omitted fields in existing configurations, and fail closed without
automatic model or provider substitution.

Design decisions accepted at design time: model and reasoning effort are
optional provider-wide Config v4 settings. New initialization writes the
Mulgae-owned `grok-4.7` and `high` generation defaults, while existing Config v4
omission retains provider-default behavior. Mulgae validates syntax and Grok
owns supported meanings beyond that pinned pair. Role-level overrides, a
general provider model catalog, and a general provider-configuration framework
are out of scope. Existing role routing, invocation budgets, and provider
security boundaries remain unchanged.

### Configuration contract

| Surface | Required behavior |
|---|---|
| Project policy | Store optional `providers.grok.model` and `providers.grok.reasoning_effort` only in `.mulgae/config.yaml`. Reject these fields in `.mulgae/local.yaml`; executable paths remain machine-local. |
| Init flags | Expose `--grok-model` and `--grok-reasoning-effort`. Automatic initialization includes Grok and may accept them. Explicit provider selection excluding Grok must reject either flag. |
| Local refresh | Reject either flag with `init --refresh-local`, including an explicitly empty value. Local refresh must preserve existing project-policy bytes and configured settings. |
| Omission | New project initialization writes `grok-4.7` and `high` for dimensions without an explicit override. Each absent field in an existing Config v4 file independently selects the provider default. Never import the operator's ambient Grok configuration. |
| Explicit values | Reject empty strings, YAML nulls, non-string YAML values, whitespace, and control characters. Preserve accepted spelling without trimming or case folding. Remove a project field to restore its default. |
| Safe tokens | Models use the existing `validModel` grammar: 1–128 ASCII characters, an alphanumeric first character, then alphanumerics or `._/-`, with no absolute path, `//`, or `..` path segment. Effort uses 1–128 ASCII characters, an alphanumeric first character, then alphanumerics or `._-`. These are syntax rules, not supported-value catalogs. |
| Init provenance | The Grok discovery row reports each model and effort source independently as `override`, `mulgae_default`, `provider_default`, or `not_selected`. Init validates syntax and records policy; it does not certify provider acceptance or add an implicit live request. |

Existing Config v4 files without these fields must retain their behavior.
CLI, application admission, YAML decoding, and machine-result contracts must
agree on these rules. Adding Grok settings must not relax Codex's existing
model, reasoning-effort, credential-profile, or validation behavior.

After the epic completed, the v0.1.23 release pinned new-project generation to
`grok-4.7` with `high` effort after Grok CLI 1.0.40 acknowledged both settings
exactly before prompting. This did not change the omission semantics of an
already configured project.

### Provider-contract gate

TASK-016 starts with an isolated go/no-go probe. Record the exact Grok binary
identity and version, option placement or ACP request shapes, selection timing,
and evidence that both settings are applied before prompting. Passing argv or
receiving a successful review alone is insufficient; use provider-confirmed
selection or an equivalent version-specific contract check. Do not rely on the
model's self-description. If 1.0.30 cannot satisfy the contract, raise the minimum
to a newer version only after that exact version passes the same checks.

Check an unknown model, an unknown effort, and an unsupported model/effort
combination where the verified provider contract defines one. Distinguish
provider rejection from normalization or ignored settings. Mulgae must pass
admitted values unchanged, preserve typed rejection, and never retry by removing
or rewriting a setting or substituting another model or provider. Ordinary
same-policy retry remains subject to existing classification and budgets.
If selection cannot be established, or provider normalization changes the
requested policy, record a concrete blocker for master's decision before
TASK-017. Do not silently weaken the contract, add a catalog, or claim that
provider rejection was proved by a successful request.

### Invocation and qualification invariants

One admitted settings value must reach review, retry, repair, structured
extraction, qualification, and heartbeat. Keep heartbeat's existing timeout cap
and the purpose-specific tool and staged-output permissions. Share only the
necessary settings representation across application ports and adapters;
provider-specific validation and invocation encoding remain with their owners.

Bind both settings and their omitted-versus-explicit state into qualification
identity, not just the generated invocation. Cover both
`familyRuntimeProfileKeyFor` in `internal/app/reviewrun/family_qualification.go`
and `equivalentFamilyRuntimeProfiles` in
`internal/adapters/providercli/qualifier.go`, together with the resulting
execution-authority receipt and runtime matching. A model-only or effort-only
change must prevent qualification sharing and authority reuse. Omission is not
equivalent to an explicit value merely because today's provider default matches
it. Identical settings must retain existing eligible same-command role sharing;
do not force a separate live probe for every role. Preserve settings through
qualification and execution so a qualified route cannot execute another policy.

### Tasks

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-016 | Completed | Verified Grok CLI 1.0.34 and 1.0.40 ACP selection, raised the minimum to 1.0.34 and verified-latest to 1.0.40, then bound omitted or explicit model and reasoning effort into every internal Grok session and both qualification identities without exposing public configuration. Unknown models preserve typed provider rejection, while normalized effort mismatches fail before prompting without fallback. | Deterministic protocol and identity tests cover omission, model-only, effort-only, combined settings, typed rejection, normalization refusal, and qualification partitioning. The isolated live contract probe on 1.0.40 confirmed exact selection and both fail-closed cases while the 1.0.34 binary established the minimum ACP contract. |
| TASK-017 | Completed | Added optional Git-shareable Grok model and reasoning-effort policy, init flags with independent provenance, exact split-config ownership, production propagation through review and heartbeat paths, and command-result v12 while retaining v11 for backward reads. | Focused configuration, init, schema, CLI, and composition tests passed; both generators were idempotent; an isolated v0.1.23 candidate completed a configured `grok-4.5`/`low` security review with no low-or-higher findings; and the complete `make test` gate passed. |

The tasks remain sequential. TASK-016 records its verified contract and resolves
any blocker before TASK-017 starts. This plan defines acceptance criteria; it is
not implementation or provider-certification evidence.

### Epic acceptance

- Deterministic tests cover neither field, model only, effort only, and both
  fields across configuration and invocation construction. Cover invalid syntax,
  provider rejection, refresh-local and unselected-provider rejection,
  qualification partitioning, and unchanged ZCode/Codex behavior. Use targeted
  retry, repair, extraction, and heartbeat regressions rather than duplicating
  the entire matrix for every path.
- Live evidence covers applied explicit settings and rejection behavior from
  TASK-016, followed by one exact-release-binary Grok review using the project
  settings. Keep live calls bounded to evidence the deterministic tests cannot
  supply; do not require every configuration combination as a separate live run.
  Unsupported-combination evidence may be marked not applicable only when the
  verified contract provides no such combination, with the reason recorded.
- Update the [public contracts](../specs/contracts.md), affected
  [architecture](../architecture/README.md) and
  [security requirements](../specs/security.md), public README, source-distributed
  `use-mulgae` configuration guidance, and affected help, schemas, paired
  examples, and generated assets in their owning changes. Record the verified
  provider version, selection semantics, limitations, and failure behavior in
  the contracts. Preserve existing historical contract readers and follow the
  existing machine-result versioning policy.
- Run both documented generators twice when embedded assets change; the second
  pass must produce no diff. Require the complete `make test` gate and the
  configured Grok exact-binary evidence before explicit epic acceptance. Report
  skipped or blocked checks without treating them as passes. Stop when these
  criteria are met; no additional review loop or unrelated cleanup is required.

## EPIC-007: Verified review contracts

Status: Completed

Depends on: completed TASK-018 and the existing capture, publication, query,
composite recovery, and attached-lifecycle baseline. No new external provider,
MCP Tasks, or EPIC-008 dependency.

Canonical Outcomes: [verified review contracts](../specs/verified-review-contracts.md),
[public contracts](../specs/contracts.md), [architecture](../architecture/README.md),
[security requirements](../specs/security.md),
[verification guidance](../implementation-tips/README.md#verification-for-the-adopted-review-epics),
and the [accepted two-Epic design](../architecture-decision-records/verified-review-iteration.md).

Goal: establish native project and preflight guards and a coherent public read
path for review status, structured findings, reports, and supported evidence.
Combine the execution-side and result-side contracts without changing Mulgae's
advisory role or introducing another orchestrator.

Capture identity is a complete target-and-support contract, distinct from the
existing patch-only target digest, request identity, and publication receipt.
TASK-019 defines it, TASK-021 publishes its verification support, TASK-022 exposes
it, and TASK-024 preserves composite source provenance. Historical readers retain
this completed capability. The reduced EPIC-008 scope uses original-source review
without restoring capture identity or extending it into cross-run resolution
authority.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-019 | Completed | Freeze distinct project/capture/request/publication identities, guards, read/page interfaces, errors, and compatibility contracts. | Equal-patch/different-support and same-capture/different-request tests, canonical encoding/cursors, schema semantics, historical support matrix, generators, and `make test-prepare`. |
| TASK-020 | Completed | Expose independently comparable, descriptor-backed project binding through CLI context and MCP get_context. | Equal-content different roots, canonical aliases, linked worktrees, replacement detection, redaction, CLI/MCP parity, and zero provider or persistent-write calls. |
| TASK-021 | Completed | Bind complete preflight input to guarded admission, execute the checked capture/plan, and retain canonical capture verification support in new ordinary/no-change and existing child publications. | Equal-patch support drift, request-only changes, zero provider calls on rejection, retained support integrity, unchanged no-change outcome, legacy guards, and cancellation/await semantics. |
| TASK-022 | Completed | Add one-receipt inspection with verified capture identity/availability, structured finding pages, detail reads, and CLI/MCP parity. | Coherent paging under corruption, cleanup, epoch/filter changes, unavailable historical capture support versus damaged support, and reports-only/diagnostic-only results. |
| TASK-023 | Completed | Add lossless read-only rendered and original role-report access, plus indexed evidence reads under the same receipt. | Full-content reassembly, UTF-8/binary boundaries, all supported indices, stale/malformed offsets, no writes/provider calls, and release-binary fixtures. |
| TASK-024 | Completed | Publish self-contained composite finding evidence and per-source capture provenance while preserving old composites and exact mapping idempotence. | Ordinary/failed-recovery sources, no false common identity for unequal captures, remapped IDs, interrupted publication, source cleanup, historical absence, integrity, export, and replay. |
| TASK-025 | Completed | Certify the integrated native workflow, simplify source-distributed agent guidance, and prepare explicit Epic acceptance. | Frozen consumer fixtures, exact release-binary and actual supported-client behavior, complete `make test`, canonical-document readback, and `git diff --check`. |

### Requirement ownership

| Requirements | Owning implementation Tasks |
|---|---|
| VRC-001 | TASK-019, TASK-020 |
| VRC-002 | TASK-019, TASK-021 |
| VRC-003 | TASK-022 |
| VRC-004 | TASK-022, TASK-023 |
| VRC-005 | TASK-024 |
| VRC-006, VRC-007 | TASK-019 through TASK-025, integrated in TASK-025 |

### Epic acceptance

- [x] All VRC requirements and seven Tasks have behavior and compatibility
      evidence; no required read needs direct private artifact IO.
- [x] Guard rejection precedes any provider request, including qualification;
      receipt comparison cannot confuse distinct equal-content worktrees.
- [x] Inspection, pagination, report and evidence reads preserve publication
      identity and distinguish absent extraction from zero findings. Complete
      capture identity survives restart, differs for equal patches with changed
      support, and is not confused with request identity or historical absence.
- [x] New composite evidence survives permitted source cleanup; old artifacts
      and idempotent mappings remain unchanged and explicit about capabilities.
- [x] The exact candidate passes the complete repository gate and required
      client checks; skipped or unavailable evidence is not a pass.
- [x] Promote durable outcomes, remove the temporary dossier and its TODO entry,
      repair links, and replace Detailed SOT with Canonical Outcomes before
      explicit Epic acceptance. Do not start EPIC-008 merely because tasks passed.

## EPIC-008: Review completeness and iteration

Status: Completed

Master approved the reduced requirements-assessment scope on 2026-10-27.
This replaces the earlier capture-dependent redesign hold. TASK-026 through
TASK-029 are complete: contracts, local admission/preflight, internal publication
and Git-bound public execution with verified reads. TASK-033 has completed
integrated full/live/client certification. All five member Tasks are complete.

Depends on: completed and accepted EPIC-007 and EPIC-009.

Canonical Outcomes: [requirements assessment](../specs/review-completeness-and-iteration.md),
[public contracts](../specs/contracts.md), [security](../specs/security.md),
[architecture](../architecture/README.md), [verification](../implementation-tips/README.md)
and the [revised design decision](../architecture-decision-records/verified-review-iteration.md#reduced-epic-008-scope).

Goal: add optional explicit requirements to one ordinary review, retain one
assessment per selected item, and expose it through existing verified reads.
Preserve objective-only review and keep test execution, remediation and final
acceptance with Aquarium and the operator.

Exclude batch rechecks, cross-run comparison, resolution transfer, conflict
reduction, full Review Briefs, change/completion modes, referenced-document
capture, requirements-driven CI exits and automatic review loops. Source
snapshots, copied checkouts, replay archives and capture-bound guards remain
retired. The requirement file is invocation input, not a source snapshot.

### Tasks

The five member Tasks run in this order; each depends on its predecessor.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-026 | Completed | Freeze optional requirements input, assigned-ID assessments, count/origin/availability, extraction-policy outcomes, independent section failures and no-change/historical contracts. | Strict input/ownership, local-input/source-evidence separation, valid provider versus placeholder counts, disabled/consumed extraction allowance, whole-response/protected failures, empty-tree HEAD, schema examples/semantics and unchanged budgets/exits. |
| TASK-027 | Completed | Admit a local requirements file alongside the existing objective and expose provider-free CLI/MCP preflight; keep public requirements-bearing execution unavailable until TASK-029. | Safe input paths/Unicode/IDs/owners, untracked local input with staged/committed evidence, known disabled-extraction disclosure, invalid input on all no-change targets, zero provider calls and no target substitution. |
| TASK-028 | Completed | Implement internal execution, validation and publication of role-owned assessments and exact input provenance; public activation remains with TASK-029. | Four verdicts, direct structured output with extraction disabled, consumed allowance, independent section outcomes, counts/origin, whole-response/protected failures, all no-change cases, integrity and restart. |
| TASK-029 | Completed | Enable public requirements-bearing execution and advertise its capability alongside [verified CLI/MCP reads](../specs/review-completeness-and-iteration.md#verified-public-read-projection). Git-bound reviews expose assessment pages, receipt-bound content resources, and rendered reports. | Count/origin/availability parity, historical unknown counts, severity-filter independence, pre-activation rejection, paging/tamper, restart, export/cleanup privacy and exact-binary consumer fixtures. |
| TASK-033 | Completed | Certify the integrated requirements-assessment feature and prepare explicit Epic acceptance. | Deterministic failure/compatibility matrix, exact binary/clients, one bounded authorized live requirements review, complete current Make gate, documentation and diff checks. |

TASK-027 exposes admission/preflight, TASK-028 exercises internal execution,
and TASK-029 alone activates public requirements-bearing execution with verified
reads and the existing capability mechanism. Objective-only execution stays
available throughout; no general feature-flag system is introduced.

Master retired the former batch-recheck and cross-run comparison plan on
2026-10-29 because Mulgae will not return to the earlier capture-based design.
TASK-030, TASK-031 and TASK-032 are removed from planned and deferred work.
Their IDs remain reserved and must not be reused.

### Requirement ownership

| Requirements | Owning implementation Tasks |
|---|---|
| RCI-001 | TASK-026, TASK-027 |
| RCI-002, RCI-003 | TASK-028, TASK-029 |
| RCI-006, RCI-007 | TASK-026, TASK-027, TASK-028, TASK-029, integrated in TASK-033 |

RCI-004 (batch rechecks) and RCI-005 (comparison) belong to the retired plan;
their IDs are not reused. Their earlier scope and rationale remain in the
[historical design](../architecture-decision-records/verified-review-iteration.md).

### Epic acceptance

- [x] All five member Tasks and RCI-001/002/003/006/007 have production behavior,
      evidence and historical compatibility checks.
- [x] Optional requirements coexist with the objective; each selected item has
      one owned assessment or an explicit unverified result, with evidence and
      limitations. Zero findings does not imply requirement satisfaction.
- [x] Every existing admitted no-change target, including empty-tree HEAD,
      retains zero provider calls, zero attempts/reports and zero evaluated count,
      with persistent evaluation-not-run plus unverified/no_change_target results.
- [x] Verified CLI/MCP reads preserve input/result integrity, restart behavior,
      bounded paging, privacy and explicit historical capability absence.
      Counts distinguish valid provider answers from Mulgae-derived placeholders;
      severity filters do not hide assessments. Public activation occurs only
      with verified reads in TASK-029. Ordinary review, source selection,
      extraction policy, role budgets and exits remain compatible.
- [x] The exact candidate passes the current complete Make gate, exact-binary
      and supported-client checks and one explicitly authorized bounded live
      requirements review with admitted provider assessments; placeholders alone
      are not structured coverage. No batch/comparison demonstration is required.
- [x] Promote durable outcomes, remove the dossier and its TODO entry, repair
      links, replace Detailed SOT with Canonical Outcomes and obtain explicit
      Epic acceptance.

## EPIC-009: Live workspace and Git review

Status: Completed

Depends on: completed EPIC-007; no EPIC-008 dependency.

Canonical Outcomes: [live workspace and Git review](../specs/live-workspace-and-git-review.md),
[public contracts](../specs/contracts.md), [security boundaries](../specs/security.md),
[architecture](../architecture/README.md), and [verification guidance](../implementation-tips/README.md#verification-for-the-adopted-review-epics).

Goal: review the original workspace or exact Git target without source snapshots,
copied checkouts, created worktrees, or full-source replay archives. Keep neutral
reviewer execution, explicit provider routing, useful results, and historical reads.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-034 | Completed | Freeze live contracts and prove neutral, read-only workspace/Git access and protocol reports for ZCode, Grok, and Codex. | Actual isolated provider probes, exact staged/history reads, hostile guides, non-mutation, and compatibility matrix; failure blocks cutover. |
| TASK-035 | Completed | Implement live workspace/index/resolved-Git source readers without target copies or source archives. | Partial staging, unchanged support, root/merge/range semantics, ignores, conflicts, path safety, binary evidence, and no-change fixtures. |
| TASK-036 | Completed | Separate neutral process/session cwd from the source root and implement safe guide injection, native restrictions, and protocol reports. | All three native protocols, forbidden writes, credential/scratch isolation, concurrent sessions, report completeness, and cancellation. |
| TASK-037 | Completed | Publish honest live-source evidence while preserving atomic results and verified historical readers. | Correct evidence sides, integrity failures, legacy ordinary/child/composite reads and exports, historical absence, and reconciliation without replay. |
| TASK-038 | Completed | Cut over CLI/MCP together, remove source capture and retired execution/configuration, and update affected contracts, assets, help, security authority, and agent guidance in the same change. | Exact-binary transport parity and documented preflight/start/await, rejected retired requests, wrong-root guards, zero-call no-change, no snapshots, cleanup safety, and deterministic generators. |
| TASK-039 | Completed | Certify all source scopes and providers; validate the contracts, assets, documents, and agent guides already updated by their owning tasks. | Complete make test plus explicit Codex opt-in, exact candidate/client checks, generation consistency, final prose/link/diff checks, and explicit acceptance. |

TASK-034 is the provider feasibility prerequisite. A failed probe blocks cutover;
later tasks must not restore snapshots or substitute another provider.

### Requirement ownership

| Requirements | Owning implementation Tasks |
|---|---|
| LWR-001 | TASK-034, TASK-035, TASK-038 |
| LWR-002, LWR-003 | TASK-034, TASK-036 |
| LWR-004 | TASK-034, TASK-037, TASK-038 |
| LWR-005, LWR-006 | TASK-037, TASK-038 |
| LWR-007 | TASK-039 |

### Epic acceptance

- [x] All five selectors use their declared live/index/resolved-Git source semantics.
- [x] ZCode, Grok, and Codex use neutral process/session cwd, isolated credential
      and scratch homes, explicit guide injection, and proven read-only restrictions.
- [x] New reviews create no source snapshots, copied checkouts, worktrees, or
      full-source replay archives. Source consistency limits are explicit.
- [x] Removed requests fail before provider execution. Old artifacts remain
      unchanged and readable/exportable; cleanup and atomic integrity protections remain.
- [x] Exact-binary/client verification, complete make test, and explicit Codex
      opt-in certification pass; missing evidence is not acceptance.
- [x] Promote durable outcomes, retire the dossier and its index entry, repair
      links, and explicitly accept the epic before recording Completed.

## EPIC-010: Cursor ACP review provider

Status: Completed

Depends on: completed EPIC-009. No EPIC-008 dependency.

Canonical Outcomes: [provider contracts](../specs/contracts.md),
[security boundaries](../specs/security.md),
retired Cursor ACP transport ADR,
[final provider portfolio](../architecture-decision-records/final-provider-portfolio.md),
and [verification guidance](../implementation-tips/README.md).

Master accepted EPIC-010 closeout on 2026-10-19. TASK-040 verified all six
installed-CLI stop conditions with Cursor `2026.10.14-0f9edde`. TASK-041
verified separate exact index and committed-object Git reads under the neutral
Git binding. TASK-042 recorded the complete `make test` gate and an exact-binary
Cursor review; live Cursor certification remains separate from the mandatory
ZCode/Grok gate. This closeout changes documentation only and does not repeat
those executable checks.

Goal: add Cursor as an explicitly selected text-role provider through one ACP
stdio adapter. Keep ZCode as the default review provider and Grok as the
operator-selected recovery route. A Cursor failure stays on Cursor; Mulgae does
not substitute another provider.

Design decisions accepted at planning time: launch `agent acp` only, with no
`agent -p` fallback. Process cwd and native session cwd stay at the neutral
reviewer home, and the canonical project root remains a separate typed input.
Ask mode must be confirmed on the wire before prompting. The outer Seatbelt
guard, an empty disposable `HOME`, and projection of only the selected
authentication material are mandatory. Project rules, `AGENTS.md`, and
`mcp.json` supply no execution authority. Artist roles, model selection, and
reasoning effort are outside this epic. Live Cursor certification is opt-in and
stays out of the mandatory ZCode/Grok release gate.

This registration does not change runtime behavior. Current provider behavior
includes explicit Cursor selection. Default role preferences stay unchanged.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-040 | Completed | Pin the installed `agent acp` wire and prove neutral-cwd reads, absent project-instruction injection, visible tool identity, ask-mode acknowledgement before prompting, credential denial, and a correlated completed assistant turn. Stop the epic if any check fails. | Cursor `2026.10.14-0f9edde` passed all six stop conditions through isolated native handshake, read, tool-policy and boundary checks. The pinned behavior is retained in the canonical outcomes. |
| TASK-041 | Completed | Add the Cursor family ACP driver, disposable namespace, Seatbelt launch, and qualification behind the existing protocol runner. Leave public configuration and default role assignment unchanged. | Scripted ACP success and failure, permission rejection, credential isolation, unchanged ZCode, Grok, and Codex behavior, and one native stage fixture: separate index and commit GitCommand calls, each allow_once and completed, with both byte strings in the assistant turn and the neutral home as GIT_WORK_TREE. |
| TASK-042 | Completed | Publish explicit Cursor selection across init, CLI, MCP, schemas, help, contracts, security, and one transport ADR. Keep live certification opt-in. | Generator idempotence, one exact-binary Cursor review, the complete `make test` gate, and a separate opt-in Cursor live check. |

TASK-040 is the provider feasibility prerequisite. A failed probe blocks
TASK-041 and TASK-042. TASK-041 must not expose a public route that diverges
from the pinned wire. TASK-042 is the first task that updates
[product boundaries](../specs/goals.md), [public contracts](../specs/contracts.md),
[security requirements](../specs/security.md), and the
[final provider portfolio](../architecture-decision-records/final-provider-portfolio.md).

### Epic acceptance

- [x] TASK-040 records a passing installed-CLI probe, or the epic stops with a concrete blocker.
- [x] Cursor text roles run through `agent acp` with neutral cwd, Seatbelt, isolated credentials, and fail-closed tool policy.
- [x] ZCode defaults, Grok recovery, and Codex selection remain unchanged, and provider failure causes no substitution.
- [x] Public contracts, security, help, and schemas describe Cursor only after TASK-042, and historical readers remain valid.
- [x] The complete `make test` gate passes. Cursor live certification stays opt-in and is reported separately.
- [x] Promote durable outcomes, remove the dossier and its TODO entry, repair links, replace Detailed SOT with Canonical Outcomes, and explicitly accept the epic.

## EPIC-011: AGY stream-json review provider

Status: Completed

Depends on: completed EPIC-009. No EPIC-008 or EPIC-010 dependency.

Execution scope: implement and verify one AGY account first. Multiple-account
configuration and validation are deferred to the retired AGY multiple-account
candidate. TASK-043 is
completed under Main's delegated acceptance. TASK-044 is also completed: its six
current-binary controls, repository checks and independent result reviews pass.
Main accepted the internal adapter under Master's delegation. TASK-045's plan
passed independent review. Public integration and the exact-candidate native
single-account gate pass. Unit, integration, release-binary, static and mandatory
ZCode/Grok live checks pass. The Judge and two nonauthor Workers found no new
implementation defect. Main accepted TASK-045 under Master's delegation.
Independent Epic integration review is complete; Master accepted the complete
Epic result on 2026-10-19. At Master's request, vulnerability scanning is now a
separate manual check. Go 1.27.1 remains unchanged, and Master owns the later toolchain
update. The revised gate first passed with a short canonical `TMPDIR`.
Subsequent default-path unit and integration runs exposed four fixture-path
admission defects. Their owned roots are now canonicalized, preserving the
production denial and identity checks. Focused regressions pass under the
inherited, physical and custom symlinked temporary parents. The complete
`make test` gate now passes with the inherited macOS `TMPDIR`, including
mandatory ZCode/Grok live certification and the default opt-in Codex skip.
A native single-account `make test-agy` also passes from the default temporary
location; its existing Make-owned runtime child remains canonical. Earlier
failed invocations remain failed. Separating the manual scan did not remediate
its findings.

TASK-043 verified AGY `1.4.0` neutral-cwd workspace/Git reads, complete stdin,
natural exit `0`, no signals and process-group absence. Separate native
workspace/Git writes and protected credential reads are denied. Empty file-token
authentication rejects before `init` or a user frame; original credentials and
fixtures remain unchanged.

The final tested native profile combines selective `request-review` permissions
with an app-owned agent (`view_file` / `run_command`, instruction and MCP
inheritance disabled). Actual positive turns report unknown source/Git markers
and the agent body nonce while all six instruction tokens stay absent. A source
plugin launches a harmless MCP sentinel on the default positive route; the
matched selected-profile positive completes without launching it. The complete
plugin fixtures, policy and protected source/token integrity remain intact.
Selected-profile synthetic credential requests are denied before execution.
Those denial-terminated turns have empty responses and remain invalid reviews;
their failed response-nonce criterion is preserved separately from assessment
of configuration and native denial evidence.

The installed CLI is now `1.4.2`. TASK-044's current-version matched controls
verify guarded Git reads, source-plugin MCP suppression and canonical-command
translation. Separate appended-operand, numeric-fallback and bare-command
controls receive native pre-execution denials. Both selected positives keep all
six instruction canaries absent across every retained carrier. Source, original
credentials and fixtures stay intact; verified namespace cleanup succeeds. One
earlier startup discriminator was inconclusive before user input and remains
separate from these six passing controls. All use the one default account.

The shared recovery adds opt-in owned PTYs, stdin half-close/drain and child-only
inherited-descriptor sanitization. Existing teardown grace stays `150ms`.
TASK-043 focused race, unit, integration, release-binary and static checks
passed. Its original full `make test` attempt stopped at vulnerability scanning.
The revised complete gate now passes in the default environment described
above. The Judge and two independent Workers passed TASK-043; Main accepted its
bounded result under Master's delegation.
Workers are `opencode / GLM 5.3 / max`; the Judge is
`codex / GPT-6.1-SOL / high`.

Canonical Outcomes:

- [Provider contracts](../specs/contracts.md) and [security boundaries](../specs/security.md).
- [Architecture](../architecture/README.md) and the retired AGY stream-JSON transport ADR.
- [Final provider portfolio](../architecture-decision-records/final-provider-portfolio.md) and [verification guidance](../implementation-tips/README.md).

Goal: re-admit AGY (`FamilyAgy`, `"agy"`) over its bidirectional `stream-json`
stdio wire protocol, make AGY the first default provider preference for the
`documentation` role, using the operator's existing default Gemini account.
AGY does not gain `default_credential_profile`, per-role `credential_profile`,
or machine-local `credential_homes` in this epic. Keep ZCode as the first default
preference for the remaining roles and preserve Grok and Codex routes. An AGY
failure stays on AGY; Mulgae does not substitute another provider.

The native invocation uses `--input-format stream-json --output-format
stream-json`, with no `-p` / `--print` fallback, post-output lifecycle workaround
or loopback hub. Cwd stays at the neutral reviewer home and source access uses
Mulgae's Seatbelt boundary. The verified profile uses `--mode plan`,
`--disable-slash-commands`, `--add-dir <workspaceRoot>` and an app-owned
`--agent`, selective native permissions and fail-closed tool auditing. The skip-
permissions flag from the original plan is superseded by that tested policy.
Only the selected token is imported into a disposable Gemini home, alongside
Mulgae-authored settings and agent files. `--gemini_dir` and `SSH_TTY=/dev/null`
select file authentication; original credential roots stay protected and refresh
writes remain confined to the copy. No live or forced refresh is claimed.

The working implementation supports ZCode, Grok, Codex, Cursor and AGY.
Main accepted all three Tasks under Master's delegation. Independent Epic
integration review completed without a new integration defect. Master accepted
the complete Epic result on 2026-10-19.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-043 | Completed | Add the reviewed opt-in owned-PTY and exchange half-close prerequisites; pin the installed `agy` (`1.2.9+`) `stream-json` wire and prove neutral-cwd workspace/Git reads, Seatbelt write and credential denial, visible `step_update` tool identity, and `--gemini_dir` + `SSH_TTY` file-token isolation for one account. Stop the epic if any in-scope check fails. | Installed `1.4.0` passes the tested wire/read/lifecycle, write/credential-denial, instruction and source-plugin MCP checks under one-account file authentication. The bounded refresh-confinement evidence is accepted; no live refresh is claimed. The Judge and two independent Workers passed the final result; Main accepted it under Master's delegation. |
| TASK-044 | Completed | Add the `FamilyAgy` `stream-json` protocol driver (`agy_protocol.go`), Seatbelt live execution, disposable `--gemini_dir` binding for the default account, model/effort flags, and qualification behind the existing protocol runner. Leave public schemas and default role routing unchanged. | Scripted wire, policy, credential and qualification tests, six installed-CLI controls, unit, integration, release-binary and static checks pass. The Judge and two independent Workers passed the result; Main accepted the internal adapter under Master's delegation. |
| TASK-045 | Completed | Publish single-account `agy` across `init`, `config` (`model`, `reasoning_effort`, `timeout`, local `executable`), `assets/roles.yaml` (`documentation` primary default = `agy`), CLI, MCP, versioned schemas, help, contracts, security, portfolio ADR, and transport ADR. | Generator idempotence, configuration and role-assignment tests, one exact-binary single-account `agy` review, and the complete `make test` gate. |

TASK-043 is the provider feasibility prerequisite. A failed probe blocks
TASK-044 and TASK-045. TASK-044 must not expose a public route that diverges
from the pinned wire. TASK-045 is the first task that updates
[product boundaries](../specs/goals.md), [public contracts](../specs/contracts.md),
[security requirements](../specs/security.md), and the
[final provider portfolio](../architecture-decision-records/final-provider-portfolio.md).

### Epic acceptance

- [x] TASK-043 records a passing installed-CLI probe, or the epic stops with a concrete blocker.
- [x] AGY roles run through `agy --input-format stream-json --output-format stream-json` with neutral cwd, Seatbelt read-only confinement, `--gemini_dir` + `SSH_TTY` file-token isolation, and fail-closed `step_update` tool policy.
- [x] `documentation` defaults to `agy` when configured, ZCode remains the first default for other roles, and provider failure causes no substitution.
- [x] Public contracts, security, help, and schemas describe AGY only after TASK-045, and historical readers remain valid.
- [x] The complete `make test` gate passes and one exact-binary AGY review is recorded.
- [x] Verify the single-account route; multiple-account fields and tests remain outside this epic.
- [x] Promote durable outcomes, remove the dossier and its TODO entry, repair links, and replace Detailed SOT with Canonical Outcomes.
- [x] Master explicitly accepts the complete Epic result.

## EPIC-012: Correctness and historical compatibility

Status: Completed

Depends on: completed EPIC-009, EPIC-010 and EPIC-011. No EPIC-008 dependency.

Canonical Outcomes:

- [Provider content normalization and bounded retry](../specs/contracts.md#provider-content-normalization-and-bounded-retry), [artifact layout](../specs/contracts.md#artifact-layout), [output and exits](../specs/contracts.md#output-and-exits), and [provider qualification readiness](../specs/contracts.md#provider-qualification-readiness) (`76ac2f4`, `bd8657f`, `d1dc8b6`).
- [Architecture review flow and publication](../architecture/README.md#review-flow) (`4a49586`, `3c0ed46`, `9130548`, `d1dc8b6`).
- [Deferred feedback DF-022](../deferred-feedback/README.md#deferred-feedback) and the [embedded schema index](../../internal/builtin/assets/schemas/README.md) (`bd8657f`, `d1dc8b6`).
- [Verification for the adopted review Epics](../implementation-tips/README.md#verification-for-the-adopted-review-epics) (deterministic gates, ZCode-only live certification, and `v0.1.26` non-ZCode live deferral).

Goal: Repair normalization, teardown/framing, epoch allocation and retained artist reads while preserving the current trust model.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-046 | Completed | Preserve original provider coordinates for exact-evidence repair and admit all valid evidence sides. | Permuted findings/evidence, exact patch application, side boundaries and unchanged repair authority (`76ac2f4`). |
| TASK-047 | Completed | Consume conversation cancellation once while preserving complete teardown. | Deterministic cancel/EOF/exit, signal receipts, driver drain and group absence (`4a49586`). |
| TASK-048 | Completed | Assemble stdout lines by scanning incoming chunks once. | Chunk equivalence, byte ownership, long lines, partial EOF and complete capture (`3c0ed46`). |
| TASK-049 | Completed | Stream epoch inventory beyond the accidental 4096-entry lifetime limit. | Boundary counts, malformed/unsafe late entries, overflow/collision and namespace checks (`9130548`). |
| TASK-050 | Completed | Restore strict historical artist input manifests and their support bindings. | Frozen artist and old manifests, publish/read round trip, missing/tampered/cross-run support (`bd8657f`). |
| TASK-051 | Completed | Align Cursor diagnostic IDs, provider transport metadata, structured-limit checks, schema index and sequential qualification documentation with existing runtime contracts. | Port grammar/correlation, exact providers JSON, equal structured limits, schema/example rows, sequential qualification wording and deterministic generation (`d1dc8b6`). |
| TASK-052 | Completed | Certify the complete correctness candidate and promote its durable outcomes. | Deterministic gates (`make test-prepare`, `make test-unit`, `make test-int`, `make test-release`), ZCode live verification, preserved safety invariants, deferred non-ZCode live gates recorded for `v0.1.26`, and canonical outcome promotion. |

Tasks ran in the listed order; each Task after the first depended on its
predecessor. Scope, implementation decisions, negative tests, compatibility,
prohibited actions and handoff details were owned by the retired execution
dossier; durable outcomes are the canonical commits and documents above.
Master accepted the completed Epic result on 2026-10-22.

### Epic acceptance

- [x] Every member Task has implementation and verification evidence for the exact candidate (`76ac2f4`, `4a49586`, `3c0ed46`, `9130548`, `bd8657f`, `d1dc8b6`, and this closeout change).
- [x] Public contracts, historical consumers, fail-closed boundaries and deferred-Epic holds are preserved (consolidated `c4d717e..HEAD` diff audit; schema versions unchanged except the corrected schema index; historical read families green).
- [x] No timing/percentile/benchmark or memory-peak target is introduced; structural and behavioral checks pass (work-counter and construction proofs only).
- [x] Deterministic gates (`make test-prepare`, `make test-unit`, `make test-int`, `make test-release`) and ZCode live verification pass; non-ZCode live provider gates (`grok`, `cursor`, `agy`, `codex`) are explicitly recorded as deferred to the `v0.1.26` five-provider release gate.
- [x] Durable outcomes are promoted to `contracts.md`, `architecture/README.md`, and `implementation-tips/README.md`, and the dossier and its index entry are retired under Master's explicit closeout authorization in the approved execution plan.
- [x] Master explicitly accepts this Epic; technical design agreement and completed child Tasks do not substitute (accepted 2026-10-22).

## EPIC-013: Verified operation reuse

Status: Completed

Depends on: completed and explicitly accepted EPIC-012. No EPIC-008 dependency.

Canonical Outcomes:

- [Immutable value lifetime and proof ownership](../architecture/README.md#immutable-value-lifetime-and-proof-ownership): constructor-proven packets and publication artifacts (`183ea39`), review-independent live publication support built once per publication (`d9894a8`), one verified read context per query call (`38915f5`), and reader-local Git inventory and configuration-parse retention (`71d4f37`).
- [Live reviewer execution](../architecture/README.md#live-reviewer-execution): body-free native path admission through the source port (`4dd4909`).
- [Concurrency, cancellation, and storage](../architecture/README.md#concurrency-cancellation-and-storage) and [provider qualification readiness](../specs/contracts.md#provider-qualification-readiness): distinct-family qualification batches with original-order four-field reduction through the first failed group; fatal selection is batch-scoped, uses canonical precedence with original-order ties, and returns the selected original error unjoined; a fatal qualification returns no run and no routes and reports only the selected error's observations; every started group's acquisitions are drained or explicitly retained; successful ordering and nonfatal admission and projection are unchanged (`278cae4`).
- [Execution budgets and failure reduction](../specs/contracts.md#execution-budgets-and-failure-reduction) (`278cae4`) and [lossless report and evidence reads](../specs/contracts.md#lossless-report-and-evidence-reads) (`38915f5`).
- [Deferred feedback](../deferred-feedback/README.md#deferred-feedback): DF-003, DF-010 and DF-020 resolved; DF-008 and DF-011 remain open with their standing rules; DF-028 and DF-029 record the load-sensitive protected-directory control and the qualification fakes on worker goroutines (`38915f5`, `4dd4909`, `71d4f37`, `278cae4`, and this closeout change).
- [Verification for the adopted review Epics](../implementation-tips/README.md#verification-for-the-adopted-review-epics): deterministic counting, canonical temporary roots, deliberate `-race` probes, no timing targets, and cross-version baseline certification (this closeout change).

Goal: Remove repeated construction, source parsing and whole-support reads within verified operation lifetimes.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-053 | Completed | Reuse constructor-proven immutable packet and publication values without repeated hashing/copying. | Zero values, digest mismatch, nested clone/getter independence and unchanged bytes (`183ea39`). |
| TASK-054 | Completed | Build review-independent publication support once and preserve pre-issuance validation. | Byte equality, zero ID issuance on preflight failure, interrupted/resumed candidate binding and durable commit (`d9894a8`). |
| TASK-055 | Completed | Share one verified read context across query, status, excerpts and report rendering. | DF-010 interleavings, corrupt-status/error preservation, fresh next-request verification and no repeated whole-support pass per excerpt (`38915f5`). |
| TASK-056 | Completed | Separate native path admission from source-body reads through the source port. | DF-011 and late-tool mutation controls, descriptor/protected-path safety, Close and zero admission body reads (`4dd4909`). |
| TASK-057 | Completed | Reuse fixed commit path/OID inventories and identical successful config-byte parsing. | Fresh descriptor checks, changed/appearing/disappearing config, bounded reader-local state and unchanged mutable-source behavior (`71d4f37`). |
| TASK-058 | Completed | Run distinct-family qualification groups concurrently with ordered outcomes and complete cleanup ownership. | Barrier/oracle tests, canonical fatal-failure precedence with original-order ties, complete cleanup and exact namespace/profile authority (`278cae4`). |
| TASK-059 | Completed | Certify reuse against the accepted correctness baseline and document lifetime rules. | Deterministic gates (`make test-prepare`, `make test-unit`, `make test-int`, `make test-release`), ZCode live verification, wire/error/failure-recovery compatibility, deferred non-ZCode live gates recorded for `v0.1.26`, and canonical outcome promotion. |

Tasks ran in the listed order; each Task after the first depended on its
predecessor. Scope, implementation decisions, negative tests, compatibility,
prohibited actions and handoff details were owned by the retired execution
dossier; durable outcomes are the canonical commits and documents above.
Master accepted the completed Epic result on 2026-10-24.

### Epic acceptance

- [x] Every member Task has implementation and verification evidence for the exact candidate (`183ea39`, `d9894a8`, `38915f5`, `4dd4909`, `71d4f37`, `278cae4`, and this closeout change).
- [x] Public contracts, historical consumers, fail-closed boundaries and deferred-Epic holds are preserved (consolidated `cf377d4..278cae4` diff audit; embedded assets, `test/e2e`, `internal/releasecheck` and every testdata fixture byte-identical to the EPIC-012 baseline; binaries built from `cf377d4` and `278cae4` give byte-identical CLI and MCP output over the same stored bytes once paths and per-invocation request IDs and times are replaced, identical typed errors, exits and corrupt-status projections, byte-identical export bundles, and identical publication members and digest-reference graphs under an injective identity mapping with times elided; runtime diagnostics, whose same-family qualification order varies between projects in both versions, match as order-insensitive structural content; fixed-input interrupted-publication states are byte-identical and recover identically across versions; historical read families green; the intentional behavior changes are TASK-056's path-only native admission and TASK-058's concurrent distinct-family qualification and fatal selection, recorded in `CHANGELOG.md` and their canonical documents).
- [x] No timing/percentile/benchmark or memory-peak target is introduced; structural and behavioral checks pass (reuse is proved by disabled-by-default counting seams, deterministic call traces and `-race` barrier controls, never by timing).
- [x] Deterministic gates (`make test-prepare`, `make test-unit`, `make test-int`, `make test-release`) and ZCode live verification pass through one complete `make test` gate on the frozen closeout candidate; non-ZCode live provider gates (`grok`, `cursor`, `agy`, `codex`) are explicitly recorded as deferred to the `v0.1.26` five-provider release gate.
- [x] Durable outcomes are promoted to `architecture/README.md`, `contracts.md`, `deferred-feedback/README.md` and `implementation-tips/README.md`, and the dossier and its index entry are retired under Master's explicit closeout authorization in the approved execution plan.
- [x] Master explicitly accepts this Epic; technical design agreement and completed child Tasks do not substitute (accepted 2026-10-24).

## EPIC-014: Application and contract ownership

Status: Completed

The original TASK-060 through TASK-067 scope remains accepted. Master adopted
TASK-068 and TASK-069 on 2026-10-27. Both Tasks are complete, and Master
accepted the follow-up scope after integrated verification.

Depends on: completed and explicitly accepted EPIC-013. No EPIC-008 dependency.

Canonical Outcomes:

- [Historical compatibility corpus](../implementation-tips/README.md#historical-compatibility-corpus): fixed synthetic artifacts and real-schema read/report/export/recovery/cleanup controls independent of retired writers (`58bbc89`).
- [Dependency direction](../architecture/README.md#dependency-direction) and [runtime wire compatibility controls](../implementation-tips/README.md#runtime-wire-compatibility-controls): shared persisted DTOs and matching strict-JSON mechanics, with caller-owned validation, separate encodings and unchanged acceptance sets (`028257e`).
- [Review request ownership](../architecture/README.md#review-request-ownership) and [run status and failure selection](../architecture/README.md#run-status-and-failure-selection): typed CLI/MCP admission and missing-only status fallback with transport-specific limits and projections (`41ad32a`); the large MCP result-bound test harness correction is `217f813`.
- [Configuration admission ownership](../architecture/README.md#configuration-admission-ownership), [public contracts](../specs/contracts.md#output-and-exits) and [provider isolation](../specs/security.md#provider-isolation): application-owned doctor/admission policy, native-home replacement classification and offline Cursor version checks (`31b3e18`).
- [Live reviewer execution](../architecture/README.md#live-reviewer-execution): shared correlation, diagnostic and read-plan mechanics with family-specific authority, permission, cancellation, EOF and exit rules (`a4d14e2`).
- [Composite support ownership](../architecture/README.md#composite-support-ownership): retired execution/writer removal with historical readers, v2 archive reconstruction, capture encoding, recovery and live multi-file P2 retained; large role-report reads preserve exact bytes and integrity (`cc4a47d`).
- [Ownership guards](../architecture/README.md#ownership-guards), [internal file responsibilities](../architecture/README.md#internal-file-responsibilities) and [ownership checks](../implementation-tips/README.md#ownership-checks): targeted dependency/request-route controls and three same-package pure moves (`8197922`).
- AGY native policy compatibility (retired AGY stream-JSON transport ADR): minimum-version admission and safe settings normalization without version allowlists, with exact native command and credential restrictions (`39b7b26`).
- [Grok native policy integrity](../specs/security.md#provider-isolation): enforced requirements retained across native bookkeeping, post-drain policy audits and same-provider extraction controls (`8d7fa2c`).
- [Deferred feedback](../deferred-feedback/README.md#deferred-feedback): DF-007, DF-012, DF-013, DF-014, DF-022, DF-024 and DF-025 have delivered resolutions. DF-026, DF-027 and DF-028 remain open; DF-029 remains with its existing owner.
- [Verification guidance](../implementation-tips/README.md#verification-for-the-adopted-review-epics): retained compatibility controls, native serialized execution and compile-only tagged checks. Grok, Cursor, AGY and Codex live campaigns remain deferred to the `v0.1.26` five-provider release gate.

Goal: Consolidate application and wire-contract ownership, then remove proven retired writers under historical compatibility tests.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-060 | Completed | Freeze the minimal synthetic historical compatibility corpus before writer removal. | Exact retained bytes and expected read/report/export/recovery/cleanup outcomes, including integrity negatives; complete VP-2 suite (`58bbc89`). |
| TASK-061 | Completed | Share matching persisted wire shapes and strict-JSON mechanics under explicit owners. | Byte-exact corpus/schema controls, identical acceptance sets, Unicode and distinct digest-domain preservation; complete VP-2 suite (`028257e`). |
| TASK-062 | Completed | Construct typed CLI/MCP review requests and centralize shared status/failure policy. | Existing 12000/4096 limits, binding/roles/no-change behavior, consumer envelopes and full error precedence; complete VP-2 suite (`41ad32a`), with test-harness correction `217f813` verified in TASK-063. |
| TASK-063 | Completed | Move doctor and common admission policy into application services with injected capabilities. | Doctor v7 states/reasons/exits, native-home/config drift, cancellation and prohibited-effect rejection; complete VP-2 suite (`31b3e18`). |
| TASK-064 | Completed | Share identical provider correlation, diagnostic and read-plan mechanics. | Per-family wire/permission/cancel/EOF/exit behavior and deterministic tool diagnostic selection; complete VP-3 suite (`a4d14e2`). |
| TASK-065 | Completed | Remove proven retired execution/writer paths after their fixture and reader dependencies are replaced. | Caller/build-tag inventory, retained compatibility, live P2 and large-report integrity controls; complete VP-3 suite (`cc4a47d`). |
| TASK-066 | Completed | Enforce the established dependency boundaries and split changed files along ownership seams. | Architecture/import checks, raw declaration/import/activation equivalence for the three moves and focused native checks; complete VP-3 suite (`8197922`). |
| TASK-067 | Completed | Promote integrated ownership and retained compatibility outcomes, retire the dossier and prepare the Epic acceptance handoff. | The four deterministic Make gates, `make test-mcp-clients`, all seven tagged-vet checks and ZCode live verification pass, with retained consumers, caller inventory and resolved-feedback accounting (`e5de637`). Four non-ZCode live campaigns remain deferred to `v0.1.26`; explicit Epic acceptance is recorded below. |
| TASK-068 | Completed | Admit AGY versions from the existing 1.2.9 minimum onward without per-version command or settings allowlists; accept safe settings normalization while preserving exact native permissions and credential denies, default model/effort omission, and single-account isolation. | Reproduce native settings omission offline; cover minimum/newer versions, unsafe values, unknown fields and missing nonempty grants; prove exact command admission and denied command variants on the current native binary; run applicable repository checks and exact-candidate `make test-agy`, including source-only marker reads, natural exit, verified report/export, unchanged source/Git/token and runtime cleanup. |
| TASK-069 | Completed | Restore Grok 1.0.70 compatibility with a native policy configuration that remains enforced across review and extraction; preserve boundary integrity and report policy drift at the failing stage. | Cover native policy retention, protected-file drift and forbidden tool/credential access; run applicable repository checks and exact-candidate `make test-grok`, including independent capability certification and the initial-review-to-extraction path on the same provider without policy restoration or bypass. |

TASK-060 through TASK-067 ran in the listed order; each Task after the first
depended on its predecessor. Scope, implementation decisions, negative tests,
compatibility, prohibited actions and handoff details were owned by the retired
execution dossier, preserved in Git history. Durable outcomes are the canonical commits
and documents above. Integrated verification and Epic review for that original
scope are complete, and Master accepted the result.

### Native CLI compatibility follow-ups

Diagnosis against `44654c4` identified two compatibility failures with newer
installed CLIs. AGY 1.4.7 omits default policy fields and an empty allow list
when saving settings; the current audit accepts those omissions only for
established codecs. Grok 1.0.70 replaces the app-authored `config.toml` and
removes `managed_config.toml` during review, so the next invocation fails the
immutable boundary audit. These findings establish follow-up scope; they do
not establish that the original ownership refactor introduced either failure.

TASK-068 follows completed TASK-067. TASK-069 follows TASK-068. Each follow-up
owns its implementation, negative regression controls, applicable repository
checks, provider-specific live gate, documentation and evidence handoff. There
is no separate integration-verification Task. If a Task changes a shared
boundary, it also owns the affected provider regressions. Keep the original
public interfaces and trust boundaries unless a separately approved change is
required; adding a version to an allowlist or restoring removed policy files
does not by itself prove safe compatibility.

The five-provider release-candidate gate remains owned by the release workflow.
Earlier provider evidence from another candidate does not satisfy it. These
Tasks do not authorize release publication or changes to native accounts,
installed executables or persistent provider settings.

### Epic acceptance

The recorded acceptance below covers the original TASK-060 through TASK-067
scope. Master also accepted the completed follow-up scope after its integrated
verification.

- [x] Every original member Task has implementation and verification evidence for the exact candidate (`58bbc89`, `028257e`, `41ad32a`, correction `217f813`, `31b3e18`, `a4d14e2`, `cc4a47d`, `8197922`, and `e5de637`).
- [x] Public contracts, historical consumers, fail-closed boundaries and deferred-Epic holds are preserved.
- [x] No timing/percentile/benchmark or memory-peak target is introduced; structural and behavioral checks pass.
- [x] Deterministic gates (`make test-prepare`, `make test-unit`, `make test-int`, `make test-release`), `make test-mcp-clients`, all seven tagged-vet checks, and ZCode live verification pass; non-ZCode live provider gates (`grok`, `cursor`, `agy`, `codex`) are explicitly recorded as deferred to the `v0.1.26` five-provider release gate.
- [x] Durable outcomes are promoted and dossier/index/roadmap links are reconciled under the documented lifecycle.
- [x] Master explicitly accepts this Epic; technical design agreement and completed child Tasks do not substitute.

### Follow-up acceptance (TASK-068 and TASK-069)

- [x] TASK-068 has implementation evidence and passes its task-owned checks and exact-candidate AGY live certification.
- [x] TASK-069 has implementation evidence and passes its task-owned checks and exact-candidate Grok live certification.
- [x] Master explicitly accepts the follow-up scope before the reopened Epic returns to Completed.

## EPIC-015: Development verification simplification

Status: Completed

Master adopted this work definition on 2026-10-29. TASK-070 through TASK-074
and the suite-wide fixture-reuse follow-up (`d42d749`) are complete, the
temporary execution dossier is retired, durable guidance and measured outcomes
are promoted to the canonical documents below, and Master accepted the
completed Epic result on 2026-10-31.

Depends on: completed and explicitly accepted EPIC-014.

Canonical Outcomes:

- [Development verification policy](../implementation-tips/development-verification.md) and [implementation and release guidance](../implementation-tips/README.md#local-checks) (`1c446eb`, `375ae33`, `229ecc8`, `eebc6d9`, `3f1ef2a`, and `d42d749`).
- [Makefile](../../Makefile), [Gaori configuration](../../.gaori/tester.yaml), and [agent verification rules](../../AGENTS.md) (`1c446eb`, `eebc6d9`).
- [CLI test fixture asset reuse](../../internal/entrypoint/mulgae/application_test.go) (`375ae33`, `d42d749`) and [integration compiler-cache reuse](../../internal/testsupport/binaryfixture/build.go) (`229ecc8`, relocated in `EPIC-025`).
- [Architecture and catalog assertion simplification](../../internal/architecture/architecture_test.go) and [embedded help contract checks](../../internal/builtin/catalog_test.go) (`eebc6d9`).
- [Deferred feedback](../deferred-feedback/README.md#deferred-feedback): `DF-028` and `DF-029` remain open with their standing rules.

Goal: Reduce repeated test preparation and unnecessary assertion maintenance,
and separate development verification from release certification while
preserving product behavior, trust boundaries and supported historical reads.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-070 | Completed | Added the thin `make test-offline` aggregate and optional `gaori run offline` alias; updated `make test` to invoke `test-offline` once before release and live stages; activated proportional Task, integrated-candidate and release verification guidance together; and captured the focused baseline at `4beb843` (`go1.27.1 darwin/arm64`, `MULGAE_E2E_BINARY` unset, warm host `GOCACHE`). | Verified offline stage membership, order, single execution and failure short-circuiting in `internal/architecture`, preserved individual target flags and full-release stages, validated `.gaori/tester.yaml` mapping, documentation links and `git diff --check`, and recorded the focused baseline (`./internal/entrypoint/mulgae`: `62.333s`, `62.759s` initial run; `./test/e2e`: `35.318s`, `29.389s` initial run) (`1c446eb`). |
| TASK-071 | Completed | Reused package-shared immutable default Catalog and compiled Schema Validator fixtures via `sharedFoundationAssets` (`sync.Once`, `context.Background()`) across CLI fixture helpers (`newFoundationFixtureWithWriter`, `newFoundationFixtureWithEvidence`, `newG006FixtureWithWriter`, `newG008Fixture`, `newG008Composition`, `newG008RealE2EFixture`, `historicalValidator`, and `retainedResolverFixture`) and removed discarded intermediate `Application` and `gittarget` reader constructions while keeping mutable state per-fixture and constructor-negative cases fresh. | Matched focused CLI measurement improved from `62.333s` (`62.759s` initial) to `5.170s` (`5.567s` initial) under `-p 1 -race -count=1`; verified concurrent reuse, defensive-copy isolation and per-fixture mutable separation in `TestSharedFoundationAssetsConcurrentReuseAndIsolation`, plus CLI characterization/historical-corpus consumers, constructor-negative controls, `internal/builtin`, `internal/adapters/jsonschema`, and `internal/architecture` under `-race` (`375ae33`). |
| TASK-072 | Completed | Removed throwaway per-build `GOCACHE` directories from `buildMulgaeBinary` and `buildFakeZCodeWithReport` in `test/e2e/cli_integration_test.go`; added `goBuildEnv` and `sharedFallbackGoCache` to reuse inherited or caller-confined `GOCACHE` while preserving `GOPROXY=off`, `GOSUMDB=off`, and isolated per-fixture output binaries, `.native-home` linker overrides (`buildNativeHomeOverride`), repositories, and provider state. | Matched focused `./test/e2e` measurement (`TestIntegrationIsolatedReleaseFixtureProjectContext\|TestIntegrationIsolatedReleaseFixtureVerifiedWorkflow`) improved from `35.318s` (`29.389s` initial) to `16.948s` under `-p 1 -race -count=1`; verified controlled-cache reuse (`2315` initial cache entries preserved with `10` added on the second fixture build), confined-cache and offline-module preservation, isolated output binaries and `.native-home` directories, and failed-build/cleanup controls in `TestBuildHelpersReuseCompilerCacheAndIsolateMutableOutputs`, plus `TestIntegrationIsolatedReleaseFixtureGuardedAdmission`, `TestIntegrationAgyHeartbeatAcquiresNamespaceWithDocumentationDefaults`, and `internal/architecture` under `-race` (`229ecc8`). |
| TASK-073 | Completed | Replaced the hardcoded `RELEASE_VERSION := v0.1.26` literal and exact 7-occurrence `main.buildVersion=$(RELEASE_VERSION)` count in `TestMakefileContract` with structural `RELEASE_VERSION := v<major>.<minor>.<patch>` and per-target stamping checks across all seven exact-binary targets; removed unexported helper-name pins in `TestE2ELiveFamilyCapabilityAndNoSkipContract` and `TestMCPContractProjectionOwnership`; removed multi-line ordinary-prose and line-wrap assertions in `TestCatalogHelpCoversProjectLocalInitContract` while retaining public contract, grammar, version-rejection, and legacy-path tokens; synchronized release guidance in `AGENTS.md` and `docs/implementation-tips/README.md`; and documented the assertion coverage basis and `make test-int` versus `make test-release` scenario overlap assessment in `docs/implementation-tips/development-verification.md`. | Verified `./internal/architecture` and `./internal/builtin` under `-p 1 -race -count=1`, preserved dependency-direction, AST ownership, no-skip, and release-cleanup guards, verified `gofmt -l` and `git diff --check`, and recorded the rationale for retaining all seven isolated-release-fixture scenarios in `make test-release` (`eebc6d9`). |
| TASK-074 | Completed | Verified the integrated candidate (`eebc6d9`) across matched focused CLI and integration measurements, `make test-offline`, and `make test-release`; promoted fixture/cache lifetime rules, measured outcomes, and remaining limits to `docs/implementation-tips/development-verification.md`; retired the temporary execution dossier and its TODO index entry; and prepared `EPIC-015` for explicit Epic acceptance. | Matched focused measurements on `eebc6d9` (`go1.27.1 darwin/arm64`, warm host `GOCACHE`, `MULGAE_E2E_BINARY` unset: CLI `5.852s` vs `62.333s` baseline; `./test/e2e` `19.541s` vs `35.318s` baseline), complete `make test-offline` (`2357.1s` -> `909.0s`, `exit 0`), `make test-release` (`166.0s`, `exit 0`), `make test`, `./internal/architecture` under `-race`, link/reference verification, and `git diff --check` (`3f1ef2a`, `d42d749`). |

TASK-070 through TASK-074 ran in the listed order; each Task after the first
depended on its predecessor. Scope, measurement procedure, and temporary
execution details were owned by the retired execution dossier, preserved in Git
history; durable outcomes are the canonical commits and documents above. At
`4beb843` on `go1.27.1 darwin/arm64` with `MULGAE_E2E_BINARY` unset and a warm
host `GOCACHE`, the focused baseline commands recorded `62.333s` (`62.759s`
initial run) for
`go test -p 1 -race -count=1 ./internal/entrypoint/mulgae -run '^(TestApplicationHelpAndUsageOutput|TestApplicationG006FailureParityAcrossCommands)$'`
and `35.318s` (`29.389s` initial run) for
`go test -p 1 -race -count=1 ./test/e2e -run '^(TestIntegrationIsolatedReleaseFixtureProjectContext|TestIntegrationIsolatedReleaseFixtureVerifiedWorkflow)$'`;
on the integrated candidate `eebc6d9`, the same commands completed in `5.852s`
and `19.541s`, respectively.

The offline aggregate runs preparation, unit and integration stages once.
Existing complete unit/integration target flags remain unchanged, including
race instrumentation and package serialization. Later Tasks used focused
checks, and TASK-074 executed the complete `make test-offline` (`2357.1s`) and
`make test-release` (`166.0s`) backstops on native Apple Silicon macOS. A
correction invalidates affected evidence and requires those checks again;
broader repetition needs a shared change or unresolved failure that invalidates
the broader result.

Preserve `make test` as the full gate, including exact release binaries,
mandatory ZCode live checks and conditional Codex execution. The separately
adopted `v0.1.26` five-provider release-candidate obligation remains in force.
Under the development policy activated in TASK-070, this harness-only Epic did
not execute live-provider campaigns (`make test-e2e`, `make test-grok`,
`make test-cursor`, `make test-agy`, and `MULGAE_E2E_OPT_IN=1 make test-e2e-opt-in`)
and makes no new provider compatibility or release-readiness claim.

Keep production validation, publication integrity, historical fixture bytes
and consumers, dependency direction, credential/filesystem isolation and
cancellation behavior. Compiler-cache reuse does not authorize sharing mutable
native homes or weakening the confined caches in release design gates.
DF-028 and DF-029 remain open; this Epic does not prescribe global parallelism.

### Epic acceptance

- [x] Every member Task has implementation and scoped verification evidence; the planned command and active guidance agree (`1c446eb`, `375ae33`, `229ecc8`, `eebc6d9`, `3f1ef2a`, and `d42d749`).
- [x] Repeated fixture construction and empty-cache builds are reduced where safe, with matched focused observations and preserved behavior; historical timing samples are not used as a performance baseline (CLI selection `62.333s` -> `5.170s` post-`TASK-071` / `5.852s` on `eebc6d9`; `./test/e2e` selection `35.318s` -> `16.948s` post-`TASK-072` / `19.541s` on `eebc6d9`, with `2315` compiler-cache entries reused across fixture builds; suite-wide `make test-offline` `2357.1s` -> `909.0s` in `d42d749`).
- [x] Constructor-negative tests, independent mutable fixtures, real-schema checks, historical compatibility and trust boundaries remain effective (`TestSharedFoundationAssetsConcurrentReuseAndIsolation`, `TestBuildHelpersReuseCompilerCacheAndIsolateMutableOutputs`, and full offline/release suites on `eebc6d9` and `d42d749`).
- [x] Ordinary-prose and implementation-spelling assertions are simplified without losing a required behavior; justified integration/release overlap may remain (`eebc6d9`; all seven isolated-release-fixture scenarios retained in `make test-release` for `-trimpath` and real `RELEASE_VERSION`/`HEAD` linker verification).
- [x] One complete offline backstop and affected exact-release checks pass on the final native candidate; failures, invalidated evidence and remaining limits are reported accurately (`make test-offline` passed in `2357.1s` on `eebc6d9` and `909.0s` on `d42d749`, `make test-release` passed in `166.0s`, and `make test` passed; per-subtest `git init`/`git commit`, per-fixture linking/fake-provider generation, `DF-028`/`DF-029`, and `go vet ./...` test-file coverage documented).
- [x] Mandatory release obligations, including the separate five-provider requirement, remain intact and unexecuted live checks are disclosed (`make test-grok`, `make test-cursor`, `make test-agy`, and `MULGAE_E2E_OPT_IN=1 make test-e2e-opt-in` remain deferred to the `v0.1.26` five-provider release gate).
- [x] Durable guidance and concise outcomes are promoted; the dossier and its index entry are retired and the roadmap links canonical outcomes (`3f1ef2a`, `d42d749`).
- [x] Master explicitly accepts this Epic; completing its Tasks does not substitute for Epic acceptance.

## EPIC-016: Native Haepari review coordination and release qualification

Status: Completed

Canonical Outcomes:

- [Coordination specification](../specs/haepari-review-coordination.md) and
  [architecture](../architecture/README.md#haepari-review-coordination)
  define the shared owner and borrower paths.
- The [ADR](../architecture-decision-records/haepari-review-coordination.md)
  records the native boundary and advisory limits.
- [Verification guidance](../implementation-tips/README.md#haepari-integration-verification)
  and [operations](../ops/README.md#haepari-coordination-operations) cover
  qualification, migration and recovery.

Goal: deliver a published Mulgae binary and complete matching use-mulgae skill
that coordinate CLI, foreground MCP and asynchronous MCP live reviews through
one native Haepari advisory grant, with installed migration, recovery and result
retrieval qualified in the dedicated guest. External consumer identity:
`aquarium:EPIC-032/TASK-092`.

The [v0.1.27 release](https://github.com/irootkernel/mulgae/releases/tag/v0.1.27)
ships native advisory coordination and the complete paired skill. Installed CLI,
foreground and asynchronous MCP, migration and fresh Codex skill discovery were
verified in UTM, and the correlated producer report was delivered. Master approved
direct SSH/Aqua qualification and reuse of the passing `make test` run, with the
four remaining provider/client targets run separately. Native scenarios ran on
the tag-built qualification binary. Checks on the public Go-install binary
covered identity, version and source.

Master directed local closeout on 2026-11-24. The release record leaves native
outer VM Job execution, its manual and export lifecycle, and global VM
exclusivity unverified. Independent whole-Epic assessment was not recorded for
this closeout. Aquarium owns acceptance of the delivered producer report.

| Task | Status | Objective | Verification |
|---|---|---|---|
| TASK-076 | Completed | Implement the native Haepari port/adapter and durable acquisition identity. | Capability/Installation admission, exact persisted payload replay, safe persistence refusal and typed native failure handling. |
| TASK-077 | Completed | Integrate one owned grant lifecycle in the common review execution path. | CLI/foreground/asynchronous MCP acquisition before qualification, protected role/extraction work, renewal, cancellation, terminal release and provider-free exclusions. |
| TASK-078 | Completed | Complete borrower, uncertainty and failure recovery without duplicate execution. | Identity/deadline negatives, queue timeout/replay, cancellation race, renewal/hold/caller/controller loss and partial-role preservation without cross-run coverage. |
| TASK-079 | Completed | Qualify complete paired-skill behavior and native configuration/history migration. | All three transports, verified reads, meaningful prior state, preserved provider/role/retry/active-work obligations and full-tree/fresh-session skill checks. |
| TASK-080 | Completed | Qualify the integrated candidate and reusable dedicated guest. | Applicable deterministic/release/client gates, automatic/manual scenarios, synthetic isolated faults, real cleanup and inventory with explicit gaps. |
| TASK-081 | Completed | Verify released delivery, return the producer report and prepare final closeout. | Separate authorized release/effects, exact released CLI/full skill requalification, complete correlated return, durable promotion and approved dossier retirement. |

## EPIC-017: herdr-core terminal runtime and Grok migration

Status: Completed

Canonical Outcomes: [architecture](../architecture/README.md), [security](../specs/security.md), [contracts](../specs/contracts.md), [live workspace and Git review](../specs/live-workspace-and-git-review.md), [gating rules](../gating-rules.md), [implementation guidance](../implementation-tips/README.md), [herdr-core terminal transport ADR](../architecture-decision-records/herdr-core-terminal-transport.md), [deferred feedback (`DF-030`)](../deferred-feedback/README.md), and embedded help assets (`internal/builtin/assets/help/{providers,security,prompts}.md`)

Goal: build a reusable, provider-agnostic `herdr-core` terminal execution layer
backed by Mulgae's trusted pane trampoline (`__mulgae_paneexec_v1`), hardened
outer macOS Seatbelt guard, disposable provider home, and universal
scratch-file (`staged_file`) prompt/output delivery, and migrate Grok CLI
(`FamilyGrok`) onto it across live review, structured extraction,
qualification, and heartbeat while leaving ZCode, Codex, Cursor, AGY
transports, Config v5, and embedded JSON schemas/examples unchanged.

Delivered architecture and security invariants (verified through two design
review rounds, the 12-item `hc 0.1.20` / `grok 1.0.89` live spike, exact-candidate
certification, and cold whole-Epic validation):

- **Trusted pane trampoline (`__mulgae_paneexec_v1`) and hardened Seatbelt**:
  launch panes through Mulgae's canonicalized verified binary (`fdexec_darwin.go`
  extension, dispatched via `internal/composition/run.go`, behind a narrow
  `ports` interface) reading `0400` env and Seatbelt profile files from a
  `ControlPlaneRoots`-denied per-pane directory
  (`/private/tmp/mgh-<uid>/<16hex>/panes/<id>/`), verifying argv-bound
  `(dev, ino)`/SHA-256 identities for env/profile/executable/`cwd`, verifying
  all three FDs `0, 1, 2` match the single controlling TTY slave without cgo
  (`F_GETPATH` + `Rdev` + `Getsid` + `TIOCGPGRP`), sanitizing FDs > 2,
  enforcing exact `envp` (fixed terminal values + validated `HC_TERMINAL_ID`
  pass-through, stripping `HC_TERMINAL_SOCKET`/`HC_SOCKET`/`HC_SESSION`/`HC_SCOPE`/`DYLD_*`/`GODEBUG`),
  and `execve`ing compiled-in `/usr/bin/sandbox-exec -D PANE_TTY=<slave> -f <profile-file> ...`.
  Added missing-tolerant `ControlPlaneRoots` (excluded from hardlink walks) plus
  `~/.cursor`/`~/.config/cursor` denials across shared boundaries, added
  terminal secret-root and ancestor-file denials (`~/.ssh`, `~/.aws`,
  `Keychains`, `~/.claude`, `~/.config/herdr`, `~/.local/state`, `~/AGENTS.md`,
  `~/CLAUDE.md`, `~/.mcp.json`), kept AGY `OwnedPTY` clauses byte-identical,
  and enforced the hard review-lane `Bash` Seatbelt gate (shell-free workspace,
  extraction, and qualification; five-control `B-1` default-deny unix-socket,
  localhost TCP/UDP, secret-root/ancestor, `process-exec`, and post-`ESRCH`
  survivor/mtime controls strictly for index/commit Git reads).
- **Disposable `HOME` + disposable `GROK_HOME` (no writable native `~/.grok`)**:
  retained Mulgae's disposable namespace `HOME`/`GROK_HOME` with read-only
  `.grok/auth.json` projection (`0600` single-link owner-only, no write-back),
  minimal disposable `requirements.toml` (no `sandbox.toml`), and `--trust`
  scoped strictly to verified read-only neutral `~/.mulgae/home` `--cwd` inside
  disposable `GROK_HOME`, keeping `~/.grok` kernel-denied in `CredentialRoots`
  (while executing installed `~/.grok/downloads/grok-*` directly), moving Grok
  qualification/heartbeat onto neutral-cwd + Seatbelt, and retiring Grok ACP and
  `grok_boundary.go` post-drain native audits.
- **Isolated per-run `herdr-core` daemon, graph ownership, and truthful teardown**:
  lazily launch foreground `herdr-core serve` with explicit minimal `Env` under
  canonical `/private/tmp/mgh-<uid>/<16hex>/s.sock` (no `launchd`,
  `{pid, start_time}` owner lock + stale reaper, parent-death watchdog,
  `hello.generation == 1`, tracking both core PID and `server.status.holder.pid`).
  Make `productionRuntimeGraph` sole owner of `Session.Close()`, invoked first
  in `cleanupRoots()` AND on the retained branch of `review.go` (preventing MCP
  daemon leaks); `Registry.Close` drains only its own labeled panes retryably
  and never stops the shared daemon. Confirm `ProcessGroupAbsent()` only after
  Mulgae-verified `unix.Kill(-pid, 0) == ESRCH` and session-scoped absence.
- **Universal scratch-file delivery, prompt/output integrity, and contracts**:
  write unbounded prompts to `input/<id>/prompt.md` (`0400`) inside a pane
  `ReadOnlyRoots` `input/` directory with pre/post digest receipts and a
  mandatory end-of-prompt nonce, send concise fixed instructions via
  `terminal.send` (`Terminal.reported == true`, turn advancement,
  `StartupTimeout` inside family budget), validate parameterized
  `stagedOutputLease` outputs (`role-report.md`, `extraction.json`, `probe.json`)
  strictly after `ESRCH` teardown, bind `OutputSHA256` to staged bytes, keep
  Config v5 and embedded JSON schemas/examples unchanged, and update embedded
  help Markdown assets (with idempotent regeneration) and `contracts.md`/
  `security.md` in the same cutover change.

Non-goals: no changes to ZCode, Codex, Cursor, or AGY transports; no Config v5
or public manifest/JSON-schema changes; no source snapshots or workspace
copying; no dual ACP fallback for Grok.

| Task | Status | Objective | Verification |
|---|---|---|---|
| TASK-084 | Completed | Added dark terminal-transport ports (`internal/ports/terminal_runtime.go`, `signal_unix.go`, `signal_other.go`, `scheduling.go`, `provider_execution.go`, `live_execution.go`: `ProviderPacketChannelTerminal`, closed `TerminalProgramStatus` and `TerminalBlockedKind` enums, `TerminalSessionRunner`, `PaneLaunchBuilder`/`PaneLaunchSpec`, `HC_TERMINAL_ID` pass-through domain marker, `ProcessGroupSignalRequestTerminalTeardown{,Escalation}`, `TerminalSessionCompleted()` with `FinalTermination()` matching, `unix.SignalName` mapping, matching pre/post prompt-file digest receipts blocking same-length substitution, all 12 success/failure `ProviderExecutionObservation.Validate()` branches, amended `ProcessRequest` doc comments, missing-tolerant `ControlPlaneRoots`/literals + `WithProcessRequestControlPlane`, `PaneTTY` + `OwnedPTY` composition, 14 secret roots + 3 ancestor literals, and `B-1` Bash-gate rules), hardened Seatbelt + `__mulgae_paneexec_v1` trampoline (`internal/adapters/process/live_boundary_darwin.go`, `fdexec_darwin.go`, `paneexec_darwin.go`, `runner_darwin.go` with per-pane `0400` env/profile files, control-ancestor ownership/mode walk, argv `(dev, ino)`/SHA-256/`btime` integrity binding, cgo-free FD `0,1,2` + `/dev/tty` + `kinfo_proc.Eproc.Tdev` + `F_GETPATH`/`Rdev`-scan check, exact `envp` scrubbing, component-wise missing-tolerant symlink expansion, `S_IFSOCK` hardlink rejection, `B-1` `WritableRoot`/`ReadOnlyRoots` `process-exec` denial, and verified `TIOCSTI` `#x80017472` ioctl denial), and shared boundaries (`~/.cursor`, `~/.config/cursor`, and `SameFile`/no-follow-firmlink/symlink-aware project-ancestor-of-`~/.mulgae/home` rejection in `internal/composition/live_source.go` and `production_graph.go`). | Focused `-race` tests pass across `internal/ports`, `internal/architecture`, `internal/adapters/process`, `internal/composition`, and `internal/adapters/providercli` alongside `gofmt`, `go vet ./...`, `golangci-lint`, and `git diff --check`, proving all terminal port/observation branches, `Runner.Run()` terminal rejection, real Darwin kernel `__mulgae_paneexec_v1` exit-125 + non-execution marker rejections, strict `{0,1,2}` FD isolation (incl. high canary FD, Darwin anonymous pipe `st_dev==0` leak check, anchored `DEVFD=[0,1,2,3,]`, and pipe/socket/regular-file/mismatched-ctty rejections), exact `envp` scrubbing (present & absent `HC_TERMINAL_ID`), own `PANE_TTY` direct-open + raw-mode round-trip (`PaneTTY` and composed `PaneTTY`+`OwnedPTY`), `TIOCSTI` `EPERM`, control-plane/secret-root/component-symlink/Cursor/`B-1` copy-and-exec denials, `EACCES`/`ENOTDIR`/component-bound/APFS-firmlink checks, `S_IFSOCK` credential hardlink rejection, Codex `liveReviewArgv` Cursor denials, `composition.Run` malformed `__mulgae_paneexec_v1` exit 10, and byte-identical AGY `OwnedPTY` SBPL output. |
| TASK-085 | Completed | Implemented the reusable `internal/adapters/herdr` adapter (`resolve_darwin.go`, `rpc.go`, `session_darwin.go`, `watchdog_darwin.go`, `runner_darwin.go` with safe-PATH/override `hc`/`herdr-core` discovery + FD-anchored SHA-256, pure-Go Unix-socket JSON-RPC 2.0 client validating `hello.generation == 1` and all 11 required methods, lazy foreground `herdr-core serve` with minimal `Env` and `SSH_CONNECTION=1` bypassing `launchd` under `/private/tmp/mgh-<uid>/<16hex>/s.sock`, `{pid, process_start_time}` `owner.lock.json` + startup stale-session reaper, Go hidden `__mulgae_herdr_watchdog_v1` pipe-EOF parent-death watchdog (verifying `P_starttime` + `ESRCH` before removing `sessionDir`), core + `holder.pid` tracking, `panes/<id>/` private dir overlaid into `ControlPlaneRoots` (with fail-closed `HC_SOCKET`/`HC_TERMINAL_SOCKET`/custom `BaseDir` coverage), `__mulgae_paneexec_v1` launch, OSC 7501 `reported == true` + turn tracking and exit-code-independent pre-`reported` failure classification, `terminal.kill` -> `ESRCH` + same-UID session/pgrp absence -> post-kill `terminal.read(lines: 0)` -> `terminal.rm`, label-scoped `DrainLabeledPanes`, serialized idempotent `Session.Close` refusing new runs, offline fake-RPC suite, `live_herdr` real-`hc` suite wired into `Makefile` `test-herdr` and `test-grok` plus `TestMakefileContract`, and the build-tagged 12-item Grok 1.0.89 live spike harness `internal/adapters/providercli/grok_terminal_spike_live_test.go`) with no production caller wired yet. | Offline `-race` fake-RPC/discovery/reaper/watchdog tests, `internal/architecture`, `internal/ports`, `internal/adapters/process`, `internal/composition`, `gofmt`, `go vet`, `golangci-lint`, `git diff --check`, and `make test-herdr` pass against real `hc 0.1.20` + `__mulgae_paneexec_v1` (OSC 7501 `idle`->`send`->`working`->`done`/`blocked(auth)`/`error`/check-ins/cancellation, pre-`reported` exit 10 & 125, enumerated core+holder+operator sockets & symlink/hardlink `EPERM`, own-slave `F_GETPATH` + raw mode OK + foreign `/dev/ttys*` & `TIOCSTI` `EPERM`, exact `envp`, `/dev/fd == {0,1,2}`, `SIGKILL` Go watchdog cleanup, zero leftovers via `ps -axww -E`, and `ps`-verified untouched `default` core). Executed the approved 12-item live spike against real Grok `1.0.89 [stable]` + `hc 0.1.20` (all 12 items green including Seatbelt-writable non-vacuous Item 4A & Item 12 canaries; zero `~/.grok/auth.json`/`grok` mutation; empirical cutover inputs: `--permission-mode bypassPermissions` + `--no-alt-screen`; enable `Bash` + mandatory `B-1` Seatbelt strictly for index/commit Git reviews while keeping workspace/extraction/qualification shell-free; use `PaneTTY`-only without `OwnedPTY`; retain minimal disposable `requirements.toml` in disposable `GROK_HOME`; document interactive TUI `-m`/`--reasoning-effort` silent-fallback behavior in `contracts.md`). |
| TASK-086 | Completed | Added reusable `internal/adapters/providercli/terminal_provider.go` driver and `grok_terminal.go` profile and atomically migrated `FamilyGrok` across `providercli`, `review`, `reviewrun`, `doctor`, `composition`, and `entrypoint/mulgae`: disposable `HOME`/`GROK_HOME` + `0600` single-link owner-only `.grok/auth.json` projection + minimal `requirements.toml` (no native `~/.grok` mutation, no `sandbox.toml`), neutral-cwd + Seatbelt qualification/heartbeat, read-only `0400` `<scratch>/input/<id>/prompt.md` (`ReadOnlyRoots` + pre/post digest receipt + mandatory end-of-prompt completion nonce with in-body leak rejection and recomputed `StagedReceipt`), parameterized `stagedOutputLease` (`role-report.md`, `extraction.json`, `probe.json`) + `B-1` Control 5 Darwin `KERN_PROCARGS2` survivor and `Mtim`/`Ctim` checks, `OutputSHA256` bound to staged bytes, `StartupTimeout` inside family budget, `herdr-core` doctor/proof/policy binding + `ErrUnsafeExecutable`/`DiagnosticCauseProcessGroupCleanupFailed` fail-closed security classification, purpose-scoped `--tools` (`PaneTTY`-only, `B-1` Bash gate strictly on index/commit review), graph-owned `Session.Close()` in `cleanupRoots()`, `StartReviewRun` retained branch, and `deferredHeartbeatService`, label-scoped `Registry.Close`, shared fail-closed `ControlPlaneRoots` across all 5 provider families (including Codex `permissions.mulgae`), Grok version floor `"1.0.89"`, second fake non-OSC multi-home terminal profile test, deterministic non-model Seatbelt kernel probes, and 4-scenario `test/e2e/grok_live_test.go`; deleted 6 obsolete Grok ACP & `grok_boundary` files; updated embedded help assets (`help/{providers,security,prompts}.md` + double-generated idempotent `CHECKSUMS.sha256`), `CHANGELOG.md`, `README.md`, and canonical docs (`security.md`, `contracts.md`, `live-workspace-and-git-review.md`, `architecture/README.md`, `gating-rules.md`, `implementation-tips/README.md`). | Focused `-race` tests pass across 13 packages (`internal/{architecture,ports,adapters/process,adapters/herdr,adapters/providercli,app/review,app/reviewrun,app/doctor,app/init,composition,builtin,entrypoint/mulgae,entrypoint/mcp}`), proving staged prompt/output & `B-1` Control 5 negatives, OSC spoofing/truncation/post-report unsolicited signals, pre-start vs started-pane `ProcessGroupAbsent()` precedence, second fake non-OSC multi-home terminal profile extensibility, `~/.grok/downloads/grok-*` exec vs `~/.grok/auth.json` `EPERM`, `ControlPlaneRoots` symlink-alias fail-closed rejection, deterministic kernel probes, and zero `herdr-core` starts for ZCode/Codex/Cursor/AGY; double `./dev go generate ./internal/app/init && ./dev go generate ./internal/builtin` idempotent; `gofmt`, `git diff --check`, `./dev go build ./...`, and `./dev go vet` + `golangci-lint` (`0 issues`) pass across all 4 build-tag matrices (`default`, `live_herdr`, `liveprovider`, `live_e2e live_grok`); Config v5 and embedded schemas/examples untouched; `ps`-verified untouched operator `default` `herdr-core`. |
| TASK-087 | Completed | Certified the integrated `EPIC-017` candidate across all five deterministic, release-binary, `herdr-core`, live ZCode regression, and live Grok `1.0.89` gates; fixed the live-discovered Grok `1.0.89` startup folder-trust prompt (`--trust` scoped strictly to Mulgae's verified read-only neutral `~/.mulgae/home` `--cwd` inside disposable `GROK_HOME` while `requirements.toml` lockdowns remain enforced) and removed the unrecognized `features.repo_status_in_system_prompt` key (`grok_terminal.go`, `grok_terminal_test.go`, `live_execution_darwin_test.go`, `grok_terminal_spike_live_test.go`, `docs/specs/{contracts,security}.md`, `README.md`, `internal/builtin/assets/help/providers.md` + idempotent `CHECKSUMS.sha256`); promoted `docs/architecture-decision-records/herdr-core-terminal-transport.md` (and `docs/architecture-decision-records/README.md`) to `Accepted`; and recorded `DF-030` in `docs/deferred-feedback/README.md` for non-`herdr-core` local control planes reachable from shell-capable ZCode (leaving TODO dossier retirement and `EPIC-017` closeout held for Master's explicit Epic acceptance). | Passed all five exact-candidate gates with exit `0` on the final production/asset bytes: `make test-offline` via Gaori (`965.4s`), `make test-release` via Gaori (`96.5s`), `make test-herdr` against real `hc 0.1.20` (`17.2s`), mandatory ZCode live regression `make test-e2e` via Gaori (`150.0s`, ZCode `0.17.1`), liveprovider Grok `1.0.89` 6-test suite (`136.2s`: smoke, cancellation, executable identity, neutral credential boundary, neutral kernel protection, capability), and `make test-grok` (`TestE2EGrokReleaseBinaryReview` `895.4s`, attempt `1/2` across `workspace_and_extraction`, `stage_and_commit_b1_bash_gate`, `retained_error_stops_herdr_immediately`, and `mcp_mode_stops_herdr_while_alive`); post-edit `-race`, `gofmt`, `git diff --check`, and 4-tag-matrix `vet`/`golangci-lint` (`0 issues`) passed; `ps`-verified untouched operator `default` `herdr-core` (`4066`/`5157`), zero Mulgae leaks, empty `/private/tmp/mgh-501`, and unchanged `~/.grok/auth.json`/`grok` SHA-256 digests. |

### Epic acceptance

- [x] Prerequisite maintenance `TASK-083` (`5ae1105`) and every member Task (`TASK-084` `754c452`, `TASK-085` `ff2d65f`, `TASK-086` `9903a3d`, `TASK-087` `5790c80`, plus whole-Epic validation remediation `a6ff96d`) have implementation and exact-candidate verification evidence.
- [x] `internal/adapters/herdr`, `__mulgae_paneexec_v1`, and `internal/adapters/providercli/terminal_provider.go` pass unit tests with a second fake non-OSC multi-home terminal profile (`TestTerminalProviderNonOSCMultiHomeProfileSuccessAndExtensibility`) while keeping ZCode, Codex, Cursor, AGY transports, Config v5, and embedded JSON schemas/examples unchanged.
- [x] Real-holder-PTY kernel tests (`make test-herdr`), isolated `herdr-core` lifecycle tests, and live `make test-grok` confirm zero source copying, read-only project/`.git` protection, enumerated control-plane socket escape denial (`HC_TERMINAL_SOCKET`, operator `herdr-core`, `~/.grok/leader.sock`), exact `PANE_TTY` isolation, terminal secret-root denies, disposable `HOME`/`GROK_HOME` without native `~/.grok` mutation, truthful `ESRCH` + session teardown, complete core/holder/pane/socket cleanup (including retained and MCP paths), and `ps`-verified zero interference with the operator's `default` `herdr-core` session (`4066`/`5157`).
- [x] Deterministic offline (`make test-offline`, `945.0s`), release-binary (`make test-release`, `95.1s`), tagged real-`hc` (`make test-herdr`, `16.6s`), mandatory ZCode regression (`make test-e2e`, `150.0s`), and live Grok 1.0.89 (`make test-grok`, `895.4s` + `liveprovider` 6-test suite `136.2s`) gates pass on the integrated candidate.
- [x] Durable outcomes are promoted to `docs/architecture/README.md`, `docs/specs/security.md`, `docs/specs/contracts.md`, `docs/specs/live-workspace-and-git-review.md`, `docs/gating-rules.md`, embedded help assets, and the accepted ADR; deferred non-`herdr-core` ZCode control-plane hardening is recorded in `docs/deferred-feedback/README.md` (`DF-030`); `Detailed SOT` is replaced with `Canonical Outcomes` and the temporary dossier and TODO entry are removed in the approved closeout diff.
- [x] Master explicitly accepts this Epic; completing its Tasks does not substitute for Epic acceptance (Master accepted the completed Epic result on 2026-11-21).

## EPIC-018: Live review reliability, extraction fidelity, and ZCode efficiency

Status: Completed

Depends on: completed EPIC-017 (`97e7697`). No dependency on EPIC-016.

Canonical Outcomes: [architecture](../architecture/README.md),
[contracts](../specs/contracts.md), [security](../specs/security.md),
[live workspace and Git review](../specs/live-workspace-and-git-review.md),
[review completeness and iteration](../specs/review-completeness-and-iteration.md),
[implementation guidance](../implementation-tips/README.md),
retired ZCode app-server transport ADR,
retired AGY stream-json transport ADR,
embedded prompt assets under `internal/builtin/assets/prompts/`, and
[CHANGELOG](../../CHANGELOG.md) (temporary execution dossier retired after
Master acceptance on 2026-11-23).

Goal: eliminate live-review run-loss crashes on provider timeouts,
deadline-interrupted extractions, and requirements-mode citation/key faults;
enable reliable structured extraction and requirements evaluation through
aligned prompts and lossless read-plan compaction; adopt same-profile ZCode
qualification sharing and Git-scope tool hygiene; harden the shared readiness
fixture wording (`v4`); and replace the coordinator wave barrier with a
single-goroutine batched FIFO event loop while preserving Mulgae's trust
boundaries, Config v5, and public JSON schemas.

Delivered design boundaries (detailed mechanics and rejected alternatives are
preserved in Git history and the canonical outcomes above):

- **Fail-safe timeouts and requirements isolation (`TASK-088`)**: align
  `AttemptConditionProviderTimeout` -> `AttemptTimedOut` in
  `transitionFailedInvocation`, preserve `attempt.acceptedOutput` on run
  deadlines during `AttemptValidating` (with unconditional role-derived
  `RunCompleted` in `finishRun` when all roles succeeded on timeout), enforce an
  exact-match closed Mulgae-owned key set with protected-precedence full-key
  scan (`2C`) and an admission-based typed port split between bad provider path
  citations and real source drift across Git and `--workspace` scopes (`M1`),
  propagate distinct security diagnostic causes (`M2`), and record complete
  `invokeRequirements` parse/validation diagnostics and raw capture.
- **Extraction alignment (`TASK-089`)**: drop repository-wide `reads` from
  `002-extract` (`3B`), unify `002-extract` as pure transcription from verbatim
  `001-initial` target excerpts across all providers (refusing findings
  transcription to stay `reports_only` whenever a claimed defect lacks a
  verbatim excerpt, rather than emitting false `findings: []`), and isolate
  requirements failures per item while keeping findings extraction
  all-or-nothing.
- **Lossless `001-initial` compaction (`TASK-090`)**: compact
  `review:live-read-plan` (v2, HTML escaping off, no size cap) using explicit
  `execution.Reads()` candidate commands plus positive-allowlist supporting
  templates preserving byte-exact command parity for AGY.
- **ZCode sharing, Git-scope tools, fixture `v4`, and batched loop
  (`TASK-091`–`TASK-093`)**: adopt same-profile ZCode qualification sharing
  through `DeriveEquivalentRouteDirectExecutionAuthority` (amending
  `contracts.md`), drop `Grep`/`Glob` on ZCode Git scopes while keeping
  `Bash` + `Read`, bump the four-provider readiness fixture to `v4`, and replace
  the coordinator wave barrier with a single-goroutine batched FIFO event loop.

Non-goals: no changes to `DF-030` ZCode outer Seatbelt hardening (separate
security track); no Config v5 or public artifact/manifest JSON Schema breaking
changes; no per-item findings isolation; no reversal of `dd91e69` complete
non-extraction ZCode role-report retention (`TestZCodeNonExtractionPreservesToolCallNarration`).

| Task | Status | Objective | Verification |
|---|---|---|---|
| TASK-088 | Completed | Fix `AttemptConditionProviderTimeout` -> `AttemptTimedOut` in `transitionFailedInvocation`, `AttemptValidating` (`attempt.acceptedOutput != nil`, queued/running, `ValidReview` trace) preservation in `cancelAll`, and unconditional role-derived `RunCompleted` in `finishRun` (updating `TestCoordinatorRunDeadlineBeforeWorkerCloseForcesFailedRun` and `architecture/README.md`); enforce exact-match closed Mulgae-owned key set with protected-precedence full-key scan (`2C`) and admission-based typed port citation-vs-drift split across Git and `--workspace` scopes (`M1`, pinning workspace admission to `reader.target.Changes()`, amending `security.md` and `review-completeness-and-iteration.md`, noting non-requirements drift strengthening for `CHANGELOG.md`); propagate distinct security diagnostic causes (`M2`, updating `contracts.md`) and complete `invokeRequirements` parse/validation diagnostics and raw capture (`P5`/`M3`). | Offline end-to-end coordinator -> `PrepareLiveCandidate` -> `WithRequirements` -> `PublishLiveNext` timeout and deadline-during-extraction tests (including trace/diagnostics checks) plus one `reviewrun` live-service expired-deadline test; dual-path `AttemptTimedOut == (FailureClass == FailureTimeout)` property/matrix tests (`commitOutcome` and `cancelAll -> stopCoordinatorAttempt`); `2C` mixed-key and `M1` Git + `--workspace` (requirements + non-requirements) bounded-citation vs admitted-path drift tests; requirements diagnostics/raw-capture regressions; `-race`. |
| TASK-089 | Completed | Remove repository-wide `reads` from `002-extract` prompts (`3B`); align `extract-provider-review.v1.txt` (removing lines 12–13), `requirements.v1.txt`, and `reviewer-guide.v1.txt` for exact verbatim `001-initial` excerpts and pure-transcription `002-extract` (when a claimed defect lacks a verbatim excerpt, refusing transcription via no JSON in non-requirements mode and omitting top-level `findings` while keeping `requirements` intact in `--requirements` mode so verified requirements survive and findings stay `reports_only` rather than false `findings: []`); add per-item requirement verification isolation, `assessmentPending` trigger handling, and bidirectional `initial -> extract` merge in `DecodeProviderRequirements`, `invokeRequirements`, and `NormalizeRequirements` (amending `review-completeness-and-iteration.md` and `security.md`, keeping findings all-or-nothing); regenerate embedded checksums twice idempotently. | Extraction prompt size/content regressions; quote-fidelity tests (tabs, CRLF, trailing whitespace, terminating LF); regressions verifying a claimed high finding without verbatim excerpt keeps role `reports_only` (not false `no_findings` / `CI pass`) in non-requirements mode AND retains verified requirement rows while keeping role `reports_only` in `--requirements` mode; per-item requirements isolation/bidirectional-merge/duplicate/source-drift tests; unchanged findings all-or-nothing tests; double `./dev go generate ./internal/app/init && ./dev go generate ./internal/builtin` idempotence. |
| TASK-090 | Completed | Implement lossless `3A'` `001-initial` read-plan compaction (`review:live-read-plan` v2, HTML escaping off, no size cap): explicit `execution.Reads()` candidate commands, positive-allowlist supporting templates (`^[A-Za-z0-9._/-]+$`), and explicit fallback commands while keeping in-memory `execution.Reads()` unchanged; update `common.v1.txt` and `agy_profile.go` (`git_command` drift + guard-prefix template guidance); regenerate assets twice idempotently. | Lossless round-trip parity tests (`'`, spaces, `&<>`, Unicode, single-side candidates) against AGY guarded command sets; updated `live_execution_darwin_test.go` and `live_prompt_source_test.go`; double generator idempotence; live `make test-agy` verification (intentional departure from `EPIC-014` quota deferral; requires Master's live-gate authorization). |
| TASK-091 | Completed | Enable same-profile ZCode qualification sharing in `family_qualification.go` (keeping `FamilyAgy` per-instance and routing authority strictly through `DeriveEquivalentRouteDirectExecutionAuthority`), amending `docs/specs/contracts.md` and `docs/architecture/README.md`; wire `LiveSourceScope` into `zcodeProtocolSession` to drop `Grep`/`Glob` on Git scopes while keeping `Bash` + `Read` (for spilled Bash output logs) and updating `reviewer-guide.v1.txt` and `zcode-app-server-transport.md`. | Rewritten `TestGroupCandidatesByFamilyRuntimeProfileKeepsZCodeNamespacesDistinct`, `TestFamilyQualificationProbesEachZCodeNamespace`, `TestFamilyQualificationRetainsRetryMitigatedRejectionOnSuccess`, and `family_qualification_batches_test.go` (keeping `TestRemapCurrentQualificationResultRejectsAuthorityBleedAcrossInstances` unchanged); ZCode->ZCode derivation and sibling execution-time config-failure negative tests; ZCode Git-scope `toolAllowlist` regressions; double generator idempotence. |
| TASK-092 | Completed | Bump `internal/adapters/providercli/fixture.go` readiness probe to `current-qualification-fixture-v4` keeping the first line intact and adding neutral synthetic-test-identifier framing preserving exact `{"root","link","role"}` JSON and nonce/link verification across all four providers and `mulgae heartbeat`; update fixture, qualifier, heartbeat, and affected protocol tests. | Deterministic fixture, qualifier, heartbeat, and four-provider protocol/E2E fake tests; live ZCode capability probe (`make test-e2e`), with non-ZCode live probes executed or explicitly deferred to the release gate per `EPIC-014` quota policy. |
| TASK-093 | Completed | Replace `Coordinator.execute`'s wave barrier with a single-goroutine batched FIFO event loop preserving `PrepareInitial`, deadline derivation, `run_max_invocations` enforcement and scheduler `jobs`/`results` channel capacity, `InvocationDispatched` ordering, global outstanding-ordinal validation, and stop-condition drain barriers; update `docs/architecture/README.md` (and specs only if affected) and `coordinator_test.go` (keeping `TestCoordinatorWaveBarrierPrecedesEveryRuntimeStart` unchanged and rewriting `TestCoordinatorRepairStartsOnlyAfterInitialWaveCompletes`), then certify the integrated Epic candidate. | `-race` coordinator concurrency, per-role trace determinism, cancellation/deadline drain, and overlapped-extraction tests; full `make test-offline`, `make test-release`, and live ZCode certification (`make test-e2e` plus multi-role `--stage` + `--requirements` review on a satisfiable fixture confirming 1 shared probe, compact prompts, and at least one verified-evidence provider verdict). |

### Epic acceptance

- [x] Every member Task (`TASK-088` through `TASK-093`) has implementation and
      verification evidence matching its acceptance criteria (`a8f80e1`,
      `7181c91`, `545a760`, `fcbf2d3`, `9f5d3a4`, `6178835`).
- [x] Provider timeouts (`AttemptConditionProviderTimeout`) and run deadlines
      during `AttemptValidating` (or pre-close after all roles succeeded)
      publish deterministically in offline E2E and live-service tests without
      `publication_candidate_invalid` crashes; `AttemptTimedOut == (FailureClass
      == FailureTimeout)` holds across both `commitOutcome` and `cancelAll ->
      stopCoordinatorAttempt`.
- [x] Ordinary unknown requirements JSON keys (with protected keys taking
      precedence in mixed-key objects) and untrusted provider-cited
      absent/excluded paths across both Git and `--workspace` scopes stay
      bounded without cancelling sibling roles, while closed Mulgae-owned trust
      field injection and real admitted-path/revalidation drift remain
      fail-closed with distinct diagnostic causes and preserved `reject=true`
      raw non-serialization.
- [x] `002-extract` prompts omit the repository-wide `reads` list and never
      emit false `findings: []` when a claimed defect lacks a verbatim excerpt,
      `001-initial` lossless compaction (`3A'`) preserves byte-exact read-plan
      parity for AGY (with full in-memory `execution.Reads()` unchanged and no
      byte/count ceiling), and live ZCode `--stage` + `--requirements`
      verification on a satisfiable fixture produces at least one
      verified-evidence provider verdict (`met`/`partially_met`/`unmet`) while
      keeping findings extraction all-or-nothing (`2/2` verified provider `met`
      verdicts).
- [x] Identical ZCode role profiles share one live qualification probe via
      `DeriveEquivalentRouteDirectExecutionAuthority` while any
      model/effort/config/version difference splits groups; Git-scope ZCode
      sessions omit `Grep`/`Glob` while keeping `Bash` + `Read`; readiness
      fixture `v4` passes deterministic and live checks; and the batched
      coordinator event loop overlaps peer follow-ups safely under `-race`.
- [x] Embedded prompt assets and `CHECKSUMS.sha256` pass double-run generator
      idempotence; integrated candidate passes `make test-offline`,
      `make test-release`, live `make test-agy` for `TASK-090` (`545a760`),
      mandatory live ZCode certification (`make test-e2e` plus multi-role
      `--stage` + `--requirements` verification), and Master's `make test`
      check, with non-ZCode `TASK-092` live readiness probes (`grok`, `codex`,
      `agy`) explicitly deferred to the release gate per `EPIC-014` quota
      policy.
- [x] Durable outcomes are promoted to canonical specs, architecture, and ADRs;
      `Detailed SOT` is replaced with `Canonical Outcomes`; the temporary
      dossier and its `docs/todo/README.md` entry are retired; and Master
      explicitly accepted the completed Epic on 2026-11-23.

## EPIC-019: ZCode herdr-core terminal runtime migration via herdr-zcode

Status: Completed

Depends on: completed EPIC-017 and EPIC-018. No dependency on EPIC-016.
External companion prerequisite in `herdr-zcode` `0.2.0` (`--catalog-file`,
`prepare-isolated`, and `--check-desktop --json`, advertised via
`--version --json`, committed, live-certified, and installed to `~/.local`)
gates `EPIC-019` execution.

Canonical Outcomes: [architecture](../architecture/README.md),
[security](../specs/security.md), [contracts](../specs/contracts.md),
[live workspace and Git review](../specs/live-workspace-and-git-review.md),
[gating rules](../gating-rules.md), [implementation guidance](../implementation-tips/README.md),
[accepted ZCode transport ADR](../architecture-decision-records/zcode-herdr-core-transport.md),
[deferred feedback](../deferred-feedback/README.md), [consumer documentation](../../README.md),
[use-mulgae](../../skills/use-mulgae/SKILL.md), [release notes](../../CHANGELOG.md),
and the [embedded assets](../../internal/builtin/assets).

Design Decision: [ZCode herdr-core terminal transport](../architecture-decision-records/zcode-herdr-core-transport.md) (`Accepted`)

Goal: migrate Mulgae's `zcode` review provider (`FamilyZcode`) onto Mulgae's
shared isolated `herdr-core` terminal runtime (`ProviderPacketChannelTerminal`,
`__mulgae_paneexec_v1`, outer macOS Seatbelt `PaneTTY` + five-control `B-1`
`BashGate`, and `staged_file` delivery) through the installed `herdr-zcode`
CLI's `--runtime core` mode; retire all Go-side ZCode Desktop protocol,
Keychain, and bundle-internal coupling so future ZCode Desktop upgrades are
absorbed solely in `herdr-zcode`; default new projects initialized via
`mulgae init` to `account:zai-individual-coding-plan/GLM-5.4` with `max`
reasoning effort (`mulgae-command-result.v26`) while keeping omitted Config v5
fields on ZCode's current session model and effort; preserve Config v5 and
`doctor-result.v9`; and unify workspace reviews as shell-free
(`TASK-095` confirmed `artist` image reads through `Read`).

Implemented boundaries and verification owners:

- **Full decoupling behind `herdr-zcode`**: `herdr-zcode` owns `ZCode.app`
  bundle layout, `zcode.cjs`, active catalog selection (Desktop cache rev `48`
  with `GLM-5.4` vs bundled rev `44`), Desktop account/Keychain decryption, and
  `app-server` NDJSON protocol framing. Mulgae retires and deletes
  `zcode_protocol.go`, `zcode_account.go`, `zcode_keychain.go`, and internal
  `ZCode.app` component probing in `TASK-096`.
- **20-file package tamper verification and two-stage isolation**: Mulgae
  resolves `herdr-zcode` via `MULGAE_HERDR_ZCODE_BIN` -> safe `PATH` ->
  `<nativeHome>/.local/bin/herdr-zcode`, validates canonical symlink chains,
  ownership/modes, and complete 20-runtime-file aggregate SHA-256
  (`bin/herdr-zcode`, `bin/herdr-zcode-app.mjs`, 12 `lib/*.mjs`,
  `package.json`, `scripts/desktop-bootstrap.pl`, `scripts/toolchain.sh`,
  `scripts/tool-bin/{npm,npx}`, `toolchains.env`; `<relpath>\t<bytes>\t<sha256>\n`)
  before every spawn. Host `prepare-isolated` runs outside Seatbelt
  (`cwd=/private/var/empty`, bounded 15s cap) into a private `0700`
  `<namespace>/auth/iso-<invID>` directory with `O_NOFOLLOW` `0600`/`0400`
  output validation, stdout JSON `reason` classification, and namespace drain
  zeroing; the sandboxed pane executes
  `herdr-zcode --runtime core --non-interactive --interaction-policy block --auth-file ... --consume-auth-file --catalog-file ... --no-copy-catalog --skip-desktop-inspect --runtime-dir <namespace>/tmp`
  with a separate private `RuntimeTempRoot` (`/tmp/mulgae-zcode/<16hex>`)
  for `endpoint.sock`, native
  `~/.zcode` and `~/Library/Keychains` kernel-denied, and narrowed `BashGate`
  `process-exec` denial (`^(.*/)?(hc|herdr|herdr-core|herdr-app|herdrd)$`).
- **Model default policy and Config v5 preservation**: `mulgae init` writes
  `account:zai-individual-coding-plan/GLM-5.4` and `max` with `"mulgae_default"`
  provenance (`mulgae-command-result.v26`, retaining `v25` frozen) for new
  projects without overrides; omitting `model` and/or `reasoning_effort` in
  Config v5 omits `--model` / `--reasoning-effort` at runtime so ZCode keeps
  its current session model and effort. `.mulgae/local.yaml` keeps
  `providers.zcode.app_bundle` as an opaque `--app-bundle` pass-through (no
  Config v6 migration), and `mulgae doctor` runs offline `herdr-zcode` checks
  with additive `herdr_zcode_*` reasons under `doctor-result.v9`.
- **Workspace shell-free unification (`DF-030`) and qualification sharing**:
  Workspace reviews (`Read,Grep,Glob,Write`) and extraction/qualification/
  heartbeat (`Read,Write`) run shell-free while Git scopes (`Read,Bash,Write`)
  run strictly under all five `B-1` `BashGate` controls. `TASK-095`
  confirmed workspace `artist` multimodal image reads via `Read`. Same-profile
  ZCode qualification sharing (`EPIC-018 TASK-091`) is preserved while binding
  `herdr-core`, 20-file `herdr-zcode` package digest, observed desktop/catalog
  receipt, and omitted-vs-explicit model/effort into
  `RuntimeSafetyPolicyForZCodeTerminal`.

Non-goals: no changes to Grok's `herdr-core` runtime; no Config v6 schema
migration; no doctor-result schema bump beyond `v9`; no source snapshots or
copied checkouts; no Mulgae-specific prompt/staging/output logic inside
`herdr-zcode`; no dual app-server/herdr-core fallback transport for ZCode.

| Task | Status | Objective | Verification |
|---|---|---|---|
| TASK-094 | Completed | Land dark `herdr-zcode` package resolver and tamper verifier (`MULGAE_HERDR_ZCODE_BIN` -> safe `PATH` -> `<nativeHome>/.local/bin/herdr-zcode`, canonical symlink chain, ownership/modes, and complete 20-runtime-file aggregate SHA-256 across `bin/*`, 12 `lib/*.mjs`, `package.json`, `scripts/desktop-bootstrap.pl`, `scripts/toolchain.sh`, `scripts/tool-bin/{npm,npx}`, and `toolchains.env`), offline `--version --json` + `--check-desktop --json` observer, narrowed `BashGate` `process-exec` regex (`hc\|herdr\|herdr-core\|herdr-app\|herdrd`), trusted-host `prepare-isolated` invocation + `0600`/`0400` output validation + stdout JSON `reason` classification + drain-zeroing registration, generalized `terminal_provider.go` pre-launch/failure-classification hooks, and dark `zcodeTerminalProfile` + `RuntimeSafetyPolicyForZCodeTerminal` without switching production ZCode yet. | Offline `-race` unit and kernel tests across `process`, `herdr`, `providercli`, `environment`, and `architecture`, proving `BashGate` allows canonical `herdr-zcode` while denying Herdr multiplexers and repo-hosted executables, 20-file package-hash drift/symlink/mode/missing-member rejection, `prepare-isolated` failure/reason/symlink/permission/digest/drain-zeroing negatives, `zcode_model_selection` and `zcode_account_configuration` classification, and zero production ZCode regression. |
| TASK-095 | Completed | Add and execute a build-tagged live go/no-go spike (`//go:build darwin && arm64 && live_zcode_herdr`) certifying real `hc 0.1.20` + `__mulgae_paneexec_v1` + Seatbelt (`PaneTTY` + `RuntimeTempRoot` + `B-1` `BashGate`) + installed `herdr-zcode` (`prepare-isolated`, `--check-desktop --json`, `--runtime core --non-interactive --auth-file --consume-auth-file --catalog-file`) + `ZCode.app 4.0.0` across all 10 controls: package/offline checks, auth consumption before prompt delivery, `GLM-5.4`/`max`, omitted-model preservation, effort-only selection, invalid-model fail-closed rejection, shell-free workspace + `artist` multimodal `Read`, Git `B-1` `BashGate` (`endpoint.sock` compatibility + `git show` + `artist`), extraction/qualification staging, and `<= 1s` `ESRCH` teardown with zero survivors. | Live spike evidence (all 10 controls green on real host runtime with untouched `~/.zcode` and `ps`-verified untouched operator `default` `herdr-core`); stop and reconcile before `TASK-096` if any go/no-go control fails. |
| TASK-096 | Completed | Atomically cut over `FamilyZcode` onto `ProviderPacketChannelTerminal` + `zcodeTerminalProfile` across `providercli`, `reviewrun`, `doctor`, `composition`, and `environment`; bind `herdr-core` + `herdr-zcode` package digest + observed desktop/catalog receipt into `RuntimeSafetyPolicyForZCodeTerminal` and qualification proofs while preserving `EPIC-018 TASK-091` same-profile qualification sharing; add synthetic `zcode-logic` heartbeat registration; extend `doctor` offline checks for `herdr-core` + `herdr-zcode` (`--version --json`, `--check-desktop --json`, additive `herdr_zcode_*` reasons) without probing `ZCode.app` internals; retire and delete `zcode_protocol.go`, `zcode_account.go`, `zcode_keychain.go`, and obsolete `ZCode.app` internal-file probing while retaining frozen historical readers; update offline fake E2E harness, `Makefile` `test-e2e`, embedded help assets (double-generated idempotently), and canonical specs/architecture/gating/tips/README/CHANGELOG (closing `DF-030` if workspace shell-free passed `TASK-095`). | Focused `-race` tests across all affected packages, architecture/import guards confirming zero remaining ZCode-internal file/Keychain coupling, double `./dev go generate ./internal/app/init && ./dev go generate ./internal/builtin` idempotence, 4-tag-matrix `go vet` / `golangci-lint`, updated offline E2E fakes, and `make test-offline` + `make test-release`. |
| TASK-097 | Completed | Implement ZCode `init` generation defaults (`account:zai-individual-coding-plan/GLM-5.4` and `max`) with independent `"mulgae_default"` provenance for new projects, preserve existing Config v5 omission semantics (omitting `--model`/`--reasoning-effort` keeps ZCode's current session model and effort) and `--refresh-local` rejection, introduce `mulgae-command-result.v26.schema.json` + paired valid example (retaining `v25` frozen for backward reads), regenerate assets twice idempotently, and update `docs/specs/contracts.md`, `README.md`, and `skills/use-mulgae`. | Focused `-race` tests across `init`, `config`, `jsonschema`, `builtin`, `entrypoint/mulgae`, and `entrypoint/mcp` covering neither/model-only/effort-only/both, `--refresh-local`, existing-config preservation, `v25` backward compatibility, `v26` schema validation, and double generator idempotence. |
| TASK-098 | Completed | Certify the integrated `EPIC-019` candidate end-to-end on native Apple Silicon macOS (`make test-offline`, `make test-release`, `make test-herdr`, mandatory live ZCode `make test-e2e` covering `GLM-5.4`/`max`, omitted-model preservation, Git `B-1` `BashGate`, `--requirements`, `artist` multimodal review, qualification sharing, and `heartbeat --provider zcode`, plus live `make test-grok` regression), promote `zcode-herdr-core-transport.md` to `Accepted` (superseding `zcode-app-server-transport.md`), close `DF-030`, and prepare `EPIC-019` for Master's explicit acceptance. | All exact-candidate gates and existing host access checks pass. Protected ZCode settings and credentials, Grok credentials, and the operator's `default` `herdr-core` session stay unchanged. `ps` and runtime directory comparisons show zero execution-owned residue and an empty `/private/tmp/mgh-<uid>`. Whole-home hash comparisons are recorded as observations. Canonical doc readback and `git diff --check` pass. |

### Epic acceptance

- [x] External `herdr-zcode` companion capabilities (`--catalog-file`,
      `prepare-isolated`, `--check-desktop --json`, advertised via
      `--version --json`) are installed and verified on host, and every member
      Task (`TASK-094` through `TASK-098`) has implementation and verification
      evidence matching its acceptance criteria.
- [x] `zcode_protocol.go`, `zcode_account.go`, `zcode_keychain.go`, and
      Mulgae's internal `ZCode.app` component probing are fully retired and
      deleted, with architecture/import guards proving zero remaining Go-side
      ZCode Desktop internal coupling while frozen historical readers remain
      intact.
- [x] Full `herdr-zcode` package SHA-256 verification, host `prepare-isolated`
      isolation and drain zeroing, narrowed `BashGate` `process-exec` denial,
      kernel-denied native `~/.zcode` and `~/Library/Keychains`, shell-free
      workspace/`artist`/extraction/qualification execution, Git five-control
      `B-1` `BashGate`, and `<= 1s` `ESRCH` teardown with zero leaks are
      proven by deterministic kernel tests and live certification.
- [x] New `mulgae init` defaults ZCode to
      `account:zai-individual-coding-plan/GLM-5.4` + `max` (`"mulgae_default"`
      under `mulgae-command-result.v26` with `v25` retained frozen), existing
      Config v5 omission preserves ZCode's current session model and effort,
      Config v5 and `doctor-result.v9` remain unbroken, and same-profile ZCode
      qualification sharing (`EPIC-018 TASK-091`) is preserved across identical
      profiles while partitioning on any setting, package digest, or catalog
      difference.
- [x] Complete exact-candidate gates (`make test-offline`, `make test-release`,
      `make test-herdr`, mandatory live ZCode `make test-e2e`, and live
      `make test-grok` regression) pass on native Apple Silicon macOS. Existing
      host access checks pass, protected provider files and the operator's
      `default` `herdr-core` session stay unchanged, and execution-owned
      processes and temporary paths are removed. Whole-home hash comparisons
      are recorded as observations.
- [x] Durable outcomes are promoted to canonical specs, architecture, gating
      rules, implementation tips, embedded assets, `CHANGELOG.md`, `README.md`,
      `skills/use-mulgae`, and accepted ADR (superseding
      `zcode-app-server-transport.md`); `DF-030` is closed; `Detailed SOT` is
      replaced with `Canonical Outcomes` and the temporary dossier and its
      `docs/todo/README.md` entry are retired in the approved closeout diff;
      and Master explicitly accepted `EPIC-019`.

## EPIC-020: Review failure isolation, selective recovery, and maintenance

Status: Completed

Canonical Outcomes: [contracts](../specs/contracts.md),
[security](../specs/security.md),
[requirements assessment](../specs/review-completeness-and-iteration.md),
[live workspace and Git review](../specs/live-workspace-and-git-review.md),
[architecture](../architecture/README.md), [implementation guidance](../implementation-tips/README.md),
[accepted live selective recovery ADR](../architecture-decision-records/live-selective-composite-recovery.md),
[use-mulgae](../../skills/use-mulgae/SKILL.md), and [release notes](../../CHANGELOG.md).

Depends on the live-source, contract ownership, native coordination, and
active-provider baselines delivered by EPIC-009, EPIC-014, EPIC-016, and
EPIC-019.

Goal: keep verified results from successful roles when peers fail, then allow
an explicit resume to run only the missing roles and publish a new composite.
Support Git workspace, stage, and resolved Git targets. Workspace compares
unstaged file counts under caller-maintained source consistency. Stage compares
HEAD and the canonical index inventory. Resolved Git targets reuse the original
object IDs. Provider execution continues to use original sources.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-099 | Completed | Classified trusted provider-local login failures (`blocked(auth)`, `desktop_account_unavailable`, `desktop_keychain_unavailable`) with text-derived ZCode login suppression, preserved verified peer results under P2 incomplete publication, enforced diagnostic-only `provider_login_required` (exit 4) when zero roles are accepted, and preserved B-1 survivor, staging integrity/cleanup, and cancellation precedence across CLI and MCP. | Focused 9-package `-race`, full `make test-int` (`test/e2e` including 7-scenario CLI/MCP/heartbeat login suites), `make fmt-check`, `go vet`, `golangci-lint` (0 issues), and independent Squad review (`TE`, `RO-TO1`, `RO-TO2`, `EE`). |
| TASK-100 | Completed | Moved shared review execution, preflight, role/artist resolution, and shared query/status/report interfaces and adapters into application ownership (`internal/app/{reviewrun,query,runstatus,report}` with acyclic `runstatus -> report -> query` `ReadReport` delegation); removed all `internal/entrypoint/mulgae` imports from `internal/composition/mcp_backend.go` and `internal/composition/review.go` while keeping `mulgae.NewApplication` startup validation order intact; replaced the CLI-field AST guard with `TestMCPCLIImportOwnership` / `TestMCPCLIImportControls` and shared typed-workflow CLI/MCP parity tests; updated architecture and implementation-tips guides. | Full `env -u MULGAE_E2E_BINARY make test-offline` (`test-prepare`, `test-unit`, `test-int`/`test/e2e`), focused `-race` reruns, `TestIntegrationPriorStateCLIAndMCP` (whole/role report receipt continuations), `make fmt-check`, `go vet`, `golangci-lint` (0 issues), and unanimous Squad review (`TE`, `RO-TO1`, `RO-TO2`, `EE`). |
| TASK-101 | Completed | Narrowed `query.Service` to consumer-owned 4-method `query.PublicationReadStore` (`ResolveRun`, `ObserveRun`, `ReadCommittedSnapshot`, `ReadAuxiliaryArtifact`) and `recovery` reads to 1-method `recovery.AuxiliaryArtifactReader`; removed the ignored `ImmutableTargetReader` constructor parameter in `query.NewService`, obsolete `ports.RunSupportArtifactStore`/`AuxiliaryArtifactStore` and dead `PersistAuxiliaryArtifact` stubs, and unused `G008Composition.PublicationAuthority`; migrated all callers/test doubles and documented both read interfaces in `docs/architecture/README.md`. | 11-package `-race`, 6 `publication` integration `-race` tests (independently verified by TE), `make fmt-check`, `go vet`, `golangci-lint` (0 issues), and unanimous first-pass Squad review (`TE`, `RO-TO1`, `EE`). |
| TASK-102 | Completed | Executed admitted routes when peer routes fail provider-local qualification after verified rejected-namespace drain, introduced paired `mulgae-review-artifact.v5` / `mulgae-run-manifest.v5` and `mulgae-runtime-run-status.v4` schemas/examples (94 pairs / 208 catalog entries, preserving immutable v1–v4 assets and readers), retained full selected rosters with zero-attempt typed `qualification_blocks` across verified query/report/export/CLI/MCP projections, enforced cross-stage zero-accepted login and protected-failure precedence (with refusal staging/nonce guards, adapter-owned timeouts, per-generation/pre-binding rollback tracking, v4 diagnostic strictness, v5/v5 roster-consistent `clean`, and observed-contention lock-wait cancellation classification), and aligned specs, architecture, implementation tips, embedded help, `CHANGELOG.md`, and `skills/use-mulgae/SKILL.md`. | Clean `env -u MULGAE_E2E_BINARY make test-offline` (full `test-prepare`, `test-unit`, `test-int`/`test/e2e`, `golangci-lint` 0 issues), post-delta double `go generate` idempotence, 10 affected packages `-race`, 6 focused E2E `-race` suites, full `make test-release`, `make fmt-check`, `go vet`, `git diff --check`, and 4/4 unanimous Squad PASS (`TE`, `RO-TO1`, `RO-TO2`, `EE`, 0 findings). |
| TASK-103 | Completed | Bound selective-resume policy, inputs, and per-target source observations to completed partial ordinary runs under paired `mulgae-review-artifact.v6` / `mulgae-run-manifest.v6`, `mulgae-run-support-index.v5`, and `mulgae-selective-recovery.v1` schemas/examples (98 pairs / 216 catalog entries, immutable v1–v5 ordinary and v1–v4 support assets); added pre-P2 support, requirements, and duplicate-free `(attempt_id, invocation_sequence)` validation across commit and restart adoption, non-adopting `clean --dry-run`, true read-only resume preflight storage, per-target workspace/stage/resolved-Git observations (including allowlisted clean-filter-disabled workspace counts, parent+file descriptor checks, unborn-HEAD `show-ref --exists` stage inventory, and graft-safe resolved-Git object checks), shared execution/policy prompt template framing (`ComposeLivePolicyTemplate`), provider-free resume eligibility preflight, narrow `ReviewerGuideObserver` wiring, and strict public non-activation of `--resume-run` / `resume_run_id` / `selective_recovery` pending `TASK-104`. | Clean `env -u MULGAE_E2E_BINARY make test-offline` (full `test-prepare`, `test-unit`, `test-int`/`test/e2e`, `golangci-lint` 0 issues), `env -u MULGAE_E2E_BINARY make test-release`, `./dev go vet -tags live_e2e ./test/e2e`, double `go generate` idempotence, focused `-race` suites, `make fmt-check`, `git diff --check`, and 4/4 unanimous Squad PASS (`TE`, `RO-TO1`, `RO-TO2`, `EE`, 0 findings). |
| TASK-104 | Completed | Activated public selective resume (`--resume-run` / `resume_run_id` + `selective_recovery: v1`), executing only admitted pending roles (excluding retained-only provider families before discovery) and publishing self-contained live composites under new immutable run IDs with 8 new versioned schema/example pairs (`mulgae-composite-review-artifact.v3`, `mulgae-composite-run-manifest.v3`, `mulgae-run-support-index.v6`, `mulgae-selective-recovery.v2`, `mulgae-publication-receipt.v3`, `mulgae-requirements-read.v2`, `mulgae-review-preflight.v14`, `mulgae-command-result.v27`; 106 pairs / 232 catalog / 235 checksums, preserving immutable historical assets and readers); implemented durable per-child parent cleanup pins (`mulgae-resume-pin.v1`) with separate `owner.lock` inodes, reserved-epoch skipping across resume and ordinary allocators, provider-free restart reconciliation across both P2 adoption paths, verified settlement/lock checks across retired pin namespaces, canonical severity-first finding IDs with evidence remapping, multi-observation same-path image coexistence through publication/query/CLI export, exact non-adopting origin attempt inspection inside the 4-method `query.PublicationReadStore` seam, mixed-origin `source_publication_receipt` redacted export under unchanged `mulgae-export-manifest.v2`, both exit-4 shapes (published incomplete vs zero-accepted login diagnostic), and permanent spec exceptions, accepted ADR (`live-selective-composite-recovery.md` linked to preserved `composite-review-recovery.md`), README, embedded help, repository-owned `skills/use-mulgae/**`, and `CHANGELOG.md`. | Clean `env -u MULGAE_E2E_BINARY make test-offline` (full `test-prepare`, `test-unit`, `test-int`/`test/e2e` incl. 6 tracked selective-recovery E2E suites, `golangci-lint` 0 issues), `env -u MULGAE_E2E_BINARY make test-release`, `./dev go vet -tags live_e2e ./test/e2e`, double `go generate` idempotence, full package & restart/race suites, `make fmt-check`, `git diff --check`, and 4/4 unanimous Squad PASS (`TE`, `RO-TO1`, `RO-TO2`, `EE`, 0 blocking findings). |
| TASK-105 | Completed | Made startup `PATH` freezing (`freezeStartupPath` shared by `NewBootstrapEnvironment` and `NewStartupDiscoveryInspector`) tolerant of empty, relative, missing, non-directory, and duplicate entries using a component-wise `/` descriptor walk with physical `..` traversal, 40-hop limit, step-by-step project-root containment, `F_GETPATH` + strict reopen verification, full walk replay before admission or skip, first-seen physical `(dev, ino)` deduplication, and bound parent-FD lookup across both Grok and ZCode (passing frozen physical directory slices and binding canonical path + `(dev, ino)` before reading/hashing on both `verifyZCodePackage` opens, revalidating links before diagnostics in `ObserveZCodeCompanion`, and refusing protected failures without fallback); hardened executable observation and spawn verification with `O_NONBLOCK\|O_NOFOLLOW\|O_CLOEXEC` FIFO-safe opens, fail-closed vanished-parent explicit lookups, preserved `identityUnavailable` (exit 4) for stable explicit directories vs `identitySecurity` (exit 8) for post-open swaps, preserved `DF-002` retryable non-drift refusal for transient `EIO` vs `ErrProviderSpawnEnvironmentDrift` for confirmed non-regular/FIFO/symlink swaps, and updated `docs/specs/{security,contracts}.md` and `CHANGELOG.md`. | Focused and full `-race -count=1` suites across `environment`, `herdr`, `composition`, and `entrypoint/mulgae` (including physical/case-alias precedence, 40/41-hop, project traversal, lookup/spawn FIFO & errno injection, ZCode pre-hash & pre-diagnostic link drift, and doctor explicit exit-4 vs exit-8 regressions), `make test-prepare` (`golangci-lint` 0 issues, 0 prepare churn, byte-identical manifests), `./dev go vet -tags live_e2e ./test/e2e`, `make fmt-check`, `git diff --check`, and 4/4 unanimous Squad PASS (`TE`, `RO-TO1`, `RO-TO2`, `EE`, 0 findings). |
| TASK-106 | Completed | Unified MCP execution (`run_review`, `start_review`) and preflight (`preflight_review`) review input validation under shared `decodeReviewToolInput` and owned mapped fields in `internal/entrypoint/mcp` and `internal/composition/mcp_backend.go`; consumed exact `domain.Role` arrays directly (rejecting comma-joined strings, duplicates, unknown IDs, and >7 roles); enforced one `maxMCPObjectiveBytes = 4096` UTF-8 byte cap across ordinary, direct, and resume MCP requests with objective-scoped raw UTF-8 validation matching Go `encoding/json` field-matching semantics; removed inherited leading-`--` rejection on MCP objectives while preserving non-objective operand safety and CLI argv grammar; unified resume wire failures onto `usage`/`admission` (`invalid_arguments` for overflow/controls/invalid UTF-8 and `guard_invalid` for malformed bindings including `--`-prefixed values, eliminating accidental `internal_failure`); derived public MCP schema `maxLength` and descriptions from `maxMCPObjectiveBytes`; and updated embedded `internal/builtin/assets/help/workflows.md` (with idempotent double-generated `CHECKSUMS.sha256`), `docs/specs/contracts.md`, `docs/architecture/README.md`, `docs/implementation-tips/README.md`, `README.md`, repository-owned `skills/use-mulgae/{SKILL.md,references/recovery.md}`, and `CHANGELOG.md`. | Baseline red reproduction, double `go generate` idempotence, focused `-count=1` and full 7-package `-race -count=1` suites (`mcp`, `mulgae`, `composition`, `reviewrun`, `prompt`, `ports`, `builtin`) covering ASCII/Hangul 4,095–4,098 byte boundaries, leading-`--` objectives, case-insensitive/duplicate-key raw UTF-8, direct role arrays, exact selectors and `revision_unavailable` Git failures, ordinary/resume CLI/MCP parity (including inherited requirements count & SHA-256), and async `start_review`/`await_review` binding-mismatch vs replaced-root `security_rejected` precedence; `make test-prepare` (`golangci-lint` 0 issues, 0 prepare churn, byte-identical manifests), `./dev go vet -tags live_e2e ./test/e2e`, `make fmt-check`, `git diff --check`, and 3/3 unanimous Squad PASS (`TE`, `RO-TO1`, `EE`, 0 findings). |
| TASK-107 | Completed | Narrowed `ports.ProviderRuntimeSpec` and `ports.ProviderRuntimeDefinition` so `internal/app/reviewrun` retains role selection, per-family assignment, timeout bounds, invocation limits, qualification grouping/batching, and receipt admission while `internal/adapters/providercli` owns `baseArgv`, terminal transport, `/private/var/empty` definition cwd, `FamilyQualificationKey()`, and explicit empty `RuntimeSafetyPolicyIdentity` rejection; migrated `DeriveEquivalentFamilyRoute` onto equal-family non-empty `FamilyQualificationKey()` ahead of exact adapter sibling checks; validated and defensively copied startup profiles once at construction (removing frozen mirrors, per-request `reflect.DeepEqual` drift checks, repeated template validation, per-candidate cloning, and throwaway `NewProcessRequest` copies in `RuntimeDefinition.validate()` while preserving duplicate-env/`PWD`/backslash checks); preserved all external executable, Desktop/account/catalog, credential, and project-config locality rechecks and label-scoped teardown; and updated `docs/architecture/README.md`. | Pre-edit baseline and 6 focused `-race -count=1` suites plus full serialized 6-package `-p 1 -race -count=1` (`reviewrun`, `providercli`, `ports`, `composition`, `architecture`, `environment`) covering ZCode & Grok launch shapes, 30m/25m timeout parity + independent 1m heartbeat cap, real group qualification & per-route sibling namespace authority derivation, post-qualification ZCode Desktop/account/catalog and Grok credential/config drift, protected-failure precedence with zero publications, and caller-boundary retained-owner label-scoped teardown retry; `make test-prepare` (`golangci-lint` 0 issues, 0 prepare churn, byte-identical manifests), `./dev go vet -tags liveprovider ./internal/adapters/providercli`, `./dev go vet -tags live_e2e ./test/e2e`, `make fmt-check`, `git diff --check`, and 4/4 unanimous Squad PASS (`TE`, `RO-TO1`, `RO-TO2`, `EE`, 0 findings). |
| TASK-108 | Completed | Replaced brittle Make source-order and substring assertions in `internal/architecture/architecture_test.go` with shared `FAKE_STAGE_TRACE` behavior tests covering offline/full gate ordering, failure short-circuiting, release install vs fixture isolation, ZCode and Grok ordinary/failure traces with real macOS `mktemp -d` observation and zero-leak cleanup, `PATH`-prepended fake-Go interception, backslash-continuation recipe parsing, and multi-target retired-target detection while preserving prerequisite-free sealed-input headers, `RELEASE_VERSION` linker wiring, import/trust guards, and historical compatibility corpus checks; trimmed duplicate completed-epic narratives in `docs/README.md` to current ownership and links (recording the one unrecorded `TASK-029` detail in `docs/roadmap/README.md`), removed obsolete `TASK-066` file-relocation instructions in `docs/implementation-tips/README.md` (`#ownership-checks`), updated inbound links in `docs/architecture/README.md` and `docs/roadmap/README.md`, and left `Makefile`, `internal/app/publication`, and the historical corpus untouched. | Temporary-clone red-check controls for all 7 mutations (`extra-child`, `zcode-late-work`, `grok-late-work`, `install-override`, `direct-go`, `unindented-continuation`, `retired-multi-target`), unsandboxed host `make fmt-check` before `make test-prepare` (`golangci-lint` 0 issues, 0 prepare churn, full `internal/architecture` `-race`), focused `-race` across `architecture`, `historical`, `query`, and `mulgae`, 367/367 local Markdown links resolved, `./dev go vet -tags live_e2e ./test/e2e`, `git diff --check`, and 3/3 unanimous Squad PASS (`TE`, `RO-TO1`, `EE`, 0 findings). |
| TASK-109 | Completed | Added exact-binary Darwin/arm64 `TestIntegrationSelectiveRecoveryRequirements` (sequential `cli` and attached `mcp` 4+2 staged recovery with untracked 6-item requirements, sentinel-mutated provider-free preflight proving zero companion/core invocations and unchanged Haepari HTTP request count, exact 2-role resume, independent CLI `context` / MCP `get_context` binding parity, parent & child receipt-bound `inspect`/`inspect_review`, and byte-for-byte CLI `read-report --run --requirement` vs MCP `resources/read` parity) wired with `-v` into `make test-release` and resilient compiled `-run` regex checks in `TestMakefileReleaseGateSupportsTemporaryBaseWithSpaces`; raised `TestIntegrationSelectiveRecoveryCheckpoint`'s attached MCP context timeout to 5 minutes; aligned active schema/envelope version references across `docs/architecture/README.md`, `docs/implementation-tips/README.md`, `docs/specs/contracts.md`, `docs/specs/review-completeness-and-iteration.md` (distinguishing ordinary live receipt v2 vs live composite v3), `docs/architecture-decision-records/final-provider-portfolio.md`, and `skills/use-mulgae/references/authoring.md` (`mulgae-command-result.v27`); and resolved the live-discovered `TASK-102` pre-start timeout regression (`internal/ports/terminal_runtime.go`, `internal/adapters/herdr/runner_darwin.go`, `internal/adapters/providercli/{qualifier.go,terminal_provider.go}`) so only positively proven pre-RPC launch-not-attempted aborts or verified process-group absence permit ordinary timeout/cancellation handling while unanswered post-RPC `terminal.run` timeouts and started panes without teardown proof fail closed as `FailureSecurityPolicy`. | Exact `r4` candidate: focused `-race` and full 6-package `-race -count=1` (`ports`, `herdr`, `providercli`, `reviewrun`, `review`, `composition`), `make test-prepare` (`golangci-lint` 0 issues, architecture `-race`), `make test-release` (production GOBIN install, `releasecheck`, named `TestTrackedReleaseSurface`, `TestIntegrationSelectiveRecoveryCheckpoint`, and `TestIntegrationSelectiveRecoveryRequirements/{cli,mcp}` PASS with 297/297 protected SHA-256 + `default` Herdr + `mgh` preservation), 44 canonical doc links, and `git diff --check`. Prior integrated runs on `r3`/`r2`: `test-unit`, `test-int`, `test-offline`, `make test-grok` (`test-herdr` + `TestLiveGrokCapability` + `TestE2EGrokReleaseBinaryReview`, verified `grok_runtime` cleanup), `make test-mcp-clients` (native Codex & Claude), 8/8 historical corpus checks (inherited + symlinked `TMPDIR`, unchanged tree `c2a9247fdff457fd54262faa5983b74353a93197`), 6-file paired-skill audit, and live ZCode `artist_png`/`synthetic_heartbeat`/`IndexRequirements`/`zcode-probes`; full single-pass `make test` (`test-e2e`) remained `rc=2` on unattributed live ZCode qualification timeouts (requiring a final clean live `make test` + `make test-grok` pass before claiming release readiness), AGY native discovery remained unverified (no combined auto-update + Keychain isolation boundary), optional `make test-mcp-requirements-clients` remained unexecuted, and `TASK-109` passed 4/4 unanimous Squad review (`TE`, `RO-TO1`, `RO-TO2`, `EE`, 0 blocking findings). |

### Epic acceptance

- [x] `TASK-099` and `TASK-102` preserve verified peer results and typed
      execution and qualification failures, including zero-attempt blocks.
      `TASK-100` and `TASK-101` share the CLI and MCP application pipeline
      and narrow verified read dependencies.
- [x] `TASK-103` binds recovery policy, inputs, and source observations to the
      verified parent. `TASK-104` resumes pending roles and publishes a new
      immutable composite with verified support and origin receipts.
- [x] `TASK-105` hardens startup `PATH` discovery. `TASK-106` shares MCP request
      validation and enforces its objective byte limit. `TASK-107` moves
      launch details into provider adapters. `TASK-108` verifies Make gate
      behavior and removes duplicate contributor guidance.
- [x] The assembled-Epic remediation in `ffb8484` uses `O_NONBLOCK` and
      regular-file checks for resume pins. It fails closed on post-RPC Herdr
      EOF even after pane drain, requires verified process absence for drain,
      and keeps `Session.Close` from finalizing active launches. It isolates
      missing executables as zero-attempt `provider_unavailable` blocks.
      Settled resumes blocked entirely by provider-local failures use exit
      `4`. MCP returns `provider_rate_limited` when all pending roles are
      rate-limited. Ordinary CLI and MCP preflight payloads
      both conform to `mulgae-review-preflight.v14`. All three cold
      validators passed the assembled Epic.
- [x] `TASK-109` verified the integrated candidate. Earlier integrated runs
      passed `make test-offline`. Assembled validation covered
      `make test-prepare` and full race suites across affected packages and
      `test/e2e`, with targeted reruns on the final fixes. The final
      `make test-release` passed all nine offline fixtures, including CLI
      and MCP 4+2 requirements recovery and the version-only, mixed, and
      all-rate-limited resume checkpoints.
- [x] Prior integrated checks passed `make test-grok`, including
      `make test-herdr` and a live Grok review, and `make test-mcp-clients`.
      Historical corpus checks passed 8/8, and the six-file paired-skill audit
      passed. The host preservation check matched 297/297 protected file hashes.
- [x] The canonical outcome links replace the detailed SOT. This closeout
      diff retires the temporary dossier and its `docs/todo/README.md` entry.
- [x] Master confirmed a passing single-pass `make test` run on `ffb8484` and
      explicitly accepted `EPIC-020` and this closeout diff.

Release readiness still requires a clean `make test-grok` rerun on the final
release candidate (last passed on the prior integrated candidate). AGY 1.5.19
native discovery remains unverified pending combined auto-update and Keychain
isolation. The optional `make test-mcp-requirements-clients` gate remains
unexecuted.

## EPIC-021: Cockpit observation reads and correlation context

Status: Completed

Canonical Outcomes: [contracts](../specs/contracts.md#planned-cockpit-observation-and-correlation-epic-021),
[security](../specs/security.md#planned-cockpit-observation-boundary-epic-021),
[accepted cockpit observation ADR](../architecture-decision-records/cockpit-observation-and-correlation.md),
[architecture](../architecture/README.md), [implementation guidance](../implementation-tips/README.md),
[deferred feedback](../deferred-feedback/README.md),
[use-mulgae](../../skills/use-mulgae/SKILL.md), and [release notes](../../CHANGELOG.md).

Depends on EPIC-020, which Master accepted on 2026-11-29, and on "Aquarium
interface set v1", document revision 1.5.1, in the Gul repository
(`irootkernel/gul`), `docs/aquarium-interfaces/README.md`, commit
`1e4a7107af3d485beb946280678b96ff04ea9d7e`.

Goal: let a same-user local observer such as Gul list a project's reviews,
follow a running review, and read finding summaries from any working
directory, and let each review record the context refs of the session,
workflow, Epic, or Task that started it. The existing `--output json` envelope
keeps its shape and versioning. Mulgae gains no daemon, durable job, remote
write, or cross-project index.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-110 | Completed | Record the decision and the planned requirements for cockpit observation and correlation: the declared native envelope, the mapping onto the interface set, the field sensitivity table, remote eligibility, ref storage and identity exclusions, and a no-polling rule scoped to an agent awaiting its own review. | Document readback against the interface set, link and command-claim checks, ADR index entry, and `git diff --check`. No runtime change. |
| TASK-111 | Completed | Accept `--project-root` on `status`, `inspect`, `findings`, `read-finding`, `read-report`, and `context` without echoing the root. | Equal results from the root and from another directory; relative, non-canonical, symlinked, and missing roots; a run from another project; unchanged `mulgae mcp --project-root`. |
| TASK-112 | Completed | Add `runs list` over published and diagnostic-only runs with non-authoritative rows, target anchors, the project ref, a bounded keyset page, and a change marker. Confirm the observer cadence by measurement. | Every publication and diagnostic state, a run in both namespaces, omitted rows, a missing artifact root, the captured-era corpus, concurrent paging and writes, a byte-identical artifact tree after the read, project-ref conformance with the interface set, and recorded read-cost measurements. |
| TASK-113 | Completed | Add the additive `--output aquarium-json` mode with one schema per document, `mulgae.error/v1` on stdout for every failure in that mode, a static per-code error table, and `read_schemas` in `version --json`. | Golden proof that the byte-identical command set keeps its human and JSON bytes, schema validation of every new document and example, one error document for every exit class including usage, idempotent generators, `make test-offline`, and `make test-release`. |
| TASK-114 | Completed | Accept at most 14 explicit context refs per review from CLI `--context-ref`, CLI-only `AQUARIUM_CONTEXT`, and MCP `context_refs`; record them once at admission in new ordinary and live composite run-manifest versions and a new run-status version; return and filter them. | Grammar, limits, and merge order; fail-closed explicit and dropped ambient refs; an MCP server that ignores the ambient variable; equal source, target, binding, fingerprint, prompt, and lock-payload identities with and without refs; older-version reads; restart and resume behavior. |
| TASK-115 | Completed | Document the listing, explicit root, observation mode, context refs, and scoped polling rule in the README, embedded help, and `skills/use-mulgae/`. | Idempotent help checksums, paired-skill validation under its discovery policy, and link and command-claim checks against the built binary. |
| TASK-116 | Completed | Verify the integrated candidate and record canonical outcomes for Epic acceptance. | Exact-binary observation of a scripted review from another directory through CLI and attached MCP, `make test`, `make test-grok`, `make test-mcp-clients`, and applicable paired-skill, asset, and document checks. |
| TASK-120 | Completed | Raise the ZCode startup budget from 20 to 120 seconds for every purpose. The existing carve of at most half the total gives reviews 120 seconds, qualification probes 90 seconds, and heartbeats 30 seconds. Let the aggregation, index requirement, and artist live scenarios admit the qualifier's one bounded retry, and record DF-036 and DF-037. | A unit test that failed at 20 seconds pins the value for every purpose and the three carved budgets; focused race tests of the provider CLI and Herdr adapters; live E2E vet under both build-tag sets and the offline launch-count matching test; `make test-prepare`; and the live ZCode scenarios in the EPIC-021 `make test` gate. |

### Epic acceptance

- [x] `TASK-110` recorded the decision and the requirements (`522dbbc`).
      `TASK-111` accepts `--project-root` on six reads (`44bf54a`).
      `TASK-112` adds `runs list` over published and diagnostic-only runs
      (`d7309ee`).
- [x] `TASK-113` adds `--output aquarium-json` with one schema per document,
      `mulgae.error/v1`, the static error table, and the `version --json`
      handshake (`1b70ed3`). `TASK-114` records explicit, ambient, and MCP
      context refs in run manifest v7, composite run manifest v4, and runtime
      run status v5, outside every source, target, prompt, fingerprint, lock,
      and revision identity (`887f33c`). `TASK-115` updates the README, the
      embedded help, and the paired skill (`b5ea848`).
- [x] `TASK-116` (`d98f4c9`) observed a CLI review and an attached MCP
      review, each with an explicit context ref, from other directories on
      the exact binary. Each review stayed queued behind a lock holder and
      then committed, under the Haepari fixture and under an isolated Haepari
      v0.1.1 controller. That controller used a temporary `HAEPARI_HOME`, and
      an isolated build came first on `PATH`, so `~/.haepari*` stayed
      untouched by construction; no before-and-after snapshot was taken. It
      replayed Gul's 12 consumer requests on an empty root and on a root with
      committed runs. COC-001 to COC-009 and COC-S01 to
      COC-S05 are met, as the
      [EPIC-021 requirement evidence](../implementation-tips/README.md#epic-021-requirement-evidence)
      maps. COC-008 holds except that a read from an unavailable working
      directory exits 10 even with `--project-root`.
- [x] Each Mulgae producer seam named in Gul INIT-05 §7 (`062c52b`) is
      delivered: seven `read_schemas[]` entries with `target: "project"` and
      closed keys, and a static `errors[]` table of 14 codes, in
      `version --json`; a null workspace `head_oid` with `head_state:
      not_applicable` (R1-39); at most 14 explicit and 16 stored refs per
      review (D37); field sensitivity and the per-read remote allowlist
      (R1-32); caller refs as unverified hints returned only in observation
      success documents (R4-03); an opaque `source.revision`, with
      `inspect`'s `publication_receipt` as the stable cache key (R4-16);
      native `--output json` bytes kept beside the separate `mulgae.*/v1`
      documents (R4-23); `status` returning `composite_attempts` for a
      committed live composite (RA-1, RA-3); a queued review shown as a
      diagnostic row with `run_state: running` and `last_seq` 0 and joined to
      its Haepari request by the stable holder `mulgae:<session-id>:<run-id>`
      (Scenario 6); and `PATH` as the only required variable.
- [x] RA-2 and R4-02: the Initiative CO decided on Master's behalf on
      2026-12-10, adopting Gul INIT-05 §7, that a selective resume's parent
      run ref is a separate member, takes none of the 16 context-ref slots,
      and is never exported to another tool
      ([settlement record](../architecture-decision-records/cockpit-observation-and-correlation.md#settlement-record)).
      The attribution export rule, `[project_ref, run_ref]` first and then
      the deduplicated stored refs cut to fit D37 and Haepari's carrier
      limits with one truncation diagnostic, is recorded under
      [Boundary with EPIC-022](../architecture-decision-records/cockpit-observation-and-correlation.md#boundary-with-epic-022).
      `TASK-117` fixes the exact limits.
- [x] The `TASK-116` candidate, whose test files equal `d98f4c9`, passed
      `make test-offline`, `make test-release`, and `make test-mcp-clients`.
      `make test-grok` ran four times. Two candidate runs between 13:56 and
      14:47 UTC on 2026-12-11 failed with exit 2: every commit-review attempt
      timed out, and MCP `run_review` reached its 5-minute limit. A run on the
      Epic base `027e31a` then passed, and a static comparison found no
      change to any deadline or budget on those paths. A clean rerun on the
      unchanged candidate passed with exit 0, including `make test-herdr` and
      every `TestE2EGrokReleaseBinaryReview` subtest, and is the gate
      evidence. Attributing the failures to provider-side latency, with host
      load contributing, is an inference. This `make test-grok` evidence
      comes from the `TASK-116` candidate and predates `TASK-120`. The
      Initiative CO, acting for Master, waived a rerun on 2026-12-14 UTC
      because `TASK-120` leaves the Grok path unchanged.
- [x] `TASK-120` (`4cc4e9f`) raised the fixed 20-second ZCode startup
      deadline to 120 seconds, at most half of each invocation's time limit.
      Two full `make test` runs on 2026-12-14 had failed only in live ZCode
      scenarios. The index requirement scenario then failed the same way on
      the Epic base `027e31a` as on the candidate, with qualification probes
      timing out at that deadline, so `TASK-120` unblocks the gate and fixes
      no `EPIC-021` regression. Its task evaluator and the Epic evaluator
      passed it. The live index requirement, aggregation, `artist_png`, and
      `synthetic_heartbeat` scenarios passed on the change on 2026-12-14 UTC
      under the shared live-test lock. The heartbeat's 30-second startup
      carve sufficed, so its budget is unchanged.
- [x] The `TASK-116` result panel (task evaluator, two reviewers, and the
      Epic evaluator) passed after two documentation-only corrections. The
      Epic evaluator and two fresh validators then passed the assembled Epic
      at `d98f4c9` with no required finding, and the CO product review
      passed. This closeout diff applies their optional corrections: the
      verified-read and content-read check order in
      [Observation output mode](../specs/contracts.md#observation-output-mode),
      a corrected stderr example in the README and the embedded `ci` help
      topic, and the security wording on the native cursor echo.
- [x] The canonical outcome links replace the detailed SOT. This closeout
      diff moves the decision record to Accepted, states the EPIC-021
      contract and security sections as current, and retires the temporary
      dossier and its `docs/todo/README.md` entry.
- [x] The Initiative CO, acting for Master, confirmed a passing single-pass
      `make test` on the closeout tree, which contains the `TASK-120` commit
      `4cc4e9f`, and accepted `EPIC-021` and this closeout diff.

Native discovery of the paired skill by Claude Code and AGY remains
unverified and is carried to release requalification, where `make test-grok`
also reruns. Every read command spends about 1.2 seconds of CPU in shared
setup, so one poll at the approved cadence (`status` every 10 seconds,
`runs list` every 30 seconds) exceeds the 2%-of-one-core budget. The cadence
is unchanged, and the gap is reported to the Initiative CO. INIT-05 §7 items
outside this Epic stay with their owners. The EPIC-022 dossier and roadmap
section still cite interface set Rev 1.0.0 at `a53dd0f`. The dossier says
EPIC-022 does not wait for EPIC-021 acceptance, while the Initiative gates
EPIC-022 on this Epic and Haepari EPIC-011 completing (D46). The dossier's
R4-02 row counts the parent run ref, which the RA-2 decision never exports.
EPIC-022 reconciles these at entry (subsequently reconciled in `TASK-117`
against interface set Rev 1.5.1, D46, and RA-2). The interface-set owner
receives the
points listed in the decision record's Consequences. `DF-031` through
`DF-035` in [deferred feedback](../deferred-feedback/README.md) record the
remaining defects. `DF-036` records that a timeout failure does not name the
ZCode startup deadline, and `DF-037` that the index requirement scenario keeps
neither its project nor the requirement reason.

## EPIC-022: Haepari lock attribution

Status: Completed

Canonical Outcomes:
[Haepari coordination ADR](../architecture-decision-records/haepari-review-coordination.md),
[Haepari coordination specification](../specs/haepari-review-coordination.md),
[contracts](../specs/contracts.md), [security](../specs/security.md),
[implementation guidance](../implementation-tips/README.md#owned-lock-attribution-verification-epic-022),
and [CHANGELOG](../../CHANGELOG.md) (temporary execution dossier retired at
Epic closeout).

Entry prerequisites are satisfied under D46 whole-Epic ordering: EPIC-020
(accepted by Master on 2026-11-29), completed EPIC-021 (including `TASK-114`'s
recorded context refs and the `RA-2` parent-ref settlement), officially
released Haepari `v0.1.2` (`haepari:EPIC-011`, tag `v0.1.2`, commit
`ddea3fcc4b15371af27aa311af45973462beb067`, `attribution/v1`), and "Aquarium
interface set v1", document revision 1.5.1, in the Gul repository
(`irootkernel/gul`), `docs/aquarium-interfaces/README.md`, commit
`1e4a7107af3d485beb946280678b96ff04ea9d7e`.

Goal: let an owned `mulgae-review` lock request tell an observer which project
is reviewing. Attribution carries the project ref, `aq:mulgae:run:<run-id>`,
and the run's stored `context_refs` (`parent_run_id`/`parent_run_ref` stays a
separate Mulgae lineage field and is never exported per `RA-2`), at most 16
refs in all. It is computed once at admission, stored in
`mulgae-haepari-lock-intent.v4`, kept outside the request key and four-field
payload digest, and sent as the `context_refs` sibling on
`POST /v1/locks/acquire` only to an Installation that advertises
`attribution/v1`. Against an Installation without `attribution/v1`, an
observer joins the lock holder to a `runs list` row.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-117 | Completed | Amend the Haepari coordination ADR and specification for officially released Haepari `v0.1.2` (`attribution/v1`), Rev 1.5.1, `mulgae-haepari-lock-intent.v4`, settled `R4-01`, `R4-02`/`RA-2`, and `R4-10`, unchanged borrower/closed-decoder rules, and reconciled context-ref storage in `contracts.md` and `security.md`. | Document readback against the released Haepari `v0.1.2` contract, link and anchor checks, and `git diff --check`. No runtime change. |
| TASK-118 | Completed | Compute attribution once at admission, persist it in `mulgae-haepari-lock-intent.v4`, and send it only under the advertised `attribution/v1` capability. | Requests with and without the capability, replay of the stored value, capability gain and loss between send and replay (`R4-10`), a root without Git identity, a run with 0 caller refs, a full 16-ref attribution and ambient overflow truncation (`R4-02`/`RA-2`), a borrowed grant, earlier intent versions, and equal key, holder, payload digest, source identity, and prompts with and without attribution. |
| TASK-119 | Completed | Qualify the integrated candidate against isolated real Haepari `v0.1.2` (with `attribution/v1`) and `v0.1.1` (without `attribution/v1`) controllers across CLI, foreground MCP, and asynchronous MCP, verify `R4-01` prior-release borrower compatibility (`e29db95`), run `make test-grok`, promote canonical outcomes, and retire the temporary dossier. | `-tags haepari_evidence` real-controller qualification (`TestHaepariLockAttributionV012Evidence` and `TestHaepariLockAttributionV011Evidence`), `make test-grok` (exit 0), single-pass `gaori run full` (`make test`, exit 0, `5517.8s`), build-tag `go vet` matrix, `golangci-lint`, release-notes inspection, relative link checks, and `git diff --check`. |

### Epic acceptance

- [x] `TASK-117` (`5237451`) amended the Haepari coordination ADR, coordination
      specification, `contracts.md`, and `security.md` against officially
      released Haepari `v0.1.2` (`ddea3fc`, `attribution/v1`) and interface set
      v1 Rev 1.5.1 (`1e4a710`), settling `R4-01`, `R4-02`/`RA-2`, and `R4-10`.
- [x] `TASK-118` (`e01d4db`) implemented `domain.BuildLockAttribution`, private
      `mulgae-haepari-lock-intent.v4` persistence (preserving `v1`/`v2`/`v3`
      compatibility and non-blocking regular-file-checked reads),
      capability-gated `POST /v1/locks/acquire` `context_refs` encoding outside
      the four-field payload digest, count-only stderr truncation warnings,
      capability-gain and capability-loss (`R4-10`) replay reconciliation, and
      full unit plus offline integration tests
      (`TestIntegrationHaepariLockAttribution`).
- [x] `TASK-119` qualified the built candidate binary against isolated real
      Haepari controllers under `-tags haepari_evidence`
      (`test/e2e/haepari_lock_attribution_evidence_test.go`, short `/tmp`
      `HAEPARI_HOME` roots with `control.sock <= 103` bytes, leaving host
      `~/.haepari*` untouched per D52):
      - Against official Haepari `v0.1.2` (`ddea3fc`, SHA-256
        `cfd557f6182adcc11bba7e1f132b934aa22363c0c3b37f81937d323a68db4cc5`,
        `attribution/v1` advertised): CLI, foreground MCP (`run_review`), and
        asynchronous MCP (`start_review` / `await_review`) exported
        `[project_ref, aq:mulgae:run:<run-id>, ...]` matching `mulgae runs
        list`, `GET /v1/locks?lock=mulgae-review&attribution=1` returned the
        attributed rows, unopted `GET /v1/locks?lock=mulgae-review` omitted
        `context_refs`, all 14 real `LockReply.current` responses omitted
        `context_refs`, truncation emitted one count-only stderr line on
        admission (>16 candidates) and zero on real-controller replay or
        0-dropped admission with zero sentinel leakage, and pre-EPIC-022 Mulgae
        `e29db95` (SHA-256
        `56f63b4a2ff38741e0ce87f1e43ffa525172d5476465c4f05a884b17ed21adec`)
        passed `R4-01` as a borrower (`HAEPARI_LOCK_GRANT`) against a mixed
        attributed and unattributed 7-row `v0.1.2` lock page (3 read-only
        calls, 0 mutations, exit 0, parent attribution intact).
      - Against prior Haepari `v0.1.1` (`cc50d76`, SHA-256
        `c63794dff088d05e6236d45a42a69ba70cd1b461b315b56a1ad36d7a9bd727d1`, no
        `attribution/v1`): CLI (with 16 caller refs), foreground MCP, and
        asynchronous MCP acquired and released cleanly with byte-identical
        four-field legacy requests and zero truncation diagnostics.
- [x] `make test-grok` (covering the `EPIC-021` waived rerun plus `EPIC-022`,
      with isolated Haepari `v0.1.2` and unset inherited Haepari/Aquarium
      variables) passed with exit 0 in 13m38s (`make test-herdr`,
      `TestLiveGrokCapability` on `grok 1.0.112`, and all four
      `TestE2EGrokReleaseBinaryReview` subtests).
- [x] Canonical outcomes replace `Detailed SOT`; the ADR, coordination spec,
      `contracts.md`, `security.md`, `implementation-tips/README.md`, and
      `CHANGELOG.md` (0 release-note inspector findings) are reconciled to
      shipped behavior; and the temporary dossier and its `docs/todo/README.md`
      entry are retired with zero broken links.
- [x] Single-pass full `make test` gate (`gaori run full`, run
      `20261215T235152`, isolated Haepari `v0.1.2` on `PATH`, inherited
      Haepari/Aquarium vars unset, including live ZCode E2E) passed with exit 0
      in `5517.8s` (1h31m58s, 0 failures, 0 warnings; raw log SHA-256
      `505c3c6ff835d107560a2589ac22cd4447d1a5f017422ea2df3cb11fb5d9e5ed`), and
      the Initiative Coordinator recorded explicit EPIC-022 acceptance on
      Master's behalf under the approved INIT-05 delegated execution plan on
      2026-12-16 (after `make test`, only this roadmap status/acceptance update
      changed).

Skipped/unverified legs: the UTM macOS guest qualification leg (`test/vm`) was
skipped (host macOS isolated real-controller qualification against pinned
Haepari `v0.1.2` and `v0.1.1` executed instead, keeping real host `~/.haepari*`
untouched per D52), and release-binary installation, fresh-session `use-mulgae`
discovery, and `make test-mcp-clients` (MCP consumer surface and
`skills/use-mulgae` are unchanged in EPIC-022) remain deferred to the separate
`v0.1.29` release gate.

## EPIC-023: Live-review severity calibration, proportional supporting-read bounds, and requirement verdict semantics

Status: Completed

Canonical Outcomes: [live workspace and Git review](../specs/live-workspace-and-git-review.md),
[requirements assessment](../specs/review-completeness-and-iteration.md),
[contracts](../specs/contracts.md), and [CHANGELOG](../../CHANGELOG.md)
(lightweight two-Task Epic below the dossier threshold; no temporary dossier).

Depends on completed EPIC-020 and EPIC-022. Because Markdown is the primary
initial role-report output (`"Markdown is the primary success form"` in
`internal/builtin/assets/prompts/root-review/output-provider-review-wire.v1.txt`,
around line 3) and structured extraction forbids changing severities (`"Do not
invent, add, merge, split, upgrade, downgrade, or reinterpret defects,
severities, or confidences"` in
`internal/builtin/assets/prompts/root-review/extract-provider-review.v1.txt`,
around line 9), live severity and requirement verdicts are fixed during initial
role-report generation across the live-loaded prompt assets
(`internal/app/reviewrun/templates.go` and `internal/app/review/live_template.go`).

Goal: calibrate embedded live-review prompts so `high`, `critical`, and
`blocker` require an established functional failure, security/privacy exposure,
data loss/corruption, or broken public/persisted contract rather than unmandated
defensive hardening or static reachability uncertainty; bound proportional
`supporting_reads` traversal on change targets; refine four over-reporting
sentences in `assets/roles.yaml` while preserving all existing defect and
omission checks; and define explicit `met` versus `partially_met` and `unmet`
verdict semantics in `requirements.v1.txt` without changing any JSON wire
schema, `LintObjective` rule, recovery authority, or trust boundary.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-121 | Completed | Update `internal/builtin/assets/prompts/live-review/common.v1.txt` (and align `internal/builtin/assets/prompts/root-review/output-provider-review-wire.v1.txt` around `"severity: exactly one of info, low, medium, high, critical, blocker."` at line 17 so Markdown and optional direct-JSON branches apply the identical scale) to define severity thresholds reserving `high` and above for established functional failure, security/privacy exposure, data loss/corruption, or broken public/persisted contracts (calibrating concrete static-uncertainty mechanisms to lower confidence/severity and omitting mechanism-free speculation) and add a proportional `supporting_reads` stopping rule around `"Permitted reads come from both"` (line 6) while preserving `"project-relative"` and `"base, head, worktree, or index"` pinned by `internal/builtin/catalog_test.go`; refine the four broad sentences in `assets/roles.yaml` (`maintainability` around `"Name a design principle only together with"` and `"the specific future change the current structure makes more expensive"` at lines 50 and 56, `documentation` around `"Search the selected source and its supporting context"` at line 88, and `testing` around `"Prioritize behavior the target adds or alters"` and `"Flag existing tests that cannot fail meaningfully."` at lines 105 and 107) so untouched pre-existing helpers/tests and unmandated future refactors are not reported as target defects while concrete regressions and missing required coverage remain reportable; add explicit `met` versus `partially_met` and `unmet` verdict selection rules in `internal/builtin/assets/prompts/live-review/requirements.v1.txt` around `"Verdict is met, partially_met, unmet or unverified."` (line 7) so observable satisfaction of the stated requirement with due evidence selects `met` rather than `partially_met` over unmandated stylistic or future-hardening preferences; and regenerate `internal/builtin/assets/CHECKSUMS.sha256` idempotently twice via `./dev go generate ./internal/app/init && ./dev go generate ./internal/builtin`. | Two consecutive `./dev go generate` runs produce zero diff; focused `-race` tests pass across `./internal/builtin`, `./internal/app/prompt`, `./internal/app/review`, `./internal/app/reviewrun` (verifying both `resume_objective_mismatch` and `resume_policy_changed` guard behavior against partial-coverage parent runs in `resume_preflight.go`), `./internal/roles`, and `./internal/app/roleassets`, alongside `./dev go vet ./...`, `golangci-lint`, `./dev gofmt`, and `git diff --check`. |
| TASK-122 | Completed | Synchronize [live workspace and Git review](../specs/live-workspace-and-git-review.md), [requirements assessment](../specs/review-completeness-and-iteration.md), [contracts](../specs/contracts.md), and [CHANGELOG](../../CHANGELOG.md) (`v0.1.29 - Unreleased`, noting that the updated trusted prompt digest rejects `--resume-run` across pre-change runs with `resume_policy_changed`), and run deterministic offline and release-fixture verification on the committed candidate without mutating host `~/.local/bin/mulgae` or `~/.mulgae`. | Pass `make test-offline` and `make test-release`, build an isolated `/tmp` candidate binary (`./dev go build -trimpath`) verifying `--preflight` and embedded catalog integrity with zero live-home mutation, verify relative documentation links and release-notes inspection, and pass `git diff --check`. |

### Epic acceptance

- [x] `TASK-121` (`bca78f7`, with resume-preflight byte-identical golden refresh
      `23c69c6`) updates the embedded live-review severity scale, proportional
      `supporting_reads` traversal bound, four `assets/roles.yaml` over-reporting
      sentences, and `requirements.v1.txt` `met` versus `partially_met` and
      `unmet` verdict semantics while preserving all wire schemas,
      `LintObjective` rules, recovery authority, trust boundaries, and
      `catalog_test.go` invariants, with double-idempotent `CHECKSUMS.sha256`
      generation (`57ecd3c8e036a12e38fe6c24ac8ca52af9e59f9a007e7a16623350612d9e7e58`).
- [x] `TASK-122` (`6fae488`) reconciles [live workspace and Git review](../specs/live-workspace-and-git-review.md),
      [requirements assessment](../specs/review-completeness-and-iteration.md),
      [contracts](../specs/contracts.md), and [CHANGELOG](../../CHANGELOG.md)
      (`v0.1.29 - Unreleased`, including the `resume_policy_changed` boundary on
      pre-change runs and 0 release-note inspector findings) and passes Tier-1
      deterministic verification on `6fae488` (`make test-offline` exit 0,
      `make test-release` exit 0, and isolated `/tmp` candidate-binary
      `--preflight` verification without touching host installations).
- [x] INIT-002 Tier-2 dev-binary E2E verification on `6fae488` passed (`S1`
      3/3 exit 0, `S2` Fixture 1 detecting all 3 defects with 0 noise, Fixture 2
      with 0 caller-guarded false positives and real bug reporting, and all 5
      negative security/malformed/symlink/absence/busy cases), isolated live
      index-requirements reproduction verified `INDEX-MARKER` `verdict=met`,
      `origin=provider`, and `evaluated_count=1`, and Master recorded explicit
      final `EPIC-023` acceptance on 2026-12-22.

Deferred / out-of-scope items: live provider release certification
(`make test-e2e`, `make test-grok`) and release-binary installation remain part
of the separate `v0.1.29` release gate, and the pre-existing `DF-037`
`TestE2EZCodeIndexRequirementsInheritSessionSettings` test-evidence preservation
and harness overhaul in [deferred feedback](../deferred-feedback/README.md) is
tracked separately in [EPIC-024](#epic-024-test-pyramid-realignment-production-seams-and-live-e2e-hardening).

## EPIC-024: Test-pyramid realignment, production seams, and live E2E hardening

Status: Completed

Master adopted this work definition and accepted the completed Epic result on
2026-12-22 after `TASK-123` (`ce52910`), `TASK-124` (`ec23148`), `TASK-125`
(`c18a9e4`), `TASK-126` (`50fea9d`), and Epic-level remediations (`e381e1f`
raising the heartbeat probe timeout cap to `2m`/`60s` startup carve with one
bounded retryable live-heartbeat retry, and `476bb57` streaming `test-int`
progress via `-v`).

Depends on: completed EPIC-023 (accepted 2026-12-22), EPIC-022, EPIC-021,
EPIC-020, and EPIC-015.

Canonical Outcomes:
- [deferred feedback](../deferred-feedback/README.md) (`DF-034`, `DF-037`)
- [development verification policy](../implementation-tips/development-verification.md)
  (`Measured outcomes (EPIC-024)`, `Live E2E failure preservation and offline helper contract (DF-037)`)
- [implementation tips](../implementation-tips/README.md#cockpit-observation-read-cost)
  (post-`EPIC-024` read-cost table and local checks)
- [CHANGELOG](../../CHANGELOG.md) (`v0.1.29 - Unreleased`)

Goal: eliminate the ~`1.2s` eager 118-pair JSON Schema compilation tax
(`DF-034`) across production read invocations and test runs through fail-closed
eager catalog registration with concurrency-safe per-schema lazy compilation;
open narrow package-internal boundary and ambient-state seams in
`internal/composition` so CLI and MCP workflows run in process under
`t.Parallel()` with port fakes instead of per-test `go build` subprocesses;
realign the repository test suite strictly onto `Unit` -> `Integration` ->
`E2E` tiers without cross-tier duplication while retaining happy and
fail-closed edge cases per tier; and resolve `DF-037` by preserving
per-scenario live E2E failure artifacts and logging requirement `reason` and
extraction diagnostics alongside a minimal index-requirements `--stage` fixture,
while keeping all public CLI/MCP contracts, JSON Schemas, embedded prompt
assets, and Seatbelt/credential trust boundaries unchanged.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-123 | Completed | Convert `jsonschema.Validator` (`internal/adapters/jsonschema/validator.go`) from eager 118-schema compilation in `New` to fail-closed eager catalog, SHA-256, Draft 2020-12 `$id`/local-fragment/format, and 118-pair bidirectional `file-catalog` verification with concurrency-safe per-schema `sync.Once` lazy compilation on `Validate` and `ValidatePair` (resolving `DF-034`), filter `Makefile` `test-int` package selection via build-constraint-aware `$(GO) list` metadata to packages declaring `TestIntegration` tests while preserving `test -p 1 `, and update affected verification docs. | Full 118-pair compile/validation unit control (`TestValidatorAcceptsExactAuthoritativePairs`), lazy compile-count (`0` on `New`, `1` on single-schema `Validate`), pre-cancelled context non-poisoning, unknown/uncompilable fail-closed stage diagnostics, 32-goroutine `-race` first-touch concurrency, `internal/architecture` Makefile contract and `FAKE_STAGE_TRACE` checks, matched before/after `composition` timing, `make fmt-check`, `golangci-lint`, and `git diff --check`. |
| TASK-124 | Completed | Keep public `composition.Run` and `captureAmbientContext` (`internal/composition/run.go`) intact while introducing an unexported `runWithSeams` entrypoint threading `workingDir`, `ambient`, `lookupEnv` (across `PATH`, `HAEPARI_*`, `TMPDIR`, `HC_SOCKET`, `HC_TERMINAL_SOCKET`, and `herdr.SessionOptions`), `accounts`, `mulgae.Dependencies` observer seams (`environmentInspector`, `providerVersions`, `terminalObserver`), `projectReader`, `lockTransport`, and review-runtime seams with nil-default production fallback; enable `t.Parallel()` on isolated in-process `internal/composition` tests (keeping tests that exercise real adapter process-env discovery or Grok terminal qualification sequential with `t.Setenv`); replace per-test generated fake-ZCode/fake-herdr `go build`s in `test/e2e` with a `sync.Once` parameterized binary installed by copying (`Nlink == 1`); shift non-process CLI/MCP workflow duplicates in process while retaining per-test `buildMulgaeBinary`, all 9 `make test-release` scenarios, and OS process/flock/signal contracts in `test/e2e`; and update affected verification docs. | `TestAmbientContextAccessIsConfined`, `TestContextRefRawAccessIsConfined`, `TestMCPContractProjectionOwnership`, `TestMCPCLIImportOwnership`, `TestMakefileReleaseGateSupportsTemporaryBaseWithSpaces`, in-process `composition` seam parity and `t.Parallel()` `-race` suites, `./test/e2e` `-race` (including `Nlink == 1` companion verification), `make test-release`, and matched before/after timings. |
| TASK-125 | Completed | Keep `internal/app/reviewrun` unit tests on existing `ownerTestTransport` and socket-wiring integration tests on `haeparifixture`, introduce a `sync.Once` baseline template Git repository cloner (with `git update-index -q --refresh` and excluding index/descriptor-immutability suites) for `internal/entrypoint/mulgae` and `internal/adapters/filesystem`, apply conditional package-shared validator reuse only if post-`TASK-123` measurement warrants it, add an unexported process-probe interval seam in `process.Runner`, and update affected verification docs while preserving `GATE-001`, `GATE-002`, and historical corpus controls. | All 11 `GATE-001` tests, all 19 `GATE-002` tests, and all 8 historical corpus consumer families (inherited `TMPDIR` and symlinked temporary parent) under `-p 1 -race -count=1`, focused owning-package race suites, matched before/after timings, and `git diff --check`. |
| TASK-126 | Completed | Resolve `DF-037` across `test/e2e` (`live_test.go`, `live_zcode_certification_test.go`, `live_coordination_test.go`) via a shared `prepareLiveScenarioRepositoryRoot` helper combining Haepari coordination setup with unique per-call mode-`0700` scenario roots under `MULGAE_E2E_PROJECT_ROOT` (and `!t.Failed()` cleanup on standalone runs) plus decoded `reason`/`limitations`/`002-extract` failure diagnostics; isolate `TestE2EZCodeIndexRequirementsInheritSessionSettings` onto a minimal 3-line `--stage` fixture built on that shared helper while retaining the unstaged worktree decoy and a non-leaking `--objective`; move the 10 pure-offline `TestLive*` tests and referenced pure helpers/types (keeping `TestLiveReviewCoordinationPreparesAndCleansController` under `live_e2e`) into untagged `test/e2e` unit tests; certify the integrated candidate across offline, release, `readcost`, tagged-vet, and Master-authorized `make test-e2e` gates; update `DF-034`/`DF-037` and canonical docs; and retire the temporary dossier. | `gaori run offline` (`make test-offline`), `gaori run release` (`make test-release`), `-tags readcost` read-setup CPU budget verification (`status <= 200ms`, `runs list <= 600ms`), all 10 build-tag `go vet` matrices, unchanged `CHECKSUMS.sha256`, Master-authorized `gaori run e2e` (`make test-e2e`) with untouched host state and `default` `herdr-core`, Markdown link checks, and `git diff --check`. |

### Epic acceptance

- [x] Every member Task (`TASK-123` `ce52910`, `TASK-124` `ec23148`, `TASK-125`
      `c18a9e4`, `TASK-126` `50fea9d`, plus Epic remediations `e381e1f` and
      `476bb57`) has implementation, independent evaluation (`TE-123`–`TE-126`),
      cross-family static review (`herdr-review(claude, opus, xhigh)`),
      matched before/after timings, and explicit 1-to-1 retaining-test mappings
      for all 11 moved tests (0 dropped coverage).
- [x] `jsonschema.Validator` preserves fail-closed catalog, SHA-256, Draft
      2020-12 reference/format, and 118-pair pairing checks at construction,
      compiles individual schemas safely on demand without context-cancellation
      poisoning or `-race` hazards, passes full 118-pair compilation in
      `internal/adapters/jsonschema`, and reduces fixed read-command CPU setup
      by `86.2%` (`1,227/1,749 ms` -> `168.9/183.1 ms` p50/p95, bringing
      `runs list --limit 20` within `600 ms` through `N ≈ 3,831`; `DF-034`
      closed with transparent residual disclosure for shared-host `status`
      p50/p95 and high-limit/full-scan listings).
- [x] Public `composition.Run` and `captureAmbientContext` keep their exact
      external signature and process-environment scrubbing while internal
      `runtimeSeams` enables isolated parallel in-process CLI/MCP workflow
      verification, and all architecture/ownership/Makefile/release-selector
      guards (`GATE-001` 11/11, `GATE-002` 19/19, 8/8 historical corpus,
      byte-identical goldens, and unchanged `CHECKSUMS.sha256`
      `57ecd3c8e036a12e38fe6c24ac8ca52af9e59f9a007e7a16623350612d9e7e58`)
      remain intact (`internal/builtin/assets/help/workflows.md:236` prose
      refresh intentionally deferred to the next embedded-asset change to keep
      checksums unchanged).
- [x] `DF-037` is resolved: failing live E2E scenarios preserve unique
      mode-`0700` project and `.mulgae/` directories and log credential- and
      prose-screened requirement `reason`, `limitations`, and `status.json`
      `i_<uuidv7>`-correlated `001-initial`/`002-extract` runtime diagnostics;
      the minimal `--stage` fixture retains its unstaged worktree decoy; the 10
      pure-offline `TestLive*` helpers run in `make test-unit`; and
      `TestE2ELiveFamilyCapabilityAndNoSkipContract` plus Master-authorized
      `make test-e2e` pass with zero host or operator `default` `herdr-core`
      residue.
- [x] The integrated candidate passes `gaori run offline` (`make test-offline`
      `20261221T200837`, `2,249.4s`, `-46.5%`), `gaori run release`
      (`make test-release` `20261221T204630`, `166.2s`, `-28.1%`), the 10-tag
      `go vet` matrix (10/10), `-tags readcost` verification, Master-authorized
      `gaori run e2e` (`make test-e2e` `20261221T205011`, `1,011.8s`), and
      Master's full `make test` pass on `e381e1f` (~`67m`), plus
      `./internal/architecture` (`24.9s`) on `476bb57`.
- [x] Durable outcomes are promoted to `docs/deferred-feedback/README.md`
      (`DF-034`, `DF-037`), `docs/implementation-tips/development-verification.md`,
      `docs/implementation-tips/README.md`, `README.md`,
      `skills/use-mulgae/references/verified-reads.md`, and `CHANGELOG.md`;
      `Detailed SOT` is replaced with `Canonical Outcomes`; the temporary
      dossier and its `docs/todo/README.md` entry are retired; and Master
      explicitly accepted `EPIC-024` on 2026-12-22.

Deferred / out-of-scope items: live multi-provider release-candidate gates
(`make test-grok`, `make test-mcp-clients`) and release-binary installation
remain part of the separate `v0.1.29` release gate; the embedded help prose
line `internal/builtin/assets/help/workflows.md:236` is deferred to the next
intentional embedded-asset change; offline `test/e2e` package splitting,
package-shared fixture binaries, and bounded intra-package `t.Parallel()` are
completed in [EPIC-025](#epic-025-offline-integration-package-splitting-shared-fixture-binaries-and-bounded-parallelization);
and `DF-028` cross-package `-p 1` relaxation remains tracked separately in
[deferred feedback](../deferred-feedback/README.md).

## EPIC-025: Offline integration package splitting, shared fixture binaries, and bounded parallelization

Status: Completed

Master adopted this work definition on 2026-12-22 and explicitly accepted the
completed result on 2026-12-22.

Depends on: completed EPIC-024 (accepted 2026-12-22), EPIC-023, EPIC-022,
EPIC-021, EPIC-020, and EPIC-015.

Canonical Outcomes:
- [development verification guide](../implementation-tips/development-verification.md#measured-outcomes-epic-025)
- [implementation tips index](../implementation-tips/README.md)
- [architecture overview](../architecture/README.md)
- [deferred feedback (`DF-028`, `DF-029`)](../deferred-feedback/README.md)

Goal: eliminate the remaining `20.2`–`24.2m` (`1,214s`–`1,452s`, ~`80%` of
`make test-int`) offline `test/e2e` bottleneck and purify `test/e2e` for live
and build-tagged external certification by extracting
`internal/testsupport/binaryfixture` (`SharedBinary` with once-seeded read-only
`nativeHome` credentials + `BuildIsolatedBinary`, `DF-029`-compliant
`sharedFixtureMu` (`sync.Mutex`) once-per-package lifecycle,
`go.mod`-walking `RepositoryRoot`, `test/vm` overlay staging, and
copied `Nlink == 1` `.fixture.json`-parameterized fake-ZCode and fake-Grok
masters replacing 32 per-test `mulgae` links and 58 per-subtest fake-Grok
`go build` calls in `make test-int`), splitting all 32 offline
`TestIntegration*` tests 1-to-1 into `test/integration/{releasefixture,recovery,qualification,cockpit}`,
and enabling bounded intra-package `t.Parallel()` (`-parallel 8`) on the 24
isolated scenarios (plus 50 qualification subtests) while keeping the 8
timer/signal/flock/settling-window scenarios serial, retaining all 9
`releasefixture` scenarios in both `make test-int` and `make test-release`, and
leaving `native_user.go`, `CHECKSUMS.sha256`, public CLI/MCP contracts,
Seatbelt boundaries, and `Makefile` `test -p 1 ` (`DF-028`) unchanged.

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-127 | Completed | Create `internal/testsupport/binaryfixture` (`//go:build darwin && arm64`) owning `SharedBinary` (seeding `.zcode/v2/{setting,credentials}.json` and `.grok/auth.json` once without pre-seeding `.mulgae/home/AGENTS.md`, and requiring an existing `<binary>.native-home` companion directory when `MULGAE_E2E_BINARY` is set), read-only `IntegrationNativeHome`, `go.mod`-walking `RepositoryRoot`, `BuildIsolatedBinary`, `CleanupSharedAssets` (`DF-029`), relocated `testdata/{zcode,herdr,grok}` with `.fixture.json` runtime configuration and copied (`Nlink == 1`) `EnsureFakeGrokMaster`, and shared subprocess, `CoordinationMCP`, read-only-home `NewQualificationIsolationFixture`, `LiveEvidenceReport`, and cockpit helpers (keeping `"AQUARIUM_"` literals out of non-`_test.go` files per `TestAmbientContextAccessIsConfined`); scope `TestTestSupportDependencyDirection` to allow `internal/testsupport/**` sibling imports while blocking external production and `fakeprovider` imports; update `test/vm/prepare.py` and `test/vm/contract_test.py` so `binaryfixture` is excluded from `production_inputs` (verified via path-predicate and receipt assertions) and stages in the working-tree test overlay; move `TestBuildHelpersReuseCompilerCacheAndIsolateMutableOutputs` and `TestCurrentCommandResultContractAuthority` into `binaryfixture` unit tests; and wire existing `test/e2e` callers (including `selective_recovery_raster_test.go` directly via `WriteFakeGrokFixtureConfig`) onto `binaryfixture`. | `./dev go test -p 1 -race -count=1 ./internal/architecture ./internal/testsupport/binaryfixture` (`17.164s` / `13.233s`), focused `./test/e2e` `-race` smoke tests (`18.339s`) + post-fix `ObservationMode`/`ObservedReviewBinary` (`41.212s`), `make test-vm-contract` (`20` tests, `26.537s`), `make test-vm-driver-compile`, untagged + 11 `-tags` `go vet` matrix (12/12 exit `0`), `make fmt-check`, `golangci-lint` (`0` issues), unchanged `CHECKSUMS.sha256`, and `git diff --check`. |
| TASK-128 | Completed | Extract `test/integration/releasefixture` (9 `TestIntegration*` release-fixture scenarios `#01`–`#09`, removing the depth-dependent `filepath.Abs("../..")` lookup in `context_integration_test.go` as `SharedBinary` resolves the module root + 3 `TestVerifiedConsumer*` unit tests `#U03`–`#U05` + relocated `testdata/verified-consumer`, enabling `t.Parallel()` on 8 scenarios and keeping `TestIntegrationIsolatedReleaseFixtureCancelsLiveReviewWithoutReplay` serial) and `test/integration/recovery` (5 non-release selective-recovery `TestIntegration*` scenarios `#10`–`#14`, with `#11` already using `WriteFakeGrokFixtureConfig`, enabling `t.Parallel()` on 4 scenarios, and keeping `TestIntegrationSelectiveRecoveryTerminalAndCoordination` serial), add `-parallel 8` to `Makefile` `test-int` (after `test -p 1 `) and `test-release`, update `Makefile` `test-release` (`line 148`) and `TestMakefileReleaseGateSupportsTemporaryBaseWithSpaces` (`internal/architecture/architecture_test.go:952`) from `./test/e2e` to `./test/integration/releasefixture` while preserving the exact 9-scenario `-run` selector and negative `RetainsOwnedRequirements` check, and update moved `releasefixture` command/path references in `docs/implementation-tips/README.md`. | Red/green `TestMakefileReleaseGateSupportsTemporaryBaseWithSpaces` check (`1.170s` fail / `0.818s` pass), `./dev go test -p 1 -parallel 8 -race -count=1 ./internal/architecture ./test/integration/releasefixture ./test/integration/recovery` (`14.589s` / `60.877s` / `42.052s`), `gaori run release` (`61.5s`, down from `166.2s`; `releasecheck` `2.100s` + `releasefixture` `54.730s`), `test/e2e` compile check, `make fmt-check`, `golangci-lint` (`0` issues), unchanged `CHECKSUMS.sha256`, exact `TestIntegration*` counts (`18`/`9`/`5`), zero leaks, and `git diff --check`. |
| TASK-129 | Completed | Extract `test/integration/qualification` (9 qualification, login, heartbeat, prior-state, and lock-contention `TestIntegration*` scenarios `#15`–`#23` from `qualification_fixture_test.go` and `cli_integration_test.go`), update `TestIntegrationPriorStateCLIAndMCP`'s command path in `docs/implementation-tips/README.md`, ensure `NewQualificationIsolationFixture` uses `SharedBinary`, read-only `IntegrationNativeHome` (zero `.grok/auth.json` writes), and copied `EnsureFakeGrokMaster` + `grok.fixture.json` (eliminating 54 per-subtest fake-Grok `go build` calls in this package), and enable `t.Parallel()` on the 6 isolated scenarios (`#15`–`#17`, `#19`–`#21`) plus all 50 subtests of `TestIntegrationQualificationIsolationCLIAndMCP` under `-parallel 8` while keeping `#18` (`AdapterTimer`), `#22` (`IndependentProcessesDoNotShareProviderLocks`), and `#23` (`PublicationLockCancellation`) serial. | Deterministic build-count verification (`[qualification] build_counts mulgae=1 fake_grok=1`), `./dev go test -p 1 -parallel 8 -v -race -count=1 ./test/integration/qualification` (`221.655s`, `9/9` top-level + `50/50` parallel subtests), `./dev go test -p 1 -race -count=1 ./internal/architecture` (`16.905s`), `test/e2e` compile check, `make fmt-check`, `golangci-lint` (`0` issues), unchanged `CHECKSUMS.sha256`, exact `TestIntegration*` counts (`9`/`9`/`9`/`5`), zero leaks, and `git diff --check`. |
| TASK-130 | Completed | Extract `test/integration/cockpit` (9 observation, `runs list`, `context_refs`, and Haepari coordination/attribution `TestIntegration*` scenarios `#24`–`#32` + `project_root_integration_test.go`, enabling `t.Parallel()` on `#27`–`#32` while keeping `#24` `ObservationMode`, `#25` `ObservedReviewBinary`, and `#26` `RunsList` serial and keeping `withAmbient` in `*_test.go`), update moved `cockpit` command/path references in `docs/implementation-tips/README.md`, purify `test/e2e` so zero `TestIntegration*` functions remain (retaining `13` `TestLive*` unit tests in `live_helpers_test.go`, all `12` build-tagged tests, and a minimal tag-restricted `helpers_test.go` shim while deleting obsolete wrappers), and add `TestE2EHasNoUntaggedOfflineSuites` in `internal/architecture/architecture_test.go` preventing untagged offline `TestIntegration*` regressions in `test/e2e`. | `Makefile` `test-int` selects exact 12 packages (8 internal + 4 `test/integration/*`) excluding `test/e2e`; `./dev go test -p 1 -parallel 8 -v -race -count=1 ./test/integration/cockpit ./test/e2e` (`166.817s` / `1.378s`) + `./internal/architecture` (`21.936s` incl. `TestE2EHasNoUntaggedOfflineSuites`), untagged + 11 `-tags` `go vet` (12/12 exit `0`), `readcost`/`haepari_evidence` compile checks, `make test-vm-driver-compile`, `make test-vm-contract` (`20` tests, `33.787s`), `make fmt-check`, `golangci-lint` (`0` issues), unchanged `CHECKSUMS.sha256`, no stray `mulgae`/test `herdr-core` processes or `mgh-<uid>` dirs (one `mulgae-review-namespaces-*` leftover from `#26` `SIGKILL` `KillReviewAtBarrier`, pre-existing behavior), and `git diff --check`. |
| TASK-131 | Completed | Execute integrated deterministic and release certification on the complete candidate (`gaori run offline` / `make test-offline`, `gaori run release` / `make test-release`, `-tags readcost`, `make test-vm-driver-compile`, `make test-vm-contract`, isolated `GATE-001` 11/11, isolated `GATE-002` 19/19, historical corpus consumers/recovery/cleanup, untagged + 11 `-tags` `go vet`, `golangci-lint`, unchanged `CHECKSUMS.sha256`, and post-run host/temp checks disclosing pre-existing `SIGKILL` `mulgae-review-namespaces-*` / `mulgae-zcode` / `TMPDIR` leftovers), promote matched before/after stage and per-package timings and harness/parallelism rules to `docs/implementation-tips/development-verification.md`, `docs/implementation-tips/README.md`, and `docs/architecture/README.md`, fix stale links to deleted `test/e2e/cli_integration_test.go` (`roadmap:1041`, `development-verification.md:147`), and prepare `EPIC-025` for explicit Epic acceptance. | `gaori run offline` (`20261222T062427`, `1,843.2s` vs `2,249.4s`, `test-int` `948.1s` vs `1,525.0s`, 4 `test/integration/*` `557.7s` vs `1,214.2s`, `-54.1%`, `exit 0`), `gaori run release` (`20261222T065510`, `68.7s` vs `166.2s`, `-58.7%`, `exit 0`), `-tags readcost` (`604.57s`, `exit 0`), isolated `GATE-001` (11/11, `exit 0`), isolated `GATE-002` (19/19, `exit 0`), historical corpus (`Consumers` 38 subtests `9.22s`, `Recovery` `3.04s`, `Cleanup` `1.36s`), `make test-vm-driver-compile` (`exit 0`), `make test-vm-contract` (`20` tests, `29.200s`, `exit 0`), untagged + 11 `-tags` `go vet` (12/12 `exit 0`), `golangci-lint` (`0` issues), unchanged `CHECKSUMS.sha256`, Markdown relative-link check across promoted docs excluding the retired dossier (0 errors), and `git diff --check` (`exit 0`). |

### Epic acceptance

- [x] Every member Task (`TASK-127` `30a4080`, `TASK-128` `85c43be`, `TASK-129`
      `564921f`, `TASK-130` `be13e99`, `TASK-131` `8da1e50`) has implementation
      and verification evidence, independent evaluation (`TE-127`–`TE-131`),
      `herdr-review(claude, opus, xhigh)` per-Task and whole-Epic (`APPROVE`)
      reviews, continuity `EE` (`APPROVE_FOR_MASTER_ACCEPTANCE`), matched
      before/after timing observations, and an audited 1-to-1 preservation proof
      across all 32 `TestIntegration*` functions, 18 offline unit tests, and 12
      build-tagged gate tests plus 4 new `binaryfixture` unit controls (`66`
      total, `0` dropped scenarios or subtests).
- [x] `environment.InstalledUser()` (`native_user.go`), public CLI/MCP
      contracts, JSON Schemas, `CHECKSUMS.sha256`
      (`57ecd3c8e036a12e38fe6c24ac8ca52af9e59f9a007e7a16623350612d9e7e58`),
      Seatbelt profiles, `Makefile` `test -p 1 ` (`DF-028`), `GATE-001` (11/11),
      `GATE-002` (19/19), and all 8 historical compatibility corpus families
      remain unchanged and green.
- [x] `SharedBinary` seeds `.zcode/v2/{setting,credentials}.json` and
      `.grok/auth.json` once per package via `DF-029`-compliant
      `sharedFixtureMu` (`sync.Mutex`) initialization + `TestMain` cleanup
      (without pre-seeding `AGENTS.md` or overwriting credentials across
      helpers, and failing closed when `MULGAE_E2E_BINARY` lacks
      `<binary>.native-home`), and `EnsureFakeGrokMaster` installs `Nlink == 1`
      copies configured via `grok.fixture.json`, reducing `make test-int`
      subprocess builds from 32 `mulgae` + 58 fake-Grok `go build` calls to 1
      mutex-guarded build per consuming package (`mulgae=1 fake_grok=1` logged
      in `qualification`) while retaining `BuildIsolatedBinary` unit controls.
- [x] `Makefile` `test-int` executes the 12 active integration packages (8
      internal + 4 `test/integration/{releasefixture,recovery,qualification,cockpit}`)
      under `-parallel 8` and excludes `test/e2e`; `make test-release` executes
      `internal/releasecheck` plus all 9 scenarios in
      `./test/integration/releasefixture` via `MULGAE_E2E_BINARY`;
      `test/vm/prepare.py` stages `internal/testsupport/binaryfixture` in the
      working-tree test overlay (`696` production inputs unchanged); and
      `internal/architecture` guards (`TestE2EHasNoUntaggedOfflineSuites`)
      prevent untagged `TestIntegration*` regressions in `test/e2e` while
      keeping live ZCode, Grok, Herdr, and VM targets intact on `./test/e2e`.
- [x] The integrated candidate passed `gaori run offline` (`make test-offline`
      `20261222T062427`, `1,843.2s`, `test-int` `948.1s` `-37.8%`, 4
      `test/integration/*` `557.7s` `-54.1%`), `gaori run release`
      (`make test-release` `20261222T065510`, `68.7s`, `-58.7%`), direct
      session runs for `-tags readcost` (`604.57s`), `make test-vm-driver-compile`,
      `make test-vm-contract` (`20/20`), and untagged + all 11 `-tags` `go vet`
      / `golangci-lint` checks (with neutral framing that host-load variance for
      `test-unit` `+23.9%` and the 8 internal integration packages `+25.6%` is an
      unproven hypothesis), plus Master's full `make test` pass on 2026-12-22
      (after fixing the pre-existing `dev` `probe()` timeout livelock in
      `016a247`). Non-regression exception (`F-1`): `KillReviewAtBarrier`
      (`SIGKILL`) in `#26` and `TestReadCostMeasurement` leaves
      `mulgae-review-namespaces-*` and empty `/private/tmp/mulgae-zcode/<id>`
      dirs (and `TMPDIR` retains pre-existing `mulgae-content-*` /
      `mulgae-provider-namespaces-*`), matching base `4b30f91`. Live-provider
      gates `make test-grok` and `make test-mcp-clients` remain unexecuted
      separate release-candidate gates, and `-tags haepari_evidence` is
      compile/vet-verified only.
- [x] Durable verification rules and measured outcomes are promoted to
      `docs/implementation-tips/development-verification.md`,
      `docs/implementation-tips/README.md`, and `docs/architecture/README.md`,
      `Detailed SOT` is replaced with `Canonical Outcomes`, the temporary
      dossier and its `docs/todo/README.md` entry are retired in the approved
      closeout diff, and Master explicitly accepted `EPIC-025` on 2026-12-22.

Deferred / out-of-scope items: optional follow-up `F-3`
(`hasAnyExternalBuildTag` in `internal/architecture/architecture_test.go` using
`go/build/constraint` for boolean build expressions; no current `test/e2e` file
triggers it); open [DF-028 and DF-029](../deferred-feedback/README.md); and the
separate `v0.1.29` release-candidate multi-provider gates (`make test-grok`,
`make test-mcp-clients`).

## EPIC-026: Runtime slimming, legacy purge, and same-UID trust-boundary realignment

Status: Completed

Depends on: completed EPIC-025 (`19f54c3`) and baseline commit `6f188b8`.

Design Decision: [Runtime slimming, legacy purge, and same-UID trust-boundary realignment](../architecture-decision-records/runtime-slimming-and-same-uid-trust-boundary.md) (`Accepted`)

Canonical Outcomes: [security boundaries](../specs/security.md#trust-boundary-realignment-epic-026),
[public contracts](../specs/contracts.md#legacy-contract-retirement-offline-review-admission-and-single-manifest-publication-epic-026),
[architecture overview](../architecture/README.md#internal-slimming-and-structural-realignment-epic-026),
[final provider portfolio](../architecture-decision-records/final-provider-portfolio.md#clean-break-retirement-epic-026),
[development verification outcomes](../implementation-tips/development-verification.md#structural-slimming-outcomes-epic-026),
embedded help/example assets (`internal/builtin/assets/`), and
[release notes](../../CHANGELOG.md).

Goal: eliminate pre-dispatch startup bottlenecks (recursive `SYS_GETATTRLISTBULK`
credential-root walks on every pane spawn and uncached live LLM qualification
turns before every `mulgae review`), execute a clean-break purge of captured-era
subsystems, retired review providers (`agy`, `codex`, `cursor`, `kimi`), and 74
superseded JSON Schema pairs (`118 -> 44` active schemas), recalibrate local
same-UID filesystem handling and `P0/P1/P2` journaled publication onto standard
atomic file installation and a single `manifest.json` commit boundary, collapse
proof-carrying `internal/ports` ceremony, and prune coupled historical/fault-injection
tests while preserving 100% of active CLI, MCP, Gul cockpit observation, Haepari
lock attribution, and macOS Seatbelt kernel boundaries (including Grok 2.x
`6f188b8` runtime support).

| Task | Status | Outcome | Verification |
|---|---|---|---|
| TASK-132 | Completed | Deleted captured-era packages (`capture`, `compositesupport`, `recovery`, `validation/followup.go`, `gittarget/capture.go`, `builtin/generate_portfolio_contracts.go`, `testsupport/historical`), retired review-provider remnants and lineage scanners (`agy`, `codex`, `cursor`, `kimi`), retired transport ADRs, and 74 superseded/captured schema and example pairs, keeping the exact 44 active schemas, `zcode` + `grok` review families, deterministic live-era `failed_run_recovery` wire projection, and the static 14-code `version --json` handshake table (`a7f502f1`). | Double-run `./dev go generate` idempotence over 44 schemas, `jsonschema` + `builtin` validation, Config v5 rejection of retired provider keys, observation handshake parity, zero broken Markdown links/anchors, and `make test-prepare` + affected `-race` suites (`a7f502f1`). |
| TASK-133 | Completed | Removed `validateLiveRootFileLinksBatch` / `inspectLiveRootDirectoryBulk` credential-root traversal (relying on kernel Seatbelt subpaths/sockets), deleted dead `Runner.Converse`, `OwnedPTY`, and `workspace/materializer_darwin.go`, and decoupled live LLM `QualifyCurrent` (`probe.json`) from `mulgae review` into `mulgae heartbeat --authorize-live-request` only while keeping fast offline route admission and zero-attempt `qualification_blocks` partial-run behavior (`681176fd`). | Real Darwin Seatbelt kernel probes, zero `probe.json` turns during `mulgae review`, full synthetic probe on `heartbeat --authorize-live-request`, `make test-prepare`, and owning `-race` suites (`681176fd`). |
| TASK-134 | Completed | Simplified same-UID filesystem TOCTOU ceremony in `internal/adapters/{filesystem,environment}` to canonical path checks, `0700`/`0600` modes, `flock`, and atomic `write-temp -> fsync -> rename`, and replaced `PublicationStore` `P0/P1/P2` journals, `final-candidate.json`, and `store/epochs/` with single-pass support writes committed by atomic `manifest.json` installation (plus parent-pin settlement for live `--resume-run` composites) (`4586c82c`). | Concurrent read/write/list/clean `-race` tests across `filesystem`, `publication`, `query`, `runstatus`, and integration suites proving manifest-presence atomic visibility, inactive partial-dir cleanup, receipt verification, selective-resume parent protection, and `make test-prepare` (`4586c82c`). |
| TASK-135 | Completed | Slimmed `internal/ports` (`15,897 LOC` -> `7,575 LOC` across `10` idiomatic files, `-52.3%`) and production Go (`155,438 LOC` -> `128,472 LOC`, `-17.4%`) by removing proof-bit wrappers, disabled atomic counter hooks, retired non-terminal packet-channel transports (`ArgvLiteral`/`Stdin`/`PromptFile`), single-adapter workspace snapshot ports, dead `artifactwire` / `providercli` probe branches, and test-only diagnostic sinks (`moved to internal/testsupport/binaryfixture`); streamlined `internal/app/validation` to single-pass boundary schema validation with preserved protected-key stripping, source-side evidence verification, and constrained repair; removed `looksLikeImperativeProse` English heuristics in `prompt/compiler.go`; and aligned live E2E assertions (`assertNoLiveZCodeQualificationProbes`) (`0cfb6537`). | `internal/ports` & production slimming checks, zero typed-nil interface hazards across `./internal/...`, `internal/architecture` dependency/import-isolation guards, `internal/releasecheck`, protected-key `security_violation` and citation-vs-drift negative controls, CLI/MCP objective bound parity, `make test-prepare` (`0` lint issues, 11/11 vet matrices), `./test/integration/releasefixture` `-race` (`36.033s`), and owning `-race` suites (`0cfb6537`). |
| TASK-136 | Completed | Refactored and pruned redundant white-box, spike, and retired-era unit test suites while consolidating fragmented helper-only `*_test.go` files (`200,397 LOC` -> `100,845 LOC`, `-49.7%` across `335` test files; `679` total Go files), promoted all `EPIC-026` planned sections across canonical specs, architecture, ADRs, gating rules, implementation tips, README, `use-mulgae` skill, embedded help/examples, and `CHANGELOG.md`, realigned the two-gate `Makefile` / `.gaori/tester.yaml` test hierarchy (`make test-binary-fixture` / `gaori run binary-fixture`, `gaori run int`, reserving `test-release`), verified double-run `make generate` idempotence and `make test-prepare`, retired the temporary `EPIC-026` dossier, and certified full `make test` and `make test-deploy` gates in Herdr Core. | Double-run `make generate` zero-diff idempotence, `make test-prepare` (`0` lint issues, 11/11 `go vet` matrices, `TestMarkdownLinksAndAnchors`, `TestGaoriTesterYAMLContractAndTimeoutHierarchy`), `gaori run unit`, `gaori run int`, `gaori run e2e`, `gaori run deploy-int`, `gaori run zcode-extended`, `gaori run grok`, `gaori run mcp-clients`, and `git diff --check`. |

### Epic acceptance

- [x] Every member Task (`TASK-132` `a7f502f1`, `TASK-133` `681176fd`, `TASK-134` `4586c82c`, `TASK-135` `0cfb6537`, and `TASK-136`) has implementation and deterministic verification evidence.
- [x] Only `zcode` and `grok` remain as review provider families over `ProviderPacketChannelTerminal`, exactly 44 active JSON Schemas and paired examples remain embedded with double-idempotent `CHECKSUMS.sha256`, and all captured-era packages, retired-provider tombstones, and dead protocol/materializer paths are deleted.
- [x] `mulgae review` performs zero pre-launch credential-root directory walks and zero live synthetic LLM qualification turns while preserving offline pre-dispatch route admission, partial peer publication (`qualification_blocks`), and live synthetic probing on `mulgae heartbeat --authorize-live-request`.
- [x] `PublicationStore` commits ordinary live (`v6`/`v7`) and selective-resume composite (`v3`/`v4`) runs atomically via `manifest.json` installation under `store.lock` without `P0/P1/P2` journals or `store/epochs/`, preserving receipt verification, parent-pin protection, Gul `--output aquarium-json` (`COC-001`..`COC-009`, `COC-S01`..`COC-S05`) and `version --json` handshake compatibility, and Haepari lock attribution.
- [x] Outer macOS Seatbelt boundaries (`__mulgae_paneexec_v1`, `PaneTTY` FD `{0,1,2}` isolation, `TIOCSTI` denial, `CredentialRoots`/`ControlPlaneRoots`, read-only source/Git mounts, `B-1` `BashGate`, Grok 2.x `GROK_AGENT_HOST_SOCKET`/`GROK_AGENT_HOST_RUNTIME_DIR`, and ZCode `prepare-isolated` auth consumption) pass outer-host and live `zcode`/`grok`/MCP-client Gaori certification on 2026-12-25 (`gaori run mcp-clients` `20261225T103109` at `fac2c99c`, followed by targeted stabilization commits `c03c38a7`, `569ff936`, `00122358`, and `6b1a17a0`, after which `gaori run grok` `20261225T120451`, `gaori run full` `20261225T120823`, and `gaori run deploy` `20261225T122304` [rerunning `test-mcp-clients`] all passed with `exit 0` on `6b1a17a0`).
- [x] Durable outcomes are promoted to canonical specs, architecture, and ADRs; `Detailed SOT` is replaced with `Canonical Outcomes`; the temporary dossier and its `docs/todo/README.md` entry are retired (`f9243d17`); and Master explicitly accepted `EPIC-026` on 2026-12-26.
