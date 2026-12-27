# Deferred feedback

This index owns small actionable findings intentionally postponed from current
work.

- `DF-002` Live review runs intermittently lost every role to an unconditioned
  `internal_invariant` after invocation preparation and before process spawn.
  Spawn-path revalidation refusals are now typed: a proven environment change
  (`ports.ErrProviderSpawnEnvironmentDrift`: executable identity mismatch,
  locality drift) keeps the deterministic `provider_spawn_failed`
  classification, while an inability to establish the environment right now
  classifies as retryable `provider_unavailable` instead of destroying the
  run. Residual: the exact transient trigger (for example a subprocess or
  descriptor failure under concurrent spawn load) is still not captured as
  diagnostic text. Re-entry: when a run retries or fails through
  `provider_execution_failed` at the spawn boundary, capture the bounded
  underlying error in runtime diagnostics before considering further
  hardening.
- `DF-003` Verified reads of v2 reviews and composites reload and verify all
  captured or copied support artifacts; inspection used to repeat the full
  pass up to three times per request. TASK-055 introduced the query-owned
  per-call read context: one entry-point invocation performs each consumed
  publication's snapshot read and whole-support verification once within its
  context, serves every artifact with its own digest-bound read, and confirms
  every consumed publication in dependency postorder before returning. A
  nested public call and each report chunk or MCP continuation verify freshly
  in their own contexts. No deferred work remains.

- `DF-004` ZCode formerly used one short socket directory for guarded
  sessions. EPIC-019 assigns each namespace its own private short child at
  `/tmp/mulgae-zcode/<16hex>`, denies peer children in Seatbelt, and
  drains the owned child after teardown. Re-entry: a demonstrated
  cross-session interference failure warrants a targeted investigation.

- `DF-005` Optional run-authority observations: closed production adapters
  currently implement the observation capability. A future injected factory
  could omit it, and optional interfaces can shadow each other. Re-entry:
  before adding a factory or changing authority capability composition,
  assert observations are retained and incompatible combinations fail before
  invocation.

- `DF-006` Tool-observation memory: live review validation retains provider-
  chosen operation identities and variants. No problematic memory peak was
  reproduced. Re-entry: a measured peak from a large tool stream warrants
  reducing retained bookkeeping while preserving correlation and the no-
  content-byte-ceiling policy.

- `DF-007` Diagnostic order: historically tracked TASK-064 ascending raw native
  string ID tool-validation order for Grok ACP and Cursor ACP (`TestProviderToolDiagnosticOrder`).
  `EPIC-017` retired Grok ACP, Cursor retirement removed the remaining ACP
  adapter and `tool_diagnostic_order_darwin_test.go`, and AGY retirement removed
  the AGY unfinished-operation diagnostic, closing `DF-007`. No deferred work
  remains.

- `DF-008` Compound qualification failures: an operational
  persistence/artifact failure may lose a secondary qualification cause. A
  simple error join changes terminal or public precedence. Re-entry:
  implement cause retention only with direct terminal, public class and
  original-cause assertions that preserve the current fail-closed precedence.

- `DF-009` Native status diagnostics: unsupported or incomplete native tool
  status correctly rejects a live role report. Re-entry: an observed native
  status that operators cannot distinguish warrants bounded status diagnostic
  tests and an explicitly verified provider-wire interpretation.

- `DF-010` Inspection defensive tests: direct assertions remain useful for
  malformed internal page projections, receipt suppression, paged fallback
  and publication re-observation. Current verified query and publication
  guards reject corrupted state. Standing rule: before changing projection,
  paging or diagnostic recheck code, add negative fake-reader and
  interleaving assertions for those guards; keep the existing shared digest
  parser and MCP guard as the current admission authority. TASK-055 delivered
  the named controls before changing observation:
  `TestInspectionInterleavingsFailClosedAtEveryObservationPoint`,
  `TestInspectionRejectsMissingOrReboundRoleReportSupport`,
  `TestInspectionRejectsCorruptedUnservedSupport`,
  `TestReadFindingInterleavingsAfterSnapshotFailClosed`,
  `TestReadContentInterleavingsFailClosed`,
  `TestReadSourceEvidenceRejectsReboundAndUnservedCorruptSupport` and
  `TestReadRunStatusInterleavingsPreserveCorruptIdentity`
  (`internal/app/query`), `TestRenderMixedExcerptFailuresKeepFatalOverPartial`
  (`internal/app/report`), `TestVerifiedReadParserRejectsMalformedDigestSelectors`,
  `TestVerifiedReadRejectsMalformedInspectionProjection` and
  `TestPagedDiagnosticFallbackIsSuppressed` (`internal/entrypoint/mulgae`),
  `TestContentResourceRejectsMalformedDigestParameters`
  (`internal/entrypoint/mcp`) and `TestMCPInspectFallbackSuppressesPagedRequests`
  (`internal/composition`). No deferred work remains.

- `DF-011` Live source defensive tests: TASK-056 delivered the pre-change
  rejection controls before separating path admission from body reads:
  unresolvable non-branch HEAD spellings with resolvable detached and
  tag-backed positive controls (`TestIntegrationLiveSourceNonBranchHead`;
  the locality attester covers its own spellings in
  `locality_darwin_test.go`), an unborn HEAD selector, an ignore-matched
  symlink present before non-Git admission, and a synchronized successful
  read round before Close (`TestIntegrationLiveSourceConcurrentReadsAndClose`
  also pins `AdmitPath` against racing and synchronized Close). Unsafe
  per-worktree config stays directly covered by
  `TestIntegrationLiveSourceExecutionRejectsUnsafeGitConfig/worktree-config`,
  and post-open root and config replacement for `Read` by
  `TestIntegrationLiveSourceRejectsRootAndConfigReplacement`, and post-open
  root replacement for `AdmitPath` by the root-swap case in
  `TestIntegrationLiveSourceAdmitPathObservesCurrentPath`. The end-to-end
  stage-transition no-change row keeps its read-count assertions plus
  target-based qualification expectations pinning zero provider calls and
  the published result (`internal/app/reviewrun`). Supporting predicate and
  held-descriptor tests distinguish unlink/rename replacement from in-place
  modification against the held descriptor and cover both the five-field
  stability predicate and the two-field namespace predicate.
  `TestIntegrationLiveSourceAdmitPathParity` and
  `TestIntegrationLiveSourceAdmitPathObservesCurrentPath` pin the body-free
  admission outcomes, including the decided mislabeled-raster divergence.
  TASK-057 delivered its pre-change controls, which passed at the base:
  an empty-tree HEAD commit with head-scope no-change
  (`TestIntegrationLiveSourceEmptyTreeHeadNoChange`), protected-name case
  variants committed through plumbing
  (`TestIntegrationLiveSourceInventoryCaseVariants`), an end-to-end
  whole-tree no-change fixture asserting zero provider calls and the
  resulting publication (`TestIntegrationLiveServicePublishesWholeTreeNoChange`
  in `internal/app/reviewrun`), and metadata rejection ahead of retained
  inventories (`TestIntegrationLiveSourceMetadataRejectionControls`).
  TASK-057's retention verification was delivered with the change: the
  config-retention suite covering appearance, disappearance and identical
  reappearance, changed unsafe bytes, same-length rewrites with the mtime
  restored, parser failures never cached and symlink replacement
  (`TestIntegrationLiveSourceExecutionConfigRetention`); the retention
  state checks covering bytes re-read on every revalidation, bounded
  reader-local state and Close clearing
  (`TestIntegrationLiveSourceRetentionState`); the concurrency check
  (`TestIntegrationLiveSourceRetentionConcurrency`); and the reuse counts,
  including a second reader that starts fresh
  (`TestIntegrationLiveSourceReusesCommitInventories` and
  `TestIntegrationLiveSourceExecutionConfigRetention`).
  Standing re-entry rule: before changing the owning reader or admission
  guard, add deterministic rejection cases; any production synchronization
  seam needs its own bounded scope. Open items without such a seam:
  mid-read replacement inside `Read`, whose guards TASK-056 left unchanged;
  the intra-call device/inode mismatch branch of `AdmitPath`'s reopen check;
  and `AdmitPath`'s final `revalidate`, which covers intra-call drift of the
  root identity, namespace or Git binding.

- `DF-012` MCP startup configuration: TASK-062 added
  `TestServePartialToolConfiguration` in
  `internal/entrypoint/mcp/review_request_characterization_test.go`. It covers
  all six nonempty incomplete combinations of Backend, NewRequestID and
  ToolResultSchema, asserting the exact rejection and zero stream/backend
  activity before server startup. No deferred work remains.

- `DF-013` Provider JSON surrogate tests: TASK-061 added
  `TestProviderJSONSurrogateCompatibility` in
  `internal/app/validation/surrogate_compatibility_test.go`. The owning review
  and followup parsers reject lone-low and lone-high surrogates and decode a
  valid pair as the exact Unicode scalar, preserving validation and repair
  outcomes without accepting replacement bytes. No deferred work remains.

- `DF-014` Rejected init result tests: TASK-062 added
  `TestRejectedInitOutputModes` in
  `internal/entrypoint/mulgae/review_request_characterization_test.go`. Invalid
  init flags cover JSON, duplicate JSON, mixed output in both orders, human,
  dangling and omitted output modes. The controls assert exit 2, exact human
  stdout/stderr, or the schema-valid rejected-init envelope with invalid
  request state, no attempted write and `init_selection_invalid`.
  No deferred work remains.

- `DF-015` Source-read allocation: live file reads can retain large source
  bodies without a product byte ceiling. No out-of-memory failure was
  reproduced. Re-entry: measured unacceptable peak memory warrants streaming
  or spooling with complete content and existing file-identity checks
  preserved.

- `DF-016` The retired ZCode app-server adapter used a predictable local
  fallback key when no environment secret was set. EPIC-019 removed that
  adapter and the fallback path. The current companion prepares isolated
  credentials outside the review sandbox. External Desktop credential
  formats remain outside the Mulgae contract.

- `DF-017` Codex permission boundary: historically tracked native Codex
  permission enforcement while Mulgae's outer filesystem guard applied to ZCode
  and Grok. Codex retirement removed the Codex review provider adapter, closing
  `DF-017`. No deferred work remains.

- `DF-018` Native notification operands: complete operations are checked
  after fragments merge under one tool identity. No malformed admitted
  operand was demonstrated. Re-entry: when a verified provider wire change
  introduces fragment assembly, assert split string operands and reject
  ambiguous assembly before changing admission.

- `DF-019` Grok variant fields: historically tracked Grok ACP `ReadFile`
  (`target_file` vs. obsolete `file_path`) and legacy staged `Write` wire
  contracts. `EPIC-017` retired Grok ACP (`grok_acp_protocol.go` and
  `grok_live_review.go`), closing `DF-019`. No deferred work remains.

- `DF-020` Qualification guard tests: the receipt-loop controls now show
  position independence, with the first and a later invalid entry both
  failing closed. Covered by `TestCurrentProbeAppReceiptsRejectsInvalidFirstAndLaterReceipts`
  (unrecognized kind, zero expiry, expiry mismatch, duplicate of the first and
  of a later receipt, with a positive all-valid control; each case asserts it
  is rejected by its intended check),
  `TestValidateQualificationRejectsInvalidFirstAndLaterReceipts`
  (duplicate kind, non-pass state, an all-at-once expired set, and identity
  mismatch, each asserting its own decision reason so no other check can mask
  it), the
  observation-bearing aggregation controls
  `TestQualifiedRunOperationalInvalidOutputObservationKeepsRemainingRoutes`
  (rejected observations stay in the ordered sequence) and
  `TestQualifiedRunFatalCapabilityStageFailsClosed`, the selected-observations
  control `TestQualifiedRunFatalSelectionReportsOnlySelectedObservations`
  (only the selected fatal error's observations are reported), and the labeled
  candidate fallback characterization
  `TestCapabilityEvidenceCandidatesFallbackCharacterization` (which asserts
  the actual candidate count per case). Duplicated malformed JSON payloads
  remain covered by `TestValidateProbeEvidenceRequiresPositiveCapabilityOnly`.
  The original re-entry rule was applied before the TASK-058 aggregation
  change; no deferred work remains.

- `DF-021` Native tool lifecycle tests: current terminal gates reject
  incomplete tools. Direct cases for a statusless update after terminal
  completion and multiple pending candidates would strengthen regression
  coverage. Re-entry: before changing stream state or event-loop
  coordination, assert terminal reopening cannot retain report acceptance and
  every candidate remains correlated.

- `DF-022` Historical v1 captured archive: ports tests cover the legacy
  codec, while ReadRuntimeTarget preserves the original archive bytes after
  target binding. Query-service v1 fixtures now exist (TASK-050): exact v1
  bytes plus wrong-binding, missing, and tampered archive cases run alongside
  v2 controls before the retained support reader changes. The
  [frozen historical corpus](../implementation-tips/README.md#historical-compatibility-corpus)
  also retains those controls, including a non-minified v1 archive. No deferred
  work remains.

- `DF-023` Live admission and artist brief tests: canonical root mismatch is
  rejected before admission, and a binary artist brief is rejected before
  provider task assignment. Direct negative fixtures remain useful. Re-entry:
  before changing either guard, assert a mismatched source root fails with no
  qualification or publication, and PNG, JPEG and WebP brief bodies fail as
  non-text while ordinary text briefs retain their current behavior.

- `DF-024` MCP defensive tests: TASK-062 added
  `TestMCPRequestIdentityAdmission` and `TestMCPLifecycleAndResultBounds` in
  `internal/entrypoint/mcp/review_request_characterization_test.go`. Failed
  and malformed generated request IDs assert the exact SDK JSON-RPC error and
  zero backend calls. Malformed await/cancel IDs reject without new execution
  or cancellation of an active review, followed by a valid cancellation
  control. Encoded results at limit-1, limit and limit+1 exercise the renderer
  and SDK at 1 MiB and both 32 MiB tool routes. SDK cases retain one backend
  production call, including oversized results, and assert the reached public
  success or JSON-RPC error contract. No deferred work remains.

- `DF-025` Historical capture facade: TASK-065 removed
  `internal/app/reviewrun/capture_identity.go` after moving its complete manifest
  contract assertions to `internal/app/capture/manifest_contract_test.go`.
  Support/policy/context distinctions, malformed manifests, logical sides and
  historical incomplete capture remain covered through the retained owner;
  copied-support tests also exercise the actual `RetainCapture` encoder against
  fixed expectations. No deferred work remains for this facade. Task acceptance
  and completion-candidate verification remain separate delivery decisions.

- `DF-026` Git hardening maintenance: source and provider adapters duplicate
  Git denial settings. No unsafe setting or policy divergence was found;
  each environment deliberately has its own HOME and process defaults. Re-
  entry: when changing Git hardening policy, check both
  `internal/adapters/gittarget/runner.go` and
  `internal/adapters/providercli/live_execution.go` together and verify the
  effective denial settings without merging context-specific environments.

- `DF-027` Unsupported configuration diagnostics: incompatible configuration
  versions fail closed with a generic invalid-YAML reason. The documented
  manual version migration remains valid, but the diagnostic gives little
  help. Re-entry: at the next configuration-version or Doctor-diagnostic
  change, distinguish unsupported versions and point to `mulgae help config`.
  Review compatibility of machine reasons and retain fail-closed admission.

- `DF-028` Load-sensitive protected-directory control: under concurrent
  multi-process `-race` load, the positive control read of `tracked.txt`
  in `TestIntegrationLiveSourceRejectsProtectedGitDirectory/{git,common}`
  intermittently fails with `unsafe_source`. It reproduces at the EPIC-012
  baseline `cf377d4` (three concurrent `-race -count=30` processes, two
  rounds: 5–11 failures per process per round) and on EPIC-013 trees; the
  serialized `make test-int` gate passes. The failure is fail-closed and its
  cause is not established. Re-entry: before changing the protected-directory
  predicate, the reader's stability or namespace checks, or this fixture,
  reproduce with that load recipe, determine whether the positive read's
  precondition races the reader's revalidation or the fixture state, and
  either make the precondition explicit or correct the predicate; never
  loosen the `unsafe_source` rejection.
  TASK-065 also observed the same `common` positive-control failure in a
  serialized race integration run. The test and active source paths were
  unchanged throughout the Epic; two immediate serialized reruns on the
  same candidate passed. The cause remains unknown and this entry stays open.
  Completed [EPIC-025](../roadmap/README.md#epic-025-offline-integration-package-splitting-shared-fixture-binaries-and-bounded-parallelization)
  preserved `Makefile` `test -p 1 ` package serialization across
  `test-unit` and `test-int` (restricting concurrency to bounded intra-package
  `t.Parallel()` under `-parallel 8` on isolated per-test repositories) and
  observed zero `unsafe_source` occurrences during verification;
  because `DF-028` also occurred once serially with an unknown cause,
  `DF-028` remains open as an independent diagnostic track.

- `DF-029` Qualification fakes on worker goroutines: since TASK-058 runs
  distinct-family qualification concurrently, `t.Fatal` calls in existing
  fakes (`familyDerivingQualifier` and `syntheticDerivedFamilyRoute` in
  `internal/app/reviewrun/family_qualification_test.go`, and
  `authorityProbeRunner` in `current_qualifier_test.go`) can run on worker
  goroutines, where they stop only that goroutine; the test still fails,
  but its message can mislead. Re-entry: when these fakes next change,
  report failures through return values checked on the test goroutine.

- `DF-030` Closed by `TASK-098`. Native verification certified ZCode local
  control-plane isolation.
  The workspace profile runs shell-free. The index and commit profiles use the
  shared `B-1` local socket and loopback restrictions. The managed namespace
  guard also blocks projected credential reads by sibling Grok and ZCode panes
  and by peers in another run. The spike and offline Darwin checks cover these
  boundaries with disposable fixtures. The integrated ZCode E2E and serial Git
  requirements check passed. The serial check preserved protected provider
  files and the operator's Herdr session and removed its processes and
  temporary paths. Whole-home comparisons recorded shared host changes.

- `DF-031` Cleanup treats live composites as corrupt:
  `CleanupStore.verifyLiveCleanupSupport`
  (`internal/adapters/filesystem/cleanupstore_darwin.go`) accepts a
  `selective-recovery` support member only when the expected support index is
  v5, but `LiveSupportIndexVersion` (`internal/artifactwire/formats.go`) gives
  v6 for every live composite. Cleanup classifies each committed live
  composite as corrupt ("legacy support index declares selective recovery")
  and keeps it. It fails safe and deletes nothing, but `mulgae clean` never
  plans a live composite. The defect predates EPIC-021; composite run manifest
  v4 behaves as v3 (`TestIntegrationContextRefsCleanPlanning`). Re-entry: the
  next cleanup or live-composite change; a test plans a committed live
  composite as healthy.

- `DF-032` MCP `list_runs` counts non-session entries as omitted:
  `RunSelector.Enumerate`
  (`internal/adapters/filesystem/runselector_darwin.go`) skips only
  `diagnostics` and records every other non-session entry of the publication
  root, such as `config.yaml`, `local.yaml`, `store`, and `exports`, as a
  malformed session. MCP `list_runs` therefore reports an `omitted_count` of
  at least 2 on every initialized project. `runs list` uses its own
  enumeration and counts only malformed or unsafe `s_` and `r_` names.
  Re-entry: the next MCP `list_runs` change; a test expects `omitted_count` 0
  on a freshly initialized project and still counts a malformed `s_` name.

- `DF-033` One unlistable session fails every run resolution:
  `PublicationStore.resolveRunLocked`
  (`internal/adapters/filesystem/publicationstore_darwin.go`) fails when any
  valid `s_` session namespace cannot be listed, for example because it is
  unsafe or vanished. `status`, `inspect` and the other verified reads then
  fail for every run, diagnostic-only runs included, and a diagnostics session
  directory that fails validation fails every diagnostic lookup
  (`diagnosticquery_darwin.go`). `runs list` isolates such a session and keeps
  the other rows, so the two disagree in that state. Re-entry: the next change
  to run resolution; a test makes one session unlistable and reads a run in
  another session successfully.

- `DF-034` Closed by `TASK-123` and `TASK-126` (fixed read-setup CPU budget).
  `TASK-123` replaced eager 118-schema `jschema.Compiler.Compile` and `regexp2`
  compilation in `jsonschema.New` with concurrency-safe on-demand per-schema
  `sync.Once` compilation while retaining eager catalog integrity, strict JSON
  decoding, Draft 2020-12 `$schema`/`$id`/local-`$ref`/format verification, and
  bidirectional 118-pair validation. `TASK-126` re-ran
  `TestReadCostMeasurement` (`-tags readcost`, 30 samples after 5 warm-ups on
  Apple M5 Pro, macOS 27.0.1, shared load average 7.6–17.4): total fixed
  per-process read CPU (`runs list` without `.mulgae`) dropped from
  `1,227 ms` p50 / `1,749 ms` p95 to `168.9 ms` p50 / `183.1 ms` p95
  (`-86.2%`; wall `119.4 / 140.1 ms`). Default `runs list --limit 20` is now
  within the `600 ms` observer budget at Population A (`N = 120`:
  `253.2 / 289.5 ms`), Population B (`N = 1,120`: `306.8 / 373.2 ms`,
  extrapolated crossing `N ≈ 3,831`), cursor pages (`394.3 / 473.5 ms` A;
  `490.6 / 576.9 ms` B), and lineage `C runs list --limit 100`
  (`267.4 / 303.9 ms`, down from `1,618 ms` p95). Recorded residuals exceeding
  the `200 ms` `status` / `600 ms` `runs list` budgets under shared-host load:
  four of six `status --run` p50 cases (`206.2`–`256.8 ms`; p95 up to
  `298.7 ms`; only Population A committed `196.2 ms` and running `198.8 ms`
  are `<= 200 ms` at p50; live composite exits `0`), `runs list --limit 100`
  (`1,110.8 / 1,377.6 ms` A; `1,144.2 / 1,256.5 ms` B), and non-matching
  `runs list --context-ref` (`1,464.8 / 2,021.9 ms` A; `1,619.5 / 1,734.9 ms`
  B), reflecting ~`169 ms` remaining fixed process startup CPU plus per-row
  verified reads (`10.7 ms/row`). Re-enter only if observer telemetry requires
  stricter `status` p95 or high-limit/full-scan listing headroom
  ([Cockpit observation read cost](../implementation-tips/README.md#cockpit-observation-read-cost)).

- `DF-035` Repeated recovery read for unpublished rows: for a `not_published`
  row with retained recovery, `Service.ReadRunListing`
  (`internal/app/query/run_listing.go`) calls `ReadFailedRunRecovery` to take
  `run_type` and roles, after `statusWithin` already read the same snapshot
  through `readRecoveryStatus` (`internal/app/query/service.go`,
  `recovery.go`). Both reads run under the same hold, so the result is
  correct; the cost is one extra verified recovery read per such row.
  Re-entry: the next run-listing change or a read-cost item for listing rows;
  a test counts one recovery read per row.

- `DF-036` Provider timeouts do not name the startup deadline: the Herdr
  runner (`internal/adapters/herdr/runner_darwin.go`) sets one `timedOut`
  flag when either the carved `StartupTimeout` or the total budget expires,
  so both surface as termination `timed_out` and cause `provider_timed_out`.
  Run evidence cannot tell a companion that missed its startup budget from a
  provider that was slow after it started. The EPIC-021 closeout gate found
  this on 2026-12-14 (two `make test` runs and a diagnostic run): the
  20-second ZCode startup timeouts there read as plain provider timeouts and
  were identified only from their timing and a diagnostic run. `TASK-120`
  raised the budget, which removes the observed failures, and current
  acceptance does not depend on the failure reason.
  Re-entry: the next change to terminal timeout classification or provider
  failure diagnostics; a test expires the startup deadline and finds it named
  in the runtime diagnostic.

- `DF-037` Closed by `TASK-126`. Removed `t.Setenv("MULGAE_E2E_PROJECT_ROOT", "")`
  from `test/e2e/live_zcode_certification_test.go` and
  `test/e2e/live_coordination_test.go`, extracted shared
  `prepareLiveScenarioRepositoryRoot` backed by `allocateLiveScenarioProjectRoot`
  (atomic sequential prefix + sanitized test name, mode `0700`,
  `EvalSymlinks`-canonicalized under `MULGAE_E2E_PROJECT_ROOT` when set or
  under `os.MkdirTemp` cleaned up only when `!t.Failed()` and logged on
  failure), isolated `TestE2EZCodeIndexRequirementsInheritSessionSettings` onto
  a minimal 3-line `--stage` `index_marker.go` fixture with an unstaged
  worktree decoy and non-leaking `--objective`, decoded requirement `reason`
  plus `structured_extraction_status`, `limitations`, and `role_outcomes`, and
  added the credential- and prose-screened `.mulgae/` failure-diagnostic
  summarizer (`summarizeLiveFailureDiagnostics`, verified offline by
  `TestLiveScenarioProjectRootAllocation` and
  `TestLiveFailureDiagnosticsSummarizer`). Certified live in `gaori run e2e`
  (`make test-e2e`, run `20261221T205011`, `1,011.8s`, exit `0`;
  `TestE2EZCodeIndexRequirementsInheritSessionSettings` passed in `446.52s` on
  attempt 1/1 under `08-TestE2EZCodeIndexRequirementsInheritSessionSettings`).
  No deferred work remains.

- `DF-038` Simplify `mulgae clean` to directory-level runtime cleanup:
  `mulgae clean` currently parses and validates versioned publication manifest
  schemas (`v7`/`v4`) before admitting a run directory for deletion
  (`internal/adapters/filesystem/cleanupstore_darwin.go` +
  `internal/app/clean/planner.go`), so unrecognized pre-`v7`/`v4` and
  retired-provider run directories are classified as `corrupt` (`ReasonCorrupt`)
  and protected permanently instead of being reclaimed. Re-entry: replace
  version-gated manifest parsing in `cleanupstore_darwin.go` with
  directory-level cleanup of `.mulgae/` runtime directories checking only
  minimal required safety metadata (active/pinned-run and coordination-lock/drain
  protection, symlink-free `O_NOFOLLOW` removal) without reintroducing legacy
  schema parsers.

Promote an epic-sized finding to a TODO candidate or an adopted roadmap work
unit. Do not use this index as a second roadmap or status authority.
