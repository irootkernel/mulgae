# EPIC-026: Runtime slimming, legacy purge, and same-UID trust-boundary realignment

Status: Adopted temporary execution dossier (`Detailed SOT` for
[EPIC-026](../roadmap/README.md#epic-026-runtime-slimming-legacy-purge-and-same-uid-trust-boundary-realignment);
retire at Epic closeout after promoting durable outcomes to canonical specs,
architecture, and ADRs).

Design Decision:
[Runtime slimming, legacy purge, and same-UID trust-boundary realignment](../architecture-decision-records/runtime-slimming-and-same-uid-trust-boundary.md)

Depends on: completed `EPIC-025` (`19f54c3`) and baseline stabilization commit
`6f188b8` (`[FIX] Stabilize Grok 2.0.25 runtime, jsonschema regex timeout, and test contract`).

## 1. Baseline diagnosis and quantitative targets

At commit `6f188b8`, Mulgae carries five generations of accumulated scaffolding:

| Metric | Baseline (`6f188b8`) | Post-`EPIC-026` target | Structural driver |
|---|---:|---:|---|
| Go files (`internal` + `test`) | 888 | ~420–500 | Delete captured/historical/protocol packages & redundant test files |
| Production Go (`internal`, non-test) | 155,438 LOC | ~55,000–65,000 LOC | Thin `ports`, single-manifest store, 2-provider terminal-only runtime, same-UID file ops |
| Test Go (`internal` + `test`) | 200,397 LOC | ~75,000–90,000 LOC | Delete historical corpus, `P0/P1/P2` journal & errno fault matrices; keep contract & kernel gates |
| Embedded JSON Schemas (`*.schema.json`) | 118 | 44 | Delete 74 superseded (`v1..v26`) and captured-era schemas + paired examples |
| Credential-root hardlink traversal per pane | `SYS_GETATTRLISTBULK` recursive walk (up to 13–15x/run) | 0 syscalls (`0ms`) | Enforce solely in kernel Seatbelt `(deny file-read* file-write* file-link (subpath ...))` |
| Live LLM qualification turns per `mulgae review` | 1–2 live LLM turns (`15–90s` before role dispatch) | 0 live LLM turns (`< 100ms` offline admission) | Move live synthetic `QualifyCurrent` probe exclusively to `mulgae heartbeat --authorize-live-request` |

## 2. Non-negotiable preserved contracts (must not break)

Every Task in `EPIC-026` must preserve 100% of active external contracts:

1. **CLI Surface & Exit Semantics**: All active subcommands (`init`, `doctor`,
   `providers`, `heartbeat`, `config`, `context`, `review` including
   `--preflight`, `--resume-run`, `--requirements`, `--context-ref`, and
   `AQUARIUM_CONTEXT`, `runs list`, `status`, `inspect`, `findings`,
   `read-finding`, `read-report`, `excerpt`, `report`, `export`, `clean`,
   `schema`, `help`, `version`) and exit codes (`0, 1, 2, 4, 7, 8, 9, 10`),
   emitting `mulgae-command-result.v27`, `mulgae-doctor-result.v9`,
   `mulgae-provider-heartbeat-result.v6`, and `mulgae-review-preflight.v14`.
2. **Attached Stdio MCP Surface**: All 10 tools (`preflight_review`,
   `run_review`, `start_review`, `await_review`, `cancel_review`, `list_runs`,
   `get_context`, `get_run`, `inspect_review`, `list_findings`), protocol
   negotiation (`2026-07-28`, `2025-11-25`, `2025-06-18`), `mulgae-mcp-tool-result.v1`,
   and chunked `mulgae://` resource templates (`report`, `detail`, `evidence`,
   `source-image`, `requirements`). External MCP client verification
   (`make test-mcp-clients` against Codex CLI and Claude Code) stays intact.
3. **Gul Cockpit Observation & Handshake (`EPIC-021`)**: `--output aquarium-json`
   across all 7 reads (`mulgae.runs-list/v1`, `mulgae.run-status/v1`,
   `mulgae.review-inspection/v1`, `mulgae.review-findings/v1`,
   `mulgae.finding-content/v1`, `mulgae.report-content/v1`,
   `mulgae.project-context/v1`), `mulgae.error/v1`, `version --json`
   (`mulgae-version-handshake.v1` with 7 `read_schemas[]` and the **static
   14-code `errors[]` table** in `observation_errors.go`—retaining the static
   `retired_provider_artifact` table row so Gul's `COC-004` handshake remains
   byte-compatible), and `COC-S01`..`COC-S05` remote-allowlist/context-ref
   isolation.
4. **Wire Compatibility for `failed_run_recovery` & `requirements-read`**:
   `mulgae-command-result.v27`, `mulgae.run-status/v1`, and
   `mulgae.review-inspection/v1` require the 7-field `failed_run_recovery`
   object, and `command-result.v27` embeds `mulgae-requirements-read.v1` for
   ordinary live publications and `mulgae-requirements-read.v2` for live
   selective-resume composites. Both `requirements-read.v1` and `v2` stay in
   the 44-schema catalog, and `status`/`inspect`/`get_run` populate
   `failed_run_recovery` directly as the deterministic live-era unavailable
   value (`available: false`, null source fields, empty arrays,
   `unavailable_reason: "published_review" | "publication_in_progress" |
   "source_not_retained"`) without retaining `internal/app/recovery` or
   `mulgae-run-recovery.v1`.
5. **Haepari Coordination & Attribution (`EPIC-016`, `EPIC-022`)**: Owned and
   borrowed (`HAEPARI_LOCK_GRANT`) `mulgae-review` advisory lock coordination
   and capability-gated `attribution/v1` (`mulgae-haepari-lock-intent.v4`).
6. **Grok 2.0.25 & ZCode `herdr-core` Security & Runtime (`6f188b8`)**:
   Preserve `__mulgae_paneexec_v1`, `PaneTTY` `{0,1,2}` FD isolation, `TIOCSTI`
   denial, Seatbelt read-only source/Git mounts, `CredentialRoots` and
   `ControlPlaneRoots` kernel denials (keeping defense-in-depth path literals
   for `~/.ssh`, `~/.aws`, `~/Library/Keychains`, `~/.zcode`, `~/.grok`,
   `~/.codex`, `~/.gemini`, `~/.cursor`, `~/.config/cursor`, `~/.claude`,
   `~/.config/herdr*`, `~/.local/state`), `B-1` five-control `BashGate` on Git
   index/commit reviews, Grok 2.x unified Mach-O `GROK_AGENT_HOST_SOCKET` +
   offline pre-unpacked `GROK_AGENT_HOST_RUNTIME_DIR` +
   `drainGrokAgentHostDaemon`, `herdr-zcode` 20-file digest +
   `prepare-isolated` single-use auth consumption, and `jsonschema`
   `matchECMAWithRetry` regex timeout protection.

## 3. Exact 118-schema disposition matrix (`TASK-132`)

### Retain 44 active current-era schemas (and paired valid examples)

- **CLI, MCP & Lifecycle Envelopes (7)**: `mulgae-command-result.v27`,
  `mulgae-doctor-result.v9`, `mulgae-provider-heartbeat-result.v6`,
  `mulgae-review-preflight.v14`, `mulgae-clean-plan.v1`,
  `mulgae-export-manifest.v2`, `mulgae-mcp-tool-result.v1`.
- **Cockpit Observation & Handshake (9)**: `mulgae-error.v1`,
  `mulgae-finding-content.v1`, `mulgae-project-context.v1`,
  `mulgae-report-content.v1`, `mulgae-review-findings.v1`,
  `mulgae-review-inspection.v1`, `mulgae-run-status.v1`,
  `mulgae-runs-list.v1`, `mulgae-version-handshake.v1`.
- **Ordinary Live Publication & Runtime Status (6)**:
  `mulgae-review-artifact.v6`, `mulgae-run-manifest.v7`,
  `mulgae-run-support-index.v5`, `mulgae-selective-recovery.v1`,
  `mulgae-publication-receipt.v2`, `mulgae-runtime-run-status.v5`.
- **Live Selective-Resume Composite (5)**:
  `mulgae-composite-review-artifact.v3`, `mulgae-composite-run-manifest.v4`,
  `mulgae-run-support-index.v6`, `mulgae-selective-recovery.v2`,
  `mulgae-publication-receipt.v3`.
- **Cursors & Requirements Assessment (8)**: `mulgae-finding-cursor.v1`,
  `mulgae-requirements-cursor.v1`, `mulgae-requirements-input.v1`,
  `mulgae-requirements-read.v1`, `mulgae-requirements-read.v2`,
  `mulgae-requirements-support.v1`, `mulgae-requirement-content.v1`,
  `mulgae-provider-requirements.v1`.
- **Provider Wire/Validation, Repair & Catalog/Evidence (9)**:
  `mulgae-provider-review-wire.v1`, `mulgae-provider-review-wire.v2`,
  `mulgae-provider-review-output.v1`, `mulgae-provider-review-output.v2`,
  `mulgae-provider-review-output.v3`, `mulgae-repair-patch.v1`,
  `mulgae-file-catalog.v1`, `mulgae-platform-contract-evidence.v1`,
  `mulgae-provider-contract-evidence.v4`.

### Delete 74 superseded and captured-era schemas (and paired examples)

- `mulgae-command-result.v5` through `v26` (**22**)
- `mulgae-review-preflight.v3` through `v13` (**11**)
- `mulgae-doctor-result.v2` through `v8` (**7**)
- `mulgae-provider-heartbeat-result.v1` through `v5` (**5**)
- `mulgae-provider-contract-evidence.v2` and `v3` (**2**)
- `mulgae-review-artifact.v1` through `v5` (**5**)
- `mulgae-run-manifest.v1` through `v6` (**6**)
- `mulgae-composite-review-artifact.v1` and `v2` (**2**)
- `mulgae-composite-run-manifest.v1` through `v3` (**3**)
- `mulgae-composite-support.v1` (**1**)
- `mulgae-capture-manifest.v1` (**1**)
- `mulgae-export-manifest.v1` (**1**)
- `mulgae-publication-receipt.v1` (**1**)
- `mulgae-run-support-index.v4` (**1**)
- `mulgae-runtime-run-status.v4` (**1**)
- `mulgae-run-recovery.v1` (**1**)
- `mulgae-provider-followup-output.v1` (**1**)
- `mulgae-repair-request.v1` (**1**)
- `mulgae-validation-receipt.v1` (**1**)
- `mulgae-validation-result.v1` (**1**)

(`44 retained + 74 deleted = 118` total schemas.)

## 4. Verification discipline during execution (`TESTING.md` stage contract)

Note: `make test-offline` and `gaori run offline` were retired in `6f188b8`
(`TESTING.md` and `TestGaoriTesterYAMLContractAndTimeoutHierarchy` in
`internal/architecture/guardrails_test.go` forbid `offline` / `test-offline`).

- **During individual Tasks (`TASK-132` through `TASK-135`)**: Use fast
  compile-and-focus loops (`./dev go build ./...`, `./dev go test -race -count=1`
  on the modified packages plus `./internal/architecture`, `make fmt-check`, and
  `git diff --check`) rather than running 30-minute full suites after every
  edit. Run `make test-prepare` at each Task boundary to prove generator
  idempotence, `golangci-lint` (`0` issues), and architecture/guardrail checks.
- **At final integrated certification (`TASK-136`)**: Run the canonical
  stage hierarchy (`make test-prepare`, `make test-unit`, `make test-int`,
  `make test-release`), tagged `go vet` matrices, `make test-vm-contract`,
  `make test-vm-driver-compile`, and Master-authorized live/external gates
  (`make test-herdr`, `make test-e2e`, `make test-grok`, `make test-mcp-clients`).

## 5. Sequential task breakdown (`TASK-132` through `TASK-136`)

Execute Tasks strictly in sequential order; each Task leaves the tree compiling
cleanly and passing `make test-prepare` plus its owning package `-race` suites.

### TASK-132: Clean-break legacy era, retired provider, and 74-schema purge

- **Goal**: Purge all captured-era packages, historical artifact readers,
  retired review provider remnants (`agy`, `codex`, `cursor`, `kimi`), and 74
  superseded/captured JSON Schema pairs so only active live/selective-resume
  contracts and the two review providers (`zcode`, `grok`) remain.
- **Primary changes**:
  - Delete `internal/app/capture`, `internal/app/compositesupport`,
    `internal/app/recovery`, `internal/app/validation/followup.go`,
    `internal/adapters/gittarget/capture.go`,
    `internal/builtin/generate_portfolio_contracts.go`, and
    `internal/testsupport/historical` (including `testdata/corpus.json` and
    `testdata/bytes/*`).
  - Delete retired provider constants, config tombstones, lineage retirement
    walks (`internal/app/query/retirement.go`), and retired-provider read tests
    (`agy_read_test.go`, etc.) across `domain`, `config`, `ports`, `publication`,
    `query`, `report`, `clean`, `export`, and `entrypoint/mulgae`. Keep only
    `zcode` and `grok` as `domain.ProviderFamily` values (retaining the static
    `retired_provider_artifact` row in `observation_errors.go` for `version
    --json` handshake compatibility).
  - Replace `query`/`runstatus` `ReadFailedRunRecovery` delegation with the
    direct live-era `failed_run_recovery` unavailable wire struct (`available:
    false`, `unavailable_reason: "published_review" | "publication_in_progress"
    | "source_not_retained"`).
  - Delete the 74 superseded/captured schema and example pairs from
    `internal/builtin/assets/{schemas,examples}/`, update `schemas/README.md`,
    `pairs_test.go`, `catalog_test.go`, and `builtin` catalog generation so
    `./dev go generate ./internal/app/init && ./dev go generate ./internal/builtin`
    is double-run idempotent over the exact **44 active schemas**.
  - Retire `docs/architecture-decision-records/{cursor-acp-transport,codex-app-server-transport,agy-stream-json-transport,zcode-app-server-transport}.md`
    and update historical links in `docs/architecture-decision-records/README.md`
    and `docs/roadmap/README.md` so `TestMarkdownLinksAndAnchors` passes with 0
    broken links.
- **Negative controls & verification**:
  - Verify all 44 active schema/example pairs compile and validate under
    `internal/adapters/jsonschema` and `internal/builtin`.
  - Confirm `Config v5` rejects `providers.agy`, `providers.codex`,
    `providers.cursor`, and `providers.kimi` cleanly at YAML/provider admission
    (exit 2).
  - Confirm `version --json` and `--output aquarium-json` schemas pass
    `TestIntegrationIsolatedReleaseFixtureObservationMode` and
    `internal/architecture` (`make test-prepare`).

### TASK-133: Zero-traversal Seatbelt boundary, `heartbeat`-only live probes, and dead-transport removal

- **Goal**: Eliminate `mulgae review` pre-dispatch bottlenecks (`SYS_GETATTRLISTBULK`
  credential-root walks and per-review live LLM qualification turns) and remove
  dead non-terminal process/materializer machinery while keeping kernel Seatbelt
  and Grok 2.x / ZCode `herdr-core` security intact.
- **Primary changes**:
  - In `internal/adapters/process/live_boundary_darwin.go`, delete
    `validateLiveRootFileLinksBatch` and `inspectLiveRootDirectoryBulk`
    (keeping `CredentialRoots`, `ControlPlaneRoots`, secret-root/ancestor
    Seatbelt subpaths/literals, `B-1` `BashGate` `process-exec` and network
    denials, and `6f188b8` Grok 2.x `GROK_AGENT_HOST_SOCKET` /
    `GROK_AGENT_HOST_RUNTIME_DIR` rules untouched).
  - Delete dead non-terminal conversation execution (`Runner.Converse` in
    `internal/adapters/process/conversation_darwin.go`, `ProviderPacketChannelProtocol`,
    `ProviderSessionExchange`, and AGY-only `OwnedPTY` Seatbelt clauses) so
    `ProviderPacketChannelTerminal` + offline utility execution (`--version`,
    `prepare-isolated`, Grok runtime pre-unpack) are the only process modes.
  - Delete `internal/adapters/workspace/materializer_darwin.go` (1,473 LOC);
    replace `heartbeat`'s synthetic probe scratch directory with standard
    `os.MkdirTemp` (`0700`) + `defer os.RemoveAll`.
  - Decouple live LLM qualification (`QualifyCurrent` -> `probe.json`) from
    `mulgae review` (`internal/app/reviewrun` + `internal/adapters/providercli`):
    replace pre-review live LLM probing with fast offline route admission
    (verified executable/`herdr-core`/`herdr-zcode` package identity, version
    floor check, and credential presence/Desktop `prepare-isolated` readiness,
    preserving zero-attempt `qualification_blocks` and partial peer execution
    when one family fails offline admission). Keep live synthetic LLM probing
    (`current-qualification-fixture-v4`) exclusively in `mulgae heartbeat
    --provider <zcode|grok> --authorize-live-request`.
- **Negative controls & verification**:
  - Real Darwin Seatbelt kernel probes (`internal/adapters/process` and
    `internal/adapters/providercli`) prove `EPERM` on `CredentialRoots`
    (`~/.zcode`, `~/.grok`, `~/.ssh`, `Keychains`, `~/.codex`, `~/.gemini`,
    `~/.cursor`), `ControlPlaneRoots`, workspace/Git writes, `TIOCSTI`, and
    `B-1` `BashGate` escape attempts, with zero pre-launch credential-tree
    traversal.
  - Focused `reviewrun`, `providercli`, `composition`, and
    `test/integration/qualification` `-race` tests confirm zero `probe.json`
    invocations during `mulgae review`, preserved offline `qualification_blocks`
    partial-run behavior, and full live synthetic probe execution on
    `mulgae heartbeat --authorize-live-request`.

### TASK-134: Same-UID filesystem simplification and single-manifest atomic publication

- **Goal**: Replace same-UID userspace TOCTOU theater and the `P0/P1/P2`
  journal + `.mulgae/store/epochs/` engine with standard atomic file operations
  and a single atomic `manifest.json` commit boundary.
- **Primary changes**:
  - Simplify `internal/adapters/filesystem` (`publicationstore_darwin.go`,
    `cleanupstore_darwin.go`, `resume_pins_darwin.go`,
    `coordination_intent_darwin.go`, `diagnosticstore_darwin.go`,
    `securewriter.go`) and `internal/adapters/environment` (`freezeStartupPath`
    same-UID descriptor replay): keep project-relative path confinement,
    symlink/special-file rejection on reviewed repository targets, secret
    redaction in `securewriter.go`, and `flock` serialization on `store.lock` /
    `owner.lock`, while replacing multi-hop parent-FD `F_GETPATH` reopen loops
    on trusted local paths with `filepath.EvalSymlinks`, `0700`/`0600`
    permissions, and atomic `write-temp -> fsync -> rename`.
  - Simplify `internal/app/publication` and `PublicationStore` from `P0/P1/P2`
    journals (`publication/journal.json`, `validation/final-candidate.json`,
    `store/epochs/epoch_*.json`, and dual preflight-vs-issued double candidate
    binding) to single-pass support assembly and atomic `manifest.json`
    installation under `store.lock`:
    1. Write immutable support artifacts, role reports, excerpts,
       `support/index.json`, and `review_<uuidv7>.json`.
    2. Validate `review_<uuidv7>.json` and `manifest.json` once against their
       active schemas (`v6`/`v7` ordinary; `v3`/`v4` live composite).
    3. Atomically write, `fsync`, and `rename` `manifest.json` (recording a
       monotonic epoch integer without a separate `store/epochs/` directory
       tree) and settle any live selective-resume parent pin.
  - Align `query`, `runstatus` (`runs list`), `clean`, and `export` with
    manifest-presence commit authority (keeping `publication_receipt.v2` / `v3`
    digests and CLI/MCP/Gul wire projections unchanged).
- **Negative controls & verification**:
  - Concurrent read/write/list/clean `-race` tests under `filesystem`,
    `publication`, `query`, `runstatus`, and `test/integration/{recovery,cockpit}`
    prove atomic visibility (a run without `manifest.json` is never observed as
    committed and is safely cleaned when inactive; committed ordinary and
    `--resume-run` live composite runs preserve receipt verification, parent-pin
    protection, findings/report/evidence/raster reads, and redacted exports).

### TASK-135: Thin `internal/ports`, single-pass validation, and application layer slimming

- **Goal**: Collapse proof-carrying port ceremony (`15,897 LOC` -> `~2,000 LOC`),
  remove redundant JSON re-validation and English NLP prose heuristics, and
  consolidate oversized application/entrypoint files.
- **Primary changes**:
  - Slim `internal/ports` to consumer-focused interfaces and plain value types:
    remove constructor proof-bit wrappers, disabled atomic test-counter hooks,
    and deep-copy observation getters that duplicate types across `domain`,
    `ports`, and `artifactwire`.
  - Streamline `internal/app/validation` (`review.go`, `provider_requirements.go`,
    `repair.go`): parse and schema-validate provider structured output once at
    the adapter/validator boundary while keeping closed Mulgae-owned field
    stripping, protected-key `security_violation` precedence, per-item
    requirement isolation, all-or-nothing finding transcription verification,
    and exact-evidence constrained repair intact.
  - In `internal/app/prompt/compiler.go`, remove `looksLikeImperativeProse` and
    English word-list objective linting while preserving UTF-8 validity, single-line
    control-character checks, CLI `12,000`-byte / MCP `4,096`-byte caps, and
    untrusted data framing in prompt templates.
  - Consolidate boilerplate across `internal/app/{review,reviewrun,query}` and
    `internal/entrypoint/{mulgae,mcp}` while keeping `internal/architecture`
    dependency-direction and CLI/MCP import-isolation guards green.
- **Negative controls & verification**:
  - Verify `internal/ports` LOC target (`<= 2,500` non-test LOC), full
    `internal/architecture` dependency guards, protected-key injection
    rejection, citation-fault vs. source-drift separation, and CLI/MCP
    objective limit parity under `-race`.

### TASK-136: Proportional test-suite realignment, canonical docs reconciliation, and integrated certification

- **Goal**: Complete the test-suite slimming (`~200K LOC` -> `~75K–90K LOC`),
  promote all `EPIC-026` planned sections in canonical docs to current shipped
  authority, and certify the integrated candidate across all deterministic,
  release, VM-contract, MCP-client, and live `zcode`/`grok` gates.
- **Primary changes**:
  - Audit remaining unit and integration tests across `internal/**` and
    `test/integration/*`: remove duplicate white-box fault-injection tests and
    obsolete adapters/fakes while ensuring every retained CLI command, MCP tool,
    exit code, selective-resume flow, Gul `--output aquarium-json` read/handshake
    check (`COC-001`..`COC-009`, `COC-S01`..`COC-S05`), Haepari lock attribution
    flow, and Seatbelt kernel boundary has clear, fast deterministic coverage.
  - Reconcile canonical documentation (`docs/specs/{contracts,security,live-workspace-and-git-review,review-completeness-and-iteration,verified-review-contracts}.md`,
    `docs/architecture/README.md`, `docs/architecture-decision-records/{README,final-provider-portfolio,runtime-slimming-and-same-uid-trust-boundary}.md`,
    `docs/gating-rules.md`, `docs/implementation-tips/{README,development-verification}.md`,
    `internal/builtin/assets/help/*.md` with double-idempotent checksums,
    `README.md`, `skills/use-mulgae/**`, and `CHANGELOG.md`).
  - Record final LOC, schema count, and matched before/after stage and live-run
    startup timings; retire this dossier and its `docs/todo/README.md` entry in
    the closeout diff after verification.
- **Certification gates**:
  - Deterministic & release stages: `make test-prepare`, `make test-unit`,
    `make test-int`, `make test-release`, `-tags readcost`, all active build-tag
    `go vet` matrices, `make test-vm-driver-compile`, and `make test-vm-contract`.
  - Live & external client stages (with Master authorization where required by
    live-provider policy): `make test-herdr`, `make test-e2e` (live ZCode),
    `make test-grok` (live Grok 2.x), and `make test-mcp-clients` (Codex CLI and
    Claude Code), verifying untouched host credentials and operator `default`
    `herdr-core` session.
