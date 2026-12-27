# Runtime slimming, legacy purge, and same-UID trust-boundary realignment

Status: Accepted

Roadmap: [EPIC-026](../roadmap/README.md#epic-026-runtime-slimming-legacy-purge-and-same-uid-trust-boundary-realignment) (`TASK-132` through `TASK-136`)

## Context

Mulgae was one of the earliest tools built in Aquarium. Across 25 completed
Epics—spanning captured-source snapshots, five review provider transports
(`zcode`, `grok`, `codex`, `cursor`, `agy`, plus `kimi`), 27 command-result
envelope revisions, live workspace and Git review, selective composite
recovery, Haepari lock coordination, and Gul cockpit observation—each migration
layered new abstractions, defensive checks, and historical readers on top of
prior eras without retiring superseded machinery.

At baseline commit `6f188b8`, Mulgae comprises **888 Go files** (**155,438 LOC**
of production Go and **200,397 LOC** of tests; **355,835 LOC** total) plus
**7.6 MiB** (**274,716 lines**) of embedded assets across **118 JSON Schemas**
and **121 examples**—to orchestrate two local terminal CLI providers (`zcode`
and `grok`) and verify their review reports.

Architectural audit identified five structural causes of runtime latency,
systemic fragility, and maintenance overhead:

1. **Misplaced same-UID kernel/TOCTOU theater and recursive credential-root
   walks**: Mulgae runs as a local CLI/MCP process under the operator's own
   macOS UID, yet defends against concurrent symlink/hardlink/FIFO swaps inside
   same-UID directories (`~/.mulgae`, `.mulgae/`, `PATH`, `~/.grok`, `~/.zcode`,
   `~/.codex`, `~/.gemini`, `~/.cursor`, `~/.config/cursor`) using `O_NOFOLLOW`
   parent-FD walks, `(dev, ino, btime)` re-verification, and recursive
   `SYS_GETATTRLISTBULK` hardlink scans (`validateLiveRootFileLinksBatch` /
   `inspectLiveRootDirectoryBulk`). Because `compileLiveBoundaryProfile` runs on
   every pane launch (qualification probes, up to 7 initial roles, and up to 7
   extraction/repair follow-ups), a single review recursively traverses hundreds
   of thousands of local files under provider home directories up to 13–15 times
   even though macOS Seatbelt already enforces `(deny file-read* file-write*
   file-link (subpath ...))` in the kernel with zero disk I/O.
2. **Uncached live LLM qualification probes before every `mulgae review`**:
   `reviewrun/qualifier.go` (`QualifiedRunFactory`) has no cache and launches a
   full `herdr-core` terminal LLM session (`QualifyCurrent` -> `probe.json`) per
   configured provider family before every `mulgae review`, burning 15–90s of
   wall-clock startup latency (forcing `TASK-120` to raise ZCode's startup
   carve to 120s/90s) and consuming provider tokens before review prompts even
   dispatch.
3. **Accumulated multi-era baggage, retired provider tombstones, and dead
   protocol transports**: Both active review providers (`zcode` and `grok`) run
   exclusively on `ProviderPacketChannelTerminal` (`herdr-core`). Yet the
   codebase retains `Runner.Converse` (`process/conversation_darwin.go`, zero
   production callers), AGY-only `OwnedPTY` Seatbelt logic,
   `workspace/materializer_darwin.go` (1,473 LOC with a 17-stage cleanup state
   machine used only by synthetic qualification fixtures), captured-era source
   and composite packages (`internal/app/capture`,
   `internal/app/compositesupport`, `internal/app/recovery`,
   `internal/app/validation/followup.go`, `gittarget/capture.go`,
   `internal/testsupport/historical`), retired-provider lineage scanners
   (`query/retirement.go`), and **74 superseded/historical JSON Schema pairs**.
4. **Heavyweight storage and proof-carrying port ceremony**: `internal/ports`
   has grown to **15,897 LOC** (value-wrapper types carrying unexported
   constructor proof bits and deep-copy getters across trusted internal
   packages). `PublicationStore` (`filesystem/publicationstore_darwin.go`,
   4,569 LOC) implements a three-phase `P0/P1/P2` crash-recovery journal,
   `validation/final-candidate.json`, and `.mulgae/store/epochs/` directory
   streaming when atomic `temp + fsync + rename` of `manifest.json` under
   `store.lock` provides single-point local commit durability. Meanwhile,
   `validation` re-parses and re-validates JSON wire payloads multiple times
   and runs brittle English prose heuristics (`looksLikeImperativeProse`) over
   objective strings.
5. **Inverted test weight and self-reinforcing review dynamics**: At **200,397
   LOC** of tests—dominated by multi-step syscall/errno fault injection,
   `P0/P1/P2` journal interruption matrices, and frozen historical corpora—test
   suites take tens of minutes to compile and execute, while external AI review
   rounds repeatedly demanded speculative same-UID defensive hardening that
   further expanded the codebase.

## Decision

Mulgae adopts a clean-break internal architectural realignment (**EPIC-026**)
governed by five durable principles while preserving **100% of active external
CLI, MCP, Gul cockpit observation, and Haepari coordination contracts**:

### 1. Explicit trust boundary: same-UID local host vs. untrusted model/Seatbelt boundaries

- **Trusted same-UID local environment**: The operator's local filesystem
  (`PATH`, `~/.local`, `~/.mulgae/home`, `.mulgae/` storage, and installed
  provider homes) operates within the same macOS UID as Mulgae. Same-UID
  processes already possess kernel permission to `ptrace`, signal, or modify
  user files directly; userspace `O_NOFOLLOW` descriptor-chain replays,
  `(dev, ino, btime)` re-checks on Mulgae's own internal files, and pre-launch
  filesystem hardlink crawls provide no real security boundary against a
  same-UID attacker and are retired in favor of standard canonical path
  resolution (`filepath.EvalSymlinks`), `0700`/`0600` creation modes, and
  atomic `write-temp -> fsync -> rename` file replacement.
- **Untrusted external boundaries (strictly enforced)**:
  1. **Sandboxed provider subprocesses**: Outer macOS Seatbelt confinement via
     `__mulgae_paneexec_v1`, `PaneTTY` FD `{0,1,2}` isolation, `TIOCSTI`
     denial, read-only workspace/Git mounts, disposable provider namespaces
     (`HOME`, `GROK_HOME`, `prepare-isolated` single-use auth consumption),
     kernel `CredentialRoots` and `ControlPlaneRoots` subpaths/sockets denials,
     purpose-scoped shell-free tools on workspace/extraction, and all five
     `B-1` `BashGate` controls on index/commit Git reviews (including Grok 2.x
     `GROK_AGENT_HOST_SOCKET` and offline pre-unpacked
     `GROK_AGENT_HOST_RUNTIME_DIR` support landed in `6f188b8`) remain
     **mandatory and unweakened**.
  2. **Reviewed repository content and Git configuration**: Closed data-only
     Git config allowlisting (blocking `fsmonitor`, hooks, external diff,
     textconv, and filter execution), project-relative path confinement,
     symlink/special-file source rejection, and prompt-injection framing remain
     mandatory.
  3. **Model-authored outputs and public/remote projections**: Closed
     Mulgae-owned field stripping and trusted identity injection, verbatim
     source-side evidence verification, credential/secret redaction on
     diagnostics and exports, and `COC-S01`..`COC-S05` model-facing vs.
     cockpit-observation `context_refs` separation remain mandatory.

### 2. Zero-traversal Seatbelt credential protection and `heartbeat`-only live probes

- **Delete recursive credential-root hardlink scanning**: Remove
  `validateLiveRootFileLinksBatch` and `inspectLiveRootDirectoryBulk` from
  `internal/adapters/process/live_boundary_darwin.go`. Kernel Seatbelt
  `(deny file-read* file-write* file-link (subpath ...))` and outbound
  Unix-socket rules enforce credential-root isolation directly at open/link
  time with `0ms` pre-launch disk I/O, while `B-1` `ReadOnlyRoots`,
  `WritableRoot`, and `RuntimeTempRoot` `process-exec` denials continue to
  block copied binary execution.
- **Decouple live LLM qualification probes from `mulgae review`**: `mulgae
  review` (CLI and MCP `run_review` / `start_review`) no longer runs a live
  synthetic LLM turn (`QualifyCurrent` -> `probe.json`) before dispatching
  roles. Pre-dispatch admission performs fast offline executable, companion
  package, Desktop/account (`prepare-isolated` / `.grok/auth.json` stat), and
  version verification in milliseconds, then dispatches role prompts directly
  (classifying runtime auth, quota, rate-limit, model-selection, or unavailability
  outcomes from the real review invocation itself, preserving partial peer
  publication and `qualification_blocks` wire compatibility for offline
  pre-dispatch blocks). Live synthetic LLM readiness probing (`fixture.go` `v4`)
  is retained exclusively in `mulgae heartbeat --provider <zcode|grok>
  --authorize-live-request`.

### 3. Clean-break two-provider (`zcode`, `grok`) and current-era schema cutover

- **Active review providers only**: `zcode` and `grok` over
  `ProviderPacketChannelTerminal` (`herdr-core`) are the sole review provider
  families in domain, config, ports, adapters, help, and tests. All remaining
  code, constants, lineage scanners (`query/retirement.go`), tests
  (`agy_read_test.go`), and deprecated/superseded transport ADRs for `agy`,
  `codex` (as a review provider), `cursor`, and `kimi` are deleted. (`codex`
  remains supported solely as an external MCP client alongside Claude Code in
  `make test-mcp-clients`, and `observation_errors.go` retains the static
  14-code `errors[]` table row in `version --json` so Gul's `COC-004` handshake
  stays unbroken.)
- **Delete dead transports and captured-era packages**: Delete
  `Runner.Converse` (`process/conversation_darwin.go`), `OwnedPTY` Seatbelt
  branches, `workspace/materializer_darwin.go` (replacing `heartbeat`'s probe
  scratch dir with `os.MkdirTemp` + `os.RemoveAll`), `internal/app/capture`,
  `internal/app/compositesupport`, `internal/app/recovery`,
  `internal/app/validation/followup.go`, `internal/adapters/gittarget/capture.go`,
  `internal/builtin/generate_portfolio_contracts.go`, and
  `internal/testsupport/historical`.
- **Prune embedded schemas from 118 to 44 active contracts**: Retain only the
  **44 current-era JSON Schemas** and their paired valid examples (`v27`
  command result, `v9` doctor, `v6` heartbeat, `v14` preflight, `v1` MCP tool
  result/clean plan/cursors/catalog/platform evidence, `v2` export manifest,
  `v4` provider evidence, 9 `v1` Gul observation/handshake schemas, ordinary
  live `v6`/`v7`/`v5`/`v1`/`v2`/`v5` schemas, live selective-resume composite
  `v3`/`v4`/`v6`/`v2`/`v3` schemas, requirements `v1`/`v2` schemas, and
  provider wire/output/repair-patch schemas). Delete all **74 superseded and
  captured-era schema/example pairs**. For `failed_run_recovery` on `status`,
  `inspect`, and `get_run`, emit the deterministic live-era unavailable wire
  struct (`available: false`, `unavailable_reason: "published_review" |
  "publication_in_progress" | "source_not_retained"`) so `command-result.v27`
  and Gul observation schemas remain 100% compatible without captured recovery
  readers.

### 4. Single-manifest atomic publication, thin `ports`, and streamlined validation

- **Single atomic `manifest.json` commit boundary**: Replace the `P0/P1/P2`
  recovery journal (`publication/journal.json`),
  `validation/final-candidate.json`, and `.mulgae/store/epochs/` directory
  streaming with one atomic commit rule under `store.lock`: write and sync
  immutable support files, role reports, excerpts, and `review_<uuidv7>.json`
  first, then atomically install `manifest.json` (`write temp -> fsync ->
  rename`). Presence of a valid `manifest.json` (and durable parent-pin
  settlement for live selective-resume composites) is the sole commit
  authority; incomplete directories without `manifest.json` carry no
  publication authority and are eligible for `mulgae clean`.
- **Thin `internal/ports` (~2,000 LOC target)**: Reduce `internal/ports` from
  15,897 LOC to concise consumer-facing interfaces and plain data structs,
  eliminating proof-bit wrappers, disabled atomic test-counter seams, and
  redundant deep-copy boilerplate across trusted internal packages.
- **Single-pass validation and objective bounds**: Validate provider JSON once
  at the trust boundary, retain exact source-side evidence verification and
  protected-key stripping, and replace `looksLikeImperativeProse` English
  keyword heuristics in `prompt/compiler.go` with deterministic UTF-8, length,
  and single-line/control-character bounds.

### 5. Proportional test pyramid and anti-bloat review guardrails

- **Prune ~100K–120K LOC of obsolete and coupled tests**: Remove the historical
  compatibility corpus tests, `P0/P1/P2` crash-matrix permutations, retired
  transport/capture tests, and white-box syscall-interposition tests coupled to
  deleted internal ceremony while keeping 100% of external CLI, MCP, selective
  recovery, Cockpit observation, Haepari attribution, and Darwin Seatbelt
  kernel enforcement tests green.
- **Anti-bloat triage for AI review findings**: Future review feedback
  demanding same-UID filesystem race defenses, speculative multi-phase recovery
  journals, or backward readers for purged schemas is out of scope by design
  under this ADR and must be rejected rather than re-introduced.

## Non-negotiable preserved external contracts

1. **CLI & Exit Codes**: Every active command (`init`, `doctor`, `providers`,
   `heartbeat`, `config`, `context`, `review` including `--preflight`,
   `--resume-run`, `--requirements`, `--context-ref`, and `AQUARIUM_CONTEXT`,
   `runs list`, `status`, `inspect`, `findings`, `read-finding`, `read-report`,
   `excerpt`, `report`, `export`, `clean`, `schema`, `help`, `version`) and
   exits `0, 1, 2, 4, 7, 8, 9, 10`.
2. **Attached Stdio MCP**: All 10 tools (`preflight_review`, `run_review`,
   `start_review`, `await_review`, `cancel_review`, `list_runs`, `get_context`,
   `get_run`, `inspect_review`, `list_findings`), protocol versions
   (`2026-07-28`, `2025-11-25`, `2025-06-18`), and `mulgae://` chunked resource
   templates.
3. **Aquarium Cockpit (`Gul`) & Coordination (`Haepari`)**: `--output
   aquarium-json` 7 read documents, `mulgae.error/v1`, `version --json`
   handshake (`read_schemas[]` and static 14-row `errors[]`), `COC-S01`..`COC-S05`
   field sensitivity and remote allowlists, and Haepari `mulgae-review` advisory
   locking (`HAEPARI_LOCK_GRANT` borrower + `attribution/v1` owned attribution).
4. **Grok 2.x & ZCode `herdr-core` Runtimes**: All `EPIC-017`, `EPIC-019`, and
   `6f188b8` runtime invariants (`herdr-zcode` `prepare-isolated`, Grok 2.x
   `GROK_AGENT_HOST_SOCKET`, offline pre-unpacked `GROK_AGENT_HOST_RUNTIME_DIR`,
   `drainGrokAgentHostDaemon`, and `jsonschema` `matchECMAWithRetry` timeout
   safety).

## Consequences

- `mulgae review` startup drops from 20–100+ seconds of pre-dispatch overhead
  (recursive credential-root directory walks + live LLM qualification probes)
  to sub-second offline route admission before parallel role pane launch, with
  live synthetic probing isolated to `mulgae heartbeat --authorize-live-request`.
- **Across `TASK-132` through `TASK-136`**, Go files across `internal` and `test`
  dropped from `888` to `679` (`344` production + `335` test), production Go
  dropped from `155,438 LOC` to `128,472 LOC` (`internal/ports` non-test Go cut
  by `52.3%` from `15,897 LOC` to `7,575 LOC` across `10` idiomatic files), test
  Go dropped by `49.7%` from `200,397 LOC` to `100,845 LOC` (`99,552 LOC` of
  obsolete and white-box coupled Go tests retired), and embedded JSON Schemas
  dropped by ~63% (`118 -> 44` active schemas and `44` paired examples).
- Pre-`EPIC-026` `.mulgae/` run directories written with older manifest/artifact
  versions (`run-manifest.v1..v6`, `review-artifact.v1..v5`,
  `composite-review-artifact.v1..v2`, `composite-run-manifest.v1..v3`, or
  retired providers) are no longer parsed by `query`; `runs list` counts
  unrecognized legacy directories under `omitted_count`. They do not interfere
  with new `v0.1.29` runs, and they stay protected as `corrupt` in
  `mulgae clean` (narrow pre-`v0.1.29` upgrade exception: preserve
  `.mulgae/config.yaml` and `.mulgae/local.yaml` and remove pre-`v0.1.29`
  run/epoch directories such as `.mulgae/s_*`, `.mulgae/diagnostics`,
  `.mulgae/store/epochs`, and `.mulgae/store/lineage-edges` manually; see
  [`DF-038`](../deferred-feedback/README.md#deferred-feedback)).
