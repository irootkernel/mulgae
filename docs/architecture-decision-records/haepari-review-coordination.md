# Coordinate reviews in the shared native execution path

Status: Accepted (EPIC-016, first released in v0.1.27; amended in EPIC-022
TASK-117 for capability-gated Haepari v0.1.2 lock attribution, implemented in
TASK-118, and qualified in TASK-119).

## Context

CLI, foreground MCP and asynchronous MCP share review application execution.
Aquarium requires review-level capacity-one coordination before provider
qualification and through protected execution and cleanup. Its operators also
need to inspect results and perform local preflight without acquiring a grant.
Before EPIC-016, the shared path had no Haepari advisory integration.

## Decision

Place coordination policy in the application review lifecycle, expose native
lock operations through an inward-facing port, implement Haepari integration
in an adapter, and wire it through composition. Keep domain/application code
independent of concrete controller transport and process details. The shared
path owns persisted acquisition identity, cancellation, renewal and release.
Transport entrypoints retain request grammar and session-local lifecycle.

Use Haepari v0.1.0+ `advisory-lock/v1` as the required coordination contract,
and enable optional owned lock attribution via Haepari v0.1.2+ `attribution/v1`
when advertised by `/v1/hello`. The
[coordination specification](../specs/haepari-review-coordination.md) owns owner,
borrower, attribution, source consistency, failure and compatibility
requirements. Neither Aquarium nor the paired skill acquires an outer review
lock.

## Alternatives and consequences

Separate CLI/MCP wrappers would duplicate ownership and leave native calls
uncoordinated. A skill-only lock would depend on every caller following prose.
Both are rejected because the shared native boundary must cover all transports.
Role-level acquisitions would serialize work inside a review and are rejected;
roles remain parallel under one review grant.

Haepari becomes a runtime prerequisite for coordinated live reviews. A missing
controller or invalid grant fails closed; preflight, verified reads and
provider-free no-change remain outside acquisition. Setup authority owns resource
registration and maximum-hold policy. An expired advisory grant can overlap
native work that has not stopped. It supplies no execution permission, process
containment or automatic review retry.

Implementation must preserve current result and failure contracts or version
affected public shapes under repository rules. The design does not allocate a
new public schema version or claim existing binaries expose future lock state.

## EPIC-022 lock attribution amendment

### Context and authority

An owned `mulgae-review` lock request originally carried only the closed
four-field payload `{lock_id, request_key, holder, queue_seconds}` with holder
`mulgae:<session-id>:<run-id>`, so a Haepari lock listing identified a review
run but not its project or correlation context. Gul and local observers need
project-level visibility on active lock rows while remaining read-only toward
Mulgae and Haepari.

This amendment targets:

- Officially released Haepari `v0.1.2` (tag `v0.1.2`, commit
  `ddea3fcc4b15371af27aa311af45973462beb067`), governed by its
  [released observer contract](https://github.com/irootkernel/haepari/blob/v0.1.2/docs/contracts/observer.md)
  (`docs/contracts/observer.md` at `v0.1.2`). Recorded official release digests:
  release archive SHA-256
  `3fbaec570af75ebe572bcd4ee34e0b745aa539b1a52f634a5df1991c2ca04793`, binary
  SHA-256 `cfd557f6182adcc11bba7e1f132b934aa22363c0c3b37f81937d323a68db4cc5`,
  embedded observer contract `haepari-observer.schema.json` SHA-256
  `7be9c08bb512b46105698c5b6161510f1b951e8fb6f268ffc45d21f9453dd32e`, and
  embedded manifest `operations.json` SHA-256
  `de59765f090eae3696db8a2a52d0a987f41eedf80040c460502e1a131a87caa4`.
- "Aquarium interface set v1", document revision 1.5.1, in the Gul repository
  (`irootkernel/gul`) at `docs/aquarium-interfaces/README.md`, commit
  `1e4a7107af3d485beb946280678b96ff04ea9d7e` (decisions D11, D12, D16, D18,
  D37, D51, and D52).

### Decision

1. **Version and capability policy.** Haepari `v0.1.0`+ advertising
   `advisory-lock/v1` remains tolerated: when `/v1/hello` `capabilities` does
   not advertise `attribution/v1`, Mulgae sends the byte-identical legacy
   four-field `POST /v1/locks/acquire` request without `context_refs`. Haepari
   `v0.1.2`+ advertising `attribution/v1` in `/v1/hello` `capabilities` enables
   owned lock attribution via the top-level `context_refs` sibling member on
   `POST /v1/locks/acquire` (omitted when empty; never `null` or `[]`).
2. **Placement outside identity and payload digest.** Attribution travels only
   in the `context_refs` sibling beside the unchanged four-field
   `LockAcquireRequest` (`lock_id`, `request_key`, `holder`, `queue_seconds`).
   `request_key`, `holder`, `payload`, `payload_json`, `payload_sha256`, source
   identity, and provider prompts stay identical with and without attribution
   (D11, D18). Attribution carries `[project_ref, aq:mulgae:run:<run-id>, stored
   context_refs...]` (omitting `project_ref` on non-Git roots and explicitly
   excluding `parent_run_ref` before deduplication and capping even if passed
   in `context_refs` per RA-2), validated, deduplicated before capping at 16,
   and treated strictly as a display hint.
3. **Private intent version `mulgae-haepari-lock-intent.v4`.** Allocate a new
   closed private owned-intent version `mulgae-haepari-lock-intent.v4` that
   extends `v2` (`local_drain_state` plus the unchanged four-field `payload`,
   `payload_json`, and `payload_sha256`) with the frozen admission-time boolean
   `send_attribution` and optional `context_refs` (omitted when empty). Existing
   `v1`, `v2`, and `v3` records remain valid for validation, reconciliation, and
   cleanup.
4. **Unchanged borrower and closed-decoder boundaries.** Borrowers running
   under `HAEPARI_LOCK_GRANT` (`mulgae-haepari-lock-intent.v3`) send no
   `POST /v1/locks/acquire` request and add no attribution; the grant retains
   its parent owner's attribution. Because released Haepari `v0.1.2` keeps
   `LockReply.current`, `/v1/hello` `data`, `ResourceStatus`, and unopted
   `GET /v1/locks` pages byte-compatible with `v0.1.0`/`v0.1.1` (returning
   `context_refs` only on `attribution=1` under `observer-reads/v1`, which
   Mulgae never sends), Mulgae keeps its closed lock decoders unchanged.
5. **Replay under capability transitions.** Replay resends the frozen intent
   decision without recomputing attribution. On capability gain, an earlier
   unattributed intent stays unattributed. On capability loss (a controller at
   the same `installation_id` that no longer advertises `attribution/v1`),
   Mulgae never sends an unattributed first admission and never fabricates a
   synthetic `ReviewLockReceipt`; it reconciles through bounded multi-page
   `locks.list` (verifying all recorded request/grant identity and immutable
   lease fields before accepting a row or issuing any mutation, applying the
   local-drain guard to both `lock.release` and `lock.cancel`, and retaining
   the protected intent without cleanup deletion on an already-terminal row
   lacking a recorded receipt rather than calling `lock.wait`) or fails closed
   requiring operator recovery.

### Rejected alternatives

- **Encoding attribution in the `holder` string.** Rejected. `holder` is fixed
  to `mulgae:<session-id>:<run-id>` and participates in the Scenario 6 join
  between Haepari lock rows and `mulgae runs list` rows, replay/observation
  identity checks, and Haepari's 512-byte holder ceiling. Packing project or
  context refs into `holder` breaks label stability, breaks the join, and
  collides with the 512-byte limit.
- **Including attribution inside the lock payload digest.** Rejected. Putting
  refs inside the canonical `LockAcquireRequest` payload or `payload_sha256`
  violates D11 identity exclusion, turns first-writer-wins replay across
  different, missing, or reordered refs into replay conflicts, and breaks
  compatibility with Haepari's unchanged four-field lock payload digest.
- **Recomputing attribution or downgrading to an unattributed acquire on
  capability-loss replay.** Rejected. Recomputing breaks frozen-intent
  idempotency, and sending a four-field acquire after capability loss could
  create an unattributed first admission if the original acquire never reached
  Haepari.
- **Exporting `parent_run_ref` in `context_refs` or truncating Mulgae's stored
  run record.** Rejected. Under the RA-2 settlement, `parent_run_id` /
  `parent_run_ref` is a separate Mulgae lineage field, never consumes any of
  Haepari's 16 slots, and is excluded from Haepari export even when passed
  explicitly in stored `context_refs`. Dropping overflow refs only from the
  Haepari export preserves Mulgae's full stored manifest and status record.

### Consequences

- The [coordination specification](../specs/haepari-review-coordination.md#owned-lock-attribution-epic-022)
  defines the complete capability-gating, construction, `v4` schema, replay,
  reconciliation, truncation-diagnostic, and compatibility rules.
- [Contracts](../specs/contracts.md#context-ref-placement) and
  [security](../specs/security.md#haepari-coordination-boundary)
  account for private `mulgae-haepari-lock-intent.v4` storage and
  capability-gated `POST /v1/locks/acquire` export while keeping caller refs
  absent from native JSON, human output, MCP results, errors, stderr text,
  prompts, and exports (`COC-S01`).
- `TASK-117` amended this decision and the specifications without changing
  runtime behavior; `TASK-118` implemented private `v4` intent persistence and
  capability-gated export, and `TASK-119` qualified the integrated candidate
  against isolated real Haepari `v0.1.2` (with `attribution/v1`) and `v0.1.1`
  (without `attribution/v1`) controllers, including prior-release borrower
  compatibility (`R4-01`).
