# Haepari lock attribution

## Execution authority

The [roadmap](../roadmap/README.md#epic-022-haepari-lock-attribution) owns the
order and status of `EPIC-022` and its Tasks. This dossier defines the work and
acceptance checks for `TASK-117` through `TASK-119`. The original audit basis
was `6f69e6e`, re-audited against the EPIC-020 closeout at `f44da08` and
reconciled at `TASK-117` against completed EPIC-021, officially released
Haepari `v0.1.2`, and Aquarium interface set v1 Rev 1.5.1. `TASK-117` has
settled the coordination ADR and specification; runtime implementation stays
planned for `TASK-118` and qualification for `TASK-119`.

The governing interface is "Aquarium interface set v1", document revision 1.5.1,
in the Gul repository (`irootkernel/gul`), at
`docs/aquarium-interfaces/README.md`, commit
`1e4a7107af3d485beb946280678b96ff04ea9d7e`. This dossier cites it by section
(§) and Appendix A decision (D) numbers.

All entry prerequisites are satisfied under D46 whole-Epic ordering:

- Explicit acceptance of EPIC-020 (given by Master on 2026-11-29).
- Completion of
  [EPIC-021](../roadmap/README.md#epic-021-cockpit-observation-reads-and-correlation-context)
  (including `TASK-114`'s recorded context refs and the `RA-2` parent-ref
  settlement).
- Official release of Haepari `v0.1.2` (`haepari:EPIC-011`, tag `v0.1.2`,
  commit `ddea3fcc4b15371af27aa311af45973462beb067`, governed by
  `docs/contracts/observer.md` at `v0.1.2`; official archive SHA-256
  `3fbaec570af75ebe572bcd4ee34e0b745aa539b1a52f634a5df1991c2ca04793`, binary
  SHA-256 `cfd557f6182adcc11bba7e1f132b934aa22363c0c3b37f81937d323a68db4cc5`,
  `haepari-observer.schema.json` SHA-256
  `7be9c08bb512b46105698c5b6161510f1b951e8fb6f268ffc45d21f9453dd32e`, and
  `operations.json` SHA-256
  `de59765f090eae3696db8a2a52d0a987f41eedf80040c460502e1a131a87caa4`).

After explicit Epic acceptance, promote durable behavior, verification, and
rationale to their canonical owners. Replace `Detailed SOT` with
`Canonical Outcomes` and retire this dossier and its TODO index entry through
the [document lifecycle](../README.md#todo-dossier-lifecycle).

## Current state and delivery goal

An ordinary live review acquires the capacity-one `mulgae-review` lock in the
selected Haepari Installation. The request payload is the closed object
`{lock_id, request_key, holder, queue_seconds}`. The key is `mulgae-<run-id>`
and the holder is `mulgae:<session-id>:<run-id>`. Mulgae persists the key, the
canonical payload, and its SHA-256 in a private lock intent before it sends the
request, and it replays the same key and payload after an observation timeout.
[Coordination port](../../internal/ports/review_coordination.go),
[coordination wire](../../internal/artifactwire/coordination.go), and
[coordination specification](../specs/haepari-review-coordination.md).

Since EPIC-020 an explicit selective resume makes its own fresh acquisition
under its own run ID and inherits no grant or queue position from its parent.
[Partial results and advisory limits](../specs/haepari-review-coordination.md#partial-results-and-advisory-limits).

A lock listing therefore shows a run but not the project that is reviewing.
Gul wants to show which project holds or waits for the lock. Prior to
`TASK-117`, the coordination specification pinned Haepari v0.1.0 and its frozen
`advisory-lock/v1` contract alone. Haepari `v0.1.2` now ships `attribution/v1`,
and `TASK-117` has amended the coordination ADR and specification for the
capability-gated `context_refs` sibling on `POST /v1/locks/acquire`.

This Epic lets an owned lock request carry attribution when the Installation
advertises `attribution/v1`. Against an Installation without `attribution/v1`,
Gul continues to join the holder to a `mulgae runs list` row delivered by
EPIC-021.

## Approved decisions

| Decision | Effect on this Epic |
|---|---|
| D18 | Master approved Mulgae's proposal: attribution carries the project ref, `aq:mulgae:run:<run-id>`, and the run's `context_refs`. It never carries a native path. |
| D37 | A review accepts at most 14 explicit refs, which reserves two of Haepari's 16 slots for the project ref and the run ref. Haepari's limit is unchanged. EPIC-021 enforces the bound on explicit input at admission. |
| D12 | The project ref is `aq:git:repo:<sha256>` over the canonical absolute path of the Git common directory. The native `project_binding` digest never takes its place. |
| D11 | Attribution sits outside the lock payload digest on Haepari's side and never enters the request key. On replay the first recorded value wins. A capability-gated request member is sent only after Mulgae has seen the capability. |
| D16 | Gul stays read-only toward Mulgae and Haepari. |
| D46 | Initiatives order and gate on whole-Epic completion; EPIC-022 runs after completed EPIC-021 and released Haepari `v0.1.2` (`haepari:EPIC-011`). |
| D51, D52 | Interface set Rev 1.5.1 rules; all development, test, qualification, and acceptance runs use isolated temporary Haepari installations (`HAEPARI_HOME`) and never mutate the shared system controller. |

## Attribution contract

The normative contract is recorded in the amended
[coordination ADR](../architecture-decision-records/haepari-review-coordination.md#epic-022-lock-attribution-amendment)
and
[coordination specification](../specs/haepari-review-coordination.md#owned-lock-attribution-epic-022)
(`TASK-117`). Summary of settled rules:

Mulgae computes attribution once at admission, before it persists the lock
intent, and stores it in `mulgae-haepari-lock-intent.v4` alongside the frozen
`send_attribution` boolean and the unchanged four-field `payload`,
`payload_json`, `payload_sha256`, and `local_drain_state`. A replay resends the
stored value without recomputing it. On capability gain, an earlier
unattributed intent stays unattributed. On capability loss, Mulgae never sends
an unattributed first admission and never fabricates a synthetic
`ReviewLockReceipt`; it reconciles via bounded multi-page `locks.list` or fails
closed requiring operator recovery (`R4-10`).

Mulgae sends the top-level `context_refs` sibling on `POST /v1/locks/acquire`
only when `/v1/hello` `capabilities` advertises `attribution/v1` and the
filtered wire list is non-empty (omitting `context_refs` when empty; never
sending `null` or `[]`). Against an Installation without `attribution/v1`, the
request is byte-identical to today's four-field body.

`request_key`, `holder`, the canonical four-field payload, and its digest keep
their current definitions. Intents written by earlier binaries (`v1`, `v2`,
`v3`) remain valid for validation, reconciliation, permitted replay, and
cleanup.

Attribution builds `[project_ref, aq:mulgae:run:<run-id>, stored context_refs...]`
in recorded order (`parent_run_id`/`parent_run_ref` is a separate Mulgae run
lineage field, never consumes any of the 16 slots, and is explicitly excluded
before deduplication and capping even if passed in `context_refs` per `RA-2`,
without counting as an export drop), drops any invalid or `> 256`-byte element
whole, deduplicates before capping, and truncates trailing elements past slot
16 (`R4-02`). A run with 0 caller refs still exports
`[project_ref, aq:mulgae:run:<run-id>]` on Git roots or
`[aq:mulgae:run:<run-id>]` on non-Git roots. Mulgae keeps its full stored
manifest and run status unchanged and emits **exactly one** count-only stderr
truncation line (naming only the dropped count, never ref values or raw bytes)
at initial admission whenever `send_attribution` is `true` and at least one
candidate element is dropped due to grammar, `> 256` bytes, or the 16-element
cap (and **zero** diagnostics when 0 refs are dropped, on replay, on no-change
reviews, on borrowed grants, or when `send_attribution` is `false`).

A root without Git identity has no `project_ref`. Attribution omits it, and an
observer shows the project as unknown.

A borrower that runs under `HAEPARI_LOCK_GRANT` (`v3`) sends no request and
adds no attribution. The grant keeps its parent owner's attribution. Released
Haepari `v0.1.2` keeps unopted `locks.list` pages and `LockReply.current`
byte-compatible with `v0.1.0`/`v0.1.1`, so Mulgae's closed lock decoders need
no change (`R4-01`).

Attribution is a display hint. It grants no execution permission and changes
no admission, renewal, cancellation, release, or cleanup rule. A lock replay
still never authorizes a provider replay.

## Task implementation and acceptance

### TASK-117 Amend the coordination decision and specification

Amend the Haepari coordination ADR and specification for the released
attribution contract: the Haepari version and capability Mulgae requires or
tolerates, the attribution members, their place outside the payload digest,
the new private intent version, and the unchanged borrower rules. Record why
attribution in the holder string and attribution inside the payload digest
were rejected. The Task changes no runtime behavior. Verify by reading back
the documents against the released Haepari contract, checking links, and
running `git diff --check`.

### TASK-118 Send and persist lock attribution

Compute and store attribution in the new intent version and send it under the
capability gate. Verify a request with the capability, a byte-identical request
without it, a replay after an observation timeout that resends the stored
value, a capability that changes between send and replay, a root without Git
identity, a run without context refs, a run with 14 context refs that fills all
16 slots, a run whose ambient refs fill its record to 16, a context ref that
repeats the project ref, a selective resume whose run ref is its own run ID,
and a borrowed grant. Verify that the project ref in
the request equals the one `runs list` returns for the same root. Verify that
the request key, holder, payload digest, source identity, and prompts are equal
with and without attribution. Verify that intents from the earlier versions
still validate, reconcile, and clean up, that the new version is read through
the same non-blocking, regular-file-checked private intent reader that
EPIC-020 hardened, and that public status and errors
expose no attribution beyond the existing coordination summary.

### TASK-119 Qualify the integrated candidate

Run the candidate, guest, and release checks from the
[Haepari verification guidance](../implementation-tips/README.md#haepari-integration-verification)
against a Haepari release with the capability and against one without it.
Cover CLI, foreground MCP, and asynchronous MCP. Run `make test` and
`make test-grok` under the repository's native gate policy. State any skipped
or unverified scenario. Finish with canonical documentation, a complete
candidate diff, and the Epic acceptance record.

## Review items for first Tasks

An independent review of this registration left the items below to the Tasks
that own the contract. `TASK-117` settled the contract rules for all three
items in the amended
[coordination ADR](../architecture-decision-records/haepari-review-coordination.md#epic-022-lock-attribution-amendment)
and
[coordination specification](../specs/haepari-review-coordination.md#owned-lock-attribution-epic-022);
`TASK-118` and `TASK-119` carry the remaining implementation and qualification
checks. The IDs are the review's own.

| Review ID | Item and `TASK-117` settlement | Owning Task | Open Master question |
|---|---|---|---|
| R4-01 | **Settled by `TASK-117`** ([Borrower, decoder, and public-surface compatibility](../specs/haepari-review-coordination.md#borrower-decoder-and-public-surface-compatibility)): released Haepari `v0.1.2` preserves closed-consumer compatibility (`M-06`, `M-07`) — unopted `locks.list` pages/rows and `LockReply.current` stay byte-compatible with `v0.1.0`/`v0.1.1`, and `context_refs` appears only with `attribution=1` under `observer-reads/v1`, which Mulgae never sends. Mulgae's closed decoders require no change, and borrowers (`v3`) send no acquire and add no attribution (`M-08`). `TASK-119` qualifies a prior-release borrower against a mixed attributed/unattributed Haepari `v0.1.2` page. | `TASK-117` (settled), `TASK-119` (qualification) | None |
| R4-02 | **Settled by `TASK-117`** ([Attribution construction, limits, and truncation](../specs/haepari-review-coordination.md#attribution-construction-limits-and-truncation)): under `RA-2`, `parent_run_id`/`parent_run_ref` is a separate Mulgae run lineage field and is explicitly excluded from Haepari export before deduplication and capping even if passed in `context_refs` (`M-13`, not counted as an export drop). Mulgae builds `[project_ref (if Git root), aq:mulgae:run:<run-id>, stored context_refs...]`, drops invalid or `> 256`-byte elements whole, deduplicates before capping, and truncates trailing elements past slot 16 (`M-03`), keeping the full stored manifest and status record unchanged and emitting **exactly one** count-only stderr warning line (no ref values) at initial admission whenever `send_attribution: true` and `>= 1` candidate ref is dropped for grammar, `> 256` bytes, or the 16-element cap (and **zero** diagnostics otherwise). `TASK-118` adds the tests. | `TASK-117` (settled), `TASK-118` (tests) | Closed (`TASK-117` and `RA-2`) |
| R4-10 | **Settled by `TASK-117`** ([Replay and capability transitions](../specs/haepari-review-coordination.md#replay-and-capability-transitions)): `mulgae-haepari-lock-intent.v4` freezes `send_attribution` and `context_refs` at admission. On capability gain, an unattributed intent (`v1`, `v2`, or `v4` with `send_attribution: false`) stays unattributed on replay. On capability loss (`v4` with `send_attribution: true` against a controller no longer advertising `attribution/v1`, `M-05`), Mulgae never sends `lock.acquire` (never creates an unattributed first admission) and never fabricates a synthetic `ReviewLockReceipt`; it reconciles via bounded multi-page `locks.list` requiring full recorded request/grant identity and immutable lease-term match (`installation_id`, `lock_id`, `request_key`, `holder`, and recorded `request_id`/`sequence`/`grant_id`/`generation`/`slot`/`granted_at`/`max_hold_deadline`/`max_hold_seconds`/`liveness_seconds`, distinguishing `liveness_deadline` which may advance on renewal) before accepting the row or issuing any mutation, applies the `local_drain_state` guard (`verified`, or distinct `not_started` before protected work) to **both** `lock.release` and `lock.cancel` (since Haepari `lock.cancel` also releases a granted request), and for an already-terminal row without a recorded receipt avoids `lock.wait` (which runs controller-wide expiry processing) and retains the protected intent for operator recovery without permitting cleanup deletion; when absent or mismatched, it fails closed requiring operator recovery. `TASK-118` tests both reached-Haepari and unreached-Haepari cases. | `TASK-117` (settled), `TASK-118` (tests) | None |

## Out of scope

- Any change to lock ownership, queueing, renewal, release, or cleanup.
- A native path in attribution or in any public Mulgae output.
- Attribution on a borrowed grant.
- Lock administration from Gul.
