# Native Haepari review coordination

## Scope and source authority

Mulgae v0.1.27 shipped the shared owner and borrower paths and their paired
skill. The [roadmap](../roadmap/README.md#epic-016-native-haepari-review-coordination-and-release-qualification)
records delivery and the limits of release qualification. The
[ADR](../architecture-decision-records/haepari-review-coordination.md) records
the design rationale.

Aquarium `EPIC-032/TASK-092` is the consumer obligation. The original accepted
Aquarium baseline is `759883a47676ad9efae2dd8ae373878a431ce031` and the frozen
Aquarium rollout source is `bddaccca94a98abb5bdfd3d97503b1cdb78585e7`. The
original authority and source paths are listed in the retired execution dossier
at Mulgae commit `d266b5bc7b69f69ca3d45e42863627161c1f548e`. The Mulgae
inspection baseline is `f80eacf57d15d90ddee16a4722ed7472bfe9c246`.

The native dependency is Haepari v0.1.0+ with `advisory-lock/v1`, as defined by
its [released lock contract](https://github.com/irootkernel/haepari/blob/v0.1.0/docs/contracts/locks.md).
Optional owned lock attribution additionally uses `attribution/v1` from
officially released Haepari v0.1.2 (tag `v0.1.2`, commit
`ddea3fcc4b15371af27aa311af45973462beb067`), as defined by its
[released observer contract](https://github.com/irootkernel/haepari/blob/v0.1.2/docs/contracts/observer.md),
and "Aquarium interface set v1", document revision 1.5.1, in the Gul repository
(`irootkernel/gul`) at `docs/aquarium-interfaces/README.md`, commit
`1e4a7107af3d485beb946280678b96ff04ea9d7e` (decisions D11, D12, D16, D18, D37,
D51, and D52). `attribution/v1` is strictly optional and capability-gated;
controllers without it remain supported with byte-identical legacy requests.
EPIC-022 defines and ships the owned lock attribution contract below (settled
in `TASK-117`, implemented in `TASK-118`, and qualified in `TASK-119`), with
the [roadmap](../roadmap/README.md#epic-022-haepari-lock-attribution) owning
delivery status. Any API beyond these frozen contracts is a dependency change
requiring resolution before acceptance. Integration adds no provider, source
snapshot, replay, compose, or external execution-lease feature.

## Admission and ownership

The shared native review path serves CLI, foreground MCP `run_review`, and
asynchronous MCP `start_review` execution. Before live provider qualification,
role execution, or extraction, an ordinary review acquires the capacity-one
`mulgae-review` lock exactly once in the selected Haepari Installation.
Queue waiting stays within the original review invocation. Review-level
serialization preserves parallel native roles inside the admitted review.

Read-only local preflight and receipt-bound inspection remain provider-free
and require no grant. A no-change target that invokes no provider also requires
no grant. Public review input keeps its existing transport grammar; neither
Aquarium nor `use-mulgae` adds a lock wrapper or a direct-execution fallback.

Persist the acquisition key and complete payload before sending acquisition.
Bind that record to the original Mulgae invocation and allocated run identity;
retain the selected Installation and native request/grant/generation identities.
A failed persistence step admits no acquisition or provider request. Native
paths and raw Haepari responses remain private; public status and errors use
Mulgae-owned bounded projections and typed reasons under existing versioning
and failure precedence in [contracts](contracts.md).

Local source/configuration admission precedes provider execution. Revalidate
the admitted source, project binding, configuration and remaining budget after
a queue wait and before provider dispatch. A source-identity digest is selection
metadata, not an atomic content fingerprint. Workspace/index stability remains
the caller's obligation throughout waiting and execution.

## Owned grant lifecycle

The acquiring process renews in process, using the native returned liveness
and maximum-hold deadlines. Mulgae requires remaining hold to exceed the full
admitted run budget plus two minutes for terminal cleanup. Preparation has its
own deadline at maximum hold minus both reservations. An independent guard
cancels active work at maximum hold minus cleanup reserve or known liveness
loss; a stalled renewal cannot postpone that guard. Calls are bounded to 30
seconds, queue observations to 15 seconds, and renewal calls additionally to the
known safe lease interval. The registered maximum hold must cover the admitted
execution and cleanup budget. An insufficient policy fails admission; review
execution cannot silently update the resource or change Installation. Resource
registration and policy changes retain their separate setup authority.

Retain the same key and payload across native observation timeouts and replay.
An observation timeout leaves a queued request pending. Resume observation of
that request rather than acquiring another queue position or dispatching another
review. On abandonment or cancellation, cancel through its actual native request
ID. If granting races cancellation, reconcile the native terminal receipt before
provider dispatch. Never release a later grant generation.

After protected work ends, the owner releases on success, failure and
cancellation before waiting for a user decision. Cancellation acknowledgement,
process termination, verified drain, grant disposition and review publication
are separate observations. When drain is unknown, retain the native cleanup
owner and report uncertainty; do not claim protected work ended or cleanup
succeeded. Advisory expiry can free capacity while work continues.

The private v2 intent records `local_drain_state` as `not_started`, `unverified`
or `verified`. New owned admissions write `mulgae-haepari-lock-intent.v4`,
which preserves `local_drain_state` and the unchanged four-field
`payload`/`payload_json`/`payload_sha256` while adding the frozen
`send_attribution` decision and optional `context_refs` (see
[Owned lock attribution (EPIC-022)](#owned-lock-attribution-epic-022)). Persist
`unverified` before protected effects; only proven provider termination and
source closure establish `verified`. Native terminal state does not supply local
proof. Historical v1 and v2 owned records remain readable (v1 with unknown local
proof; v1 and v2 without attribution). Cleanup protects unknown, invalid,
unresolved, nonterminal or unverified intent in diagnostic-only and linked
publication trees. It checks exact intent bytes and descriptor identity again
before deletion; ordinary diagnostics without an intent retain their existing
cleanup policy.

Renewal continues through one bounded provider/source cleanup operation shared
by normal and deferred cleanup. Unknown completion retains its cleanup owner and
intent without Release or Cancel. After verified completion, a purely operational
Release or observation-persistence error remains an error but does not suppress
an otherwise valid P2 publication. Capture the actual P2 reference before error
projection, preserving its original state, coverage and findings/CI axes.

If the controller is unavailable or renewal fails, stop new provider dispatch,
request native cancellation and drain, and report the actual terminal or unknown
outcome. Do not silently run directly. Controller restart, caller loss, maximum
hold expiry and stale identities must retain this behavior. A lock replay never
authorizes replay of provider execution or publication.

## Borrowed grant lifecycle

When `HAEPARI_LOCK_GRANT` is present in the environment, Mulgae validates its
closed JSON reference before controller access or intent I/O. No-change and
provider-free requests still require no coordination.

`HAEPARI_LOCK_GRANT` follows Haepari's closed JSON reference containing
`installation_id`, `lock_id`, `grant_id` and positive `generation` within an
8,192-byte ceiling. The environment value alone is not proof. Before skipping
acquisition, Mulgae performs read-only native `hello`, `resource.inspect`, and
bounded `locks.list` (`lock=mulgae-review&limit=100`) lookup on the selected
Installation under one 30-second whole-inspection deadline. Each page must use a
strictly progressing cursor, and deadline checks compare against that matching
page's `now` timestamp. Admission requires the intended lock, matching current
`grant_id` and `generation`, `granted` state, and unexpired liveness and
maximum-hold deadlines covering the full admitted run budget plus two minutes of
cleanup.

Before any provider qualification, role execution or extraction, the borrower
persists a private `mulgae-haepari-lock-intent.v3` record with
`local_drain_state: unverified`, `borrowed_grant`, and `observed_request`
(without an acquisition payload or receipt). Only proven child provider
termination and source closure set `local_drain_state: verified`. Same-run v3
replay is refused before provider dispatch. Cleanup protects unverified v3 child
trees and allows verified v3 child artifacts to be removed independently while
the parent grant remains live.

A borrower never acquires, waits, renews, cancels, releases, force-releases or
transfers ownership of its parent's request/grant, including on child failure or
cancellation, and adds no lock attribution. Wrong Installation/lock, unknown
identity, stale generation or ended/expired grant fails admission with its
native typed condition. The borrower never reacquires under another key or
bypasses Haepari. During child execution, an independent deadline guard and
periodic read-only `locks.list` monitor (using the unopted legacy page shape;
see [Borrower, decoder, and public-surface compatibility](#borrower-decoder-and-public-surface-compatibility))
adopt parent renewal extensions and stop new provider dispatch, cancel, and
drain child native work when parent grant validity is lost. The reference is
same-user coordination, not a credential or a new security boundary.

## Owned lock attribution (EPIC-022)

This section specifies the EPIC-022 owned-lock attribution contract settled by
`TASK-117` against officially released Haepari v0.1.2 (`ddea3fc`,
`docs/contracts/observer.md` at tag `v0.1.2`, consumer handoff items
`M-01`–`M-15`) and Aquarium interface set v1 Rev 1.5.1 (`1e4a710`). It settles
registration review items `R4-01`, `R4-02` (with `RA-2`), and `R4-10`. Runtime
behavior was implemented in `TASK-118` and qualified in `TASK-119` against
isolated real Haepari `v0.1.2` and `v0.1.1` controllers.

### Capability gating and wire carrier

- **Capability check (`M-01`).** Mulgae inspects `/v1/hello` `capabilities`
  for `attribution/v1`. `/v1/hello` `data` keeps its closed shape; only the
  `capabilities` list grows.
- **When `attribution/v1` is absent.** Against Haepari v0.1.0, v0.1.1, or any
  controller not advertising `attribution/v1`, Mulgae persists
  `send_attribution: false` (omitting `context_refs`) in
  `mulgae-haepari-lock-intent.v4` and sends the byte-identical legacy
  four-field `POST /v1/locks/acquire` request (`lock_id`, `request_key`,
  `holder`, and optional `queue_seconds`) without `context_refs`.
- **When `attribution/v1` is present (`M-02`).** Mulgae computes attribution
  once at admission before persisting `mulgae-haepari-lock-intent.v4`, persists
  `send_attribution: true` with the resulting `context_refs` (omitted when
  empty), and sends `context_refs` as a top-level sibling member beside the
  four `LockAcquireRequest` fields on `POST /v1/locks/acquire` only when
  non-empty. When the filtered attribution list is empty, the encoder omits
  `context_refs`; it never sends `null` or `[]` (Haepari rejects both with 400
  `INVALID_REQUEST`).
- **Identity exclusion and non-authority (`M-04`, `M-09`, D11).**
  `request_key` (`mulgae-<run-id>`), `holder` (`mulgae:<session-id>:<run-id>`),
  the canonical four-field `payload` / `payload_json` / `payload_sha256`,
  source identity, and provider prompts are identical with and without
  attribution. Attribution is a display hint only: it grants no execution
  permission and changes no scheduling, admission, renewal, cancellation,
  release, cleanup, or retry rule.

### Attribution construction, limits, and truncation

This subsection settles `R4-02` and `RA-2` against Haepari `M-03`, `M-13`, and
`M-14`.

1. **Parent ref excluded (`RA-2`).** `parent_run_id` / `parent_run_ref` is a
   separate Mulgae run lineage field (see
   [cockpit observation ADR](../architecture-decision-records/cockpit-observation-and-correlation.md#settlement-record)).
   It never occupies any of the 16 `context_refs` slots and is never exported
   to Haepari. A selective resume exports its own run ref
   (`aq:mulgae:run:<child-run-id>`) and its own stored `context_refs`,
   explicitly excluding its own `parent_run_ref`
   (`aq:mulgae:run:<parent_run_id>`) even if a caller passed that ref
   explicitly in `context_refs` or `AQUARIUM_CONTEXT`. Mulgae's stored run
   manifest and runtime run status keep the caller's full recorded
   `context_refs` unchanged. This RA-2 exclusion runs before deduplication and
   the 16-element cap, does not count as an export drop, and does not by itself
   emit the truncation diagnostic.
2. **Candidate ordering.** At initial owned admission, build the candidate list
   in exact order:
   - `project_ref` (`aq:git:repo:<sha256>` over the `F_GETPATH`-resolved
     canonical Git common directory from the same binding observation used by
     `runs list`, matching D12, Rev 1.5.1 §7.3, and `M-14`), included only when
     the project root has verified Git repository identity. On a root without
     Git identity, `project_ref` is omitted and an observer shows the project
     as unknown. Native `project_binding` never substitutes for `project_ref`,
     and raw native paths are never exported.
   - `aq:mulgae:run:<run-id>` (the admitted run's own `run_ref`).
   - The run's admitted/stored `context_refs` in their recorded order (explicit
     refs first, then merged ambient refs, as defined in
     [Review context refs](contracts.md#review-context-refs)), excluding the
     run's `parent_run_ref` when `parent_run_id` is present (step 1).
3. **Per-element validation (`M-03`).** Validate each candidate element against
   the Rev 1.5.1 §7.1 grammar
   (`^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$`)
   and the 256-UTF-8-byte ceiling. Drop any invalid or `> 256`-byte element
   whole; never shorten or rewrite a ref (a shortened ref is a different ref).
4. **Deduplicate before capping (`M-03`).** Deduplicate surviving elements
   preserving first occurrence (Haepari rejects duplicate elements with 400
   `INVALID_REQUEST`). A stored `context_ref` that repeats `project_ref` or
   `run_ref` is therefore merged rather than consuming an extra slot or
   counting as dropped.
5. **16-element cap (`M-03`, D37).** Truncate whole trailing elements past slot
   16 (Haepari's limit is 16 elements of at most 256 bytes each, with no
   aggregate byte bound beyond the unchanged `1<<20+4096` acquire body limit).
   A run with at most 14 stored refs (D37) always fits alongside `project_ref`
   and `run_ref`; a run whose ambient refs filled its stored record to 15 or 16
   keeps `project_ref`, `run_ref`, and the first 14 (or 15 on non-Git roots)
   unique remaining stored refs and drops only the trailing overflow.
6. **Zero caller refs versus zero wire refs.** A run with 0 caller
   `context_refs` still exports `[project_ref, aq:mulgae:run:<run-id>]` on a
   Git root or `[aq:mulgae:run:<run-id>]` on a non-Git root when
   `send_attribution` is `true`. If the post-filtering wire list is ever empty
   (0 wire refs), the encoder omits `context_refs` from both the persisted `v4`
   intent and the `POST /v1/locks/acquire` body; it never emits `null` or `[]`.
7. **Stored-record preservation and stderr diagnostic.** Mulgae's full stored
   run manifest (`mulgae-run-manifest.v7` or
   `mulgae-composite-run-manifest.v4`) and runtime run status
   (`mulgae-runtime-run-status.v5`) stay unchanged regardless of export
   filtering or truncation. When `send_attribution` is `true` at initial
   admission and at least one candidate element is dropped due to grammar
   failure, `> 256` UTF-8 bytes, or the 16-element cap (neither merged
   duplicates nor RA-2 `parent_run_ref` exclusions count as drops), Mulgae
   writes **exactly one** count-only stderr diagnostic line:

   ```text
   mulgae: warning: haepari lock attribution truncated; dropped <n>
   ```

   The diagnostic never echoes ref values, raw bytes, or native paths. CLI
   `--output json` (v27) and `--output human` stdout bytes and exit codes, as
   well as MCP tool results and errors, remain byte-identical. Mulgae emits
   **zero** export-truncation diagnostics when 0 candidate elements are
   dropped, on replay, on provider-free or no-change reviews, on borrowed
   grants, or when `send_attribution` is `false`.

### Private intent version v4

`mulgae-haepari-lock-intent.v4` is a closed strict JSON record extending
`mulgae-haepari-lock-intent.v2` for owned acquisitions:

- Retains `schema_version` (`"mulgae-haepari-lock-intent.v4"`),
  `local_drain_state` (`not_started`, `unverified`, or `verified`),
  `session_id`, `run_id`, `installation_id`, `resource_id`, the unchanged
  four-field `payload`, `payload_json`, and `payload_sha256`, `persisted_at`,
  `updated_at`, and optional paired `observed_receipt` and `observed_request`.
- Adds `send_attribution` (required JSON boolean): records the frozen
  admission-time capability decision.
- Adds `context_refs` (optional JSON array of strings): omitted when empty;
  never `null` or `[]`.

Validation and compatibility rules:

- Decoding uses strict closed JSON object parsing (no unknown, duplicate, or
  case-variant keys).
- `send_attribution: false` with a present or non-empty `context_refs` member
  fails validation.
- When `context_refs` is present, it must contain 1 to 16 unique strings, each
  matching the Rev 1.5.1 §7.1 grammar and at most 256 UTF-8 bytes.
- `payload`, `payload_json`, and `payload_sha256` remain bound strictly to the
  four-field lock payload; `context_refs` never enters them.
- `v4` records are read through the same non-blocking, regular-file-checked
  private intent reader hardened in EPIC-020 (`O_NOFOLLOW|O_NONBLOCK`, owner,
  regular-file, single-link, and mode checks) and retain the same cleanup
  protection rules as `v2`.
- Historical `mulgae-haepari-lock-intent.v1`, `v2`, and `v3` records remain
  valid for validation, reconciliation, permitted replay, and cleanup (`v3`
  borrowed replay stays refused).

### Replay and capability transitions

This subsection settles `R4-10` against Haepari `M-04` and `M-05`.

- **Normal replay (`M-04`).** Haepari enforces first-writer-wins attribution on
  `(lock_id, request_key)` outside the lock payload digest; replaying with the
  same key returns the original receipt without conflict. On replay after an
  observation timeout or uncertain start, Mulgae resends the persisted intent's
  exact `send_attribution` decision and stored `context_refs` (if any) beside
  `payload_json`, without recomputing attribution from current workspace or run
  state.
- **Capability gain.** If an existing unattributed intent (`v1`, `v2`, or `v4`
  with `send_attribution: false`) is replayed against an Installation that now
  advertises `attribution/v1`, the replay stays unattributed: Mulgae sends only
  the legacy four-field `payload_json` without `context_refs` and does not
  mutate the stored `send_attribution` decision.
- **Capability loss (`M-05`).** A controller without `attribution/v1` (v0.1.0
  or v0.1.1) rejects `context_refs` on `POST /v1/locks/acquire` with 400
  `INVALID_REQUEST`, and a wiped-and-recreated store at the same path or a
  manually copied root can retain the same `installation_id` without
  advertising `attribution/v1`. If a persisted `v4` intent with
  `send_attribution: true` must be replayed or recovered against an
  Installation whose `/v1/hello` no longer advertises `attribution/v1`:
  1. Mulgae MUST NOT send `POST /v1/locks/acquire` — neither with
     `context_refs` nor stripped to an unattributed four-field body (it never
     creates an unattributed first admission).
  2. Mulgae MUST NOT fabricate a synthetic `ReviewLockReceipt`.
  3. Instead, Mulgae reconciles via read-only bounded multi-page `locks.list`
     (`lock=mulgae-review&limit=100`, strictly progressing cursor, bounded by
     the existing 30-second coordination call budget), verifying full identity
     against the persisted intent:
     - **Identity and grant verification:** Match `installation_id`, `lock_id`
       (`mulgae-review`), `request_key`, and `holder`. Whenever the persisted
       intent already records `observed_request`, require **all** recorded
       immutable request and grant identity and lease fields to match the
       `locks.list` row — `request_id` and `sequence`, plus `grant_id`,
       `generation`, `slot`, `granted_at`, `max_hold_deadline`,
       `max_hold_seconds`, and `liveness_seconds` whenever a grant was observed
       (distinguishing `liveness_deadline`, which may advance across renewals) —
       before accepting the row or issuing any state-changing operation
       (`lock.renew`, `lock.release`, `lock.cancel`). On any mismatch (or
       multiple matching rows), fail closed for operator recovery without
       mutating lock state.
     - **Verified request found on `locks.list`:** Handle it strictly according
       to its observed native state without calling `lock.acquire`:
       - If `queued` or `granted`: during active coordination or resume,
         continue through its verified native identity (`lock.wait` by
         `request_id` or `lock.renew` by `grant_id`, enforcing the normal hold
         and liveness budget checks). During cancellation or cleanup, apply the
         existing local-drain guard to **both** `lock.release` and
         `lock.cancel` — because Haepari `lock.cancel` also releases a granted
         request in the same transaction, neither `lock.release` nor
         `lock.cancel` may run while `local_drain_state` is `unverified` (or
         unknown, when local provider/source work may still be active). Issue
         `lock.cancel` (by `request_id`) or `lock.release` (by `grant_id`) to
         obtain a real native terminal receipt only when `local_drain_state` is
         `verified` (proven provider termination and source closure) or in the
         distinct `not_started` case for a provably unused request/grant before
         any protected work starts; otherwise retain the native cleanup owner
         and protected intent without releasing or cancelling.
       - If already terminal (`released`, `cancelled`, `queue_expired`, or
         `hold_expired`): never call `lock.acquire`, never call `lock.wait`
         (whose Haepari `ClaimLock` transaction processes expiry across other
         requests before returning the terminal receipt), and never fabricate a
         synthetic `ReviewLockReceipt`. If the persisted intent already holds a
         verified paired terminal `observed_receipt` and `observed_request`,
         recognize the terminal state while keeping normal `local_drain_state`
         protection rules intact. If the original acquire reply was lost and no
         paired terminal `ReviewLockReceipt` is recorded, fail closed and
         retain the protected intent in place for operator recovery while
         forbidding cleanup deletion of any intent lacking paired terminal
         receipt/request proof.
     - **Request absent from `locks.list`** (or `locks.list` fails or exceeds
       budget): Fail closed using existing coordination error/reason vocabulary
       (such as `haepari_capability_unsupported` or `haepari_acquire_uncertain`
       with `retry: inspect_first` or `never`, without introducing unapproved
       public error codes or leaking refs), reporting that operator recovery is
       required before any resend.

### Borrower, decoder, and public-surface compatibility

This subsection settles `R4-01` against Haepari `M-06`, `M-07`, and `M-08`.

- **Closed-decoder compatibility (`M-06`, `M-07`).** Released Haepari v0.1.2
  enforces its closed-consumer rule: `/v1/hello` `data`, `ResourceStatus`,
  `LockReply.current` (across acquire, wait, claim, renew, release, and
  cancel), and unopted `GET /v1/locks` pages and rows keep their v0.1.0/v0.1.1
  shapes. Haepari includes `context_refs` on `locks.list` rows only when the
  caller explicitly passes `attribution=1` under `observer-reads/v1`, which
  Mulgae never sends. Mulgae's closed JSON decoders therefore require no
  change, and borrowers from earlier Mulgae releases remain compatible against
  a Haepari v0.1.2 `locks.list` page that mixes attributed and unattributed
  requests (`TASK-119` qualified a pre-EPIC-022 borrower against released
  v0.1.2).
- **Borrowed grants (`M-08`).** A borrower operating under
  `HAEPARI_LOCK_GRANT` (`mulgae-haepari-lock-intent.v3`) sends no
  `POST /v1/locks/acquire` request and adds no attribution; the inherited grant
  keeps its parent owner's attribution.
- **Public surface isolation (`COC-S01`).** Public CLI status/inspect/review
  outputs, MCP results, errors, and `diagnostic_summary` expose no attribution
  refs beyond the existing bounded coordination summary.

## Partial results and advisory limits

On partial-role failure, preserve accepted reports under their original run.
An explicit selective recovery starts a fresh FIFO acquisition for the child.
The child inherits no grant or queue position. After admission, Mulgae checks
the parent receipt, source comparison and pending artist inputs before
qualification. It launches only pending roles on their configured providers.
The parent remains protected through native termination and publication or
terminal diagnostic settlement.

A new full current-source review requires explicit execution authority and a
new FIFO acquisition. It inherits no queue position, continuation or lease.
Existing uncertain-start recovery keeps the original invocation/run and its
verified inspection path; a new lock grant confers no retry authority.

Advisory serialization reduces competing cooperating reviews. It cannot promise
provider rate-limit immunity or police callers that skip the lock. Grant expiry
does not forcibly terminate native work, so overlap remains possible after lost
renewal or maximum hold. This feature does not provide managed unknown-execution
containment. Coverage, findings/CI, publication and lock disposition stay separate.

## Supported observation

Coordination outcomes use CLI v27 and the MCP v1 envelope. Owned `haepari_*`
causes and `diagnostic_summary` tokens distinguish readiness, queue expiry, cancellation,
hold reservation, protection loss, unknown local drain, persistence and final
disposition. Native free text, paths, identities and lock attribution refs are
not public diagnostics (`COC-S01`). Coordination failures remain non-provider
failures with normal failure precedence.

Verified P2 reads remain publication-first. A valid same-session/same-run
coordination summary may enrich status/get_run; missing, unsupported, unreadable,
corrupt or mismatched supplementary diagnostics are omitted. Absence of a summary
does not prove clean disposition. Independently corrupt P2 still fails verification.

## Migration and release qualification

Preserve existing provider/role assignments, project and machine-local policy,
historical review and requirements results, retry state and active-work
obligations. Use meaningful prior-version fixtures and source-backed migration
assertions; do not overwrite active user state or substitute a fresh init for
migration. Complete `use-mulgae` verification covers CLI, foreground MCP and
asynchronous MCP using the actual released binary and matching full skill tree,
including fresh-session discovery and result retrieval.

The [verification guidance](../implementation-tips/README.md#haepari-integration-verification)
defines candidate, guest and release checks. Fixture and VM-only results cover
only their exercised scenarios. Release, installation,
live-provider execution, host changes and Sorage operations retain separate
authorization. Aquarium owns acceptance of the producer return and updates
to its supported Mulgae floor.
