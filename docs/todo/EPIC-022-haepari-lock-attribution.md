# Haepari lock attribution

## Execution authority

The [roadmap](../roadmap/README.md#epic-022-haepari-lock-attribution) owns the
order and status of `EPIC-022` and its Tasks. This dossier defines the work and
acceptance checks for `TASK-117` through `TASK-119`. The audit basis is
`6f69e6e`, re-audited against the EPIC-020 closeout at `f44da08`. The
attribution member, the intent version, and the capability named
here describe planned behavior.

The scope comes from Master's decisions on the Aquarium cockpit direction,
dated 2026-11-28 and 2026-11-29. They are recorded in Appendix A of "Aquarium
interface set v1" in the Gul repository (`irootkernel/gul`), at
`docs/aquarium-interfaces/README.md`, commit
`a53dd0f35e14e687559f7a7f0cc8e32e719ea712`. This dossier cites them by their D
numbers.

The Epic is blocked until Haepari releases its lock attribution capability,
planned as `haepari:EPIC-011`. As the roadmap states, it also needs the
context refs delivered by `TASK-114` in
[EPIC-021](../roadmap/README.md#epic-021-cockpit-observation-reads-and-correlation-context)
and explicit acceptance of EPIC-020, which Master gave on 2026-11-29. It does
not wait for the later EPIC-021
Tasks or for EPIC-021 acceptance. When the blocker clears, re-read the
released Haepari contract before `TASK-117` and reconcile this dossier against
it.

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
Gul wants to show which project holds or waits for the lock. The coordination
specification pins Haepari v0.1.0 and its frozen `advisory-lock/v1` contract,
so any new request member is a dependency change.

This Epic lets an owned lock request carry attribution when the Installation
advertises the capability. Until then Gul joins the holder to a
`mulgae runs list` row, which EPIC-021 delivers.

## Approved decisions

| Decision | Effect on this Epic |
|---|---|
| D18 | Master approved Mulgae's proposal: attribution carries the project ref, `aq:mulgae:run:<run-id>`, and the run's `context_refs`. It never carries a native path. |
| D37 | A review accepts at most 14 explicit refs, which reserves two of Haepari's 16 slots for the project ref and the run ref. Haepari's limit is unchanged. EPIC-021 enforces the bound on explicit input at admission. |
| D12 | The project ref is `aq:git:repo:<sha256>` over the canonical absolute path of the Git common directory. The native `project_binding` digest never takes its place. |
| D11 | Attribution sits outside the lock payload digest on Haepari's side and never enters the request key. On replay the first recorded value wins. A capability-gated request member is sent only after Mulgae has seen the capability. |
| D16 | Gul stays read-only toward Mulgae and Haepari. |

## Attribution contract

Mulgae computes attribution once at admission, before it persists the lock
intent, and stores it in a new private intent version. A replay sends the
stored value and never recomputes it. The decision to send attribution is
stored with the intent, so a capability change between the first send and a
replay cannot alter the request.

Mulgae sends attribution only when the Installation advertises the capability.
Against an Installation without it, the request is byte-identical to today's.

`request_key`, `holder`, the canonical payload, and its digest keep their
current definitions. Intents written by an earlier binary remain valid and
carry no attribution.

Attribution lists the project ref, then the run ref, then the run's stored
`context_refs` in their recorded order, with duplicates removed, and never
holds more than Haepari's 16 refs. A run with at most 14 stored refs always
fits. Ambient refs can still fill a run's record to 16, and `TASK-117` decides
how attribution treats refs beyond the fourteenth (review R4-02).

A root without Git identity has no project ref. Attribution then omits it, and
an observer shows the project as unknown.

A borrower that runs under `HAEPARI_LOCK_GRANT` sends no request and adds no
attribution. The grant keeps its parent owner's attribution.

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
that own the contract. Each owning Task settles its items before it closes.
The IDs are the review's own.

| Review ID | Item | Owning Task | Open Master question |
|---|---|---|---|
| R4-01 | Mulgae decodes a Haepari lock-list page into a closed row type that rejects unknown members, and a borrower reads every page to find its grant. Once another caller creates an attributed request, a page that carries the new member can fail in a Mulgae that predates this Epic. Reconcile against the released Haepari contract: confirm that the extended row is opt-in or that the legacy list shape is preserved, decide how this Epic's decoder reads attributed rows, and qualify a borrower from the previous Mulgae release against a Haepari page that mixes attributed and unattributed requests. | `TASK-117` for the rule, `TASK-119` for the qualification | None |
| R4-02 | D37 bounds explicit input at 14, but ambient refs can still fill a stored record to 16 (interface set §7.5), which with the project ref and the run ref exceeds Haepari's 16-ref limit. Decide how attribution handles refs beyond the fourteenth, for example by sending the project ref and the run ref first and dropping the overflow with one diagnostic, without failing the review or changing the stored record. Count the parent run ref that a selective-resume composite records under the same rule (EPIC-021 review RA-2). | `TASK-117` for the rule, `TASK-118` for the tests | How should attribution treat a run whose ambient refs fill its record beyond 14? |
| R4-10 | The send decision is frozen with the intent, but an Installation that stops advertising the capability rejects the stored attributed body on replay. Define the outcome for capability loss separately from capability gain. On gain, a legacy intent stays legacy. On loss, reconcile the original request through a supported read or report that recovery is required before any resend, and never send an unattributed first admission. Test both the case where the original acquire reached Haepari and the case where it did not. | `TASK-117` for the rule, `TASK-118` for the tests | None |

## Out of scope

- Any change to lock ownership, queueing, renewal, release, or cleanup.
- A native path in attribution or in any public Mulgae output.
- Attribution on a borrowed grant.
- Lock administration from Gul.
