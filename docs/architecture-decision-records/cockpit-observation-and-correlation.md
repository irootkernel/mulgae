# Cockpit observation reads and correlation context

Decision: accepted for planned implementation on 2026-12-10.
Implementation status is owned only by the
[roadmap](../roadmap/README.md#epic-021-cockpit-observation-reads-and-correlation-context).
Acceptance of this design is not evidence that any new command, schema, or
runtime behavior exists. The normative planned requirements are in the
[contract specification](../specs/contracts.md#planned-cockpit-observation-and-correlation-epic-021)
and the [security specification](../specs/security.md#planned-cockpit-observation-boundary-epic-021).

## Context

Gul is becoming the single Aquarium frontend. It reads CLI-only tools through
their public JSON as a same-user local process and adds no daemon to them. For
Mulgae it needs a list of reviews per project, the progress of a running
review, and finding summaries. Each review should link to the session,
workflow, Epic, or Task that started it.

Mulgae could not serve that. The CLI had no run listing, and MCP `list_runs` is
bound to one attached server. The read commands resolved the project only from
the working directory. A failure before a contract-valid request was frozen
produced no JSON document. No review recorded a caller-supplied correlation
identifier.

The governing interface is "Aquarium interface set v1", document revision
1.5.1, in the Gul repository (`irootkernel/gul`) at
`docs/aquarium-interfaces/README.md`, commit
`1e4a7107af3d485beb946280678b96ff04ea9d7e`. This record cites its sections
with § and its decisions by D number, including D51 (closed `read_schemas[]`
fields) and D52 (`PATH` as Mulgae's declared read environment in §9).

## Decision

**Declared native envelope and an additive observation mode (D7).**
`--output json` keeps `mulgae-command-result.v27`. A new
`--output aquarium-json` wraps each read's native result in the interface
set's CLI observation envelope, with one declared schema per document. No
existing output is cut over. Native automation keeps its bytes, apart from one
recorded defect correction (Settlement record, "Status live-composite
correction"), and Gul reads only the documents it was designed for.

**Versions.** Command-result v27 is unreleased, so it is amended in place
only additively: one new `runs` variant, with every existing variant
unchanged. Review preflight v14 was amended the same way in `ffb8484`.
`TASK-113` records one exception (Settlement record, "Status live-composite
correction"): the `status` variant admits the committed-only
`composite_attempts` member that v27 already specified.
Persisted records from earlier Epics stay frozen even while unreleased.
Context refs therefore go into ordinary run manifest v7, live composite run
manifest v4, and runtime run status v5. The observation documents are new
`mulgae.*/v1` schemas. `version --json` is released and closed, yet it is the
§6.4 default handshake carrier, and §9 names no other argv for Mulgae. It
gains `read_schemas` and `errors` additively. The
[contract specification](../specs/contracts.md#versions-and-amendment-rules)
holds the normative table, with each change, and the six amendment rules. The
allocation:

| Document | Planned version | Task |
|---|---|---|
| Native command result | `mulgae-command-result.v27`, amended in place | `TASK-112`; `TASK-113` for the recorded `status` correction (Settlement record, "Status live-composite correction") |
| `mulgae.runs-list/v1` | new | `TASK-113` |
| `mulgae.run-status/v1` | new | `TASK-113` |
| `mulgae.review-inspection/v1` | new | `TASK-113` |
| `mulgae.review-findings/v1`, `mulgae.finding-content/v1`, `mulgae.report-content/v1`, `mulgae.project-context/v1` | new | `TASK-113` |
| `mulgae.error/v1` | new | `TASK-113` |
| `version --json` | unversioned; new embedded schema `mulgae-version-handshake.v1` with a paired example | `TASK-113` |
| Ordinary run manifest | `mulgae-run-manifest.v7` | `TASK-114` |
| Live composite run manifest | `mulgae-composite-run-manifest.v4` | `TASK-114` |
| Runtime run status | `mulgae-runtime-run-status.v5` | `TASK-114` |
| MCP review input (`run_review`, `start_review`, `preflight_review`; ordinary and resume) | unversioned | `TASK-114` |

**Where context refs appear.** §12 item 17 counts a tool result shown to a
model as forwarding under D11 and §7.6. Caller-supplied refs therefore appear
only in `--output aquarium-json` success documents for `runs list`, `status`,
and `inspect`. They never appear in native JSON, human output, MCP results,
stderr, error documents, request echoes, cursors, revisions, prompts, or
exports. Mulgae's own refs (`run_ref`, `parent_run_ref`, `project_ref`) are
computed identifiers and may appear in native `runs list` output.

**Byte-identical scope.** An explicit command set keeps its native JSON and
human bytes, including when the new root flag, ambient refs, explicit refs, or
MCP `context_refs` are present. `schema`, `help`, and `version --json` change
and are outside that promise. One recorded defect correction is the exception:
`status --run` on a live composite under `--output json`, which exited 10
before `TASK-113`.

**Target anchors.** Rows and single-run documents carry `scope`, `base_oid`,
`head_oid`, and a closed `head_state` (`resolved`, `unborn`,
`not_applicable`, `unknown`). With the state, an unborn HEAD stays distinct
from an unknown value; a bare nullable `head_oid` cannot tell them apart. For
a stage run, the recorded live-source target keeps admission HEAD as
`base_oid`. The anchor deliberately projects it to `head_oid` as context and
leaves `base_oid` null. The reviewed content is the HEAD-to-index transition.
A workspace run records no HEAD, so its `head_oid` is null with `head_state:
not_applicable`; see the settlement record below.

**Source revision.** A verified publication uses its recorded
`publication_receipt`. Every other success document uses a SHA-256 digest
over one canonical form that does not depend on output mode, with the
`revision` member and every `context_refs` member removed. Refs therefore
change no revision.

**Paging, root, and project ref.** `runs list` pages with a keyset cursor
whose payload holds no path, ref, or handle. A cursor written by another
payload version is a stale view (`cursor_mismatch`), not a malformed request.
`--project-root` must equal the canonical root, so a symlinked spelling is a
usage failure. The existing project binding already resolves the root, Git
directory, and common directory through `F_GETPATH`, so it does not depend on
spelling. The D12 project ref hashes that same resolved common directory.

**Handshake and errors.** `version --json` keys are exactly `name`, `version`,
`read_schemas`, and `errors`. Each `read_schemas[]` entry uses only the closed
keys Mulgae needs. The error table lists only codes that the seven observation
reads can return, with their exits. Review and MCP outcomes are not table
entries; a read reports them as `reasons[]` codes.

**Read environment (D52).** Observation reads and `version --json` need only
`PATH`, work from any working directory, and need no Haepari state or
variable.

**Ambient and explicit refs (D10, D13, D25, D37).** Explicit refs are
validated before a run is allocated. An ambient `AQUARIUM_CONTEXT` never fails
a review; Mulgae writes one stderr diagnostic in every output mode, because a
`warnings[]` entry would change v27 bytes. No Mulgae child process receives the
variable.

**Non-authoritative rows.** `diagnostic_only` is the declared marker. A
diagnostic row grants no publication authority, and staleness is judged from
`updated_at`.

**Remote allowlist.** Mulgae declares, for each remote-eligible read, which
`data` members a consumer may send to a remote browser. Everything else is
denied by default. Gul's DTO implements the list; Mulgae does not strip its own
output.

**Parent lineage.** Runtime run status v5 records a selective resume's
`parent_run_id` at admission, so a diagnostic-only resume row still carries
its parent. The parent ref is a separate member, never one of the 16
context-ref slots.

**Ref storage and identity.** Refs are recorded once at admission and never
enter a provider prompt, a source or target identity, the project binding, a
finding fingerprint, selective-recovery eligibility, the Haepari request key
or payload digest, or a computed revision. Master accepted the reading of D11
in which the publication receipt is the integrity identity of one stored
record. It is not an idempotency, deduplication, content, or source identity.

**Polling.** The agent that started a review waits on `await_review` and polls
nothing for it, as the [review-await decision](review-await.md) requires. A
separate same-user observer may read at the §6.8 cadence.

## Settlement record

- **Workspace `head_oid`.** Accepted by the Initiative CO's delegated CO on
  2026-12-10 under delegated plan-settlement authority. The earlier dossier
  text gave workspace runs admission HEAD as `head_oid`. A workspace admission
  has no Git operand and records no HEAD, so workspace runs report `head_oid`
  null with `head_state: not_applicable`. §7.7 lets Gul read live HEAD itself,
  and commit links travel as `aq:git:commit` refs. A new workspace HEAD read at
  admission was rejected, because it would assert a source identity that
  Mulgae does not admit.
- **Runs-cursor version rule.** Adopted by the same CO on 2026-12-10. A
  well-formed runs cursor with an older or unknown integer payload version is
  `cursor_mismatch` (`refresh`), and the caller restarts paging as §6.2
  requires. `cursor_invalid` (`fix_request`) stays for tokens that cannot be
  decoded, are not canonical, or fail the digest.
- **Parent ref and EPIC-022 export.** Decided by the Initiative CO on Master's
  behalf on 2026-12-10, adopting Gul INIT-05 §7. The parent ref is separate
  from `context_refs`, takes none of the 16 slots, and does not count toward
  D37's 14. It is returned only by Mulgae's own reads, as lineage, and is never
  exported to another tool.
- **Status live-composite correction.** Accepted by the Initiative CO's
  delegated CO on 2026-12-11 under delegated plan-settlement authority.
  `status --run` on a committed live composite exited 10 under
  `--output json`, because v27's `status` variant rejected the
  `composite_attempts` member that only its committed branch declared. v27 is
  unreleased, so `TASK-113` corrects the variant in place, a recorded
  exception to Rule 3. The accepted set only grows, by exactly the documents
  the committed branch already specified. Every document v27 accepted before
  is still accepted, and the only output that changes is this `status` read,
  which now returns its result instead of the exit-10 failure envelope.
  Dropping the member was rejected, because the status allowlist expects it.
  A new command-result version was rejected, because it would change every
  command's bytes.
- **Stored-record digests.** Accepted by the Initiative CO's delegated CO on
  2026-12-11 under delegated plan-settlement authority. Refs stay out of every
  source, target, prompt, fingerprint, recovery-eligibility, lock, and revision
  identity, but the digests that bind a stored record change with its refs: the
  manifest digest, the publication receipt, the validated and live-composite
  candidate digests, the recovery journal and resume-pin digests, receipts that
  bind a ref-bearing manifest, and the export digests, together with the digest
  of every stored record of the same run that holds one of those values (the
  store epoch record and, in a resume from a parent whose refs differ, the
  child's composite review, support members and index, validation final
  candidate, journal, publication status, and origin parent `manifest_sha256`).
  These digests bind one stored record of one run. They are never cross-request
  idempotency or deduplication keys, and the first recorded value wins on
  restart and recovery. Excluding refs from the record digests was rejected,
  because the digests must cover every stored byte to detect tampering.
- **Non-committed run attribution.** Accepted by the same CO on 2026-12-11. A
  run whose publication has not committed takes its refs, anchors, and parent
  from its companion runtime run status v5. That status records all three at
  admission from the same request and target, and the listing, `status`, and
  `inspect` must agree. Taking only the refs from the companion was rejected,
  because it would mix sources on one row.

## Interpretations of §7.5

- **I1.** `v` must be the JSON number token `1`. `1.0` and `1e0` are
  rejected.
- **I2.** The 14-ref explicit bound counts refs as given, before duplicates are
  removed.
- **I3.** A duplicate top-level `v` or `refs` member makes `AQUARIUM_CONTEXT`
  invalid JSON (`invalid_json`). A duplicate unknown member is ignored.
- **I4.** The explicit bound is checked before any element: 15 elements report
  position 15 `too_many` even when an earlier element is invalid.

All four are clarification candidates for the interface set.

## Rejected alternatives

- An envelope cutover of `--output json`. It breaks every native consumer
  (D7).
- A lock-based liveness marker for running rows. Staleness is judged from
  `updated_at`.
- A daemon, a durable job owner, or a cross-project index.
- Remote start or cancel from Gul (D16).
- `mulgae-command-result.v28` for `runs list` only. The encoder would need two
  constants, and the roadmap keeps the envelope's versioning.
- `mulgae-command-result.v28` for every command. It breaks the byte-identical
  promise.
- Amending run manifest v6, composite manifest v3, or run status v4 in place.
  Existing readers would need optional members.
- A separate handshake argv such as `version --contract --json`. It needs an
  interface-set amendment that names the argv.
- Refs in native JSON or MCP results.
- A workspace HEAD read at admission.
- A bare nullable `head_oid` without `head_state`.
- Refs as a revision input.
- The parent ref as one of the 16 context-ref slots.
- Mulgae stripping its own output for remote display.
- A successful `context` with a null binding at a non-Git root. It would change
  existing bytes and the v27 `context` variant, and `context` is not a required
  Gul read.

## Consequences

- `schema show` and `schema export` serve different bytes under the v27 schema
  ID, and `schema list` gains the new schemas.
- A strict consumer of the two-member `version --json` document breaks.
  `TASK-113` updates the repository's own strict consumer.
- Workspace rows show no HEAD.
- `context` at a non-Git root keeps its fail-closed exit 8. `runs list` there
  returns a null `project_ref` and `project_binding`.
- Observation documents can carry caller-supplied refs. Agent-facing
  documentation directs agents to `--output json` and MCP, and states that
  observation output must not be forwarded to a model.
- Redaction splits ref checks: new refs from the CLI, MCP, the ambient
  variable, and the `runs list` filter must pass Mulgae's redaction unchanged,
  while stored refs are read with the grammar check only and stay readable.
- The EPIC-021 closeout reports these points to the interface-set owner:
  - The observation `data` is the native result plus declared members, and an
    empty native `next_cursor` becomes null. §2.3 says "the same result object".
  - Mulgae's closed `version --json` document carries the handshake.
  - Workspace `head_oid` is null.
  - Interpretations I1 through I4.
  - Gul's consumer draft expects different `read-finding` and `read-report`
    member names, a non-null `run_state`, and row-level `reasons`.

## Boundary with EPIC-022

EPIC-021 delivers stored refs and the separate parent member.
[EPIC-022](../roadmap/README.md#epic-022-haepari-lock-attribution) owns
attribution export. That export sends `[project_ref, run_ref]`, then the
deduplicated stored refs cut to fit D37 and Haepari's carrier limits. The
full record is kept, and one truncation diagnostic is written. EPIC-022 records
the exact limits against Haepari's released contract.
