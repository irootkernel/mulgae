# Cockpit observation reads and correlation context

## Execution authority

The [roadmap](../roadmap/README.md#epic-021-cockpit-observation-reads-and-correlation-context)
owns the order and status of `EPIC-021` and its Tasks. This dossier defines the
work and acceptance checks for `TASK-110` through `TASK-116`. The audit basis is
`6f69e6e`, re-audited against the EPIC-020 closeout at `f44da08`. Every command, flag, field, and schema named here describes planned
behavior. Each behavior-changing Task updates its affected canonical documents,
embedded assets, examples, and tests with the implementation, and records
user-visible outcomes under `Unreleased`.

The scope comes from Master's decisions on the Aquarium cockpit direction,
dated 2026-11-28 and 2026-11-29. They are recorded in Appendix A of "Aquarium
interface set v1" in the Gul repository (`irootkernel/gul`), at
`docs/aquarium-interfaces/README.md`, commit
`a53dd0f35e14e687559f7a7f0cc8e32e719ea712`. This dossier calls that document
the interface set and cites its decisions by their D numbers. Where the
interface set and a Mulgae authority disagree, resolve the difference in
`TASK-110` before any behavior changes.

Work depended on explicit acceptance of
[EPIC-020](../roadmap/README.md#epic-020-review-failure-isolation-selective-recovery-and-maintenance),
which Master gave on 2026-11-29. After explicit acceptance of this Epic, promote durable behavior, architecture,
verification, and rationale to their canonical owners. Replace `Detailed SOT`
with `Canonical Outcomes` and retire this dossier and its TODO index entry
through the [document lifecycle](../README.md#todo-dossier-lifecycle).

## Current state and delivery goal

Gul is becoming the single Aquarium frontend. It reads CLI-only tools through
their public JSON as a same-user local process and adds no daemon to them. For
Mulgae it wants a list of reviews per project, the progress of a running
review, and finding summaries, each linked to the session, workflow, Epic, or
Task that caused the review.

Mulgae cannot serve that today:

- The CLI has no run listing. MCP `list_runs` is the only enumerator, and it is
  bound to one attached server.
  [MCP backend](../../internal/composition/mcp_backend.go) and
  [command grammar](../../internal/entrypoint/mulgae/parser.go).
- That enumerator walks the publication namespace and skips `diagnostics/`. A
  running review and an unpublished failure appear only through
  `status --run <exact-id>`, so only the process that started a review knows
  its run ID.
  [Run selector](../../internal/adapters/filesystem/runselector_darwin.go) and
  [status acquisition](../../internal/app/runstatus/service.go).
- `status`, `inspect`, `findings`, `read-finding`, `read-report`, and `context`
  resolve the project from the working directory. `init`, `doctor`,
  `providers`, `heartbeat`, `config`, `schema`, and `mulgae mcp` already accept
  `--project-root`.
  [Process entry](../../internal/composition/run.go).
- The read results carry `source_identity_sha256` and `target_sha256`. The Git
  object IDs recorded in the final review artifact are not returned.
  [Query model](../../internal/app/query/model.go).
- A failure before a contract-valid request is frozen returns a typed exit and
  human stderr, with no JSON document.
  [Output and exits](../specs/contracts.md#output-and-exits).
- Mulgae records no caller-supplied correlation identifier.
- The README, the paired skill, and the embedded help tell an agent not to poll
  status while it waits for its own review. The wording reads as a general ban.
  [Review await decision](../architecture-decision-records/review-await.md).

This Epic adds a cwd-independent run listing, an additive observation output
mode with a declared schema per document, and recorded context refs. The
existing `--output json` envelope keeps its shape and its own versioning.
Mulgae gains no daemon, durable job, cross-project index, or remote write.

## Approved decisions

| Decision | Effect on this Epic |
|---|---|
| D7 | Keep the native command-result envelope. Add `--output aquarium-json` beside it. No existing output is cut over. |
| D8 | Publish a static per-code error table with code, exit, `action_class`, and `retryable`. Gul never forwards `message` text across its remote boundary. |
| D10 and D25 | Merge explicit refs first, then ambient refs, and remove duplicates. Limits are 16 refs per record, 256 bytes per ref, and 4,096 bytes for the serialized variable. An unparseable variable, or one whose `v` is not `1`, is ignored as a whole. Each invalid ambient ref is dropped on its own, as is each ambient ref beyond the sixteenth slot. Every ambient case reports one diagnostic. |
| D37 | A review accepts at most 14 explicit refs and rejects more. Two of the 16 slots stay reserved for the project ref and the run ref, for the attribution that [EPIC-022](../roadmap/README.md#epic-022-haepari-lock-attribution) sends, and Haepari's 16-ref limit is unchanged. The bound applies to explicit input only; ambient refs still fill a record up to 16 under D10 and D25. |
| D11 | Refs never enter an idempotency key, deduplication digest, content or source identity digest, lock payload digest, or model prompt. On replay the first recorded value wins. |
| D12 | The project ref is `aq:git:repo:<sha256>` over the canonical absolute path of the Git common directory. `aq:git:worktree:<sha256>` over the canonical worktree root is optional. A raw path is never a ref. |
| D13 | Only the short-lived CLI `review` invocation reads `AQUARIUM_CONTEXT`. `mulgae mcp` never reads it. MCP-started reviews carry refs only through an explicit `context_refs` input. |
| D16 | Gul is read-only toward Mulgae. It neither starts nor cancels a review. |
| D17 | Both Epics are registered now. The decision record and the planned requirements belong to `TASK-110`. |

D18 approved Mulgae's own proposals as made:

- A remote view shows run and finding summaries, with provider-authored
  titles rendered as inert text. Finding detail, role reports, and excerpts
  stay on the Mac.
- The listing includes running and unpublished rows and marks them as
  non-authoritative. Staleness is judged from `updated_at`. A liveness marker
  is out of scope.
- An observer may read `status` for one visible running review every 10
  seconds or slower and the listing every 30 seconds or slower, backing off
  to 60 seconds, and only while the view is visible. It never polls verified
  content reads. `TASK-112` confirms the numbers by measurement.
- Context refs are stored in the next run-manifest and runtime run-status
  versions.
- Until [EPIC-022](../roadmap/README.md#epic-022-haepari-lock-attribution)
  lands, Gul joins the lock holder `mulgae:<session-id>:<run-id>` to a
  listing row.
- Work starts after EPIC-020 acceptance. Master accepted EPIC-020 on
  2026-11-29.

Storing refs in the manifest places them under a digest that the publication
receipt binds. Master accepted that reading of D11: the receipt is an
integrity identifier for one stored publication record. It is not an
idempotency, deduplication, content, or source identity, and the refs stay
fixed at admission. `TASK-110` records this in the decision record.

## Observation contract

### Project root

`status`, `inspect`, `findings`, `read-finding`, `read-report`, `context`, and
the new `runs list` accept `--project-root <absolute-path>`. The value must be
the canonical project root itself. A relative, non-canonical, or missing root
is a usage failure. The default remains the working directory. No result
echoes the root, because native paths stay private.
[Security requirements](../specs/security.md).

### Run listing

`mulgae runs list [--project-root PATH] [--limit N] [--cursor C] [--context-ref REF]`
returns one bounded page, newest first, with a deterministic keyset cursor. The
limit accepts 1 through 100 and defaults to 20.

The listing merges two sources. The publication namespace supplies verified
status rows through the existing enumerator. The diagnostics namespace supplies
running, pending, failed, and cancelled rows that never published. When both
exist for one run, the publication row wins.

Each row carries the run and session IDs, `kind`, `diagnostic_only`,
`run_state`, `publication_status`, `coverage_status`, `content_verdict`,
`ci_decision`, `run_type`, `selected_roles`, the `role_path_*` counts,
`started_at`, `updated_at`, and `completed_at`. New fields are the target
anchors `scope`, `base_oid`, and `head_oid`, the run's own ref
`aq:mulgae:run:<run-id>`, the parent run ref of a selective-resume composite,
and, from `TASK-114`, `context_refs`. The page carries the project ref from D12
and the native `project_binding`. Both are null for a root without Git
identity. The project ref follows the interface set's canonicalization rule
exactly. Mulgae resolves roots with `filepath.EvalSymlinks` today, which keeps
the caller's spelling on a case-insensitive volume, so the implementation must
correct for that.

A diagnostic row has no publication authority and may be stale. A process that
crashed leaves `run_state: running`, so the row says only what was last
recorded. Rows that cannot be read safely are counted in `omitted_count` and
never dropped silently. An unknown value is null, never zero.

The interface set requires each such row to carry a declared
non-authoritative marker and leaves a tool's own status field to its native
rule. `diagnostic_only` is the marker. A diagnostic row carries its last
recorded native `run_state`, one of `pending`, `running`, `failed`, or
`cancelled`, as CLI `status` does today, and its `publication_status` is null.
A `failed` or `cancelled` diagnostic row is terminal for an observer: it ends
status polling, and it has no receipt, so it triggers no verified content
read.

For `workspace` and `stage` targets `head_oid` is HEAD at admission. It does
not identify the reviewed content.

The listing writes nothing and needs no provider or Haepari grant. The page
carries a cheap change marker, and a running row carries `last_seq`, so an
observer can skip unchanged pages. MCP `list_runs` keeps its current behavior.

### Observation output mode

`--output aquarium-json` is a third output format on `runs list`, `status`,
`inspect`, `findings`, `read-finding`, `read-report`, and `context`. It wraps
the same result object the native JSON returns as `data` in the interface set's
CLI observation envelope:

- `schema` names one document per command, in the form
  `mulgae.<document>/v<major>`. Planned names include `mulgae.runs-list/v1`
  and `mulgae.run-status/v1`. `TASK-113` fixes the final set.
- For a single-run document, `source.revision` is the publication receipt for
  a committed publication, receipt v2 for an ordinary live review and v3 for a
  live composite, and a digest of the diagnostic status otherwise.
  `TASK-110` defines the revision of a listing page, an empty page, and
  `context` (review R4-16). `source.sequence` is `last_seq` for a running
  review and absent elsewhere.
- Every failure of an invocation that selected this mode writes one
  `mulgae.error/v1` document to stdout, including a usage failure. The document
  carries a code from the static error table. It carries no `source`, because
  a usage failure happens before Mulgae reads any source, and no message text,
  native path, or echoed input. Human detail stays on stderr.

`--output json` and `--output human` keep their current bytes for existing
commands. New commands, flags, and fields allocate the next command-result and
artifact versions under the
[embedded-contract rules](../specs/contracts.md#embedded-versioned-contracts).
No existing schema is edited in place.

### Handshake

`mulgae version --json` keeps `name` and `version` and adds `read_schemas` and
`errors`. `read_schemas` lists exactly the commands that support the
observation mode. Each entry names the command, its schema, and whether Gul
may show its output remotely. `errors` is the static error table with
`exit_code`. An entry declares `local_effects` when its read takes a
tool-private lock or cache. This amends the current rule that the result has
exactly two members. The native envelope needs no handshake entry: the
interface set records it as a registered mapping that Gul does not consume.

Gul runs a read with a scrubbed environment and adds only the variables a
tool's registration declares. `TASK-113` determines which variables the read
commands need, for example `PATH` for Git, and documents them.

`runs list`, `status`, `inspect`, `findings`, and `context` are eligible.
`read-finding` and `read-report` return provider-authored text that quotes
private source, so their entries declare `remote: false`. Gul fetches them only
for a Mac-local view, once per publication receipt, and their output never
crosses the remote boundary. `excerpt` does not support the observation mode
and has no handshake entry; its content keeps the Mac-only class in the table
below. `report --output-path`, `schema export`, `export`, `clean`, and
`heartbeat` are not read commands.

### Field sensitivity

`TASK-110` records this table in the security specification.

| Class | Fields | Remote display |
|---|---|---|
| Mulgae-owned identifiers, closed vocabularies, digests, counts, and timestamps | Run, session, and review IDs; `run_state`; `publication_status`; the coverage, content, and CI axes; `run_type`; role and provider-family IDs; `role_path_*`; `last_seq`; finding `id`, `severity`, `confidence`, `lifecycle`, and `fingerprint`; reason `code`, `category`, and `retryable`; terminal cause and phase; diagnostic-summary tokens; requirement verdicts; receipts; refs | Safe |
| Provider-authored titles | Finding `title` | Untrusted. Shown escaped and inert |
| Provider-authored content | `read-finding`, `read-report`, and excerpt content; requirement content | Untrusted and unredacted, and it quotes private source. Inert text on the Mac-local view only |
| Project-relative `.mulgae/` URIs | `final_artifact_uri`, `role_report_uris`, `detail_uri`, evidence `uri` | Not for display. An observer never opens them as files |
| Reason `message` | Mulgae-authored text that can name a role, a provider instance, and login guidance | Local only |
| Private runtime state | Everything under `.mulgae/diagnostics/`, attempts, exports, `local.yaml`, and raster bodies | Never read by an observer |

`ci_decision` is advisory. An observer must not present `pass` as an approval.

### Polling guidance

The accepted review-await decision stands. An agent that started a review
waits on `await_review` and does not poll. The documentation is reworded so
the rule covers that agent, and a separate paragraph states the observer
cadence approved above. A committed publication is immutable and identified
by its receipt, so an observer reads `inspect` and `findings` once after the
terminal transition and caches by receipt.

## Correlation context contract

A context ref has the form `aq:<tool>:<kind>:<native-id>` under the interface
set's grammar. Mulgae treats a foreign ref as an attribution hint. It checks
the grammar and the limits and nothing else.

Inputs:

- CLI `review --context-ref REF`, repeatable. The parser admits each flag once
  today, so this is a grammar change.
- MCP `context_refs` on `run_review`, `start_review`, and `preflight_review`.
  Preflight validates the refs and records nothing. The shared MCP review
  input decoder validates them for ordinary and resume requests alike.
- `AQUARIUM_CONTEXT`, read by CLI `review` only.

A malformed explicit ref, or more than 14 explicit refs, fails with usage exit
2 before any run is allocated (D37). Ambient input never fails the review:
Mulgae applies the D10 and D25 rules, which fill the record up to 16 refs, and
writes one diagnostic to stderr. Mulgae never forwards `AQUARIUM_CONTEXT` to a
provider or terminal-runtime process.

Mulgae records the merged list once at admission in the run manifest and the
runtime run status, each in a new version. Both manifest families need one:
the ordinary run manifest, now v6, and the live composite manifest, now v3,
which EPIC-020 added for selective resume. Runtime run status is now v4.
[Artifact layout](../specs/contracts.md#artifact-layout). Older records remain readable and
report no refs. Restart, reconciliation, and lock replay keep the first
recorded value. A selective-resume composite records its own refs and the
parent run ref; the parent's record is unchanged.

Refs stay out of provider prompts and packets, `source_identity_sha256`, the
target digest, the project binding, finding fingerprints, selective-recovery
eligibility and its private recovery records, and the Haepari request key and payload digest. A review started
with refs and the same review started without them produce the same values for
each of those identities.

`runs list`, `status`, and `inspect` return `context_refs` in both JSON modes.
`runs list --context-ref REF` filters by exact match.

## Task implementation and acceptance

### TASK-110 Decide and specify the observation and correlation contracts

Write the decision record for cockpit observation and correlation and add it
to the ADR index. It covers the declared native envelope, the additive output
mode, non-authoritative rows, ref storage and its identity exclusions, and the
rejected alternatives: an envelope cutover, a liveness marker, a daemon, and
remote start or cancel. Add the planned requirements to the contract and
security specifications: the mapping onto the interface set, the field
sensitivity table, remote eligibility per command, and the scoped polling
rule. Cite the interface set by path, version, and commit. Reconcile any
difference between the interface set and this dossier before `TASK-111`
starts. The Task changes no runtime behavior. Verify by reading back the
documents, checking links and command claims, and running `git diff --check`.

### TASK-111 Accept an explicit project root on read commands

Add `--project-root` to `status`, `inspect`, `findings`, `read-finding`,
`read-report`, and `context`. Reuse the existing canonical-root validation.
Verify that each command returns the same result from another working
directory as from the root itself. Cover relative, non-canonical, symlinked,
and missing roots, a root without `.mulgae/`, and a run that belongs to
another project. Verify that no request or result member carries the root and
that `mulgae mcp --project-root` is unchanged.

### TASK-112 List runs, including unpublished and running reviews

Add `runs list` as specified under Run listing, with human and native JSON
output. Verify committed, incomplete, retained-failed, historical composite,
and live composite publications; pending, running, failed, and cancelled
diagnostic rows, including a selective resume that ended with no newly
accepted role and left only a diagnostic row; a run
present in both namespaces; unreadable rows counted in `omitted_count`; a
missing artifact root; and the captured-era corpus. Verify paging across a
concurrent new run, the target anchors for every target kind, the parent ref
of a resume composite, and the project ref for Git and non-Git roots. Check
the project ref against the interface set's test vectors, on a
case-insensitive volume, through a symlinked parent, and from a linked
worktree. Assert
that the command leaves the artifact tree byte-identical and that a reader
never observes a partial diagnostic status during a concurrent write. Measure
the cost of `status` and of a listing page on a populated root, record the
result in the implementation guidance, and confirm or correct the approved
cadence.
Determine whether a review queued for the Haepari lock has a diagnostic row
before acquisition, and document the answer for the interim holder join.

### TASK-113 Add the observation output mode and handshake

Add `--output aquarium-json`, the per-document schemas with paired examples,
`mulgae.error/v1`, the static error table, and `read_schemas`. Verify with
golden output that every existing command's `--output json` and human bytes
are unchanged. Validate each new document against its schema. Produce a
failure for every exit class, including usage failures before a request is
frozen, and verify one error document on stdout with no message text, native
path, or echoed input. Derive the error table from the current CLI and MCP
failure mappings, not from prose. It covers the EPIC-020 outcomes: CLI exit 4
with `provider_login_required`, the MCP readiness codes
`provider_login_required`, `provider_rate_limited`, and `review_unavailable`,
an incomplete publication at exit 4, the resume admission failures, and the
security class that now applies to an unproven post-RPC terminal launch. Verify that `version` human output is unchanged and
that the JSON result keeps `name` and `version`. Run every listed read command
under an environment that holds only the documented variables. Run both
generators twice and
require an unchanged worktree after the second run. Run `make test-offline`
and `make test-release`, because the installed-binary surface changes.

### TASK-114 Record and return context refs

Implement the correlation context contract. Verify the grammar, the three
limits, merge order, and duplicate removal. Cover a malformed explicit ref,
fourteen explicit refs accepted, and a fifteenth explicit ref rejected before
allocation. For ambient input, cover an unparseable variable and a `v` other
than `1` ignored as a whole, one invalid ref dropped while its valid neighbors
are kept, refs beyond the sixteenth slot dropped, and exactly one diagnostic
in each case. Cover an attached MCP server that ignores the ambient variable.
Compare a review started with refs against the same review started without them
and require equal source identity, target digest, project binding, finding
fingerprints, prompts, and lock payload digest. Verify that no provider or
terminal-runtime process receives the variable. Verify the new ordinary and live
composite manifest versions and the new run-status version, reads of older
versions, restart and reconciliation
keeping the first recorded value, a resume composite with its own refs and
parent ref, refs on diagnostic-only rows, the projection in both JSON modes,
and the exact-match filter.

### TASK-115 Update the paired skill, embedded help, and README

Describe the listing, the explicit root, the observation output mode, and
context refs in the README, the embedded help, and `skills/use-mulgae/`. Scope
the no-polling rule to an agent awaiting its own review and add the observer
cadence. Have the skill pass refs it was given through `context_refs` on MCP
and `--context-ref` on the CLI. It never invents an Epic or Task ref. Verify
help checksums through both generators run twice, validate the skill tree
under its discovery and qualification policy, and check links and command
claims against the built binary.

### TASK-116 Verify the integrated candidate

Run the focused regressions as each Task lands. On the integrated candidate,
use an exact binary and a scripted provider to start a review from one
directory and observe it from another through `runs list` and `status` in the
observation mode until it publishes. Then read `inspect` and `findings` once
and confirm the receipt and refs. Repeat for a review started through attached
MCP with explicit `context_refs`. Run `make test`, `make test-grok`, and
`make test-mcp-clients` under the repository's native gate policy. Verify the
changed paired skill. Reuse applicable evidence and state any skipped or
unverified scenario. Finish with canonical documentation, a complete candidate
diff, and the Epic acceptance record.
[Verification guidance](../implementation-tips/README.md#local-checks).

## Review items for first Tasks

An independent review of this registration left the items below to the Tasks
that own the contract. Each owning Task settles its items before it closes.
The IDs are the review's own. Items with an `RA-` ID come from re-auditing
this plan against the EPIC-020 closeout at `f44da08`.

| Review ID | Item | Owning Task | Open Master question |
|---|---|---|---|
| R1-32 | The sensitivity table classifies fields but gives no per-read allowlist. Publish, for each remote-eligible read, the fields Gul may send to a remote browser, including nested ones, so that requirement content and `.mulgae/` URIs are removed on the server before serialization and not merely hidden. | `TASK-110` | None |
| R1-39 | `head_oid` is a planned field that no current read returns. Publish the first read schema that carries it and its meaning for each target kind. An observer leaves an absent value unresolved and labels admission HEAD as context, not as the reviewed content. Command-result v27 already returns `head_oid` in review preflight, where the stage observation of a selective resume uses null for an unborn HEAD. Keep an unborn HEAD distinguishable from an unknown value, which is also null. | `TASK-113` | None |
| R4-03 | The table lists "refs" as safe. That holds for Mulgae's own run ref and the project ref. A foreign ref in `context_refs` can carry a handle that the interface set keeps on the Mac, such as a Haepari lock request ID. Give own and foreign refs separate rows and state that Gul applies its handle exclusion to every ref Mulgae returns. | `TASK-110` | None |
| R4-16 | `source.revision` is defined only for a single-run document. Define its inputs for a listing page (visible rows, selectors, `omitted_count`, and paging state), for an empty page, and for `context`, which has no receipt. Test a change in a non-leading row and a change in the omitted count alone. | `TASK-110` for the rule, `TASK-113` for the tests | None |
| R4-23 | The native encoder has one command-result version for every command, v27 since EPIC-020. Unchanged bytes for existing commands, the next version for new commands and fields, and `context_refs` in both JSON modes cannot all hold as written. Decide which invocations and records keep the current version and which use the next one, and scope the golden fixtures to the cases promised as byte-identical. | `TASK-110` for the rule, `TASK-113` and `TASK-114` for the tests | None |
| RA-1 | A selective resume that ends with no newly accepted role leaves only a diagnostic row under a fresh run ID, with CLI exit 4 and no committed manifest. Runtime run status v4 has no parent member, and the native `parent_run_id` appears only in the review result and resume preflight. Decide whether the new run-status version records the parent run so that a diagnostic resume row carries its parent ref, or whether that row reports the parent as null. | `TASK-110` for the rule, `TASK-112` and `TASK-114` for the tests | None |
| RA-2 | A resume composite records its own refs and the parent run ref. State whether the parent run ref occupies one of the 16 context-ref slots or is a separate member, how D37's two reserved slots treat it, and whether EPIC-022 attribution sends it (EPIC-022 review R4-02). | `TASK-110` | None |
| RA-3 | EPIC-020 added live composite reads. They use publication receipt v3 and requirements-read v2, and command-result v27 `status` and `inspect` return `composite_attempts` with the origin of each reused attempt. Cover them in the per-read allowlist of R1-32 and in the observation schemas, beside the ordinary receipt v2 and requirements-read v1. | `TASK-110` for the allowlist, `TASK-113` for the schemas | None |

## Out of scope

- Starting or cancelling a review from Gul, a durable job owner, and a daemon.
- A lock-based liveness marker for running reviews.
- Remote display of provider-authored content. Gul owns that boundary; Mulgae
  only declares eligibility.
- A cross-project index or a `projects list` command. Gul supplies each root.
- Any change to MCP `list_runs`, `get_run`, or the review-await lifecycle.
- Haepari lock attribution, which belongs to EPIC-022.
