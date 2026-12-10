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
interface set v1", document revision 1.5.1, in the Gul repository
(`irootkernel/gul`), at `docs/aquarium-interfaces/README.md`, commit
`1e4a7107af3d485beb946280678b96ff04ea9d7e`. This dossier calls that document
the interface set and cites its sections with § and its decisions by their D
numbers. `TASK-110` recorded the planned requirements in the
[contract specification](../specs/contracts.md#planned-cockpit-observation-and-correlation-epic-021),
the [security specification](../specs/security.md#planned-cockpit-observation-boundary-epic-021),
and the [decision record](../architecture-decision-records/cockpit-observation-and-correlation.md).
This dossier links to them instead of restating them. Where the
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
| D10 and D25 | Merge explicit refs first, then ambient refs, keeping the first occurrence of each. Limits are 16 refs per record, 256 bytes per ref, and 4,096 raw bytes for the variable, counted before parsing. The whole variable is ignored when it is too large, is not valid UTF-8 or JSON (an empty value included), is not an object, has a `v` other than the number `1`, or has no `refs` array. Each invalid ambient ref is dropped on its own, as is each ambient ref beyond the sixteenth slot. An ignored value or any drop reports exactly one diagnostic on stderr. [Context ref admission](../specs/contracts.md#context-ref-admission) holds the rules and test vectors. |
| D37 | A review accepts at most 14 explicit refs and rejects more. Two of the 16 slots stay reserved for the project ref and the run ref, for the attribution that [EPIC-022](../roadmap/README.md#epic-022-haepari-lock-attribution) sends, and Haepari's 16-ref limit is unchanged. The bound applies to explicit input only; ambient refs still fill a record up to 16 under D10 and D25. |
| D11 | Refs never enter an idempotency key, deduplication digest, content or source identity digest, lock payload digest, status hash, or model prompt. On replay the first recorded value wins. |
| D12 | The project ref is `aq:git:repo:<sha256>` over the canonical absolute path of the Git common directory. `aq:git:worktree:<sha256>` over the canonical worktree root is optional. A raw path is never a ref. |
| D13 | Only the short-lived CLI `review` invocation reads `AQUARIUM_CONTEXT`. `mulgae mcp` never reads it. MCP-started reviews carry refs only through an explicit `context_refs` input. |
| D16 | Gul is read-only toward Mulgae. It neither starts nor cancels a review. |
| D17 | Both Epics are registered now. The decision record and the planned requirements belong to `TASK-110`. |
| D51 | `read_schemas[]` entries use closed keys. Each Mulgae entry has exactly `command`, `schema`, `class`, `target`, and `remote`, plus `local_effects` where needed. [Handshake and error table](../specs/contracts.md#handshake-and-error-table). |
| D52 | Mulgae's registration (§9) declares exactly `PATH`, with target mode `flag` (`--project-root`, the canonical absolute project root). Gul adds no variable a tool did not declare. [Read environment](../specs/contracts.md#read-environment). |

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
[Security requirements](../specs/security.md). Canonical means equal to the
existing canonical-root resolution, so a symlinked spelling, including one
through a symlinked parent, is also a usage failure, and a case-mismatched
spelling on a case-insensitive volume is admitted.
[Project root and project ref](../specs/contracts.md#project-root-and-project-ref).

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
anchors `scope`, `base_oid`, `head_oid`, and `head_state`, the run's own ref
`aq:mulgae:run:<run-id>`, the parent run ID and ref of a selective-resume
composite, and, from `TASK-114`, `context_refs` in the observation mode only.
The page array is `runs`, and
[Observation documents](../specs/contracts.md#observation-documents) lists
every row member. The page carries the project ref from D12
and the native `project_binding`. Both are null for a root without Git
identity. The project ref follows the interface set's canonicalization rule
exactly. Root admission resolves symlinks with `filepath.EvalSymlinks`, which
keeps the caller's spelling on a case-insensitive volume. The project binding
already resolves the Git common directory through `F_GETPATH`, so the project
ref hashes that resolved directory from the binding observation.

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

Target anchors follow [Target anchors](../specs/contracts.md#target-anchors).
A workspace run records no HEAD, so its `head_oid` is null with `head_state:
not_applicable`. The
[decision record](../architecture-decision-records/cockpit-observation-and-correlation.md#settlement-record)
records that settlement. For a `stage` run, `head_oid` holds the HEAD resolved
at admission as context; it does not identify the reviewed content.

The listing writes nothing and needs no provider or Haepari grant. The page
carries a cheap change marker (`revision`), and a running row carries
`last_seq`, so an observer can skip unchanged pages. MCP `list_runs` keeps its
current behavior.

### Observation output mode

`--output aquarium-json` is a third output format on `runs list`, `status`,
`inspect`, `findings`, `read-finding`, `read-report`, and `context`. It wraps
the native result object as `data` in the interface set's CLI observation
envelope, adding only declared members such as `reasons`
([Observation documents](../specs/contracts.md#observation-documents)):

- `schema` names one document per command, in the form
  `mulgae.<document>/v<major>`. The
  [version table](../specs/contracts.md#versions-and-amendment-rules) fixes
  the names; `TASK-113` chooses the embedded file paths.
- For a single-run document, `source.revision` is the publication receipt for
  a committed publication, receipt v2 for an ordinary live review and v3 for a
  live composite, and a digest otherwise.
  [Source revision](../specs/contracts.md#source-revision) defines every case,
  including a listing page, an empty page, and `context`. `source.sequence` is
  `last_seq` for a running review and absent elsewhere.
- Every failure of an invocation that selected this mode writes one
  `mulgae.error/v1` document to stdout, including a usage failure. The document
  carries a code from the static error table. It carries no `source`, because
  a usage failure happens before Mulgae reads any source, and no message text,
  native path, or echoed input. Human detail stays on stderr.

`--output json` (v27) and `--output human` keep their bytes for the
invocations listed under
[Byte-identical scope](../specs/contracts.md#byte-identical-scope). `schema`,
`help`, and `version --json` change. Versions follow
[Versions and amendment rules](../specs/contracts.md#versions-and-amendment-rules):
v27 gains one additive `runs` variant, and the records that carry refs take
new versions.

### Handshake

`mulgae version --json` keeps `name` and `version` and adds `read_schemas` and
`errors`. `read_schemas` lists exactly the commands that support the
observation mode. Each entry has the closed keys `command`, `schema`,
`class`, `target`, and `remote`, plus `local_effects` when its read takes a
tool-private lock or cache. `errors` is the static error table with
`exit_code`, limited to the codes the observation reads can return
([Handshake and error table](../specs/contracts.md#handshake-and-error-table)).
This amends the current rule that the result has exactly two members. The
native envelope needs no handshake entry: the interface set records it as a
registered mapping that Gul does not consume.

Gul runs a read with a scrubbed environment and adds only the variables a
tool's registration declares. Mulgae declares exactly `PATH` (D52); see
[Read environment](../specs/contracts.md#read-environment).

`runs list`, `status`, `inspect`, `findings`, and `context` are eligible.
`read-finding` and `read-report` return provider-authored text that quotes
private source, so their entries declare `remote: false`. Gul fetches them only
for a Mac-local view, once per publication receipt, and their output never
crosses the remote boundary. `excerpt` does not support the observation mode
and has no handshake entry; its content keeps the Mac-only class in the
[field sensitivity table](../specs/security.md#field-sensitivity).
`report --output-path`, `schema export`, `export`, `clean`, and `heartbeat`
are not read commands.

### Field sensitivity

The [security specification](../specs/security.md#field-sensitivity) holds
the field sensitivity table, with separate rows for Mulgae-owned and
caller-supplied refs, and the
[per-read remote allowlist](../specs/security.md#per-read-remote-allowlist).

### Polling guidance

The accepted review-await decision stands. An agent that started a review
waits on `await_review` and does not poll. The documentation is reworded so
the rule covers that agent, and a separate paragraph states the observer
cadence approved above. A committed publication is immutable and identified
by its receipt, so an observer reads `inspect` and `findings` once after the
terminal transition and caches by receipt. Each `findings` page holds at most
100 findings.
[Ref storage, identity exclusions, and polling](../specs/contracts.md#ref-storage-identity-exclusions-and-polling).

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
writes one diagnostic to stderr in every output mode. No Mulgae child process
receives `AQUARIUM_CONTEXT`.
[Context ref admission](../specs/contracts.md#context-ref-admission).

Mulgae records the merged list once at admission in the run manifest and the
runtime run status, each in a new version: run manifest v7, composite run
manifest v4, and runtime run status v5. Both manifest families need one:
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

`runs list`, `status`, and `inspect` return `context_refs` only in the
observation mode. Native JSON and MCP results never carry caller-supplied refs
([Context ref placement](../specs/contracts.md#context-ref-placement)).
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
and missing roots, a spelling through a symlinked parent such as `/tmp`, a
non-directory root, a case-mismatched spelling, a root without `.mulgae/`, a
root outside a Git worktree for every read, and a run that belongs to another
project. Verify that no request or result member carries the root and that
`mulgae mcp --project-root` is unchanged. Verify that the byte-identical
invocations keep their bytes with the flag added. Run each command under
`env -i PATH=/usr/bin:/bin` from a new temporary directory, as
[Read environment](../specs/contracts.md#read-environment) describes.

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
before acquisition, and whether the holder label `mulgae:<session-id>:<run-id>`
stays stable, and document the answer for the interim holder join.
Test the [runs cursor](../specs/contracts.md#runs-cursor): the token pattern,
strict decoding before any run record is read, no path or ref in the payload,
replay with another filter or limit, an older or unknown integer payload
version as `cursor_mismatch`, and a digest-valid payload whose `v` is missing
or not an integer as `cursor_invalid`. Test the native `revision` with a change
in a non-leading row, a change in `omitted_count` alone, and an empty page.
Cover the anchors of an unborn stage and a root commit, the parent of a live
composite, and a null parent from run status v4. Confirm which `run_state`
values diagnostic rows carry against the v4 enum. Run the listing under
`env -i PATH=/usr/bin:/bin` from a new temporary directory. Make gates run with
the Haepari variables unset and an isolated Haepari build first on `PATH`.
Scripted and evidence runs use an isolated controller at a temporary
`HAEPARI_HOME`, record the build's SHA-256, and leave `~/.haepari*` untouched.

### TASK-113 Add the observation output mode and handshake

Add `--output aquarium-json`, the per-document schemas with paired examples,
`mulgae.error/v1`, the static error table, and `read_schemas`. Verify with
golden output that the
[byte-identical invocations](../specs/contracts.md#byte-identical-scope) keep
their `--output json` and human bytes. Validate each new document against its
schema. Produce a failure for every exit class, including usage failures
before a request is frozen, and verify one error document on stdout with no
message text, native path, or echoed input. Cover observation-mode selection
with duplicate, conflicting, and unknown flags before and after `--output`, and
SIGTERM producing `mulgae.error/v1` with exit 9 within 3 seconds. Derive the
error table from the current CLI failure mappings of the seven observation
reads, not from prose. It lists only the codes those reads can return, with
exits from each command's permitted set. Review and MCP outcomes such as
`provider_login_required`, `provider_rate_limited`, and `review_unavailable`
are not entries; a read reports them as `reasons[].code` values
([Handshake and error table](../specs/contracts.md#handshake-and-error-table)).
Run the two-way classification of the
[per-read remote allowlist](../specs/security.md#per-read-remote-allowlist)
over every document schema. Verify that `version` human output is unchanged and
that the JSON result keeps `name` and `version`, and update the repository's
strict consumer of that result and the
[Output and exits](../specs/contracts.md#output-and-exits) rule. Run every
listed read command under `env -i PATH=/usr/bin:/bin` from a new temporary
directory. Run both generators twice and
require an unchanged worktree after the second run. Run `make test-offline`
and `make test-release`, because the installed-binary surface changes.

### TASK-114 Record and return context refs

Implement the correlation context contract. Run the ambient and explicit
vectors in [Context ref admission](../specs/contracts.md#context-ref-admission).
Verify the grammar, the three
limits, merge order, and duplicate removal. Cover a malformed explicit ref,
fourteen explicit refs accepted, and a fifteenth explicit ref rejected before
allocation. For ambient input, cover an unparseable variable and a `v` other
than `1` ignored as a whole, one invalid ref dropped while its valid neighbors
are kept, refs beyond the sixteenth slot dropped, and exactly one diagnostic
in each case. Cover an attached MCP server that ignores the ambient variable.
Compare a review started with refs against the same review started without them
and require equal source identity, target digest, project binding, finding
fingerprints, prompts, and lock payload digest. Verify that no child process
receives the variable under CLI `review` or `mulgae mcp`, including the
descriptor-sanitizing exec path. Verify the new ordinary and live
composite manifest versions and the new run-status version, reads of older
versions, restart and reconciliation
keeping the first recorded value, a resume composite with its own refs and
parent ref, refs on diagnostic-only rows, the projection in the observation
mode, and the exact-match filter. Verify that native JSON, human output, all
ten MCP tool results, stderr, usage errors, preflight, and exports carry no
caller-supplied ref value; Mulgae's own refs may appear in native `runs list`.
Update the artifact pairing helpers and every exact-version gate, and verify
that a run manifest v7 without refs equals the equivalent v6 run for recovery
eligibility, verified reads, and export. Verify that 16 stored refs plus the
parent are kept, and that the parent is never exported.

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
Make gates run with the Haepari variables unset and an isolated Haepari build
first on `PATH`. Scripted and evidence runs use an isolated controller at a
temporary `HAEPARI_HOME`, record the build's SHA-256, and leave `~/.haepari*`
untouched.

#### Gul consumer replay

Replay Gul's consumer requests against the exact candidate binary on a fixture
root. Gul's consumer draft at commit `062c52b` is non-normative context; the
interface set governs. The draft builds argv in
`internal/cockpit/clirunner/mulgae.go`, and its 12 request bodies are in
`test/acceptance/reviews/testdata/view-requests.json`. Rebuild each body as
argv: the command words, then the flags in Gul's fixed order, then
`--output aquarium-json`. Gul adds `--project-root <root>` and passes each
flag once.

- `runs list`: `--limit N` (always; at most 100, default 20), `--cursor T`
  (optional), and `--context-ref R` (optional, one; Gul refuses private refs).
- `status`: `--run`.
- `inspect` and `findings`: `--run`, `--expected-project-binding` (optional),
  `--expected-publication-receipt`, `--severity` (`inspect` defaults to
  `low`), `--limit` (always; at most 100, default 100), `--cursor` (optional),
  `--requirements-limit` (when above 0), and `--requirements-cursor`
  (optional).
- `read-finding`: `--run`, `--finding`, `--expected-project-binding`
  (optional), `--expected-publication-receipt`, then `--offset` and
  `--expected-content-sha256` as a pair.
- `read-report`: the same, with exactly one of `--role` and `--requirement`.

Every argv must parse; a generic usage failure from an unknown flag or flag
order fails the replay. Gul accepts a cursor of at most 4,096 bytes matching
`^[A-Za-z0-9_][A-Za-z0-9_.:+-]*$`, requires a `<b64>.<hex>` cursor to carry a
strict JSON payload with no absolute path or private ref, and rejects `""`.

Verified reads (`inspect`, `findings`) check a request in this order:

1. Parse bounds. A cursor or requirements cursor over 4,096 bytes is
   `cursor_invalid`; other flag errors are usage errors.
2. Project-context lease revalidation. An unavailable or changed binding fails
   with security exit 8.
3. The expected project binding. A mismatch is `project_binding_mismatch`.
4. Run resolution.
5. Request validation. Requirements bounds, query kind, a minimum severity of
   `info` or an invalid one, and a malformed receipt are `cursor_invalid`; the
   page limit is checked too. The CLI already rejects an unsupported minimum
   severity, `info` included, at step 1 as a usage error, so the severity case
   here applies only to non-CLI callers.
6. The publication load and receipt match. An uncommitted publication fails
   with exit 7 when the request carries a receipt or cursor, or when it is a
   `findings` request. A committed publication with another receipt is
   `publication_receipt_mismatch`.
7. Cursor decode.

`project_binding_mismatch` is reachable from an observation read, so
`errors[]` lists it; `TASK-113` derives every code from the code. None of the
12 bodies carries `--expected-project-binding`, a malformed
receipt, or an invalid severity, so steps 1, 3, and 5 pass. Expected outcomes:

- `runs-page-2` carries a synthetic cursor (payload `{"offset":3,...}`) whose
  digest does not match Mulgae's. `runs list` decodes the cursor before it
  reads any run record, so the result is `mulgae.error/v1` with
  `cursor_invalid` and exit 2. Alternatively, the replay replaces the cursor
  with one from the preceding page on the fixture root and expects success.
- `findings-b-page-2` carries a synthetic run (`r_...0b`) and receipt
  (`sha256:bbbb...`), so it never reaches the cursor. On a root without that
  run, it fails with the typed run-unavailable error at exit 7; `status`
  reports `artifact_unavailable` for a missing run, and the replay records the
  exact `findings` code. On a root where run b is committed, it fails with
  `publication_receipt_mismatch` at exit 2. Either code must be listed in
  `errors[]`.
- The other bodies with synthetic run IDs and receipts fail with the same
  typed errors, in the same order.
- A fixture root populated with matching runs may replace the synthetic IDs to
  test success documents.

## Review items and ownership

An independent review of this registration raised the items below, and
`TASK-110` settled each rule. The review IDs are the review's own. Items with
an `RA-` ID come from re-auditing this plan against the EPIC-020 closeout at
`f44da08`. The rule column links the canonical planned requirement; the other
columns name the Tasks that implement and test it.

| Item | Rule | Implementation | Tests |
|---|---|---|---|
| Context ref placement (interface set §12 item 17) | [Context ref placement](../specs/contracts.md#context-ref-placement) | `TASK-112` (native `runs` without caller refs), `TASK-113` (documents carry refs, empty until `TASK-114`), `TASK-114` (records and MCP input) | `TASK-114`: native JSON, human output, all ten MCP results, stderr, usage errors, preflight, and exports carry no caller-supplied ref value, while Mulgae's own refs may appear in native `runs list`. `TASK-115`: documentation and the CLI capability gate |
| R4-23 byte-identical scope | [Byte-identical scope](../specs/contracts.md#byte-identical-scope) | `TASK-111` (`--project-root`), `TASK-112` (`runs` variant), `TASK-114` (refs and the ambient variable) | `TASK-111`, `TASK-112`, `TASK-114`: goldens over the listed invocations. `TASK-113`: goldens rerun after the observation-mode scan, plus schema validation |
| Versions, pairings, and `version --json` | [Versions and amendment rules](../specs/contracts.md#versions-and-amendment-rules) | `TASK-112`; `TASK-113` (`version --json`, its strict consumer, the output rule); `TASK-114` (pairing helpers and exact-version gates) | Each: paired example, semantic tests, generators twice. `TASK-114`: a v7 run without refs equals v6 for recovery, reads, and export |
| R1-39 target anchors | [Target anchors](../specs/contracts.md#target-anchors) | `TASK-112` (published runs; v2 through v4 report `unknown`), `TASK-114` (run status v5) | `TASK-112`: every target kind, an unborn stage, a root commit. `TASK-113`: schema. `TASK-114`: v5 before and after admission |
| R4-16 source revision | [Source revision](../specs/contracts.md#source-revision) | `TASK-112` (native `revision`), `TASK-113` (`source.revision` and the status receipt) | `TASK-112`, `TASK-113`: a non-leading row, `omitted_count` alone, an empty page, `context`, a receipt, and mode parity. `TASK-114`: equal revisions with and without refs and filters |
| R1-32 and RA-3 remote allowlist, with reasons | [Per-read remote allowlist](../specs/security.md#per-read-remote-allowlist) | `TASK-113` | `TASK-113`: two-way classification over every document schema |
| R4-03 own and foreign refs | [Field sensitivity](../specs/security.md#field-sensitivity) | `TASK-113` (documentation) | None |
| RA-1 parent in run status | [Ref storage, identity exclusions, and polling](../specs/contracts.md#ref-storage-identity-exclusions-and-polling) | `TASK-112`, `TASK-114` | `TASK-112`: a live composite parent and a null parent from v4. `TASK-114`: the v5 parent |
| RA-2 parent ref and export | [Settlement record](../architecture-decision-records/cockpit-observation-and-correlation.md#settlement-record) | `TASK-114` | `TASK-114`: 16 refs plus the parent stored, the parent never exported. `TASK-117`: export |
| Ambient and explicit refs (D10, D25, D37) | [Context ref admission](../specs/contracts.md#context-ref-admission) | `TASK-114` | `TASK-114`: vectors A1 through A18 and E1 through E7; every child spawn class, including the descriptor-sanitizing exec path, under CLI and `mulgae mcp` |
| Handshake and error table (D51) | [Handshake and error table](../specs/contracts.md#handshake-and-error-table) | `TASK-113` | `TASK-113`: exact key sets, the four required reads plus `context`, the cursor rows, exits from the permitted sets |
| Read environment (D52) | [Read environment](../specs/contracts.md#read-environment) | `TASK-111`, `TASK-112`, `TASK-113` | Each: `env -i PATH=/usr/bin:/bin` from a new temporary directory |
| Runs cursor | [Runs cursor](../specs/contracts.md#runs-cursor) | `TASK-112` | `TASK-112`: the cursor tests in its section. `TASK-113`: Gul's cursor safety predicate |
| Root admission, project ref, and non-Git roots | [Project root and project ref](../specs/contracts.md#project-root-and-project-ref) | `TASK-111` (admission), `TASK-112` (project ref) | `TASK-111`: the root cases in its section. `TASK-112`: the interface-set vectors, equality with realpath(3), a linked worktree, null at a non-Git root |
| Observation mode selection and SIGTERM | [Observation documents](../specs/contracts.md#observation-documents) | `TASK-113` | `TASK-113`: duplicate, conflicting, and unknown flags around `--output`; SIGTERM |
| Non-authoritative rows | [Non-authoritative rows](../specs/contracts.md#non-authoritative-rows) | `TASK-112` | `TASK-112`: diagnostic row states against the v4 `run_state` enum |
| Identity exclusions | [Ref storage, identity exclusions, and polling](../specs/contracts.md#ref-storage-identity-exclusions-and-polling) | `TASK-114` | `TASK-114`: equality with and without refs |
| Polling rule and cadence | [Ref storage, identity exclusions, and polling](../specs/contracts.md#ref-storage-identity-exclusions-and-polling) | `TASK-112` (measurement), `TASK-115` (documentation) | `TASK-112`: measured read cost in the implementation guidance |
| Haepari-queued diagnostic row and holder label | `TASK-112` section | `TASK-112` | `TASK-112`: whether a queued review has a diagnostic row before acquisition; holder label stability |
| Gul consumer replay | [Gul consumer replay](#gul-consumer-replay) | `TASK-113`, `TASK-116` | `TASK-116`: the replay expectations |
| Haepari test isolation | `TASK-112` and `TASK-116` sections | `TASK-112`, `TASK-116` | Build SHA-256 recorded; `~/.haepari*` untouched |

## Out of scope

- Starting or cancelling a review from Gul, a durable job owner, and a daemon.
- A lock-based liveness marker for running reviews.
- Remote display of provider-authored content. Gul owns that boundary; Mulgae
  only declares eligibility.
- A cross-project index or a `projects list` command. Gul supplies each root.
- Any change to MCP `list_runs`, `get_run`, or the review-await lifecycle.
- Haepari lock attribution, which belongs to EPIC-022.
