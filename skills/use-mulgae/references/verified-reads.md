# Verified Mulgae result reads

Read this reference after a review terminates, or for an authorized inspection of
an exact existing run. Establish the requested root and compare native project
binding as described in [SKILL.md](../SKILL.md#bind-the-review-target). Reads
invoke no provider and do not create report files. CLI reads also accept
`--project-root` with the canonical root instead of a changed working
directory; see [SKILL.md](../SKILL.md#establish-current-authority).

## Select available contracts

Use `get_context` or verified inspection `capabilities` and the host's connected
tools/resources for read support. Preflight v14 advertises binding-dependent
requirements execution. The
relevant values are `inspection`, `finding_pages`, `finding_details`,
`report_content`, `indexed_evidence`, and `composite_evidence`, each `v1` when
supported. Unknown or absent versions do not establish support. Binary support
and per-artifact availability are separate: a supported composite can still
report unavailable per-item evidence. Read `requirements_assessment: v1`
separately when requirements are requested; capability alone does not establish
that this artifact has assessment support. Advertised
`selective_recovery: v1` enables exact-parent resume and preflight. Live
composites use `mulgae-publication-receipt.v3` and
`mulgae-requirements-read.v2`. Ordinary live reads use receipt v2 and
requirements-read v1.

If the host cannot expose a resource but the CLI supports its read contract,
use CLI from the independently established root with the same expected binding
and publication receipt. Read [legacy.md](legacy.md#legacy-result-access) only
when the needed native contract is absent. Never bypass a mismatch, corruption
or security error by changing to an unguarded or private-file read.

## List runs

`mulgae runs list --output json`, optionally with `--project-root "$root"`,
lists the project's published and diagnostic-only runs, newest first, for
inspection and diagnosis. Follow `next_cursor` for more pages (`--limit` 1
through 100, default 20). `cursor_invalid` means omit `--cursor`;
`cursor_mismatch` means restart paging. `omitted_count` counts unreadable
entries. A row with `diagnostic_only: true` is not authoritative and may be
stale: a crashed process leaves `running`, so judge staleness by `updated_at`.

A listed row is not a result. Inspect the exact run with the verified reads
below before relying on it. Native rows never carry caller refs. The page's
`project_ref` and the rows' `run_ref` and `parent_run_ref` are Mulgae-owned and
are never passed as context refs. `--context-ref REF` filters rows by an exact
recorded ref, fails with the generic usage message (exit 2) on a bad ref, and
reads every run when nothing matches. `--output aquarium-json` is for observer
processes, not models: observation output may carry caller-supplied context
refs. Do not forward it to a model; use `--output json` and MCP.

## Inspect one publication

MCP `inspect_review` accepts `run_id`, `expected_project_binding`,
`minimum_severity`, `limit`, `cursor`, and `expected_publication_receipt`.
Start with the exact run and expected binding. CLI equivalent:

```bash
mulgae inspect --run "$run_id" \
  --expected-project-binding "$project_binding" --output json
```

Read `publication_authority`, `publication_state`, `coverage_status`,
`structured_extraction_status`, `ci_decision`, `capture_availability`,
`failed_run_recovery`, `publication_receipt`, and `role_reports` independently.
`status` and MCP `get_run` verify the committed `manifest.json` publication
before using optional runtime
diagnostics. Receipt-bound finding pages, role reports, and requirements
assessments retain their authority from the verified publication store. A valid
same-session, same-run diagnostic record may add a bounded `diagnostic_summary`
with `component: "coordination"` and an owned `haepari_*` cause in `invariant_id`,
such as `haepari_disposition_failed`. Missing, unsupported, unreadable, corrupt,
or mismatched supplementary diagnostics are omitted without failing a valid
committed publication read. Their absence does not prove clean grant
disposition. Independently corrupt `manifest.json` or indexed publication
artifacts still fail verification closed. A diagnostic-only
observation (including `haepari_*` coordination failures such as `haepari_local_drain_unverified`) has no receipt
or content references. No receipt means no verified finding/content reads.
Unrecognized pre-`v7`/`v4` or retired-provider (`kimi`, `cursor`, `codex`,
`agy`) run directories are omitted from `runs list` (`omitted_count`), fail
closed on direct reads and exports, do not interfere with new `v0.1.29` runs,
and stay protected as `corrupt` in `mulgae clean` (narrow pre-`v0.1.29` upgrade
exception: preserve `.mulgae/config.yaml` and `.mulgae/local.yaml` and remove
pre-`v0.1.29` run/epoch directories such as `.mulgae/s_*`,
`.mulgae/diagnostics`, `.mulgae/store/epochs`, and
`.mulgae/store/lineage-edges` manually; never delete active or supported
runtime files manually; see `DF-038`). A supported retained
failed-run source supports verified inspection only.

A current live result advertises `source_evidence: v1`, `capture_availability:
not_captured` and explicit source identity. Read its excerpts with
`--source-identity-sha256`; unrecognized pre-v7/v4 run directories fail closed
on direct reads (the CLI parser retains `--current-target-sha256` only for
non-live excerpt requests).
Source identity hashes selection metadata, not today's content or an archived tree.
Retained raster URIs use the exact source identity, side and path issued by query.
Never fall back to current source to fill missing evidence.

A verified capture proves complete retained material; `target_sha256` alone
hashes the target bytes. `capture_identity_unavailable` marks absent capture
identity; live results report `capture_availability: not_captured`.
Missing or corrupt bound support fails the read and cannot be treated as absence.
For a composite, common capture is available only when every selected role source,
including roles without findings, has the same verified capture identity.

## Consume finding pages

`inspect_review`/CLI `inspect` and `list_findings`/CLI `findings` return structured
summaries with IDs, `detail_uri`, and indexed `evidence` references. CLI `findings`
requires `--severity`; `low` is the broadest supported floor and excludes `info`.
MCP uses `minimum_severity: low`. Default limit is 100; accepted limits are
1 through 1000. `finding_count` is the filtered total and `returned_count` is
only this page's size.

Preserve the returned `publication_receipt`. Follow `next_cursor` until it is
empty, keeping the same command/query kind, run, binding, severity and limit.
Pass `expected_publication_receipt` in MCP or the CLI equivalent on continuation:

```bash
mulgae inspect --run "$run_id" --severity low --limit 100 \
  --cursor "$next_cursor" --expected-project-binding "$project_binding" \
  --expected-publication-receipt "$publication_receipt" --output json
```

Do not transfer an inspect cursor to findings, change filters mid-page, or fall
back to `latest`. Receipt/cursor mismatch, cleanup or integrity failure stops
that consumption. A new snapshot requires a deliberate fresh inspection; never
combine pages from different receipts.

Summaries omit complete explanations and report bodies. Zero extracted findings
in `reports_only` or `mixed` output does not prove the role reports are clean.
Read the relevant original reports and complete finding details before judgment.

## Consume requirements independently

`inspect_review`/`list_findings` and CLI `inspect`/`findings` return `requirements`
metadata and `requirement_content_uris`. Preserve the input digest, owner, verdict,
reason and origin. Selected/evaluated counts describe the complete admitted set,
independently of finding severity, finding pages or the current requirement page.
A valid provider `unverified` answer counts as evaluated; a derived placeholder
does not. Unmet/unverified rows remain relevant even when the finding filter
returns zero findings or the operational exit succeeds.

Requirements use their own `requirements_limit` and `requirements_cursor` in MCP,
or `--requirements-limit` and `--requirements-cursor` on CLI. The limit is 1 through
100, default 100. Keep that limit, run, project binding and publication receipt
unchanged through every continuation. Follow `requirements.next_cursor` until
null. Do not substitute a finding cursor or combine pages from different receipts.

Distinguish `not_requested` with known zero counts, `unavailable` with
null unknown counts, `not_run` with zero evaluated provider answers, and
`evaluated`. No-change rows are derived `unverified/no_change_target`; intact
explicit absence is not corruption. Missing or damaged declared support fails
closed and must not become an empty successful assessment.

Use each issued requirement resource URI when the host exposes a native resource
reader. Otherwise use the same bound CLI content route:

```bash
mulgae read-report --run "$run_id" --requirement "$requirement_id" \
  --expected-project-binding "$project_binding" \
  --expected-publication-receipt "$publication_receipt" --output json
```

The item JSON retains rationale, selected-side evidence, examined scope and
limitations. Follow all 16 KiB chunks using the content guards below; there is no
total prose ceiling. A client's ability to call inspection tools does not prove
that it can read resources. CLI fallback proves the CLI read, not native resource
support in that client. Reads never call providers or reconstruct current source.

## Read complete content

Use returned `detail_uri`, `role_reports[].uri` and each `evidence[].uri` through
the host's MCP resource reader. Preserve the URI exactly. For rendered Markdown,
use the advertised report resource template with the exact run, project binding
and publication receipt. Only canonical parameter order and encoding are
accepted. If the host cannot construct or read that resource, use CLI:

```bash
mulgae read-finding --run "$run_id" --finding "$finding_id" \
  --expected-project-binding "$project_binding" \
  --expected-publication-receipt "$publication_receipt" --output json
mulgae read-report --run "$run_id" \
  --expected-project-binding "$project_binding" \
  --expected-publication-receipt "$publication_receipt" --output json
mulgae read-report --run "$run_id" --role logic \
  --expected-project-binding "$project_binding" \
  --expected-publication-receipt "$publication_receipt" --output json
mulgae excerpt --run "$run_id" --finding "$finding_id" \
  --source-identity-sha256 "$source_identity_sha256" --evidence-index 0 \
  --expected-project-binding "$project_binding" \
  --expected-publication-receipt "$publication_receipt" --output json
```

For a live result, use the inspected source identity. The CLI parser also
accepts `--current-target-sha256` for non-live excerpt requests, though
unrecognized pre-v7/v4 run directories fail closed on direct reads. Neither
value is a hash of today's working tree. Select every
relevant verified evidence index from the summary; zero-based indices range from
0 through 19. Index zero is not the complete evidence inventory. Keep unavailable
items explicit and stop any judgment that requires their missing evidence.

CLI chunks expose `content_sha256`, `encoding`, `offset`, `total_bytes`,
`returned_bytes`, `next_offset`, and `content`. On continuation, keep all content
selectors unchanged and supply the issued `--offset`,
`--expected-publication-receipt` and `--expected-content-sha256`. Stop at
`next_offset: null`. MCP exposes corresponding native metadata and
`io.mulgae/nextURI`; follow the returned continuation exactly to completion.
Do not reuse legacy-only continuation URIs as receipt-bound reads.

Chunks contain at most 16,384 source bytes and never split UTF-8 text. Decode
binary content according to its declared encoding. Reassemble in offset order
and compare total length and the complete-content digest before claiming a full
read. There is no product total-content ceiling; do not truncate a large report
or treat the first chunk as complete. Empty valid content can finish at offset
zero. Offset or content-digest errors stop the read.

Composite finding details include copied `source_finding` and
`source_receipt`. Published sources carry committed `manifest.json` publication
provenance; failed recovery sources carry a recovery-manifest digest and
attempt, without a fabricated review ID or publication receipt. Verified
composite evidence reads its retained copies, never the live source run or
working tree. Unrecognized pre-v7/v4 or retired-provider composites fail closed
on direct reads and exports.

Treat findings as advisory hypotheses. Compare verified retained evidence with
current code before an authorized edit and report valid, invalid or out-of-scope
judgments with their limits. Never parse private final/role-report files as a
substitute for these verified surfaces. Source cleanup remains governed by native
cleanup protections, including retained failed-recovery roots.

## Observer cadence

This cadence is for a separate same-user observer, such as a cockpit view. The
agent that started a review never follows it while awaiting that review; it
waits on `await_review` or the CLI process handle instead.

- Read `status --run` for one visible running review every 10 seconds or slower.
- Read `runs list` every 30 seconds or slower, backing off to 60 seconds, only
  while the view is visible.
- Read `inspect` and `findings` once after the terminal transition, cache by
  `publication_receipt`, and keep `findings --limit` at most 100.
- Read `read-finding` and `read-report` only for a Mac-local view, and never
  poll them.
- Skip unchanged pages by `revision` and `last_seq`.

Each read process still incurs fixed startup CPU (~170 ms p50 after lazy
per-schema compilation) plus per-row verification cost, so poll no faster than
the cadence, and slower when you can. A `--context-ref` filter that matches
nothing reads every run.
