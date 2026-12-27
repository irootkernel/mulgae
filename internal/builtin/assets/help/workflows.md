# Workflows

Every review requires exactly one original-source selector:

| Selector | Source and scope |
|---|---|
| `--workspace` | Tracked and nonignored untracked regular files in the original workspace |
| `--stage` | HEAD to the actual index; unborn HEAD uses an empty base; conflicts fail |
| `--head` | Every file in the resolved HEAD tree |
| `--commit REVISION` | Resolved commit against its first parent; a root commit uses an empty base |
| `--diff LEFT..RIGHT` | Direct comparison of the resolved endpoints |
| `--diff LEFT...RIGHT` | Merge-base comparison against the resolved right endpoint |

Sources must be regular files. An eligible workspace symlink or other
non-regular file rejects the selection with `unsafe_source` before providers.
For Git scopes, a symlink or unsupported non-regular blob anywhere in either
selected tree or the index rejects the whole selection, including unchanged
paths. Submodules are skipped. Preflight applies the same rules.

CLI and MCP preserve the typed source-admission codes: `invalid_source`,
`unsafe_source`, `conflicted_index`, `revision_unavailable`,
`merge_base_unavailable`, `source_unavailable` and `unsupported_content`.
They retain their failure classes; native paths and Git diagnostics remain
private. A stronger joined failure keeps its own public classification.

Workspace and index state must remain unchanged while the review runs. Mulgae
retains root identities and resolves committed operands once; it does not create
a source snapshot, checkout, worktree, full-source archive, content fingerprint,
or drift monitor. `.gitignore` affects workspace discovery; `.mulgaeignore` is
neither generated nor processed. Ignoring a path is not a filesystem sandbox.

Use the same selected target, roles, objective and artist inputs for preflight
and execution. Obtain the project binding independently from the intended root:

```bash
mulgae context --output json
mulgae review --stage --preflight --expected-project-binding "$binding" --output json
mulgae review --stage --expected-project-binding "$binding" --output json
```

The optional project binding rejects a different or replaced Git worktree.
An unguarded non-Git workspace remains supported; its binding and preflight
project-binding capability are empty. Supplying an expected Git binding fails
closed on that root.
It is not an idempotency key or a content/request digest. Retired capture-bound
request guards, `--dirty`, `--patch`, `--stdin`, `followup`, `delta`, `rerun`, and
`compose` are rejected before provider execution. Request no automatic fallback.

Preflight v14 reports source selection identity, candidate count, native read
plan, configured routes, timeouts and enclosing budgets. Its source identity
hashes selection metadata, not workspace/index file contents. It discovers and
invokes no provider and creates no run, diagnostics or publication. Ordinary
preflight lists source paths; selected artist inputs also validate the brief
and PNG/JPEG/WebP bytes. CLI emits the full native read plan; MCP summarizes it
with `read_count` and source-selection metadata. No source or provider-content
byte ceiling applies.

Validate optional local requirements without invoking providers:

```bash
mulgae review --stage --preflight --requirements requirements.json \
  --objective "Review the selected change." --roles logic --output json
```

The input follows `mulgae-requirements-input.v1`: explicit IDs, text, acceptance
criteria and one selected owner role. It may be untracked or absent from the
reviewed commit. Preflight returns its digest, selected IDs/owners and known
extraction policy, with evaluation not run. It exposes no requirement prose and
locks neither source nor input. Omit `--preflight` for assessment through selected
owner roles. Requirements execution needs the existing Git/common-directory
binding; Git context advertises `requirements_assessment: v1`. Non-Git preflight
validates input but reports execution unavailable and an empty capability;
execution fails with `contract_unsupported` before private writer/provider effects.
Objective-only non-Git reviews remain supported. MCP review/preflight inputs accept
the same local path as `requirements_path` without changing start/await/cancel.

`inspect` and `findings` return a separate `requirements` page with whole selected
and evaluated counts, owner/verdict/reason and provider/derived origin. Use
`--requirements-limit` (1 through 100, default 100) and `--requirements-cursor`; finding
severity and pagination do not filter requirements. MCP `inspect_review` and
`list_findings` use `requirements_limit` and `requirements_cursor`.

```bash
mulgae inspect --run r_... --requirements-limit 20 --expected-project-binding sha256:... --output json
mulgae read-report --run r_... --requirement RCI-001 --expected-project-binding sha256:... --expected-publication-receipt sha256:... --output json
```

Follow `requirement_content_uris` through MCP resources or read the same item
through CLI content chunks. Preserve its publication/content digests on
continuation. Rationale, selected-side evidence, scope and limitations have no
prose byte ceiling. Reports include unmet/unverified and omitted answers.
Calling inspection tools does not establish a host's native resource support;
use the guarded CLI content route when that resource reader is unavailable.
No-change assessments are not run and have zero evaluated rows. Historical
unknown counts stay null; a new request without input has known zero counts.
Reads use verified retained support without providers or current-source fallback.
Portable export excludes private requirements. Cleanup removes retained run copies
and never the original project input.

A no-change selection publishes zero attempts and no provider identity. Its
preflight has `status: no_change`, no transmissions and an eligible execution
budget with reason `no_change`, zero active lanes and zero invocations.
`--preflight` cannot be combined with `--session`.

Inspect the exact completed run:

```bash
mulgae status --run r_... --output json
mulgae inspect --run r_... --output json
mulgae findings --run r_... --severity low --output json
mulgae read-finding --run r_... --finding F001 --output json
mulgae read-report --run r_... --role logic --output json
mulgae excerpt --run r_... --finding F001 --source-identity-sha256 sha256:... --evidence-index 0 --output json
mulgae report --run r_... --output-path reports/review.md
mulgae export --run r_... --output json
```

Preserve inspection's binding, publication receipt and source identity on
content reads and continuations. Follow every returned cursor and content
chunk. Reports remain authoritative when extraction is mixed or reports-only;
zero extracted findings do not prove a clean report.

Read a project from another directory by passing its canonical root to
`status`, `inspect`, `findings`, `read-finding`, `read-report`, `context` or
`runs list`:

```bash
root=$(cd /path/to/project && pwd -P)
mulgae status --run r_... --project-root "$root" --output json
```

The root must be absolute and clean, with symlinks evaluated, and name an
existing directory. A relative or unclean spelling, a symlinked spelling or
symlinked parent, a missing root and a non-directory are usage failures (exit
2) before any request is created. A spelling that differs only in letter case
or Unicode normalization (NFC or NFD) names the same directory on a case- and
normalization-insensitive APFS volume and is admitted. No output contains the
root, and these reads need only `PATH`. The working directory must still
resolve: an unavailable one fails with exit 10 first. `excerpt`, `report`,
`review`, `export` and `clean` reject the flag. `init`, `providers`,
`heartbeat`, `doctor`, `config` and `schema` have their own `--project-root`;
there a symlinked spelling of the root is `security_rejected` (exit 8) for
`doctor` and `providers`, not a usage failure. Pass the canonical root to every
command. `mulgae mcp --project-root` canonicalizes an alias.

List the project's published and diagnostic-only runs, newest first:

```bash
mulgae runs list --project-root "$root" --output json
mulgae runs list --project-root "$root" --limit 50 --cursor "$next_cursor" --output json
```

`--limit` accepts 1 through 100 and defaults to 20. Follow `next_cursor` for
the next page. `cursor_invalid` (exit 2) means an empty, malformed or tampered
cursor: omit `--cursor`. `cursor_mismatch` (exit 2) means a cursor from another
version or project: restart paging. `omitted_count` counts unreadable entries;
a record that disappears between enumeration and its read is dropped, not
counted. `revision` changes when the page changes, and running rows carry
`last_seq`.

A row with `diagnostic_only: true` is not authoritative and may be stale. Its
`publication_status` is null. Its `run_state` is nonterminal while `pending` or
`running`; any other value is terminal. A crashed process leaves `running`, so
judge staleness by `updated_at`. A terminal diagnostic row, such as `failed` or
`cancelled`, has no receipt. An interrupt that stops a running provider can be
recorded as `failed`, because the provider failure decides the terminal state;
an interrupt while the review waits in the Haepari queue records `cancelled`. A
queued review is a `running` diagnostic row with zero `role_path_*` counts and
`last_seq` 0. An observer joins it to a queued Haepari request by
`holder == "mulgae:" + session_id + ":" + run_id`.

The page carries `project_ref` (`aq:git:repo:<sha256>`) and `project_binding`.
Outside any worktree both are null. At a directory inside a repository that is
not a worktree root, `project_ref` names the enclosing repository and
`project_binding` is null. Rows carry the Mulgae-owned `run_ref` and
`parent_run_ref`. Native rows never carry caller refs; only
`--output aquarium-json` rows return them. `runs list` writes nothing and
starts no provider or Haepari process. MCP `list_runs` is unchanged.

`runs list --context-ref REF`, given once, keeps rows whose recorded refs
include `REF` exactly. A ref that fails the grammar, the 256-byte limit or
Mulgae's redaction is a usage failure (exit 2) with the generic usage message.
A filter that matches nothing reads every run.

Attached MCP exposes `get_context`, `preflight_review`, `run_review`,
`start_review`, `await_review`, `cancel_review`, `list_runs`, `get_run`,
`inspect_review`, and `list_findings`.

The three review tools accept an optional single-line objective of at most
4,096 UTF-8 bytes for ordinary and resume requests. Omit NUL, CR and LF.
An MCP objective can begin with `--`. CLI `--objective` accepts up to 12,000
UTF-8 bytes, and its flag parser rejects a value that starts with `--`.

Attach caller-supplied context refs with repeatable `review --context-ref REF`
on CLI, or `context_refs` on MCP `preflight_review`, `run_review` and
`start_review`: at most 14 per request, for example `aq:example:task:T-1`.
Each ref must match
`^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$`,
fit in 256 bytes and stay unchanged by Mulgae's redaction. A bad ref fails
before any request. CLI prints `mulgae: invalid context ref at position N:
REASON` and exits 2; MCP returns `invalid_arguments` with
`The tool arguments are invalid: context_refs item N: REASON.` Reasons are
`too_many`, `too_long`, `invalid_grammar`, `redaction_altered` and, on MCP
only, `not_a_string`. Preflight checks refs and records nothing. A resume
records only the refs passed to it, and a repeated ref is recorded once.

A non-preflight CLI `review` also reads `AQUARIUM_CONTEXT`, a
`{"v":1,"refs":[...]}` value of at most 4,096 bytes. Its refs follow the
explicit ones, the first occurrence wins, and a run records at most 16. A bad
value never fails the review: Mulgae drops what it cannot use and writes one
first stderr line, `mulgae: warning: AQUARIUM_CONTEXT <class>; dropped <n|all>`,
with class `too_large`, `invalid_utf8`, `invalid_json`, `invalid_shape` or
`entries_dropped`. Mulgae removes the variable from its environment for every
command, so no child process receives it, and `mulgae mcp` never reads it.

Refs are unverified attribution hints. They never change source identity, the
target, the project binding, finding fingerprints, prompts or recovery
eligibility, and they are not idempotency keys. A path is never a ref. Refs
are returned only in `--output aquarium-json` documents; see `mulgae help ci`
for that mode and for the capability check before passing refs.

Prefer one start and one pending await on its exact returned invocation.
An interrupted await ends only the observer.
Explicit cancellation still requires awaiting terminal completion; a lost start
response never authorizes another start.

While you await a review you started, do not poll `get_run`, `list_runs`, CLI
`status` or `runs list`, files or processes; wait on the pending await or the
CLI process handle. This rule binds the agent that started the review. A
separate same-user observer, such as a cockpit view, follows this cadence and
only while the view is visible: `status --run` for one running review every 10
seconds or slower; `runs list` every 30 seconds or slower, backing off to 60
seconds; `inspect` and `findings` once after the terminal transition, cached by
`publication_receipt`, with `findings --limit` at most 100; `read-finding` and
`read-report` only for a Mac-local view, and never polled. Skip unchanged pages
by `revision` and `last_seq`. Each read process still incurs fixed startup CPU
(~170 ms p50 with lazy per-schema compilation) plus per-row verification cost,
so poll no faster than this cadence, and slower when you can.
A `--context-ref` filter that matches nothing reads every run.

Publication commits atomically via `manifest.json` installation under
`store.lock`. Pre-v7/v4 or retired-provider run directories are counted under
`runs list` `omitted_count`, fail closed on direct reads, grant no source replay
or new child/composite execution authority, and stay protected as `corrupt` in
`mulgae clean` (they do not affect new runs; to reclaim them on upgrade, keep
`.mulgae/config.yaml` and `.mulgae/local.yaml` and remove pre-`v0.1.29`
run/epoch directories manually).

For a verified partial live Git-backed result, preflight the exact run with
`review --resume-run <run_id> --preflight`. Execute the same request without
`--preflight`. In MCP, send `resume_run_id` to `preflight_review`,
`run_review`, or `start_review` when `selective_recovery: v1` is advertised.
Use an exact ID. Target, role and requirements overrides are refused, and any
artist selectors must match the parent.
Supply the exact original objective when the parent used one. The MCP
objective limit above also applies when resuming a review started from CLI.
Each resume acquires a fresh coordination grant. Retained roles make no
provider calls or offline admission probes.
