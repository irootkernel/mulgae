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

Attached MCP exposes `get_context`, `preflight_review`, `run_review`,
`start_review`, `await_review`, `cancel_review`, `list_runs`, `get_run`,
`inspect_review`, and `list_findings`.

The three review tools accept an optional single-line objective of at most
4,096 UTF-8 bytes for ordinary and resume requests. Omit NUL, CR and LF.
An MCP objective can begin with `--`. CLI `--objective` accepts up to 12,000
UTF-8 bytes, and its flag parser rejects a value that starts with `--`.

Prefer one start and one pending await on its exact returned invocation.
An interrupted await ends only the observer.
Explicit cancellation still requires awaiting terminal completion; a lost start
response never authorizes another start.

Historical ordinary, child, composite, failed and no-change records remain
verified and unchanged. Query, report, export, cleanup ancestry protection and
provider-free P0/P1/P2 reconciliation remain supported. They grant no source
replay or new child/composite execution authority.

For a verified partial live Git-backed result, preflight the exact run with
`review --resume-run <run_id> --preflight`. Execute the same request without
`--preflight`. In MCP, send `resume_run_id` to `preflight_review`,
`run_review`, or `start_review` when `selective_recovery: v1` is advertised.
Use an exact ID. Target, role and requirements overrides are refused, and any
artist selectors must match the parent.
Supply the exact original objective when the parent used one. The MCP
objective limit above also applies when resuming a review started from CLI.
Each resume acquires a fresh coordination grant. Retained roles make no
provider calls or qualification probes.
