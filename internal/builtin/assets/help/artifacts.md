# Artifacts

Configuration and durable review state live beneath `.mulgae/`. Only
`config.yaml` is shareable policy; `local.yaml` and runtime state remain private.
A live review uses this logical layout:

```text
.mulgae/{session_id}/{run_id}/
  manifest.json
  status.json
  mulgae-runtime.jsonl
  attempts/
  validation/
  role-reports/<role>.md
  source/source.json
  support/index.json
  excerpts/
  review_<uuidv7>.json
```

Ordinary live reviews publish a v6 review artifact with a v7 manifest, a v5
support index, and receipt v2. They bind live source selection, attempt and
provider identity, complete role reports, verified excerpts, and selected raster
observations. Runtime run status v5 records caller context refs, target anchors,
and any parent run at admission. Live reviews contain no target capture
manifest, copied source tree, or full-source replay archive. Source identity is
selection metadata, not an atomic content fingerprint. Source closure and
provider drain remain separate trusted provenance.

Publication commits atomically when `manifest.json` is installed under
`store.lock` after immutable support files, role reports, excerpts,
`support/index.json`, and `review_<uuidv7>.json` are synced. A no-change run
publishes with zero attempts and no provider identity. An incomplete run
directory without a valid `manifest.json` carries no publication authority and
is never fabricated into a final result.

Live selective recovery (`--resume-run` / `resume_run_id`) publishes a v3
composite artifact with a v4 composite manifest, support index v6, and receipt
v3, settling its parent pin under `store.lock`. The child retains its own role
reports and verified evidence and requirements copies, and stores attempts only
for roles it executed. Reused attempts refer to origins by exact receipt. If
cleanup removes an origin, the child's verified result remains available and
origin attempt content becomes unavailable. Missing or altered child support
fails integrity.

Unrecognized pre-v7/v4 or retired-provider run directories are omitted from
`runs list` (`omitted_count`), fail closed on direct reads, and stay protected
as `corrupt` in `mulgae clean` (they do not affect new runs; to reclaim them on
upgrade, keep `.mulgae/config.yaml` and `.mulgae/local.yaml` and remove
pre-`v0.1.29` run/epoch directories manually).

Use exact public status, inspect, findings, read-report, read-finding, and
excerpt surfaces. Content is read in integrity-bound chunks; missing evidence
cannot be replaced from current working-tree files.

Redacted exports default to `.mulgae/exports/<run-id>.zip` with a manifest
sidecar. They exclude native paths, credentials, raw provider streams, and
private recovery or requirements support. Cleanup uses native dry-run
eligibility and retains active, incomplete-active, corrupt, and pinned-parent
state. Never delete active or supported runtime files manually to bypass
cleanup protection (narrow pre-`v0.1.29` upgrade exception: preserve
`.mulgae/config.yaml` and `.mulgae/local.yaml`, and remove unrecognized
pre-`v0.1.29` run/epoch directories manually). An
active resume marks its protected parent with the `active` clean-plan reason.
Redacted live composite exports keep origin receipt identifiers with normalized
findings and evidence and exclude private support.

Qualification blocks from offline pre-dispatch route admission remain in the
selected roster with a provider and reason, and have no attempt or role report.
Diagnostic-only status records can identify the same blocked roles even when no
publication was created.
