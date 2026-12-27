# Contracts and artifacts

## Adopted extension status

[Native Haepari review coordination](haepari-review-coordination.md) owns
EPIC-016's shared review lifecycle and compatibility requirements. The current
owner and borrower implementation preserves CLI v27/MCP v1 shapes and adds closed
owned `haepari_*` terminal causes and coordination summaries. Native identifiers
and messages stay private. The private intent v2 (owned) and v3 (borrowed) add
local-drain proof while v1 remains readable with unknown proof. The
[EPIC-016 release record](../roadmap/README.md#epic-016-native-haepari-review-coordination-and-release-qualification)
documents migration, paired-skill and release qualification for v0.1.27. Public
wire changes follow the versioning rules below.

[Live workspace and Git review](live-workspace-and-git-review.md) owns current
CLI/MCP execution. TASK-038 wires the public cutover; TASK-039 owns complete
provider/client/release certification. The roadmap owns their lifecycle.
[Verified review contracts](verified-review-contracts.md) preserves EPIC-007's
pre-cutover capture/guard requirements and the verified-read foundations that
remain supported. [Review completeness and iteration](review-completeness-and-iteration.md)
plans optional explicit requirements assessment under the revised EPIC-008
scope. Its input and result extensions are unimplemented; batch rechecks and
cross-run comparison are excluded. This planning revision changes no shipped
schema, command or capability.

[Planned cockpit observation and correlation](#planned-cockpit-observation-and-correlation-epic-021)
holds EPIC-021's requirements: an explicit project root on read commands,
`runs list`, the additive `--output aquarium-json` mode, the `version --json`
handshake, and recorded context refs. TASK-110 to TASK-115 implemented them.
The
[decision record](../architecture-decision-records/cockpit-observation-and-correlation.md)
gives the rationale. [Read-only project context](#read-only-project-context),
[Run listing](#run-listing), [Observation output mode](#observation-output-mode),
and [Review context refs](#review-context-refs) describe the implementation.
The first three cite
[Project root and project ref](#project-root-and-project-ref),
[Observation documents](#observation-documents),
[Target anchors](#target-anchors), [Runs cursor](#runs-cursor),
[Source revision](#source-revision),
[Handshake and error table](#handshake-and-error-table), and
[Read environment](#read-environment), and the security specification cites
[Context ref placement](#context-ref-placement). The EPIC-021 section as a
whole is normative for current behavior, together with these current
sections. The roadmap records EPIC-021's completion.

[Legacy contract retirement, offline review admission, and single-manifest publication (EPIC-026)](#legacy-contract-retirement-offline-review-admission-and-single-manifest-publication-epic-026)
governs current active schema retention (`44` active JSON Schemas), offline
`mulgae review` route admission (`QualifyCurrent` live synthetic probing
isolated exclusively to `mulgae heartbeat --authorize-live-request`), and
single-manifest atomic `manifest.json` commits under `store.lock`, superseding
earlier historical-reader, pre-review live-probe, and `P0/P1/P2` journal
clauses below.

## Versioning

The public contract surface starts at v1. Configuration uses `version: 5`;
machine documents use identifiers such as `mulgae-run-manifest.v1`; prompts and
role definitions also carry v1 identities.

The initial release is a clean break from the pre-release prototype. Mulgae
does not read old command names, paths, environment variables, or schema
versions.

Composite recovery uses independent composite manifest and final-review
contracts. Published roots retain v1; failed-run recovery roots use v2.
Reruns whose source is a recovery manifest use `mulgae-run-manifest.v2` and
`mulgae-review-artifact.v2`. Existing
`mulgae-run-manifest.v1` and `mulgae-review-artifact.v1` documents retain their
ordinary review and child-run meanings and remain readable. Captured archive
v1 (single file) and v2 (manifest plus blobs) are separate format versions from
the review/manifest pair. Runtime-target reads preserve the exact accepted v1
archive representation; v2 reads reconstruct the retained transport bundle.
A composite's `review_composition` records its exact root and role sources; it never overloads
captured target `composite_identity` or child `immutable_lineage`.

The stable composition failure reasons are `composite_target_mismatch`,
`composite_target_digest_invalid`, `composite_lineage_mismatch`,
`composite_role_not_required`, `composite_role_already_satisfied`,
`composite_recovery_incomplete`, `composite_recovery_unavailable`,
`composite_selection_ambiguous`, `composite_validation_failed`, and
`composite_publication_incomplete`.

Current live-source roots use `mulgae-review-artifact.v6`,
`mulgae-run-manifest.v7`, and `mulgae-run-support-index.v5`. Manifest v7 is
v6 plus the required `context_refs` member. Review artifact v6 pairs with
manifest v7; pre-v7 ordinary and pre-v4 composite formats were retired under
EPIC-026. The `source_identity_sha256` binds the
canonical selector and resolved Git operands, never mutable file contents or a
candidate inventory. They omit captured `content_sha256`, snapshot provenance,
and replay support. Workspace and index consistency is `caller_maintained`;
resolved Git sources use `resolved_git_objects`. Both declare replay
`unsupported`. The normalized live finding contract is
`mulgae-provider-review-output.v2`; provider wire input remains v1.

Atomic `manifest.json` installation under `store.lock` commits these roots. `source/source.json` retains
selection metadata; required finding excerpts and selected PNG, JPEG, and WebP
observations remain receipt-bound support. No full source tree is retained.
Readers verify the support index, metadata, excerpts, binary signatures, and
digests without reopening the original source. Publication recovery reconciles
stored candidates and receipts; it does not replay reviewer execution.

Ordinary live inspection uses `mulgae-publication-receipt.v2`. Live composite
inspection uses `mulgae-publication-receipt.v3`. Both carry
`source_identity_sha256`, an empty capture identity, and `not_captured`
availability. Live redacted exports use `mulgae-export-manifest.v2` and carry
selection metadata and selected raster bytes. Captured receipt/export v1 and
artifact/manifest v1/v2 meanings remain unchanged. Their readers and exports
continue to verify historical support and report missing support as missing.
Opaque content cursors retain v1 while binding the versioned publication receipt.
Live-source runtime-target and attempt reconstruction fail with
`source_replay_unavailable`; stored reports, findings, and observations remain
readable.

CLI and MCP source admission preserve the closed reasons `invalid_source`,
`unsafe_source`, `conflicted_index`, `revision_unavailable`,
`merge_base_unavailable`, `source_unavailable` and `unsupported_content`.
MCP uses stage `admission` and the corresponding `usage`, `security` or
`artifact` class. The reason never exposes native paths or Git diagnostics.
A joined failure of another class retains the existing failure precedence.
See [source eligibility](live-workspace-and-git-review.md#review-targets) for
whole-selection rejection of source symlinks and other unsafe file types.

Config `version: 5` is additive rather than frozen: a release may add an
optional project-policy field without changing the version, and an omitted
field keeps its documented default. Compatibility therefore runs one way. A
newer Mulgae reads a `config.yaml` written by an older Config v5 release, but
the YAML decoder rejects unknown fields, so an older Mulgae rejects a file that
a newer one wrote with `config_yaml_invalid`. Because `config.yaml` is the Git-shareable
authority, every collaborator on a project must run a Mulgae at least as new as
the release that last wrote that file. Earlier config versions are rejected
rather than migrated automatically.

Ordinary live producers write `mulgae-review-artifact.v6` with
`mulgae-run-manifest.v7`; a v6 manifest written by an earlier release stays a
valid pair for review artifact v6. The manifest's `qualification_blocks`
matches the final's `qualification_blocked` outcomes. Each block identifies
the configured role/provider and typed failure. It carries no attempt or
report and counts toward incomplete coverage. If qualification blocked a
requirement's owner, the requirement is derived as `unverified` with
`answer_omitted`. A blocked artist contributes no retained image evidence.
Readers continue to verify historical ordinary pairs with their stored format.
CLI v27 uses top-level reason codes in review, status and inspect. MCP v1
exposes the typed role facts in the existing data envelope.

### Ordinary parent recovery support

Executed v6 runs bind `support/selective-recovery.json` through
`recovery_support` in both final and manifest and through the v5 support index.
Provider-free no-change runs declare null. Recovery support v1 records the
project binding, the effective policy for the original ordered roster, input
digests and the source comparison basis. Each execution records its admitted
limits and the effective model and effort when the adapter can verify them.
The policy records requested settings even when a role fails qualification
before its first attempt. The effective policy also binds the exact digests of
the bound trusted embedded prompt layers for each scheduled role and purpose
(including `live-review/common.v1.txt`,
`root-review/output-provider-review-wire.v1.txt`,
`root-review/repair-provider-review.v1.txt`,
`root-review/extract-provider-review.v1.txt`, role guides from
`assets/roles.yaml`, and—when requirements are assigned to a role—
`live-review/requirements.v1.txt`), so updating any bound layer's bytes causes
`--resume-run` (and MCP `resume_run_id`) against pre-change partial runs to
fail closed with `resume_policy_changed`. Objective
and artist contents stay outside recovery metadata. The requirements identity
points to the existing verified input bytes. Redacted exports omit private
recovery support.

The manifest and final carry bound ordinary review results while the recovery
descriptor remains a private input to eligibility. Publication verifies
the support both before installing the epoch and before adopting a
fully visible tuple after an interruption. Read-only eligibility requires
matching post-sync journal evidence for that tuple.

## Configuration

Configuration has two authorities:

```text
<canonical-project-root>/.mulgae/config.yaml
<canonical-project-root>/.mulgae/local.yaml
```

The Git-shareable `config.yaml` selects provider families and models, role
assignments, validation policy, resource ceilings, and CI thresholds. The
untracked, mode-`0600` `local.yaml` supplies the native home, provider
executable, and ZCode app-bundle paths. Neither file can add arbitrary
provider commands. Mulgae admits them only as a matching pair and reports their
merged value through `config --mode effective` and field ownership through
`config --mode provenance`. Provider stdout and stderr have no configurable or
fixed product byte ceiling.

Kimi, Cursor, Codex, and AGY are retired from the selectable review provider
inventory. Config v5 files that declare `providers.kimi`, `providers.cursor`,
`providers.codex`, or `providers.agy`, or route a role to any of those families,
fail closed with `config_provider_retired`. Codex-only credential profile fields
(`default_credential_profile`, `credential_homes`, `roles.*.credential_profile`)
are removed from Config v5.

Automatic initialization (`--providers auto`) requires ZCode and Grok and fails
closed unless both are available. `assets/roles.yaml` prefers ZCode then Grok
for all core text roles, and ZCode alone for artist. Existing shared policy is
never re-derived.

Current public contracts are command-result v27, doctor v9, provider-heartbeat
v6, review-preflight v14, and the nine observation-output v1 schemas: seven
read documents, `mulgae-error.v1`, and `mulgae-version-handshake.v1`.
Retired pre-v27 command-result and pre-v14 preflight schemas were removed
from the embedded catalog under EPIC-026; only the 44 active schemas remain
embedded.
Provider-evidence v4 remains historical.

For ZCode, the local authority records only the canonical app bundle. The
project authority may independently declare `model` and `reasoning_effort`.
`model` is a provider-qualified Z.AI Individual Coding Plan selection such as
`account:zai-individual-coding-plan/GLM-5.3`. For a new project that selects
ZCode, init writes `account:zai-individual-coding-plan/GLM-5.4` and `max` unless
the corresponding flag is supplied. Command-result v27 reports each discovery
source independently. It uses `override` for an explicit selection,
`mulgae_default` for a value supplied by new-project init, `provider_default`
when init supplies no setting, and `not_selected` when ZCode is outside the
selection.
Once a Config v5 file exists, omitting or removing a field preserves the
current ZCode session setting for that dimension. Mulgae resolves
the exact companion package and passes the app bundle as an opaque path.
The standard `/Applications/ZCode.app` path accepts macOS's root-owned
`admin`-group `/Applications` directory in mode `0775`. Mulgae checks ownership
and write permissions on the bundle itself and on each component of a custom
bundle path.
`herdr-zcode prepare-isolated` supplies the account and catalog for the current
Z.AI Individual Coding Plan. Mulgae admits that projection against the
qualified app release, account identity, and catalog revision and digest.
Mulgae passes explicit model and effort unchanged, with no fallback model or
provider. A model or effort selection refusal remains a configuration failure
with diagnostic `zcode_model_selection` and exit 2 when it controls the result.
After identity and teardown checks, a structured ZCode `blocked(auth)` state
is a provider-local login failure. The same classification applies to the
validated exit-1 companion reasons `desktop_account_unavailable` and
`desktop_keychain_unavailable`. ZCode screen text cannot establish login from
an error state. A verified auth block takes precedence over conflicting text
on its pane, including model-refusal text. Independent model selection
failures and account identity, catalog integrity, and cleanup failures retain
their protected classifications. A login failure that controls the review
returns `provider_login_required` with CLI exit 4.

`mulgae init` creates both files in a new project. When a clone already has the
shared file, init creates only the missing local file and rejects project-policy
options. `init --refresh-local` atomically replaces only `local.yaml` and
rejects project-policy options, including `--zcode-model` and
`--zcode-reasoning-effort`. Earlier config versions, including v2, are
rejected and are never migrated automatically.

Manual Config v4 migration backs up the private file, changes both `version`
fields to `5`, and removes the shared snapshot-only `execution.workspace_access`
block. Native source restrictions are adapter-owned, with no replacement setting.
For Config v3, also remove `node_executable` and `launcher` from the ZCode local
entry and set `app_bundle` to their canonical containing app bundle, normally
`/Applications/ZCode.app`. The shared policy must be valid Config v5 before
`init --refresh-local` can rebuild the local authority.

Each Config v5 pathname is installed atomically, but initial creation of the two
files is not one filesystem transaction. If `config.yaml` commits and the local
install fails before commitment, init returns `committed: false`,
`write_state: project_committed_local_missing`, `destination_state: present`,
and retryable reason `init_local_write_failed`. Here `destination_state`
describes the stable `config_uri`; the write state records that no matching
local authority was admitted. After resolving any conflicting local pathname,
plain `mulgae init` resumes from this supported shared-only state without
rewriting project policy. A failure after `local.yaml` installs remains
`installed_unconfirmed` because the complete pair may already be durable.

The existing `config_uri` remains `.mulgae/config.yaml` as the stable public
project-policy URI. Configuration SHA-256 fields bind a domain-separated,
ordered framing of both canonical files so a change to either authority changes
the effective configuration identity. Provenance uses `project`, `local`,
`default`, `provider`, and `code` sources. `provider` marks ZCode model and
reasoning values left to the current ZCode session.

The build-owned role document at `assets/roles.yaml` supplies the *initial*
role-to-provider assignment and artist input defaults that `mulgae init` writes.
That is a generation-time default only: once the shared file exists, its policy
is never re-derived from embedded bytes.

For a new project that selects Grok, init writes `grok-4.7` and `high` as the
project-owned model and reasoning-effort policy unless that dimension has an
explicit init override. This generation-time default does not reinterpret an
existing Config v5 file: an absent field there continues to select Grok's
provider default independently.

See the complete shared
[`project-config.yaml`](../../internal/builtin/assets/examples/project-config.yaml)
and machine-local
[`local-config.yaml`](../../internal/builtin/assets/examples/local-config.yaml)
examples.

## Execution budgets and failure reduction

Config v5 retains `resources.max_active_lanes` as the explicit number of
review provider invocations one Mulgae process may run at once. It is not a
provider identity and does not coordinate another process or project.
Provider qualification probes are not counted against it; each qualification
batch runs at most one concurrent probe per distinct provider family. Current
command-result v27 and review-preflight v14 documents describe execution as
`budget.role_paths[]`; each entry identifies `role`, `provider_instance`,
`invocation_count`, `transition_count`, `invocation_timeouts`, and `deadline`.
The array contains at most the seven unique review roles, with at most two
invocations and one transition per role path. The second slot is exactly one of
a same-provider retry after `provider_unavailable`/`provider_turn_failed`, a
constrained repair after eligible invalid output, or a structured extraction
after a role is accepted with a free-form report only; it can never be more
than one.

The capacity-aware run deadline and `role_path_deadline` ceiling include the
configured provider timeout for every possible invocation. Immediately before
provider execution, Mulgae requires enough remaining enclosing budget to grant
the complete provider timeout window. If that window cannot be guaranteed, the
provider is not started and the enclosing execution timeout is reported. A
provider process that starts and reaches its own timeout remains a distinct
provider-observed timeout. A timeout that leaves any selected role without an
accepted result yields `incomplete` coverage, including for an optional role.
Mulgae retains completed peer reports, verified findings, and requirements.
Unanswered items use the derived `unverified` / `answer_omitted` placeholder.
An enclosing deadline during optional extraction preserves an already accepted
report as `AttemptSucceeded` and projects `RunCompleted` when every selected
role succeeded. A valid role with degraded output can yield `degraded`
coverage.

Independent failures are reduced through one operational precedence before
runtime status or CLI exit projection: internal, security, artifact,
cancellation, configuration, the equal-ranked provider-unavailable, timeout,
authentication, quota and rate-limit classes, then invalid provider output.
Equal-ranked observations retain the first visited class during ordinary error
reduction. The review terminal decision applies protected precedence first.
A trusted execution-time login failure leaves accepted peer results eligible
for the same partial publication path. With zero accepted roles, trusted login
determines the diagnostic-only outcome even when other provider-local
execution failures occurred. Runtime diagnostics retain each affected role's
reason.

Caller cancellation at coordinator worker close or during pre-publication
settlement blocks publication and takes precedence over login. Mandatory drain
still completes or retains its cleanup authority. Internal, security, and
artifact failures retain precedence over cancellation. Lock acquisition
interrupted after Mulgae observes contention yields
`publication_store_lock_failed` (`artifact`, exit 7). A lock release failure
during acquisition also yields that result. Cancellation or deadline expiry
before any observed contention yields `request_cancelled` (exit 9) when lock
release succeeds. Pure cancellation elsewhere in review or publication uses
the same exit 9. A committed publication retains its verified identity when
cancellation follows the atomic `manifest.json` commit boundary.

Recovery retention refusal does not replace the original execution failure or
its exit. An independently failing mandatory provider drain, abort, or workspace
cleanup remains subject to the same operational precedence and may determine the
final failure class and exit. This distinction does not add a public failure
class or status enum.

Failed-run recovery retention is a cooperative ten-minute process-lifetime
budget, not a public command contract. Public JSON, schema versions, and exit
codes are unchanged. An expired retention context refuses further preparation,
sealing, and persistence, and must not install a new recovery manifest. Workspace
release that already completed remains the actual receipt state. Mandatory
cleanup after that refusal still follows the ordinary detached drain policy.

## Embedded versioned contracts

Schemas use JSON Schema Draft 2020-12 and live in
[`internal/builtin/assets/schemas`](../../internal/builtin/assets/schemas).
The catalog selects one current schema for each source kind and retains the
44 active schemas. Every schema has one paired
valid example. The catalog covers command, doctor, and MCP tool results,
observation documents and the version handshake, provider/platform evidence, provider review values, repair and validation
values, run/final artifacts, clean/export values, and the embedded file catalog.
Runs are written with `mulgae-run-manifest.v7`,
`mulgae-composite-run-manifest.v4`, and `mulgae-runtime-run-status.v5`, which
add the recorded [context refs](#review-context-refs); their predecessors v6,
v3, and v4 were retired from the catalog under EPIC-026.
`mulgae-mcp-tool-result.v1` is the common structured
content envelope for MCP tools. It binds a Mulgae-issued request identity and
tool name to `success`, `request_changes`, or a typed `error` outcome. The
error object always carries nullable `session_id` and `run_id` fields. They are
both non-null only when Mulgae allocated that exact run before failure. `get_run`
returns `kind: status_read` for the ordinary verified publication-status path
and for a verified retained failed/cancelled recovery. Only when publication is absent and a completed `failed` or `cancelled`
diagnostic status survived a typed publication-not-found result does it return
`kind: diagnostic_status_read` with `publication_authority: false`, no artifact
or report URI, and `recovery_action: none`. When artifact failure wins
the existing precedence while reading status, the query layer retains a safe
`corrupt` status with the known identity and
`failed_run_recovery.unavailable_reason: source_invalid` alongside the typed
artifact failure; public CLI and MCP adapters emit the typed error and do not
expose that status as a successful result. Pure cancellation, security,
configuration, and internal query failures return their typed error without a
status projection. If neither durable status exists it returns the
non-retryable artifact error `run_status_unavailable`; allocation identity or a
nonterminal diagnostic snapshot alone does not claim durable queryability.
Both status forms may include `diagnostic_summary`. This bounded projection
contains the failed invariant identity, component, and phase, Mulgae-owned
provider, attempt, and invocation identities, the protocol terminal state, and
domain-separated SHA-256 fingerprints of provider session and turn identifiers.
Raw provider identifiers remain private. The publication-status path accepts
the summary only from a diagnostic record with the same session identity.
`run_review` failures are not retryable because another call
creates a distinct run. `start_review` is also non-idempotent and returns the
Mulgae request identity as its process-local invocation identity. A successful
start reports `state: running` and `cancellation_requested: false`; it does not
claim durable run allocation. `await_review` accepts exactly that `i_...`
identity, waits eventfully, and returns the same bounded terminal outcome and
run identity as `run_review`, plus the exact `invocation_id` it observed.
Repeated terminal awaits do not re-execute the
review. Cancelling or timing out an await returns retryable `await_cancelled`
without cancelling execution. `cancel_review` is an idempotent mutation: only
the first active cancellation reports `cancellation_accepted: true`, and every
acknowledgement remains nonterminal. Unknown invocation identities return
non-retryable `invocation_not_found`. The registry retains at most 64 identities.
Oldest terminal identities may be discarded to admit a new start; await of a
discarded identity is `invocation_not_found`. `invocation_limit_reached` is
non-retryable and occurs only when 64 reviews are still running. Identities are
discarded without recovery when the server exits. A server-ending await that can
still receive a transport result returns
non-retryable `invocation_registry_closed` rather than observer-only
`await_cancelled`. Empty stdin EOF ends the transport itself, so pending calls
may receive no response even though shutdown still cancels and drains their
server-owned reviews. Invocation state is never recovered after server exit.
Mulgae verifies teardown for a route rejected by provider-local qualification
before it dispatches admitted routes. The full selected roster remains visible
in a partial publication. A blocked role has a configured provider and a
typed qualification reason, with no review attempts. Protected failures stop
dispatch or publication according to the normal precedence rules.

When no role is accepted, trusted login from qualification or execution
determines the provider-local terminal outcome. The CLI uses exit 4, includes
the allocated session and run IDs and the installed diagnostic URI, and
returns null publication URIs. MCP `run_review` and terminal `await_review`
return `outcome: error`, `data: null`, `class: readiness`, `code:
provider_login_required`, `stage: execution`, and `retryable: false`. That
public stage also applies when every route was blocked at qualification.
Login guidance names the sorted unique providers with trusted login failures
in a list bounded to 512 bytes. Authentication takes place outside Mulgae.
Terminal await also includes the invocation ID.

If every selected qualification failure has reason `rate_limit` and that
outcome controls the result, MCP returns `provider_rate_limited` at
`stage: execution`. Mixed provider-local qualification outcomes use
`review_unavailable` when the existing qualification selection yields general
readiness. These terminal errors use `retryable: false` because a new
`run_review` would create a distinct run.

When a provider-local qualification or execution failure leaves an accepted peer, an
incomplete publication returns CLI exit 4 and keeps the v27 `review_started`
result with its verified artifact and role-report URIs. Its
`required_role_incomplete` reason identifies coverage. Each login failure
contributes a `login_required` readiness reason with the role, provider
instance, and login guidance in its message. Human output also reports
incomplete coverage and the result URI.

MCP `run_review` and terminal `await_review` return that publication with
`outcome: success`, `data.terminal_exit_code: 4`, and
`data.coverage_status: incomplete`. Existing `data.reasons[]` entries keep
their `{code, exit_code}` shape and order, including execution `rate_limit`
reasons. `data.selected_roles` carries the full selected roster for a
qualification-blocked partial review. `data.role_failures[]` lists `role`,
`provider_instance`, `stage`, `class`, `reason_code`, and `attempt_count` in
fixed role order. Qualification blocks also carry `provider_family` and an
`attempt_count` of zero. A `login_required` row also includes
`login_guidance: "Authenticate outside Mulgae, then rerun."` Use the returned
run ID to inspect coverage, content verdict, and CI independently.

The ten tools are `preflight_review`, `run_review`, `start_review`,
`await_review`, `cancel_review`, `list_runs`, `get_context`, `get_run`,
`inspect_review`, and `list_findings`. Review targets are workspace, stage,
head, commit, or diff. Stdio is reserved for JSON-RPC. `run_review` and
`start_review` can publish a live composite using `resume_run_id`.
`preflight_review`, `run_review`, and `start_review` accept optional
`context_refs` on both input branches, as described in
[Review context refs](#review-context-refs). Historical
`compose` and child-run selectors remain retired. Query, export, integrity,
reconciliation, and cleanup readers still support historical composite and
failed-recovery artifacts.

Run pages admit a limit from 1 through 100, finding responses admit at most
1,000 summaries, and no tool result embeds report or source bodies.
`request_changes` means the review completed with a policy rejection; it is
not an MCP call failure.

The attached transport prefers MCP `2026-07-28` through `server/discover` and
admits only that version, `2025-11-25`, or `2025-06-18`. Discovery lists all
three newest first. Legacy `initialize` negotiates `2025-11-25` or `2025-06-18`;
a request naming `2026-07-28` without discovery falls back to `2025-11-25`. The
legacy handshake fixes its negotiated version for the session, so a later
request cannot claim a different version. Older versions receive the structured
unsupported-version error and the supported-version list. Each input record
must end with LF and remain within the transport frame bound. Empty EOF is a
clean client shutdown; EOF after any nonempty unterminated record is a malformed
transport and the record is never dispatched.

`run_review` honors a standard integer or at-most-128-byte string progress token
in request metadata; other token values are ignored. If admitted, progress
starts at zero, increases monotonically through periodic heartbeats, has no
declared total, and ends with a completion or stopped notification before a
non-cancelled tool result. Without a progress token no progress notification is
sent. A standard MCP cancellation notification for the call cancels its
foreground context; cancellation does not create a detached run, and no
terminal progress notification is attempted after the context is cancelled.
Progress delivery is best-effort and cannot alter the tool outcome or canonical
failure precedence.

Lifecycle tools deliberately emit no periodic heartbeat. `start_review` returns
after synchronous admission, `await_review` blocks on the registry completion
channel, and `cancel_review` only acknowledges the cancellation request. The
terminal await remains authoritative even when cancellation was requested.

The `verified_review_report` template uses
`mulgae://runs/{run_id}/report{?role,project_binding,publication_receipt,content_sha256,offset}`.
The `verified_finding_evidence` template uses
`mulgae://runs/{run_id}/findings/{finding_id}/evidence{?target_sha256,source_identity_sha256,evidence_index,project_binding,publication_receipt,content_sha256,offset}`.
The `verified_source_image` template uses
`mulgae://runs/{run_id}/source-image{?source_identity_sha256,side,path,project_binding,publication_receipt,content_sha256,offset}`.
Live finding reads bind `source_identity_sha256`; historical capture finding
reads bind `target_sha256`. Image reads return retained binary observations,
not a live filesystem handle.
New selectors choose receipt-bound reads through the shared query service.
Original role reports use `role`; evidence indices are zero-based. Every
continuation carries the publication receipt, complete-content digest and
project binding. Responses contain at most 16 KiB of source bytes; text uses
UTF-8 without splitting code points, and binary content uses the MCP blob form.
The complete content has no product size ceiling. For a live composite, supply
the publication receipt and the raster's `content_sha256` to select among
observations with the same side and path. Exported binary rows carry
`observation_sha256` to identify the source observation.

Legacy report URIs containing only an optional offset and evidence URIs
containing only a target digest and optional offset retain their historical
verification and `io.mulgae/*` metadata. Their continuations stay in legacy
mode, including raw-byte evidence boundaries; they do not acquire receipt
binding implicitly. New reads return the native content metadata and
`io.mulgae/nextURI`. All URI parameters must use canonical order and encoding.
Historical composites without copied evidence retain explicit unavailability.

Schema validation is necessary but not sufficient. Services also enforce
trusted field ownership, identity relationships, state transitions, path
locality, evidence freshness, and publication cardinality.

Embedded live-review prompts (`live-review/common.v1.txt` and
`root-review/output-provider-review-wire.v1.txt`) calibrate finding severity
and read-plan traversal without changing any schema version or wire contract:
both primary Markdown and optional direct-JSON output reserve `high`,
`critical`, and `blocker` strictly for established functional failure, security
or privacy exposure, data loss or corruption, or broken public or persisted
contracts (calibrating concrete static-uncertainty mechanisms to `low` or
`medium` and omitting mechanism-free speculation), and change targets
(`stage`, `commit`, `diff`) expand `supporting_reads` proportionally from
changed `candidates` entries in `reads` rather than exhaustively traversing
unrelated files.

## Self-contained composite support

This section is the historical composite read contract. New composite execution
is retired; verified copied support, exports and cleanup protections remain.

New composites publish `mulgae-composite-support.v1` at `support/composite.json`
under `mulgae-run-support-index.v2`. Composite final and manifest v1/v2 meanings
remain unchanged. Publication binds every copied artifact before committing the
final; recovery verifies the same inventory and final/source mapping.

Each selected role retains its source session, run and attempt identity,
original finding IDs, composite ID mappings, evidence indices and provider
provenance. A published source receipt records its P2 final, manifest, support,
lineage digests and epoch. A failed-run recovery source records its recovery
manifest digest and attempt, with an empty review ID and P2 digests and a zero
epoch.

Each source has a verified complete capture and retained manifest/archive/blobs,
or explicit `capture_identity_unavailable`. Inspection exposes a common capture
only when every selected role source, including roles without findings, has the
same verified capture identity. Equal patch digests alone do not establish it.
Missing historical evidence remains `evidence_unavailable`; missing or corrupt
bound copies fail as artifact integrity errors.

New publications persist the immutable support index before the candidate file.
An interrupted preparation must match that index before it can resume, so equal
final finding summaries cannot authorize different source receipts or copies.

Verified finding details include `source_finding` and `source_receipt` from the
composite's own support. Indexed evidence and rendered reports read copied bytes
without resolving source runs or the working tree. Copied provider provenance
preserves the existing retirement checks after source cleanup. The current
export allowlist does not include this additional private content.

An exact mapping already published at P2 returns its existing composite
unchanged, including legacy composites without copied evidence. Composition
eligibility, accepted-role selection and failed-recovery retention are unchanged.
Self-contained reads do not grant permission to delete source runs; native
cleanup policy still decides which sources may be removed.

## Field ownership

Providers may propose finding content and evidence claims, but do not assign:

- session, run, attempt, review, or finding identities;
- target or source identity;
- provider/role identity;
- verification state;
- final content, coverage, publication, or CI outcomes.

Mulgae injects or derives those fields after validation. A constrained repair
may change only explicitly allowed provider-owned paths.

## Artifact layout

Ordinary live roots use artifact v6 with manifest v7, support-index v5 and
receipt v2.
[Live selective recovery](../architecture-decision-records/live-selective-composite-recovery.md)
writes composite review v3 with composite manifest v4, support-index v6 and
receipt v3. Both use export v2. Pre-v7 ordinary and pre-v4 composite formats
were retired under EPIC-026.
These roots include `source/source.json`, verified excerpts and selected raster
observations. They retain complete role reports and attempts without creating captured source
manifests, copied execution trees or full-source replay archives. Source identity
binds selection metadata; mutable workspace/index content has no atomic digest.
Source closure and provider drain precede atomic `manifest.json` installation
under `store.lock`.
The captured layouts below are historical; pre-v7/v4 historical readers were
retired under EPIC-026.

The ordinary run layout below includes an optional retained recovery namespace
for failed or cancelled runs. A top-level review file grants final-review
authority only after atomic `manifest.json` installation commits under
`store.lock`.

```text
.mulgae/
  diagnostics/
    s_<uuidv7>/
      r_<uuidv7>/
        status.json
        haepari-lock.json
        mulgae-runtime.jsonl
        qualification/
          a_<uuidv7>/
            request/stdout.raw
            version/{stdout,stderr}.raw
            capability/{stdout,stderr}.raw
        attempts/
  exports/
    r_<uuidv7>.zip
    r_<uuidv7>.manifest.json
  s_<uuidv7>/
    r_<uuidv7>/
      manifest.json
      runtime.jsonl
      attempts/
      validation/
      role-reports/
        <role>.md
      target/
        target.bytes
        target-manifest.json
        captured-review.json
        blobs/
          sha256-<hex>
      recovery/
        manifest.json
        blobs/
          sha256-<hex>
      review_<uuidv7>.json
```

A committed composite recovery run is provider-free and uses the following
self-contained delta from the ordinary run layout:

```text
.mulgae/
  s_<uuidv7>/
    r_<composite-uuidv7>/
      manifest.json
      status.json
      role-reports/
        <role>.md
      support/
        index.json
        composite.json
        findings/
          F<id>.json
        sources/
          <role>/target/
            capture-manifest.json
            captured-review.json
            blobs/
              sha256-<hex>
      excerpts/
        F<id>_<one-based-index>.md
      target/
        target.bytes
        target-manifest.json
        captured-review.json
        blobs/
          sha256-<hex>
      review_<uuidv7>.json
  store/
    lineage-edges/
      e_<uuidv7>.json
```

It contains no provider runtime stream, attempts, or provider validation output.
EPIC-026 retired `publication/journal.json`, `validation/final-candidate.json`,
and `store/epochs/epoch_<20-digit-number>.json` in favor of atomic
`manifest.json` installation under `store.lock`.
New composites retain copied role reports, findings, available evidence and
per-source capture support beneath their own run. The root captured-review
manifest and blobs are present when the root retained a captured archive.
Per-source capture files are present only for verified complete captures.
These copies survive source cleanup when the native cleanup policy permits it;
failed-recovery roots retain their existing protection.

For an ordinary run, `manifest.json` is the run index and integrity record. A
completed run has at most one top-level final review. Failed, repaired, and
extracted candidates remain beneath `attempts/`. A structured extraction
trailer adds
`attempts/<a_...>/candidate.extracted.NNN.json`,
`attempts/<a_...>/invocations/002-extract/{stdout,stderr}.raw`, and
`prompts/<a_...>/002-extract.{stdin,manifest.json}`. A role still has exactly
one attempt: the trailer is invocation 2 of that attempt, not a second attempt.

`export --run <id>` writes the redacted bundle and its sidecar manifest beneath
`.mulgae/exports/` unless the operator supplies a safe project-relative
`--output-path`. Mulgae does not modify project Git ignore configuration;
repositories should ignore `/.mulgae/*` and re-include only
`!/.mulgae/config.yaml`.

Composite exports retain findings without current-target excerpt evidence. Their
source identity names the committed composite run and review, and their current
identity contains only the target digest; no finding/excerpt identity is
fabricated. The export allowlist excludes the added copied source findings,
receipts, captures and evidence bodies, even though verified local reads can
access them. Export remains available after source cleanup permitted by the
native cleanup policy.

Historical `target/captured-review.json` v2 manifests reference source blobs
under `target/blobs/sha256-<hex>`. The retained query and export readers verify
those support-indexed files; v1 single-file archives remain readable.
Historical runtime-target manifest reads admit the optional retained
`artist_brief` and `artist_visual_assets` identity fields, verifying their
canonical per-run support paths, artifact kinds, digests, support-index
membership, and exact retained bytes while keeping unknown-field rejection and
live-source replay refusal fail-closed. Current
reviews do not create capture manifests, source archives, copied provider trees,
or replay workspaces. `.mulgaeignore` is neither generated nor processed by
current source admission.

Current selection metadata, retained evidence observations, artist inputs,
prompt payloads, role reports, and complete provider stdout and stderr have no
product byte ceiling. Structured controls, process lifetime, transport frames,
fixed-size storage reads, and diagnostics metadata retain their separate
bounds. The support index and source-sized support artifacts are persisted at
their actual size. Workspace admission uses Git tracking and ignore policy,
reserved-namespace exclusion, canonical-path checks, and special-file rejection.

Source admission failures retain their typed cause. Malformed preflight service
projections return `preflight_result_validation_failed`; preflight remains
execution-free and creates no diagnostic artifact for this failure.

Every human-readable command failure includes a stable code, public pipeline
stage, and a safe next-action hint. Machine output retains its closed reason shape;
specific reason messages remain stable, while otherwise opaque fallback
messages include the failed stage, code, and safe action.

Successful selected roles also publish exactly one Mulgae-owned free-form role
report under `role-reports/<role>.md`. Mulgae alone writes trusted publication
state; providers never write into it. Additive `manifest.role_reports[]`
records role, path, digest, byte length, `provider_instance`, selected
`attempt_id`, `content_type` (`text/markdown`), and the required `transport`
(`staged_file` or `stdout`) that carried the accepted bytes for that role. It
never invents `source_invocation_id`. CLI success envelopes expose
project-relative `role_report_uris` derived from the verified committed
manifest inventory. Attempt `stdout.raw` remains private capture evidence and
is never the primary report URI.

`transport` is adapter-owned. ZCode and Grok validate one staged report file
inside private invocation scratch after verified `ESRCH` teardown. The
accepted bytes are published under `transport: "stdout"` as isolated
provider output. Raw process streams and bounded post-kill terminal screen
captures stay private.
Historical manifests retain their original `staged_file` or `stdout`
transport value; neither implies a public `staged_file` publication contract.
For a failed review invocation, model-authored stdout remains private process
evidence but never classifies a native provider condition; stderr has that
authority. Qualification may classify native failures from both stdout and
stderr after a process failure or failed capability-proof validation.
ZCode runs review, extraction, qualification and heartbeat through the same
managed `herdr-core` terminal profile. It launches `herdr-zcode` with a
descriptor-verified prompt, explicit tool policy and blocked interaction.
OSC 7501 reports startup and turn completion. Mulgae reads the declared
staged output only after process-group absence and validates its completion
nonce. The primary review prompt directs ZCode to write the Markdown report
and the final verification line together in the same staged file. Screen
captures remain diagnostic evidence.

Grok review, extraction, qualification, and heartbeat invocations run through
Mulgae's isolated per-run `herdr-core` terminal runtime (`ProviderPacketChannelTerminal`,
`PaneTTY`-only, `--permission-mode bypassPermissions`, `--trust`, `--no-alt-screen`)
inside Mulgae's mandatory outer macOS Seatbelt boundary, where `--trust` applies
strictly to Mulgae's verified read-only neutral reviewer home (`--cwd`) inside
disposable `GROK_HOME`. Prompts are written read-only
(`0400`) to `<scratch>/input/<id>/prompt.md` inside `ReadOnlyRoots` with pre/post
SHA-256 verification and a mandatory per-invocation completion nonce (for review
and extraction), while concise fixed instructions with explicit pagination
guidance are sent via `terminal.send` after OSC 7501 readiness. Grok writes its
output to a parameterized per-invocation staging directory (`role-report.md`,
`extraction.json`, `probe.json`) that Mulgae validates strictly after verified
process-group absence (`ESRCH`) — including all five `B-1` controls when `Bash`
is enabled on index/commit reviews — strips the verified completion nonce, and
publishes under `result_transport: "stdout"`.

Workspace reviews run strictly shell-free (`--tools read_file,grep,list_dir,Write`),
extraction and qualification run shell-free (`--tools read_file,Write`), and
index/commit reviews enable `Bash` (`--tools read_file,grep,list_dir,Write,Bash`)
solely under the `B-1` Seatbelt and post-`ESRCH` stability/survivor gate.
`StartupTimeout` is carved inside the family timeout budget; pane exits before
reporting readiness classify as launch-boundary `provider_spawn_failed`
independent of exit code. Auth, quota, rate-limit, and permission outcomes are
derived from structured `herdr-core` state (`blocked(auth)`, `blocked(quota)`,
`blocked(rate_limit)`, `blocked(permission)`, or `error`); bounded post-kill
`terminal.read(lines: 0)` screen diagnostics are routed through Mulgae's
credential scanner with no stdout/stderr separation and never override security,
launch-boundary, or staging failures.

Optional `providers.grok.model` and `providers.grok.reasoning_effort` values
come only from Git-shareable project policy. Omitted dimensions preserve Grok's
provider defaults independently in an existing Config v5 file. New
initialization writes `grok-4.7` and `high` unless the corresponding dimension
is explicitly overridden. Mulgae preserves configured spelling, passes `-m` and
`--reasoning-effort` unchanged, and binds both values to qualification identity;
see [Provider qualification readiness](#provider-qualification-readiness) for
Grok `2.0.25` interactive TUI best-effort silent-fallback behavior.

Both active families use the same diagnostic identifier grammar: at most 512
bytes, valid UTF-8, no surrounding whitespace and no Unicode controls. Unsafe
diagnostic identifiers become empty; native correlation retains its raw IDs.

Historical child lineage may contain `source_attempt_id`, replay modes, and
staged-file transport receipts. Retained readers validate these fields without
reconstructing a provider workspace or invoking a provider. The current CLI and
MCP grammar reject rerun, followup, delta, compose, and capture-bound guard
fields before execution.

Markdown/prose is normal success. Mulgae records
`structured_extraction_status` as `structured`, `mixed`, or `reports_only`.
A role may reach `structured` either because the provider returned exact JSON or
because the Mulgae-owned structured extraction trailer transcribed its accepted
report. `attempts[].parse_state` and `attempts[].validation_state` therefore
describe Mulgae's structured extraction coverage for that attempt, not whether
the provider's stdout happened to be JSON. `manifest.role_reports[]` is
unaffected: `path`, `sha256`, `byte_length`, `attempt_id`, `provider_instance`,
and `transport` continue to describe the accepted free-form bytes and the
invocation that carried them. Extraction always projects as `stdout` (protocol
providers receive no file write grant; managed terminal providers stage
`extraction.json` shell-free inside private namespace scratch and validate it
strictly post-`ESRCH` before projecting accepted bytes as `stdout`). Extraction and repair share the one second
invocation a role may use, so `budget.role_paths[].invocation_count` stays `2`
and no preflight or command-result contract version changes.
A transcribed finding is a provider claim, not a Mulgae assertion that the
accepted report made it: Mulgae cannot verify that correspondence, so it admits
a transcription only when every finding reached `evidence_state: verified`
against the admitted source and retained observations. Unlike the direct structured path, the configured
`validation.evidence.require_verified_for` severities are a floor here rather
than the rule — one unverified finding rejects the whole transcription and the
role stays `reports_only`. A reader distinguishing transcribed findings from
provider-authored ones reads the attempt's invocation inventory: a transcription
carries `002-extract`.
Legacy exact provider-review JSON remains accepted: Mulgae preserves the exact
adapter-extracted assistant bytes as the role report and, when structured
validation succeeds, also retains validated findings. Findings listing remains structured-path only; prose-only roles do
not invent findings. `content_verdict` may be `reports_only` when no structured
findings were extracted. Severity thresholds and CI `request_changes` use only
validated structured findings. Historical followup resolution remains readable
with its stored resolution and structured-extraction status; current reviews do
not create followup results.

Diagnostic-only failed runs have no publication authority. `mulgae status
--run <id> --output json` first resolves the publication namespace and, only
when that run is absent, returns the bounded `diagnostic_status_read`
projection from `diagnostics/.../status.json`. The command never exposes raw
provider streams, provider session or turn identifiers, or the runtime JSONL
through this degraded projection. A terminal protocol or
observation-invariant event may contribute the bounded `diagnostic_summary`
described above.

When a staged provider file is rejected, the process-end event in local
`mulgae-runtime.jsonl` records a `failure` token alongside `cause`. This is
`provider_process_exited` after a normal exit and `provider_process_terminated`
after signal termination. The event carries no report text, marker value,
or native pathname. Public status keeps its existing reason codes.

| Failure | Meaning |
|---|---|
| `staged_output_missing` | The staged file was absent. |
| `staged_output_empty` | The output was empty or whitespace-only, or its body was empty before the final marker. |
| `staged_output_invalid_text` | The staged text contained NUL or invalid UTF-8. |
| `staged_output_completion_marker_missing` | The final completion marker was absent. |
| `staged_output_completion_marker_mismatch` | The final completion marker carried the wrong value. |
| `staged_output_completion_marker_in_body` | The completion marker appeared inside the report body. |
| `staged_output_completion_marker_unbound` | The invocation lacked an expected completion marker. |
| `staged_output_invalid_receipt` | The staged-file receipt or the report-body receipt after marker removal could not be constructed. |

Current diagnostic-only status reports `recovery_action: none`. Runtime
diagnostics and provider streams are not validated publication material, so an
unpublished run cannot be resumed or queried through `findings`. Publication
failures additionally report a stable `terminal_cause` and redacted
`terminal_phase`; installed artifact paths remain absent until P2 commits.
Publication causes distinguish candidate, evidence, schema, serialization,
store-lock, path-preparation, persistence, installation, and commit failures.
`diagnostic_persistence_failed` is reserved for failure to write or finalize
the diagnostic record itself; it does not replace an earlier publication
cause. Coordinator and provider security rejections preserve their originating
closed `RuntimeDiagnosticCause` across coordinator diagnostic events and attempt
status (including `provider_ownership_violation`, `live_source_unsafe`,
`provider_packet_security_rejected`, `diagnostic_security_rejected`,
`workspace_revalidation_failed`, `provider_output_staging_violation`, and
`provider_process_group_cleanup_failed`) while keeping public failure reason codes on
`security_violation` and leaving attempt `terminal_cause` empty on
`AttemptSucceeded`.

Runtime event logs and diagnostic-only run status use the role-path vocabulary
(`role_path_scheduled`, `role_path_started`,
`role_path_completed`, `role_path_cancelled`, and `role_path_*` status counts).
Current writers emit `mulgae-runtime-log.v4`,
`mulgae-runtime-run-status.v5`, and `mulgae-runtime-invocation-status.v2`.
Run status v4 and v5 record bounded `role_failures` in canonical role order
and preserve the lexically sorted selected roster. Qualification rows have
zero attempts. Run status v5 adds the run's admission: `context_refs`,
`parent_run_id`, and the anchors `scope`, `base_oid`, `head_oid`, and
`head_state`, all required and fixed at open. Run-status query and cleanup
readers accept v2 through v5; v2 and v3 carry no role failures, and v2
through v4 carry no admission. They reject v1 documents and old lane-named
fields with the typed unsupported-contract error. Run-status write and
re-open paths require v5: re-opening an existing v4 status fails with the
typed unsupported-contract error, and re-opening a v5 status with a different
admission fails closed. A durable P2 remains readable if deferred diagnostic
finalization fails.

Ordinary `review` invocations create distinct root runs. Historical child and
composite artifacts retain their immutable lineage, selected-role assignments,
required flags, coverage, and CI decisions. Query and cleanup preserve those
stored semantics, including ancestry protection and explicit unavailable
recovery evidence. No current command creates or replays these historical
artifacts.

Selective recovery takes an exact run id through `review --resume-run` or
`resume_run_id` on MCP `preflight_review`, `run_review`, and `start_review`.
Preflight v14 reports eligibility, comparison basis, accepted and pending roles,
and the recomputed pending-role budget without invoking providers. A resume
inherits the original target, roster and requirements bytes. It checks admitted
artist inputs and runs only pending roles after fresh coordination.
Supply the original objective byte for byte if the parent used one. The
[review input limits](#preflight-bound-review-admission) also apply to resume.

A resume with a newly accepted role publishes a live composite artifact and
manifest v3 with support index v6 and private recovery metadata v2. An incomplete
committed result uses CLI exit 4 with `review_started`, committed URIs and
`coverage_status: incomplete`. MCP includes `terminal_exit_code: 4`. With zero
newly accepted roles, `provider_login_required` also uses exit 4 when its
precedence applies. That result carries an allocated diagnostic identity and
null CLI committed URIs, and MCP returns a typed tool error. Before allocation
there is no run identity.

Live composite inspection uses receipt v3 and requirements-read v2. A copied
result stays available from the child, while reused attempts reference their
original run. An absent origin makes attempt content unavailable. Missing or
altered copies or a receipt mismatch are integrity failures. Redacted exports
bind finding and evidence rows to the verified origin receipt and omit private
support. Cleanup reports a pin-protected parent under the existing `active`
reason in clean-plan v1. After settlement, ordinary lineage and retention
policy determine eligibility.

### Retired provider historical reads and heartbeat namespaces

Kimi, Cursor, Codex, and AGY are retired unconditionally in every era,
including direct and transitive lineage. Verified query, report, and export
reads of artifacts referencing any retired provider fail closed with
`retired_provider_artifact`; unrecognized pre-`v7`/`v4` and retired-provider
run directories do not interfere with new `v0.1.29` runs and stay protected as
`corrupt` in `mulgae clean` (narrow pre-`v0.1.29` upgrade exception: preserve
`.mulgae/config.yaml` and `.mulgae/local.yaml` and remove pre-`v0.1.29`
run/epoch directories such as `.mulgae/s_*`, `.mulgae/diagnostics`,
`.mulgae/store/epochs`, and `.mulgae/store/lineage-edges` manually; see
[`DF-038`](../deferred-feedback/README.md#deferred-feedback)). There is no new
historical replay or recovery execution path.

MCP uses the same configured route, preflight, result and inspection owners.
It adds no init/configuration tool or provider selector. Configured ZCode
and Grok routes register synthetic `zcode-logic` and `grok-logic` heartbeat
namespaces independently of enabled review roles. This allows the
authorized diagnostic when no review role uses the configured provider.
`grok-logic` projects `~/.grok/auth.json` lazily on namespace acquisition.

## Output and exits

`mulgae version --json` returns exactly `name`, `version`, `read_schemas`, and
`errors`, in that order, as [Observation output mode](#observation-output-mode)
describes; `name` and `version` keep their values. Contract-valid workflow
requests emit command-result v27. Seven reads also accept
`--output aquarium-json`, which replaces the command-result document with one
observation document or one `mulgae.error/v1` document. Init's rejected-request envelope
remains supported. Retired commands and capture-bound fields fail grammar before
provider execution with usage exit 2 and human stderr, even when JSON was requested.
Exact parent selection for live selective recovery is available. Captured-era
child selectors and compose remain retired.
Frozen command schemas retain their versioned validation dependencies, including
older preflight shapes, but are not current execution contracts.

Each role preserves its configured provider. Typed execution and qualification
failures retain their precedence and non-idempotent mutation semantics. A rate
limit never authorizes another start, heartbeat, provider replacement or source
replay. Inspect an allocated exact run once; a new review requires authority.

Source admission uses safe closed reasons at `review.source`: `invalid_source`,
`conflicted_index`, `revision_unavailable`, `merge_base_unavailable` and
`unsupported_content` use configuration exit 2; `unsafe_source` uses security
exit 8; `source_unavailable` uses artifact exit 7. Native paths and Git diagnostics
stay private. Cancellation and independent protected failures retain precedence.

Output decoding failures retain `provider_output_decode_failed` and fail
closed. Historical records can retain `provider_protocol_event_decode_failed`
for a malformed payload in a recognized ZCode app-server event. Neither
reason exposes a provider transcript.

If one of the commands without a rejected-request variant fails before a
contract-valid request can be frozen, it returns the typed exit and human stderr
even when `--output json` was requested. For example, `export --run latest` with
no committed run returns artifact exit `7` without fabricating an `export`
request envelope. No rejected request fabricates an execution identity.
Process exits remain:

| Exit | Meaning |
|---:|---|
| 0 | success |
| 1 | policy outcome |
| 2 | invalid usage or configuration |
| 4 | provider or readiness unavailable |
| 7 | artifact or integrity failure |
| 8 | security policy failure |
| 9 | cancellation |
| 10 | internal failure |

An untyped failure in one of the closed preparation steps after review planning
accepts the run budget but before the coordinator durably records `run_started`
is a Mulgae preparation failure, not provider readiness evidence. This includes
the coordinator admission prologue; failures after the durable start remain
coordinator execution outcomes. CLI and MCP results report
non-retryable `review_preparation_failed` and retain the allocated run identity.
CLI additionally uses exit `10`, the detailed `review.prepare.<stage>` stage,
the diagnostic artifact URI, and the exact command
`mulgae status --run <id> --output json`. MCP retains its versioned `execution`
stage and carries the closed preparation detail plus the `get_run` instruction
in the safe message; its tool error has neither an exit code nor an artifact URI.
The diagnostic run records the stage in `diagnostic_summary` and a closed
preparation-specific `terminal_cause`; it never exposes the causal error text.
A typed provider, artifact, security, or cancellation failure that directly
caused preparation retains its original class. Independent joined cleanup
failures do not erase a preparation failure. A runtime-diagnostic persistence
failure anywhere in the terminal error tree, including one raised by cleanup,
outranks preparation and remains an artifact failure.
`mulgae doctor` remains an offline static check and is not the remediation for
this internal failure.

CI decisions derive from committed artifacts. Provider output or an uncommitted
candidate has no CI authority.

`mulgae doctor --output json` returns `mulgae-doctor-result.v9`. Capability
detection starts with `schema_version`; consumers of an older result must treat
an absent v2 dimension as unsupported, never as failed. The result reports
`config_v3`, `local_configuration`, and `provider_identity` independently, and
each dimension uses exactly `verified`, `failed`, `unverifiable`, or
`not_applicable`. Provider and role identifiers are fixed, redacted family/role
IDs; executable paths, native homes, credentials, and local configuration values
are not projected.
`config_v3` is a frozen v4 result member name retained for compatibility; it
evaluates the current Config v5 project and local authorities.

Each configured `provider_inventory[]` row reports `binary_available`,
`cli_compatible`, and `application_compatible`. The application dimension is
`not_applicable` outside ZCode. The ZCode row uses
`herdr-zcode --version --json` and `herdr-zcode --check-desktop --json`
with a minimal host environment and the same optional bundle override. The
companion reports the Desktop minimum. The verified combination is
`herdr-zcode` 0.2.1 and Desktop 4.2.1. A version above its verified release remains
eligible as `newer_than_verified`. Both terminal providers require an
offline-verified `herdr-core` executable. ZCode companion failures use
`herdr_zcode_missing`, `herdr_zcode_observation_failed`, or
`herdr_zcode_unsafe_identity`. A verified package can still have an unavailable
diagnostic. The respective compatibility field reports
`herdr_zcode_cli_observation_failed` or `herdr_zcode_desktop_observation_failed`.
The version command must advertise `core`, `osc7501`, `catalogFile`,
`prepareIsolated`, and `checkDesktop`. The Desktop command reports its own
minimum and compatibility. These checks run without reading the Keychain,
preparing an account, calling the network or starting a terminal daemon.

`herdr_zcode_unsafe_identity` is a security admission failure. Doctor reports
`unsafe`, exit 8, and aggregate reason `provider_security_admission_failed`.
Missing or unobservable companion readiness, including unavailable CLI or
Desktop diagnostics, reports `unverified`, exit 4, and
`provider_offline_readiness_failed` when no security admission failure takes
precedence. An unavailable compatibility diagnostic does not erase verified
package identity.

A native-home mismatch after permitted provider observations returns a complete
unsafe v9 diagnosis with `native_home_mismatch` and exit 8. Configured provider
IDs are empty, inventory rows are `not_observed`/`config_not_ready`, and both
assignment fields are `not_observed`. Earlier observation effects are not
reversed. Doctor keeps its inline diagnosis; providers reports zero offline-ready
providers while retaining its independent static-evidence count and URI.
Native-home cancellation retains its original cause: doctor projects public
exit 9, while providers projects the requested cancellation to public exit 7
under its unchanged permitted exit set.

Top-level `readiness` and `configured_readiness` require every configured
provider to pass binary availability and remain eligible under every applicable
version policy.
`role_route_readiness` separately reports whether every enabled role route is
eligible. Static-admission evidence is not consulted by doctor and cannot gate
offline readiness. `mulgae providers --output json` exposes the independent
`offline_ready_provider_count` and `static_evidence_ready_provider_count`; its
human static profiles remain `unverified` when no static source exists. A
successful or failed live review never mutates these offline observations.
The underlying `providers` service profile projection (`Result.JSON()`)
reports `result_transport: "stdout"` for both managed terminal profiles.
`mulgae providers --output json` retains its closed four-field summary.

Stable doctor reasons are grouped as follows:

| Dimension | Reason codes |
|---|---|
| Config/local | `config_missing`, `local_config_missing`, `config_yaml_invalid`, `config_size_invalid`, `config_provider_timeout_invalid`, `config_credential_key_detected`, `config_credential_value_detected`, `config_locality_unsafe`, `config_locality_drifted`, `native_home_mismatch` |
| Provider/role identity | `config_provider_identity_invalid`, `config_role_mapping_invalid` |
| Binary | `provider_executable_missing`, `provider_executable_not_executable`, `provider_binary_observation_failed`, `provider_executable_unsafe_identity`, `herdr_core_missing`, `herdr_core_unsafe_identity`, `herdr_core_observation_failed`, `herdr_zcode_missing`, `herdr_zcode_observation_failed`, `herdr_zcode_unsafe_identity` |
| CLI version | `provider_cli_version_supported`, `provider_cli_version_newer_than_verified`, `provider_cli_version_below_minimum`, `provider_cli_version_malformed`, `provider_cli_version_command_failed`, `provider_cli_version_timeout`, `provider_cli_version_unsafe_identity`, `provider_cli_version_observation_failed`, `herdr_zcode_cli_observation_failed` |
| Desktop version | `herdr_zcode_desktop_observation_failed`, `zcode_application_version_malformed`, `zcode_application_version_below_minimum`, `zcode_application_version_supported`, `zcode_application_version_newer_than_verified` |
| Aggregate | `provider_offline_readiness_failed`, `provider_role_route_unavailable`, `provider_security_admission_failed` |

The exact schema remains authoritative for additional locality reason codes
owned by the filesystem/Git admission boundary.

`mulgae heartbeat --provider FAMILY --authorize-live-request` is the only
standalone live diagnostic. Omitting the authorization returns a versioned
`mulgae-provider-heartbeat-result.v6` with `attempted: false` before provider
composition, credential access, or process execution. An authorized heartbeat
discloses that authentication, network, cost, and remote logging may occur,
uses a bounded provider timeout, and sends only Mulgae's immutable synthetic
qualification fixture. It never includes repository source, diffs, review
prompts, or user content. ZCode uses a synthetic `zcode-logic` route even
when no configured role assigns logic to ZCode. It runs the same terminal
qualification path in its own namespace without changing project configuration
or borrowing review authority. Status is one of `succeeded`, `provider_failure`,
`timeout`, `authentication_failure`, `malformed_response`, or
`execution_failure`. The `attempted` field reports whether the live probe was
reached. For the trusted ZCode login signals, the heartbeat
returns `authentication_failure` with `authentication_required` and CLI exit
4. Its `attempted: true` records the probe attempt, including a companion
refusal before any pane starts. Cleanup failure retains its own outcome.
Stable heartbeat reasons are `live_authorization_required`,
`heartbeat_succeeded`, `provider_failure`, `provider_timeout`,
`authentication_required`, `heartbeat_response_malformed`,
`provider_execution_failed`, and `heartbeat_cleanup_failed`.

Offline readiness, heartbeat, and review qualification are independent. A
heartbeat does not mint or persist review authority. `review_qualified` exists
only in the evidence of the explicitly requested review run that performed the
qualification; doctor/setup does not expose or gate on it, and no unrelated
review is promoted into a durable qualification cache.

## Provider content normalization and bounded retry

Provider-authored review JSON is parsed with duplicate
key rejection before projection. Unknown additional fields and fields owned by
Mulgae are removed from the provider-content projection; Mulgae then injects
trusted identity and verification values. Normalization preserves each
finding's and evidence claim's original provider wire coordinates
(`wire_finding_index` and `wire_evidence_index`) before canonical ordering, so
exact-evidence repair targets the original wire positions, and admits all four
current evidence sides (`base`, `head`, `worktree`, and `index`) as meaningful
repair targets. Removed values are never exposed.
Runtime diagnostics use `mulgae-runtime-log.v4` and the
`provider_output_fields_discarded` event to record only sorted JSON Pointer
paths and `discarded_path_count`. At most the first 100 sorted paths are retained
while the count records the complete number. Malformed JSON, duplicate keys,
wrong or missing required provider fields after constrained repair, unverifiable
evidence, and semantic contradictions remain fail-closed.

A transient `provider_unavailable` or ZCode `provider_turn_failed` initial
invocation receives exactly one automatic retry on the same configured provider,
attempt, role, and admitted source selection. The retry has a fresh execution identity
and separate runtime evidence. Timeout, rate-limit, quota, authentication,
configuration, artifact, security, malformed-output, and semantic failures are
not automatically retried. A rate limit does not cancel or serialize peer-role
invocations and does not mark the provider unusable. A retry consumes the second
invocation slot, so its output cannot also schedule repair.

## Codex MCP configuration observability

Mulgae supports Codex CLI 0.149.0 or newer. At that minimum,
`codex mcp get mulgae --json` exposes the server name, enabled state and disabled
reason, stdio transport command/arguments/environment/working directory,
enabled and disabled tool filters, and startup/tool timeouts. Codex 0.149.0 does
not expose the configured `required` value. Consumers must preserve an absent
field as unobserved and must not infer `required: false`; `config.toml` remains
the authority. Mulgae does not claim a later minimum for observing the field.
Its compatibility check accepts absence or an observed literal `true` and
rejects an observed false value when the configuration requested true.

## Startup provider discovery

Mulgae skips empty and relative startup PATH entries without consulting the
current directory. It also skips a verified missing entry or an ordinary
file where a directory is required, including through a symlink. It resolves
absolute directory aliases and searches physical directories in order of
first occurrence, deduplicated by device and inode. Permission failures,
symlink loops, project traversal, identity changes, and special nodes such
as sockets and FIFOs stop discovery.

With no usable startup PATH directories, deferred discovery fails on lookup
by name. Help and version remain available. An explicitly supplied canonical
absolute executable path is checked through a verified parent descriptor.
Only an initial miss for the final name can return an absent executable.
A stable directory supplied as the explicit executable is unavailable.
For this case, `doctor` reports `provider_binary_observation_failed` with
exit 4. A changed parent, a symlink, or an unsafe special node such as a
FIFO or socket fails the security check.

## Provider qualification readiness

Grok CLI `2.0.25` is both the minimum supported release and the verified latest
release for the `herdr-core` terminal runtime; Grok `1.x` releases are retired,
remain recognized by banner semver extraction, and classify deterministically as
`provider_cli_version_below_minimum` (exit `4`) rather than `malformed`. Mulgae
accepts unified `grok <semver> (<hex>, public <semver>) [<channel>]` banners
(such as `grok 2.0.25 (d45bc0d81417, public 1.0.116) [unified]`), untagged
`grok <semver> (<hex>)` banners, and optional release-channel tagged
`grok <semver> (<hex>) [<channel>]` banners. Grok `--version` runs offline
on the plain process runner at neutral `~/.mulgae/home` with zero `herdr-core`
starts. Qualification and heartbeat execute on neutral `~/.mulgae/home` inside
`LiveReadOnlyBoundary` via `herdr-core`, binding the verified `herdr-core`
canonical executable path, SHA-256, and `hello` version into the qualification
proof (`currentProbeDirectExecutionRoleProof`) and Grok's `RuntimeSafetyPolicy`
(`requirements_toml = "minimal-disposable-v2"`), and binding `OutputSHA256`
strictly to accepted staged `probe.json` bytes (never to post-kill screen
capture).

For Grok `2.0.25` interactive TUI launches, Mulgae passes configured
`providers.grok.model` (`-m <model>`) and `providers.grok.reasoning_effort`
(`--reasoning-effort <effort>`) unchanged alongside `--no-memory`, binds both
values to qualification identity, and never rewrites, strips, or substitutes
defaults on failure.
Unlike legacy ACP `session/set_model`, Grok `2.0.25`'s interactive TUI provides
no pre-prompt model/effort acknowledgement frame and applies `-m` /
`--reasoning-effort` best-effort with silent provider-side fallback when an
unknown token is supplied; Mulgae preserves configured spelling and surfaces
any provider rejection or output failure without substituting another model or
provider. New project initialization continues to write `grok-4.7` and `high`
while existing Config v5 omission retains provider defaults independently.

Mulgae resolves `herdr-zcode` through `MULGAE_HERDR_ZCODE_BIN` when set.
An unsafe override fails closed. Without an override, Mulgae searches the
eligible PATH directories, then `<nativeHome>/.local/bin/herdr-zcode`.
Frozen startup companion discovery requires a usable startup PATH even when
an override is set. When a frozen candidate fails path, permission, package,
or identity verification, discovery stops before searching any later
location. Mulgae verifies the canonical executable and its symlink chain,
checks the package against excluded roots, and binds the SHA-256 digest
of all 19 runtime files to the discovered identity. The aggregate hashes
each manifest member's relative path, byte length and SHA-256 in manifest
order. Mulgae revalidates the executable identity and complete package
before each spawn and refuses drift.

When ZCode or Grok is configured, `mulgae doctor` inspects the `herdr-core`
(`hc` / `herdr-core`) executable offline without starting a daemon and reports
additive readiness reasons when unavailable or unsafe:
- `herdr_core_missing` (provider unavailable, exit code `4`) when no valid
  `hc` / `herdr-core` executable is found via `MULGAE_HERDR_CORE_BIN` or the
  safe search path;
- `herdr_core_unsafe_identity` (security policy, exit code `8` / `unsafe`) when
  a candidate path resolves to a non-regular, world/group-writable,
  untrusted-owner symlink, symlink loop, excluded root, setuid/setgid, or
  otherwise unsafe executable;
- `herdr_core_observation_failed` (provider unavailable, exit code `4`) when
  offline executable verification fails unexpectedly.

Isolated `herdr-core` runs are headless (`herdr-core serve` with minimal
environment and `SSH_CONNECTION=1`, bypassing `launchd`), so non-GUI contexts
(`SSH`, `launchd`, cron/CI agents, and long-lived MCP servers) operate without
a WindowServer or graphical session, and never contact the operator's `default`
`herdr-core` session. On macOS, project roots or executables located on
removable or external `/Volumes/...` mounts remain subject to macOS TCC
permissions granted to the invoking terminal or daemon process.

`productionRuntimeGraph` owns the isolated `herdr-core` session lifecycle and
always stops the core daemon and holder first during `cleanupRoots()` (skipping
namespace-parent removal if exit is unproven) and on retained-cleanup failure
paths. Version discovery and doctor use offline diagnostics. Managed terminal
invocations for either provider can start the graph's isolated daemon.

Review qualification preserves private request packets and nonempty
version/capability stdout and stderr under the diagnostic run before fixture
cleanup. Runtime events retain process exit/termination facts and typed rejection
causes, including empty responses. The existing secure writer screens these
streams; rejected content is dropped with metadata, never copied into public
command output or exports. Each retry has its own qualification attempt directory.
Nonempty live reviews record qualification start, ordered candidate outcomes and
one success event after the qualified plan matches the admitted plan. Rejected
qualification records its safe candidate outcomes and rejection event. Failure
to persist these events stops execution and publication. No-change reviews do
not qualify providers or record qualification events.

Historical child-command diagnostics retain the identity allocated before
qualification and the sink shared with execution on success. A failed historical
qualification has a terminal diagnostic-only run referenced by the reason's
`artifact_uri`; child result identities and publication artifact URIs are null.
That diagnostic identity grants no manifest or P2 publication authority.

Current qualification is family/runtime-profile scoped within one command:
Mulgae performs one version-plus-capability probe per distinct provider family
profile, with at most one bounded operational retry, then derives role admission
for configured role routes that share that profile. Shareable profiles are equivalent across base argv, transport
channel/reference/index, environment, working directory, lifecycle, ZCode model
and reasoning effort, Grok settings identity, executable/launcher identity,
ZCode companion package, optional bundle override and observed Desktop release,
and runtime safety policy identity. ZCode qualification uses the same managed
terminal profile and verifies the staged `probe.json` after teardown and a
nonce check. The proof binds the verified core identity and Desktop
preparation receipt. Same-profile ZCode and Grok role instances share one
qualification probe and mint distinct destination-bound direct-execution
authorities through `DeriveEquivalentRouteDirectExecutionAuthority`, while
retaining independent per-instance namespaces for execution.
Direct-execution authority construction and `Matches` bind
`currentProbeRuntimeDefinitionIdentity` for the exact destination runtime,
including instance, so application-layer identity rewriting cannot copy
authority between instances or namespaces. Each sibling rechecks the bound
Desktop account and catalog when it prepares its own projection.

Mulgae schedules family probes in original group order, in batches that
contain at most one group per family. A batch ends before the first repeated
family, so no group moves ahead of an earlier unresolved group. Distinct
families in a batch may qualify concurrently. Same-family probes and the
individual namespace admissions within a group run sequentially.

A trusted local rejection leaves only its configured routes blocked after
verified drain. Recognized native failure identity is required for partial
admission. Generic stderr, launch failures and unverifiable probe evidence
cannot authorize an executable subset. A fatal group failure stops later batches. Every started group drains its
acquired namespaces or explicitly retains cleanup authority. If all groups
avoid fatal failure, routes, evidence and observations keep their original
group order and nonfatal rejections use the ordinary admission policy. Fatal
qualification produces no runnable routes. The highest canonical failure
precedence across each started group's error tree determines the original error
returned. Original group order breaks ties. Only the selected error's
qualification observations are reported.

Capability readiness requires immutable fixture evidence. The
`current-qualification-fixture-v4` packet carries root, link and role bindings
without asking the provider to read a workspace or use tools. Its first line is
`Prove readiness by returning exactly one JSON object and nothing else.`
A neutral sentence introduces the synthetic identifiers before the `root=`,
`link=` and `role=` bindings. Heartbeat uses the same fixture contract.

Mulgae verifies fixture binding with the required transport, authentication,
version, lifecycle and process evidence. A free-form capability response may
prove the same immutable binding. Prompt echo, malformed JSON, duplicate keys,
wrong types, missing values and mismatches do not prove readiness. Provider
packet, transport, lifecycle, signal receipt, and output integrity failures keep
their protected classifications. A missing fixture binding or prompt echo
alone is an operational invalid-output rejection.

An invalid capability response, unbound fixture, security violation or login
requirement does not authorize retry. One transient operational failure such
as rate limit, quota, timeout, provider unavailability, or a typed execution
failure can trigger one additional probe on a fresh fixture. If a zero-exit
response misses fixture proof, any explicit native provider failure is classified
before the retry decision. A valid fixture proof is eligible even if it mentions
a failure phrase. Each capability invocation is capped at three minutes.
Each fixture drains separately and the first rejected attempt records the retry
mitigation.

Qualification has no durable project-local cache. Project-local JSON cannot
mint direct-execution authority. Structured JSON extraction from an accepted
role report is optional. One constrained repair may correct structured output,
and ordinary structured validation failure may leave the accepted free-form
report. Protected failures still deny publication.

## Historical failed-run recovery sources

This is the historical failed-run read contract. New live runs retain no source
replay authority. Query and cleanup continue to verify complete stored support
and lineage; retained retry inventories do not enable retired execution commands.

`mulgae-run-recovery.v1` is a separate immutable historical support document at
`<session>/<run>/recovery/manifest.json`. Content-addressed blobs beneath
`recovery/blobs/` retain the captured target/archive, complete initial prompts,
and accepted reports without a provider-content byte ceiling. The structured
manifest remains bounded. The manifest is installed atomically after every
blob and only after provider drain, target verification, and workspace cleanup.

The source records the original role/provider/required policy, threshold,
terminal attempts, accepted findings, and evidence verified against the
captured archive. It preserves `failed` or `cancelled` state. Security,
configuration, artifact-integrity, incomplete-input, cleanup, and storage
failures cannot authorize recovery. A present invalid source causes an artifact
failure; a missing source reports `source_not_retained`. A persisted manifest
is never reconstructed from diagnostics or an old v0.1.19 failure.

Exact failed-rerun reads verify each hash-bound parent and the original input
through at most 128 exact replay links. The stdin, source scope and invocation,
template, role, provider, target, archive, and adapter parameters must agree.
The execution invocation ID is fresh; staged-file replay may also replace only
the canonical final output-destination layer and its matching manifest receipt.
A missing, cyclic, foreign, mutated, or over-depth ancestor invalidates the
retained replay identity.
An ordinary or recomposed origin ends this traversal after its own scope has
been verified.

CLI status v8 and MCP `get_run` return `failed_run_recovery` with exactly seven
fields: `available`, nullable `source_kind`, nullable `run_id`, nullable
`manifest_sha256`, `accepted_roles`, `retry_attempts` (`role`, `attempt_id`),
and nullable `unavailable_reason`. Available sources use
`source_kind: failed_run_recovery`; unavailable reasons are
`source_not_retained`, `source_invalid`, `publication_in_progress`, and
`published_review`. Available recovery exposes only verified role inventories
and replay identity. It carries no final-review authority, final/report/
role-report URI, finding or outcome axes, provider transcript, runtime event
stream, or native path. When artifact failure wins the existing precedence,
invalid recovery returns a safe corrupt query status with the known session and
run identity and `source_invalid` alongside the typed artifact failure; public
CLI and MCP adapters emit the typed error and do not expose that status as a
successful result. Pure cancellation, security, configuration, and internal
query failures return no recovery status. The typed failure preserves the
existing operational precedence.
The publication `recovery_action` describes publication reconciliation, not
permission to launch a role. An available recovery may expose failed/cancelled
run state while publication remains `not_published`, without final paths,
role-report paths, content/coverage axes, or CI authority.

Historical exact rerun artifacts retain a failed attempt from that source, its
original provider and input, and record `source_kind: failed_run_recovery` with
`source_recovery_manifest_sha256` in v2 lineage. `source_review_id` is null.
A historical failed rerun may also retain a recovery source. Historical
composition follows at most 128 same-role lineage links and retains one
committed recovery for every missing selected role. Its v2 provenance uses
`root_source_kind` and `root_recovery_manifest_sha256`; it omits
`root_review_id`. The root source entry and root-derived role/finding references
use the root recovery hash with `source_kind: failed_run_recovery`. Each selected
committed rerun retains its committed rerun review identity with
`source_kind: published_review`: composition source entries and finding sources
use `review_id`, while role outcomes use `source_review_id`. Their recovery
variants use `recovery_manifest_sha256` in composition source and finding source
objects, and `source_recovery_manifest_sha256` in role outcomes. The root hash
participates in the new deterministic composition fingerprint; v1 fingerprints
are unchanged.

Recovery sources remain protected as uncommitted artifacts during cleanup.
Their source edges retain required ancestors, including a published parent of
a failed rerun. Cleanup validates bounded manifest metadata and confirms its
identity without reading input or report blobs. Historical status reads still
verify all blobs and captured evidence. Normal findings, report, and export
readers still require P2.
These historical records grant no new provider execution. CLI v5 through v26
schema examples remain available for explicit backward validation; current CLI
envelopes use v27. MCP retains its v1 common envelope, whose `data` object
carries the extended status projection.

## Read-only project context

`mulgae context [--project-root ROOT] [--output human|json]` accepts no run
selectors. MCP `get_context`
accepts an empty argument object. CLI command-result v27 `result` and MCP v1
`data` contain identical `project_binding` and `capabilities` objects. The binding
is the SHA-256 identity defined in [verified review contracts](verified-review-contracts.md#native-project-binding).
The `live_source`, `source_evidence`, `project_binding`, `inspection`,
`finding_pages`, `finding_details`, `report_content`, `indexed_evidence`,
`composite_evidence`, and `selective_recovery` capabilities are `"v1"`. `execution_guard` and
`capture_identity` are empty on current execution. A failed CLI lookup returns
null binding and capabilities with a typed security, cancellation, or internal exit. MCP uses
its existing error envelope. No private paths or descriptor facts are returned.

`status`, `inspect`, `findings`, `read-finding`, `read-report`, and `context`
accept `--project-root ROOT` and then read that project in place of the working
directory. `ROOT` must equal the canonical root that
[Project root and project ref](#project-root-and-project-ref) defines. The
result is the same as running the read from that root, and neither the request
echo nor any output contains the root. A rejected root is a usage failure before
any request is created: exit 2, the human usage message on stderr, and no
command-result document, even under `--output json`. The six commands that
already took `--project-root` (`init`, `providers`, `heartbeat`, `doctor`,
`config`, and `schema`) keep their lexical rule and parse any absolute, clean
spelling; execution can still reject one, because `doctor` and `providers`
reject a spelling that is itself a symbolic link with exit 8.
`mulgae mcp --project-root` still canonicalizes an alias. The working
directory must still resolve: if it is unavailable, the command fails with
exit 10 before `--project-root` is read. `excerpt`, `report`, `review`,
`export`, and `clean` reject the flag.

The caller obtains its expectation independently by running the CLI from the
requested worktree, or with `--project-root` set to its canonical root.
The server pins descriptors at startup and revalidates them
on each context lookup. It never adopts a replacement directory. Failed startup
binding remains unavailable for that server; creating a repository afterward
does not retarget it. Lookup reads only directory and Git-location metadata,
without configuration, credentials, provider discovery, capture, or writes.

## Run listing

`mulgae runs list [--project-root ROOT] [--limit N] [--cursor CURSOR]
[--context-ref REF] [--output human|json]` returns one page of the project's
published and diagnostic-only runs, newest first. `--limit` accepts 1 through
100 and defaults to 20. `--context-ref` is given at most once. It must match
`^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$`,
the interface set's §7.1 grammar, within 256 bytes, and Mulgae's redaction must
leave it unchanged. A malformed limit or ref, a ref that redaction would alter,
an unknown or repeated flag, and a rejected `--project-root` are usage failures
before any request is created: exit 2, the human usage message on stderr, and
no command-result document. Under `--output aquarium-json` the same failures
write exactly one `mulgae.error/v1` document with code
`invalid_command_usage` and exit 2. No output repeats the ref. `--project-root` follows
[Read-only project context](#read-only-project-context). The command needs only
`PATH`, runs from any working directory, starts no provider or Haepari process,
and writes nothing. MCP `list_runs` is unchanged.

The command-result v27 `runs` variant echoes `request_id`, `command`,
`output_format`, the normalized `limit`, and `cursor` as received, or null when
absent. The echo is the JSON encoding of the received argument, so invalid
UTF-8 becomes U+FFFD and two different invalid values can echo alike; every such
value fails as `cursor_invalid`. The echo never holds `--context-ref` or
`--project-root`. The result holds `project_ref`, `project_binding`, `runs[]`,
`omitted_count`, `next_cursor`, and `revision`. A failure sets all six to null
and exits 2 (cursor), 7 (artifact), 8 (security), 9 (cancellation), or 10
(internal).

**Sources.** The listing reads publication sessions (`.mulgae/s_*/r_*`) and
runtime diagnostics (`.mulgae/diagnostics/s_*/r_*`) and ignores every other
name. A missing `.mulgae` gives an empty page and creates nothing. An unsafe or
non-directory `.mulgae` fails with exit 7. Candidates are grouped by `run_id`
and classified with the presence rule that `status` uses. In each session, a
valid, identity-matching `manifest.json`, or else `recovery/manifest.json`, is a
present record.

- Exactly one present record gives a publication row (`kind: status_read`,
  `diagnostic_only: false`).
- No present record and exactly one diagnostic record give a diagnostic row
  (`kind: diagnostic_status_read`, `diagnostic_only: true`). A run whose
  publication has not committed its manifest is in this case, as for
  `status`.
- A present publication beside a diagnostic record of the same run in another
  session gives the publication row; the other record counts as omitted.

**Rows.** Every row carries the 25 members listed under
[Observation documents](#observation-documents). An unknown value is null,
never zero or `""`.

| Members | Publication row | Diagnostic row |
|---|---|---|
| `run_id`, `session_id`, `run_ref` | The run; `run_ref` is `aq:mulgae:run:<run_id>` | Same |
| `run_state`, `publication_status` | As `status` returns them | The recorded runtime `state`; null |
| `coverage_status`, `content_verdict`, `ci_decision` | `status`'s values for a committed run; otherwise null | null |
| `run_type`, `selected_roles` | The verified review, or a verified recovery document; otherwise null | null; the recorded roles |
| `started_at`, `completed_at` | The committed manifest's values when recorded; otherwise companion values | The recorded runtime values |
| `updated_at`, `last_seq`, `role_path_*` | Companion values | The recorded runtime values |
| `scope`, `base_oid`, `head_oid`, `head_state` | [Target anchors](#target-anchors) from a verified live source; for a publication that has not committed, the companion runtime run status v5; otherwise null and `unknown` | Runtime run status v5; v2 through v4 give null and `unknown` |
| `parent_run_id`, `parent_run_ref` | A committed live composite's `live_composition.parent`; for a publication that has not committed, the companion v5 `parent_run_id`; otherwise null | v5 `parent_run_id`; v2 through v4 give null |

Companion values come from the run's runtime status in the publication's own
session. They are non-authoritative and listing-owned: `status` does not report
them for a publication. The exception is a publication that has not committed:
its `context_refs`, anchors, and parent come from the same companion v5 status,
and `status` and `inspect` in observation mode report them from it too. When
that status is absent, unreadable, a v1 record, or held by another session, the
companion members are null and the row stays; the refs are `[]` and the
anchors `unknown`. Runtime run status v5 records the refs, anchors, and parent
at admission, so a diagnostic row reports them; v2 through v4 record none, and
such rows report `[]`, `unknown`, and null. A diagnostic
`run_state` is passed through: Mulgae records `running` when diagnostics open
and `completed`, `degraded`, `failed`, or `cancelled` at the terminal
transition.

**Omitted entries.** `omitted_count` counts entries the listing cannot show:

- a malformed or unsafe `s_` or `r_` name, or a session directory that cannot
  be listed (counted on the first page only);
- a run with a presence error under any session, two or more present
  publication records, or two or more diagnostic records;
- a run directory with no record in either namespace, and a diagnostic run
  directory without a readable v2 through v5 `status.json`;
- a publication that fails its verified read: corrupt, verification failure,
  retired provider artifacts, directly or through a lineage source, and a live
  composite whose resume settlement is pending (see below).

A run counts once however many sessions hold it. A positioned entry counts on
the page whose scanned range covers it, so a full paging of a static tree
counts each entry once. A record that disappears between enumeration and its
read is dropped, not counted. Unreadable entries still count under
`--context-ref`, because their refs cannot be known.

**Where the listing differs from `status`.** Each `run_id` is read through a
read-only run view. It takes a shared lock only when `store/locks/store.lock`
already exists, and otherwise reads without a lock and revalidates the root. It
never creates a lock file, `.mulgae`, or a diagnostic file, and it never adopts
an in-flight publication. As a result:

- During an in-flight publication, a row can show the state before adoption
  that a later `status` adopts.
- A resume that exits between installing its publication and settling it
  leaves a live composite that `status` adopts once the pin owner is gone. The
  listing counts it as omitted, and this persists with no process running
  until a resume settles it. The same holds for a v6 run that `status` adopts
  without a parsable journal witness.
- One session directory that cannot be listed makes `status` fail for every
  run. The listing counts that session once and still reads the others. Lineage
  retirement checks still resolve sources in the readable sessions; only a
  lineage source stored inside the unlistable session goes unresolved, as for
  any source `status` cannot resolve.

**Paging.** Rows sort by `run_id` descending across both namespaces. With
`--context-ref`, only rows whose recorded refs contain the value exactly are
kept. Refs are recorded by manifest v7, composite manifest v4, and runtime run
status v5; earlier records hold none and never match. A non-matching filter
reads every candidate. `next_cursor` is
the last row's keyset position when the page is full and a candidate remains;
otherwise it is null. A run created during paging sorts first and appears only
on a fresh first page; later pages neither repeat nor skip rows. A run whose
writer's clock lags can sort below a returned position and be missed by that
pass.

The cursor implements [Runs cursor](#runs-cursor). Its payload is
`{"v":1,"query_kind":"runs","project_binding":…,"last_run_id":…}`, and its
digest is the SHA-256 of `mulgae-runs-cursor`, a zero byte, and the payload.
After root admission and before any run record is read, the decoder checks
length (at most 4,096 bytes), structure, version, payload, and then binding, as
that section orders them. An empty, malformed, or tampered cursor is
`cursor_invalid` ("The runs cursor is not valid; omit --cursor to start from
the first page."). Another integer version or another project's binding is
`cursor_mismatch` ("The runs cursor belongs to another project or version;
restart paging without --cursor."). Both exit 2 with a v27 envelope that quotes
no value. Two roots whose binding is null accept each other's cursors; only a
position transfers. The `revision` implements
[Source revision](#source-revision) with the domain tag
`mulgae.runs-list/v1` and the selectors `limit` and `cursor`.

**Project identity.** At a Git worktree root, `project_binding` is the
`context` binding and `project_ref` is `aq:git:repo:` followed by the SHA-256 of
the `F_GETPATH`-resolved common Git directory from the same observation. At a
root without its own `.git` entry, the listing walks the root's ancestors in
process, without running Git or reading Git configuration, and stops at the
first `.git` entry, at `/`, or at a device boundary. When it finds a valid,
safe repository there, `project_ref` names that repository's common directory
and `project_binding` is null, because the root is not a worktree root. This
refines the planned rule that the ref comes "from that same binding
observation" ([Project root and project ref](#project-root-and-project-ref)),
as §7.3 allows. A submodule is its own project. Outside any worktree, or when
the enclosing repository is unsafe or invalid, both are null. A `.git` entry at
the root that fails validation is security exit 8. A linked worktree has the
same `project_ref` as its main worktree and a different `project_binding`.

**Human output.** The first line is `project: <project_ref>` or
`project: unknown`. Each row prints `<run_id> <run_state|-> <publication_status|diagnostic> <scope|-> <updated_at|->`,
with ` diagnostic-only` appended for a diagnostic row. The last lines are
`omitted: <n>` and, when present, `next cursor: <token>`. Human output prints
no path, no `project_binding`, and no ref other than `project_ref`. The
`next cursor` token is the opaque `next_cursor` value.

**Queued reviews.** A review allocates its run and records runtime status
`running` before it requests the Haepari review lock. While it waits in the
queue, it is a diagnostic row with `run_state: running`, `role_path_total`,
`role_path_completed`, and `role_path_failed` of 0, and `last_seq` 0. The row
alone cannot tell a queued review from an executing one. An observer joins a
queued Haepari request to its row by
`holder == "mulgae:" + session_id + ":" + run_id`. The holder is fixed when the
request is created and kept through lock replay and controller restart.

## Observation output mode

`--output aquarium-json` selects observation mode on seven reads: `runs list`,
`status`, `inspect`, `findings`, `read-finding`, `read-report`, and `context`.
On success the read writes one document of its observation schema to stdout.
Every failure in the mode writes one `mulgae.error/v1` document instead. The
native `--output json` and human outputs are unchanged.
[Observation documents](#observation-documents),
[Source revision](#source-revision),
[Handshake and error table](#handshake-and-error-table), and
[Read environment](#read-environment) give the detailed rules. This section
records how the implementation applies them.

**Selection.** Before any parsing, Mulgae scans the arguments for a token
`--output` directly followed by `aquarium-json`. If the first argument is
`status`, `inspect`, `findings`, `read-finding`, `read-report`, `context`, or
`runs`, that command's parser runs and accepts `aquarium-json` as its output
format. On any other command, or with no command, the mode is a usage failure
before startup: a usage line on stderr, the `invalid_command_usage` document,
and exit 2. Mulgae does not select the mode for other spellings, which remain
native usage errors.

| Arguments | Result |
|---|---|
| A read with `--output aquarium-json` | The read's document, or its error document |
| A second `--output` (either order, any value), an unknown flag before or after the mode, a missing flag value, or a rejected `--project-root` | `invalid_command_usage`, 2 |
| A cursor or requirements cursor longer than 4,096 bytes | `cursor_invalid`, 2 |
| `runs list --output aquarium-json`, `runs --output aquarium-json list`, `runs --limit 5 list --output aquarium-json` | `mulgae.runs-list/v1`, 0 |
| `runs --output aquarium-json` without `list` | `invalid_command_usage`, 2, decided after startup |
| `review`, `version`, `--version`, `mcp`, `help`, `schema`, `excerpt`, `init`, or `doctor` with the mode, or the mode alone | `invalid_command_usage`, 2, before startup |
| `--output=aquarium-json` or `--output AQUARIUM-JSON` | Native usage error on stderr, 2 |

**Documents.** A success document has the form `{schema, tool_version,
source: {revision, sequence?}, data, page?: {next_cursor}}` and exists only for
exit 0. `data` is the native `result` plus the declared members. Each
observation schema copies its v27 result definition, adds only the declared
members, and tightens only the cursor and anchor rules below.

| Read | Schema | `data` kinds | Declared members | `page.next_cursor` |
|---|---|---|---|---|
| `runs list` | `mulgae.runs-list/v1` | The runs result | `reasons`; `runs[].context_refs` | Native, null or a token |
| `status` | `mulgae.run-status/v1` | `status_read`, `diagnostic_status_read` | `reasons`, `run_ref`, `parent_run_id`, `parent_run_ref`, `scope`, `base_oid`, `head_oid`, `head_state`, `context_refs` | None |
| `inspect` | `mulgae.review-inspection/v1` | `review_inspected`, `status_read`, `diagnostic_status_read` | As `status` | `review_inspected`: native, with `""` as null in both paths; status-shaped: null |
| `findings` | `mulgae.review-findings/v1` | `findings_listed` | `reasons` | Native, with `""` as null in both paths |
| `read-finding` | `mulgae.finding-content/v1` | The content chunk | `reasons` | None |
| `read-report` | `mulgae.report-content/v1` | The content chunk | `reasons` | None |
| `context` | `mulgae.project-context/v1` | The context result | `reasons` | None |

The declared members of `status` and `inspect` equal the `runs list` row for
the same run, and a workspace target carries null `base_oid` and `head_oid`.
`context_refs` is an array of at most 16 unique refs in the §7.1 grammar,
each at most 256 bytes. It holds the refs the run recorded at admission: a
committed run's manifest v7 or composite manifest v4, otherwise the companion
or diagnostic runtime run status v5. Earlier records give `[]`. See
[Review context refs](#review-context-refs).

**Source revision.** `findings`, `read-finding`, `read-report`, and a
committed `review_inspected` use the publication receipt; a success without a
receipt fails closed with `internal_failure`. For a committed publication,
`status` uses the same publication receipt that `inspect` reports, when it
observes a stable project binding for the read. When the binding observation is
unavailable or unstable, a live composite uses the receipt formed from its
recorded binding, and any other committed run uses the computed revision. This
holds even at a Git root: the form of `source.revision` depends on the binding
observation, not only on the root type. A caller that keys caches on
`source.revision` may therefore see a change marker with no change to the
publication; `data.publication_receipt` from `inspect` stays the stable cache
key. Observing the binding never fails a status read. A committed ordinary run
whose receipt cannot be formed fails with `artifact_unavailable`, the failure
`inspect` reports for that run. Native `status` and MCP never observe a
binding.

Every other document uses the computed revision: the SHA-256 digest over
canonical JSON of the schema ID as domain tag, the selectors below, and `data`
without `revision` and `context_refs` members and with an absent next page as
null. Defaults are applied, and an absent value or `""` is null.
`--project-root`, `--output`, `--context-ref`, `--expected-*`, and `--offset`
are never inputs.

| Document | Selectors |
|---|---|
| `mulgae.runs-list/v1` | `{"limit", "cursor"}`, the native `revision` |
| `mulgae.run-status/v1` | `{"run"}` |
| `mulgae.review-inspection/v1` | `{"run", "severity", "limit", "cursor", "requirements_limit", "requirements_cursor"}`, with defaults `low`, 100, and 0 |
| `mulgae.project-context/v1` | `{}` |

`source.sequence` is present only on a `diagnostic_status_read` document with
a nonterminal `run_state`, and equals `data.last_seq`, including 0 for a queued
review.

**Errors.** The error document is exactly
`{"schema":"mulgae.error/v1","tool_version":…,"error":{"code":…,"retryable":…}}`.
It carries no message text, native path, or echoed argument; human detail stays
on stderr. `action_class` and `retryable` belong to observation mode and do not
copy the native envelope. A failure whose code and exit do not form a row
below becomes `internal_failure`, exit 10. The table lists every code the
seven reads can emit, and `version --json` publishes it as `errors[]`.
Rationale gives the interface set §2.4 meaning behind each row's
`action_class` and `retryable`.

| `code` | `exit_code` | `action_class` | `retryable` | Causes | Rationale |
|---|---|---|---|---|---|
| `invalid_command_usage` | 2 | `fix_request` | false | Parse and usage errors, a duplicate `--output`, an unknown flag, the mode on another command, and a rejected `--project-root` | The request is invalid |
| `cursor_invalid` | 2 | `fix_request` | false | A malformed, oversized, or tampered cursor | The request is invalid |
| `cursor_mismatch` | 2 | `refresh` | false | A runs cursor of another version or binding, and a finding cursor of another scope | The cursor is stale |
| `read_continuation_incomplete` | 2 | `fix_request` | false | `--offset` above 0 without the receipt and content digest | The continuation request is malformed |
| `publication_receipt_mismatch` | 2 | `refresh` | false | `--expected-publication-receipt` differs from the committed receipt | The caller's view is stale |
| `content_digest_mismatch` | 2 | `refresh` | false | `--expected-content-sha256` differs | The caller's view is stale |
| `project_binding_mismatch` | 2 | `refresh` | false | `--expected-project-binding` differs | The binding is stale or rotated |
| `configuration_rejected` | 2 | `fix_request` | false | `read-report --requirement` names a requirement the publication lacks | The request names something the publication lacks |
| `artifact_unavailable` | 7 | `unavailable` | false | A missing run, an uncommitted publication where a committed one is required, a finding or role report that a committed run lacks, unreadable or corrupt artifacts, store I/O, and a status receipt that cannot be formed | The run's data is not ready or readable; the project has not vanished, so a consumer's inventory keeps the target |
| `retired_provider_artifact` | 7 | `operator_repair` | false | A run of a retired provider | It needs Mac-side cleanup (the native hint names `mulgae clean`; in `v0.1.29`, unrecognized pre-`v7`/`v4` and retired-provider directories stay protected as `corrupt` — see [`DF-038`](../deferred-feedback/README.md#deferred-feedback)) |
| `unsafe_source` | 8 | `operator_repair` | false | `runs list` at a root that fails filesystem safety, such as a non-Git directory with mode 0311 | The root's permissions or metadata must be fixed on the Mac |
| `security_rejected` | 8 | `operator_repair` | false | A project binding that cannot be opened, read, or revalidated, `context` at a non-Git root, and secret detection in the store | Every cause is local Git, filesystem, or store state that needs action on the Mac; none is a caller-permission decision |
| `request_cancelled` | 9 | `retry` | true | SIGINT, SIGTERM, or a cancelled request | An identical read is safe to resend after backoff |
| `internal_failure` | 10 | `operator_repair` | false | An internal failure, a render or validation failure, a startup failure without a signal, and the projection fallback | It needs Mac-side diagnosis |

**Check order.** A read reports the first check that fails. `inspect` and
`findings` check a request in this order:

1. Parse bounds. A cursor or requirements cursor over 4,096 bytes is
   `cursor_invalid`. Every other argument error is `invalid_command_usage`,
   including a malformed digest, an unsupported minimum severity (`info`
   included), and a page or requirements limit out of range.
2. Project-context lease. A binding that cannot be opened, read, or
   revalidated is `security_rejected`.
3. `--expected-project-binding`. A different binding is
   `project_binding_mismatch`.
4. Run resolution. A run the project does not hold is `artifact_unavailable`.
5. Request validation. It repeats the step 1 checks for callers other than the
   CLI, and a failure is `cursor_invalid`. The CLI never reaches it with an
   invalid request.
6. Publication and receipt. An uncommitted publication is
   `artifact_unavailable` when the request carries a receipt or a cursor, and
   for every `findings` request. A committed publication whose receipt differs
   from `--expected-publication-receipt` is `publication_receipt_mismatch`.
7. Cursor decode. A malformed or tampered cursor is `cursor_invalid`, and a
   finding cursor of another scope is `cursor_mismatch`.

`read-finding` and `read-report` share steps 1 to 4. At step 1, an
`--offset` above 0 without both `--expected-publication-receipt` and
`--expected-content-sha256` is `read_continuation_incomplete`. The reads then
require a committed publication and resolve the requested finding, role
report, or requirement before they compare `--expected-publication-receipt`
and then `--expected-content-sha256`. A stale receipt for an item the run
lacks therefore gives `artifact_unavailable` for a finding or role report and
`configuration_rejected` for a requirement, not
`publication_receipt_mismatch`. After the digest checks, an `--offset` that
is not a returned `next_offset` is `cursor_invalid`. The subtest
"verified-read check order" of
`TestIntegrationIsolatedReleaseFixtureObservationMode` pins the first order,
and the Gul replay on a root with committed runs in
`TestIntegrationObservedReviewBinary` pins the second.

**Handshake.** `version --json` returns `name`, `version`, `read_schemas`, and
`errors`, in that order, with no `schema` member; human `version` output is
unchanged. `read_schemas[]` lists the seven reads in the order above with
`class: "read"` and `target: "project"`. `runs list`, `status`, `inspect`,
`findings`, and `context` have `remote: true`; `read-finding` and `read-report`
have `remote: false`. The six publication reads declare
`local_effects: ["lock"]`, and `context` declares none. The locks differ.
`runs list` takes a shared lock on an existing
`.mulgae/store/locks/store.lock` only while it reads a publication row, waiting
for it while another process holds the lock exclusively, and never creates the
file; otherwise it neither locks nor waits. `status`, `inspect`, `findings`,
`read-finding`, and `read-report` take the exclusive store lock, may create
the file, and wait while another process holds the lock. `context` neither
locks nor waits.

**Signals.** In observation mode, SIGINT and SIGTERM give `request_cancelled`
and exit 9 at every stage after the handler is installed: startup, a wait for
the store lock, rendering, and the moment after a successful read before its
document is written. An internal deadline without a signal keeps its native
classification. Native mode keeps its own classification, so these cases
differ by mode:

| Case | Native | Observation |
|---|---|---|
| A startup failure after a signal | Exit 10 | `request_cancelled`, 9 |
| A read cancelled while it waits for the store lock | `artifact_unavailable`, 7 | `request_cancelled`, 9 |
| A committed ordinary `status` whose receipt cannot be formed | Exit 0 | `artifact_unavailable`, 7 |

**Residuals.** A signal that arrives before the handler is installed, during
runtime initialization and argument checks, ends the process by signal with no
document. A failed stdout write cannot carry a document, so Mulgae exits 10
with its stderr line. A signal after the last check before the write leaves the
completed success document and exit 0.

## Review context refs

A review can carry caller context refs: opaque `aq:` identifiers that tie the
run to the caller's own records. Mulgae checks them, records them once at
admission, and returns them only in observation documents.

**Inputs.**

- `review --context-ref REF`, repeatable, on an ordinary or resume review.
  The flag needs a value; a missing value or one that starts with `--` is a
  usage failure. Other commands reject it.
- MCP `context_refs` on `run_review`, `start_review`, and `preflight_review`,
  ordinary and resume: an array of strings. An absent member and `[]` give no
  refs. `null` or a non-array value is an invalid argument.
- `AQUARIUM_CONTEXT`, the CLI-only ambient variable described below.

A preflight accepts and checks explicit refs and records nothing.

**Admission.** At most 14 explicit refs are accepted. Positions are 1-based,
and the count is checked first: the 15th element fails as `too_many` even when
an earlier element is invalid. Each element must be a string that matches
`^aq:[a-z][a-z0-9]{0,31}:[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,186}$`
within 256 bytes, and Mulgae's redaction must leave it unchanged. The
reasons are `too_many`, `too_long`, `invalid_grammar`, `redaction_altered`,
and, for MCP only, `not_a_string`. The first failing position is reported:

| Surface | Failure |
|---|---|
| CLI | Exit 2 with `mulgae: invalid context ref at position N: REASON` and the usage hint on stderr, before any request is created |
| MCP | `invalid_arguments` with the message `The tool arguments are invalid: context_refs item N: REASON.` |

No failure repeats the ref. Explicit refs, the ambient decode, and the
`runs list --context-ref` filter use this admission check. Stored refs are read
with the grammar check only, so a stored ref that today's redaction would alter
stays readable.

**Ambient refs.** At process start Mulgae reads `AQUARIUM_CONTEXT` and removes
it from its own environment for every command, so no child process inherits
it. Only `review` keeps the value, and `mulgae mcp` never reads it. The value
is decoded once, after argument parsing and project-root admission succeed,
for a non-preflight review, ordinary or resume. It must be a JSON object of at
most 4,096 bytes with `v` set to the integer 1 and a `refs` array. Unknown
members are ignored; a duplicate `v` or `refs` member makes the value invalid
JSON.

The refs merge after the explicit refs, keep their order, and keep the first
occurrence of a duplicate. The record holds at most 16 refs. An ambient
element that is not a string, fails admission, or exceeds the record limit is
dropped; a duplicate is not counted as dropped. The fault classes are:

| Class | Cause | Dropped |
|---|---|---|
| `too_large` | More than 4,096 bytes | `all` |
| `invalid_utf8` | Not valid UTF-8 | `all` |
| `invalid_json` | Not one JSON value, including an empty value or a duplicate `v` or `refs` | `all` |
| `invalid_shape` | Not an object, `v` not the integer 1, or `refs` missing or not an array | `all` |
| `entries_dropped` | One or more elements dropped | The count |

A fault writes exactly one line first on stderr:

```text
mulgae: warning: AQUARIUM_CONTEXT <class>; dropped <n|all>
```

The line is written on every exit of a review whose value was decoded,
including handler failures, cancellation, and a missing context. The review's
stdout and exit code are unchanged. No line is written for an argument parse
failure, a rejected `--project-root`, `review --output aquarium-json`, a
startup failure, the two exits before parsing (application unavailable, and
request-ID creation failure, both exit 10), a failed standard-output write
(exit 10, which writes `mulgae: standard output write failed` instead), a
preflight, `mcp`, any other command, or a hidden mode.

**Recording.** The admitted refs are fixed when the run opens. The run's
runtime run status v5 records them with the run's parent and target anchors,
and every status write repeats that admission. A committed ordinary run
records them in `mulgae-run-manifest.v7`, and a resume composite in
`mulgae-composite-run-manifest.v4`. A resume records its own refs, never its
parent's. The parent stays outside `context_refs`, at
`live_composition.parent` and v5 `parent_run_id`, unless the caller passes
its ref explicitly. An owned Haepari acquisition also snapshots its filtered,
deduplicated attribution list once at admission into the private
`mulgae-haepari-lock-intent.v4` coordination record (outside the lock payload
and its SHA-256; explicitly excluding `parent_run_ref` from Haepari export per
`RA-2` while leaving the stored manifest and status unchanged) and sends it as
the `context_refs` sibling on `POST /v1/locks/acquire` only when `/v1/hello`
advertises `attribution/v1`
([Owned lock attribution](haepari-review-coordination.md#owned-lock-attribution-epic-022)).

**Return.** Refs appear only in `--output aquarium-json` success documents:
`runs list` rows, `status`, and `inspect`. Native JSON, human output, MCP
results, request echoes, exports, error documents, stderr, prompts, and other
diagnostic text never contain them. Among the diagnostic and coordination
files, only runtime run status v5 and (for owned lock attribution) private
`mulgae-haepari-lock-intent.v4` store them (see Recording).
`runs list --context-ref` filters on them.

**Identity.** Refs never enter the source identity, the target digest, the
project binding, a finding fingerprint, a prompt or packet, a selective-recovery
document, resume preflight eligibility, the Haepari request key or payload
digest, a computed observation revision, or a request echo. The digests that
bind a stored record do change with its refs:

1. the manifest SHA-256, including the final review's manifest binding and the
   receipt's `manifest_sha256`;
2. the publication receipt;
3. the validated candidate digest, so a v7 manifest with `[]` also differs
   from v6;
4. the live-composite candidate digest;
5. the journal and manifest `recovery_journal.validated_candidate_sha256`;
6. the resume-pin reservation's manifest digest;
7. receipts that bind a ref-bearing manifest: a child's parent and origin
   receipts and the exported origin receipts of parent-carried findings when
   the parent's refs differ, and the exported origin receipts of findings from
   roles the resume ran, which carry the resume's own receipt;
8. status `failed_run_recovery.manifest_sha256`;
9. the export's `run.json` `schema_version`, `schemas.json`, `review.json`
   manifest digest, the export manifest's
   `immutable_source.run_manifest_ref.sha256`, member digests, and bundle
   receipt.

The change also reaches every stored record of the same run that holds one of
these values, and the digest that binds that record: the store epoch record,
and in a resume from a parent whose refs differ, the child's composite review,
selective-recovery document, support origins and support index, validation
final candidate, journal, publication status, and each origin's parent
`manifest_sha256`. Those records hold no ref; only the values listed above
change in them.

These digests bind one stored record of one run. They are never cross-request
idempotency or deduplication keys, and the first recorded value wins on
restart and recovery.

## Preflight-bound review admission

Ordinary preflight reports project binding, configuration and source identity,
candidate count, warnings, configured routes, and execution budgets. It is
provider-free and creates no run, diagnostics, or publication. Admission also
validates the brief and raster content when the artist role is selected. CLI
emits the native `read_plan`. MCP emits `read_count` with source-selection
metadata. Both projections use `mulgae-review-preflight.v14`. Source content
has no byte ceiling.

MCP `run_review`, `start_review`, and `preflight_review` accept at most 4,096
UTF-8 bytes in a decoded objective, including an exact resume objective. JSON
Schema's `maxLength` counts characters. The tool handler checks decoded bytes.
The objective is single-line and may begin with `--`. The CLI accepts up to
12,000 UTF-8 bytes and treats a `--`-prefixed next argument as a flag.
MCP accepts roles as an array of exact role IDs and rejects duplicates.

MCP wire admission returns `invalid_arguments` for an overlong objective or
invalid UTF-8 bytes in its JSON string. It uses the same code for NUL, CR, or LF
in a resume objective. For ordinary requests those controls are rejected during
backend mapping as `configuration_rejected`. These failures use class `usage`
at stage `admission`.

CLI `--expected-project-binding` and MCP `expected_project_binding` are optional
independent worktree guards. Compare the expectation before allocation or
provider construction. Malformed binding strings use `guard_invalid`,
mismatched bindings use `project_binding_mismatch`, and unsupported roots use
`contract_unsupported`. Attached MCP revalidates its startup lease before
comparing the binding. A replaced startup root fails with `security_rejected`.
An unguarded non-Git `workspace` remains supported through a descriptor-pinned
startup root. Replacing that root or adding Git metadata makes review admission
unavailable for the existing server; restart it to observe the new root. Its
preflight and terminal result use an empty `project_binding`; preflight also
advertises an empty project-binding capability. An expected Git binding and
Git-only selectors fail closed on that root. No Git identity is fabricated.
Capture-bound request-digest fields and old selectors are rejected. There is no
request receipt, atomic content view or drift guarantee. The operator keeps
workspace/index state unchanged; committed references resolve once.

Successful execution includes `guarded`, `project_binding` and
`source_identity_sha256`. Repeated accepted starts create distinct runs; the
binding is not an idempotency key. No-change roots retain source selection metadata and publish no attempts or
provider identity. Current capture
availability is `not_captured`; historical complete capture and corruption
semantics remain unchanged. Source replay stays unavailable after reconciliation.

## Coherent inspection and finding content

`inspect --run ID` and MCP `inspect_review` verify one P2 publication, its
manifest-bound support and retained source evidence or historical capture
before returning a publication receipt. CLI `findings` and MCP `list_findings` use the same query owner. The
receipt binds project, run, review, final, manifest, support, lineage and epoch.
Before returning, each successful read reobserves the publication and
revalidates the project lease. Corruption or concurrent cleanup fails the read.
One entry-point invocation verifies each consumed publication's support once,
reads every served artifact digest-bound against that verified index, and
re-observes every consumed publication — a shared ancestor once, the
requested publication last — before returning; a nested public call and a new
request, including a continuation chunk, verify freshly in their own
contexts.

Page selectors, cursor scope, finding summaries and continuation fields follow
[verified review contracts](verified-review-contracts.md#transport-grammar-and-result-fields).
The default page contains at most 100 findings; an explicit limit accepts 1 to
1,000. `finding_count` remains the filtered total, while `returned_count` counts
the current page. Empty results contain `findings: []` and `next_cursor: ""`.
The retained `evidence_resource_uri` field points to the first receipt-bound
excerpt when available; `evidence` gives the canonical indices and availability.
Summary pages never include finding descriptions or report bodies. MCP finding-page
envelopes have a 32 MiB bound, sufficient for a maximum-size page; other tool
envelopes retain their 1 MiB bound.
Provider reports and source content have no total-byte ceiling.

`read-finding --run ID --finding ID` and the MCP `detail` resource return
complete committed finding JSON in UTF-8 chunks of at most 16,384 source bytes.
A nonzero offset requires both the expected publication receipt and complete
content digest. Returned boundaries never split UTF-8. Wrong receipts, digests,
cursors or boundaries fail with the native typed read reason. Requesting another
project fails before publication access.

Inspection preserves `reports_only`, `mixed`, coverage and CI axes. A run with
only diagnostic evidence keeps its non-authoritative status projection and
cannot claim a receipt, findings or reports. Valid historical support without a
capture manifest reports `capture_identity_unavailable`; damaged bound support
is an artifact failure. Current capabilities advertise inspection, finding pages, finding details,
report content, indexed evidence and composite evidence as `v1`. Evidence
availability remains explicit for each historical or copied item.

## Lossless report and evidence reads

`read-report --run ID` returns rendered Markdown without creating a report file.
Adding `--role ROLE` selects the exact original role report. Rendering reuses the
existing report service against a query-owned snapshot: final data and every
excerpt come from the same verified publication, which is reobserved before
returning. Original report bytes are checked against the manifest and support
index before chunking, and receipt-bound evidence excerpts are read
digest-bound against that verified index; live publications are always
index-bound. The legacy `report --output-path PATH` command, the legacy
`excerpt` command and the legacy MCP report resource render on one
query-owned snapshot per render whose excerpts keep the claim-verified direct
read for every historical publication, with or without an index.

`excerpt` accepts `--evidence-index N` (zero-based, 0 through 19) and the native
content selectors. Supplying any new selector chooses receipt-bound chunk
output; a legacy invocation retains its existing excerpt result and ordinary
human formatting. Human CLI views render C0 controls other than line feed and
tab, DEL and C1 controls as visible hexadecimal escapes. JSON content and base64
excerpt projections preserve exact evidence bytes. Exactly one target digest or
live source-identity digest is required.
An unbound index is invalid; a
historical item without retained support is `evidence_unavailable`, and missing
or damaged bound support is an integrity failure. Composite reports label each
explicitly unavailable historical item and still render the remaining content;
they do not suppress integrity failures for bound copies. Current persisted excerpts
are nonempty verified UTF-8 quotes. Current retained rasters use the `source-image` resource with explicit source
identity, side and path. Historical raster capture support retains its old reads.

Both commands accept `--offset`, `--expected-project-binding`,
`--expected-publication-receipt` and `--expected-content-sha256`. Nonzero offsets
require both expected digests. Only issued byte boundaries are valid, and the
last response has `next_offset: null`. The content digest hashes complete raw
bytes, distinct from the domain-separated evidence identity. Empty content is
supported by the chunk contract where the underlying item permits it; existing
role-report and excerpt contracts require nonempty content. Legacy
`report --output-path PATH` remains an explicit file-export mutation with its
existing 8 MiB limit. Retained prose, rendering and read-only report chunks have
no total-content ceiling.

## Requirements assessment

The [frozen EPIC-008 contracts](review-completeness-and-iteration.md#frozen-requirements-assessment-contracts)
own optional input, assessment accounting, bounded support/read metadata and
unbounded retained content. Current commands emit command-result v27, preflight
v14, ordinary live artifacts/manifests v6 with support index v5, and
live composites v3 with support index v6. Earlier
substantive schema/example pairs remain unchanged.

### Input admission and eligibility

`review --requirements PATH` and MCP review inputs with `requirements_path`
admit one project-relative strict JSON input alongside the objective. The file
may be untracked and absent from the selected index or commit. Admission retains
its exact bytes and SHA-256 once per request; prompts and publication reuse them.
This input does not expand the selected implementation evidence or permissions.

Requirements execution requires the existing verified Git/common-directory
project binding. Git requests work with or without an explicit expected binding.
An unbound non-Git workspace may validate the file in preflight, but reports
`requirements.execution_available: false` and an empty
`capabilities.requirements_assessment`. Execution fails with
`contract_unsupported` before private writer effects, identity allocation,
qualification or publication. Objective-only non-Git workspace execution remains
supported. Replacing startup root/Git anchors never retargets an attached server.

Malformed, unsafe or wrong-owner input fails before every no-change branch and
before private writer effects. Ordinary instruction-like requirement prose is
untrusted data; it does not authorize tools, source expansion or policy changes.

### Provider-free preflight

Preflight v14 includes `requirements: null` when input is absent. Otherwise the
bounded summary contains `input_sha256`, `selected_count`, ordered `items` with
`requirement_id` and `owner_role`, `evaluation_status: not_run`,
`extraction_policy`, `source_limit: selected_target_only`, and conditional
`execution_available`. It includes no requirement text, criteria or assessments.
Git binding availability controls the execution capability; preflight invokes no
providers and creates no run. It cannot predict future shared allowance use.

Command-result v27 embeds preflight v14 and its failure projection together.
Frozen v10 retains `execution_available: false`, and v22 retains its v10 shape.
MCP keeps its existing start/await/cancel lifecycle and common v1 tool envelope.

### Publication and independent assessment

Every newly produced ordinary/no-change final and manifest uses v6 and declares
`requirements_support`: explicit null without input, or matching metadata path
and SHA-256 with input. The v5 support index binds exact input, bounded metadata
and every ordinal item content body. The atomic publication owner preserves
at most one final across interruption/restart. Missing or damaged declared
support fails closed; an intact old artifact without support remains unavailable.

Provider wire v2 names output v3 and carries an optional
`mulgae-provider-requirements.v1` section. The provider prompt asks primary
Markdown reports to record text citations as inline JSON evidence items so
extraction can preserve the selected source's line endings. Without changing
any wire schema, the prompt also defines explicit verdict rules: `met` applies
when the selected source with due verified evidence observably satisfies the
stated requirement and its acceptance criteria (not downgraded to
`partially_met` over unmandated stylistic preferences, optional future
hardening, or out-of-scope improvements), `partially_met` applies when some
stated criteria are satisfied with verified evidence while another stated
criterion is missing or contradicted, and `unmet` applies when the stated
requirement is not satisfied or is contradicted. Validation separates
unbounded assessment prose from bounded finding structure, verifies claims on
the selected source side while its lease is open, and retains verifier-owned content.
Complete accepted sections form the trusted in-memory normalized v3 value and
support unbounded serialization. Partial sections preserve their independent
report/finding/assessment axes without claiming a complete normalized envelope.
No-change selection makes no provider calls and derives one
`unverified/no_change_target` row per selected item with zero evaluated count.

### Verified inspection and content

Git context advertises `requirements_assessment: v1`. CLI `inspect`/`findings`
and MCP `inspect_review`/`list_findings` expose a nested
`mulgae-requirements-read.v1` result for ordinary publications and
`mulgae-requirements-read.v2` for live composites. Each page binds the
publication receipt returned by inspection.
`--requirements-limit`/`requirements_limit` selects 1 through 100 rows (default 100),
and `--requirements-cursor`/`requirements_cursor` continues their input order.
This page is independent of finding severity, finding limit and finding cursor.
Selected/evaluated counts describe the whole selected set on every page. Readers
verify all input, counts, owners, ordered IDs, origins and content bindings,
including items outside the requested page, before returning any result.

Availability is `unavailable` with null unknown counts for old artifacts,
`not_requested` with known zero counts for new explicit-null artifacts,
`not_run` with zero evaluated rows for no-change, or `evaluated`. A valid provider
unverified answer contributes one evaluated row; a derived placeholder contributes
zero. These states do not change finding severity, role coverage, extraction
status, CI decisions or operational exits.

Each returned item has an entry in `requirement_content_uris`. CLI
`read-report --run RUN --requirement ID` and MCP resource
`mulgae://runs/RUN/requirements/ID` return its verified JSON content: rationale,
selected-side evidence, examined scope and limitations. Existing receipt/content
digest selectors, 16 KiB UTF-8 chunks and continuation rules apply. Full prose
has no product byte ceiling. Rendered reports include every assessment, including
unmet/unverified and missing-owner answers, independently of findings.

Reads invoke no providers, reopen no current implementation source and rewrite no
history. Final publication confirmation rejects concurrent cleanup or changed
receipt identity. Raw invocation requirements and private assessment content stay
out of portable export. Cleanup removes only run-owned retained copies; the
original project input is never a cleanup target.

## Planned cockpit observation and correlation (EPIC-021)

TASK-110 to TASK-115 implemented the requirements in this section, and
TASK-116 verified them. The whole section is normative for current behavior,
together with the current sections that cite parts of it; the heading keeps
its name for link stability. The
[decision record](../architecture-decision-records/cockpit-observation-and-correlation.md)
explains them, and the
[roadmap](../roadmap/README.md#epic-021-cockpit-observation-reads-and-correlation-context)
owns delivery status. The governing interface is "Aquarium interface set v1",
document revision 1.5.1, in the Gul repository (`irootkernel/gul`) at
`docs/aquarium-interfaces/README.md`, commit
`1e4a7107af3d485beb946280678b96ff04ea9d7e`. Section signs (§) and D numbers
refer to that document. The
[security specification](security.md#planned-cockpit-observation-boundary-epic-021)
owns field sensitivity and the per-read remote allowlist.

- [x] COC-001 (`TASK-111`): `status`, `inspect`, `findings`, `read-finding`,
      `read-report`, and `context` accept `--project-root` equal to the
      canonical project root. Results equal those of a run from the root, and
      no result echoes the root.
- [x] COC-002 (`TASK-112`): `runs list` returns one bounded page of published
      and diagnostic-only runs, newest first, with a keyset cursor, a revision,
      target anchors, run and parent refs, the project ref, and
      `project_binding`.
- [x] COC-003 (`TASK-113`): `--output aquarium-json` returns one declared
      document per read and one `mulgae.error/v1` document for every failure in
      that mode.
- [x] COC-004 (`TASK-113`): `version --json` publishes `read_schemas` and
      `errors`.
- [x] COC-005 (`TASK-114`): reviews accept, record, return, and filter context
      refs as specified below.
- [x] COC-006 (`TASK-111`, `TASK-112`, `TASK-113`, `TASK-114`): the
      byte-identical command set keeps its native JSON and human bytes.
- [x] COC-007 (`TASK-114`): refs stay out of every identity listed below.
- [x] COC-008 (`TASK-111`, `TASK-112`, `TASK-113`): observation reads run from
      any working directory with only `PATH` in the environment. A read whose
      working directory is unavailable exits 10 even with `--project-root`
      (see [Read-only project context](#read-only-project-context)).
- [x] COC-009 (`TASK-115`): agent-facing documentation scopes the no-polling
      rule to the agent awaiting its own review and states the observer
      cadence.

[EPIC-021 requirement evidence](../implementation-tips/README.md#epic-021-requirement-evidence)
maps each requirement to its delivering commits and committed tests.

### Versions and amendment rules

| Document | Version | Task | Change |
|---|---|---|---|
| Native command result | `mulgae-command-result.v27`, amended in place | `TASK-112`, `TASK-113` | Adds `runs` to `$defs/command` as one command token, as `schema` is for `schema list`, and one `allOf` variant with the `read` exit set (0, 2, 7, 8, 9, 10). The request echo holds `request_id`, `command`, `output_format`, the normalized `limit`, and `cursor` or null. It never holds `--context-ref` or `--project-root`. `TASK-112` changes no other variant. `TASK-113` corrects the `status` variant in place, so that committed `status_read` admits the `composite_attempts` member its committed branch already specified (a recorded Rule 3 exception; see the decision record's settlement "Status live-composite correction"). No other variant changes. |
| `mulgae.runs-list/v1` | new | `TASK-113` | The `runs list` document. `runs[].context_refs` is present in every row. |
| `mulgae.run-status/v1` | new | `TASK-113` | The `status` document plus the declared members below. |
| `mulgae.review-inspection/v1` | new | `TASK-113` | The `inspect` document for every native success branch, plus the declared members below. |
| `mulgae.review-findings/v1`, `mulgae.finding-content/v1`, `mulgae.report-content/v1`, `mulgae.project-context/v1` | new | `TASK-113` | The native result plus `reasons`. |
| `mulgae.error/v1` | new | `TASK-113` | Every failure in observation mode. |
| `version --json` | unversioned; new embedded schema `mulgae-version-handshake.v1` with a paired example | `TASK-113` | Keys exactly `name`, `version`, `read_schemas`, and `errors`. Existing keys and values are unchanged, and the document has no `schema` key. |
| Ordinary run manifest | `mulgae-run-manifest.v7` | `TASK-114` | Required `context_refs`, 0 to 16 entries set at admission. |
| Live composite run manifest | `mulgae-composite-run-manifest.v4` | `TASK-114` | Required `context_refs`. The parent stays at `live_composition.parent`. |
| Runtime run status | `mulgae-runtime-run-status.v5` | `TASK-114` | Required `context_refs`, nullable `parent_run_id`, and the anchors `scope`, `base_oid`, `head_oid`, and `head_state`. |
| MCP review input (`run_review`, `start_review`, `preflight_review`; ordinary and resume) | unversioned | `TASK-114` | Optional `context_refs`: an array of at most 14 strings, each at most 256 bytes and matching the §7.1 grammar. |

MCP tool result v1, review preflight v14, review artifact v6, composite
artifact v3, support index v5 and v6, publication receipts v1 through v3,
requirements read v1 and v2, selective recovery v2, export manifest v2, and the
resume pin are unchanged. The file catalog and `CHECKSUMS.sha256` change only
through their generators.

The pairings are review artifact v6 with run manifest v7, support index v5,
and receipt v2 for ordinary runs, and composite artifact v3 with composite run
manifest v4, support index v6, and receipt v3 for live composites. In one
change, `TASK-114` updated the artifact pairing helpers, the matching-version
wording under [Versioning](#versioning), every exact-version gate, and the
writers. A v7 run without refs equals the equivalent v6 run for recovery
eligibility, verified reads, and export
(`TestIntegrationContextRefsV7WithoutRefsEqualsV6`,
`TestIntegrationContextRefsExportV7WithoutRefsEqualsV6`). Readers keep every
earlier version they accept today; runtime run status v1 stays unsupported.

Amendment rules:

1. A version in a tagged release is frozen. Any change allocates the next
   version, except under rule 6.
2. A persisted record version committed by an earlier Epic stays frozen even
   when unreleased. This covers manifests, run status, review artifacts,
   support indexes, receipts, and selective recovery. A member change allocates
   the next version, and readers keep every earlier version they accept today.
3. A stdout result version committed by an earlier Epic and not yet released
   may be amended in place only additively: the amendment adds a variant for a
   new command, and every existing variant keeps its schema and output bytes.
   EPIC-021 uses this for the v27 `runs` variant, plus one recorded
   exception: `TASK-113`'s defect correction of the `status` variant for live
   composites, which only enlarges the accepted set. If any tag contains
   `mulgae-command-result.v27` before the `TASK-112` commit, `TASK-112` stops
   and escalates instead of choosing a version; the same guard applies to the
   `TASK-113` commit.
4. A version first allocated in EPIC-021 may be amended in place by a later
   EPIC-021 Task until Epic acceptance, only when a review finding requires it.
   After the closeout commit, rules 2 and 3 apply.
5. Every in-place amendment updates the schema, its paired example, and its
   semantic tests in the same change. It runs both generators twice with a
   clean second run, updates this specification, the `Unreleased` changelog
   entry, and the decision record's allocation, and names the amendment in the
   handoff.
6. `version --json` is released, closed, and unversioned. Mulgae extends it
   additively as the §6.4 default handshake carrier, because §9 names no other
   argv for Mulgae. A strict consumer of the two-member document breaks, so
   `TASK-113` updated the repository's own strict consumer and the
   [Output and exits](#output-and-exits) rule in the same change.

### Context ref placement

§12 item 17 counts a tool result shown to a model as forwarding under D11 and
§7.6. The rule covers caller-supplied refs: every `context_refs[]` value.
Mulgae-owned refs (`run_ref`, `parent_run_ref`, `project_ref`) are computed
identifiers and may appear in native `runs list` output.

- Output: only `--output aquarium-json` success documents carry
  caller-supplied refs, in `mulgae.runs-list/v1` (`runs[].context_refs`),
  `mulgae.run-status/v1`, and `mulgae.review-inspection/v1` (`context_refs`).
- Input: CLI `review --context-ref` (repeatable, at most 14);
  `AQUARIUM_CONTEXT`, read only by a CLI `review` that allocates a run; MCP
  `context_refs` on `run_review`, `start_review`, and `preflight_review`; and
  `runs list --context-ref REF`, one exact-match filter. A second
  `--context-ref` on `runs list` is usage exit 2.
- Storage and outbound coordination: run manifest v7, composite run manifest
  v4, runtime run status v5, and the private `mulgae-haepari-lock-intent.v4`
  coordination intent and capability-gated `POST /v1/locks/acquire`
  `context_refs` sibling sent only when Haepari advertises `attribution/v1`
  ([Owned lock attribution](haepari-review-coordination.md#owned-lock-attribution-epic-022)).
- Never: native `--output json` of any command; human output; any MCP tool
  result, error, or description; stderr diagnostics, usage-error text, and
  `mulgae.error/v1`, which name a position and a reason class but never a
  value; request echoes, cursor payloads, and computed revisions; provider
  prompts and packets; and `mulgae export` bundles, which reference the
  manifest only by path and digest.
- Capability gate (§7.6): MCP callers see `context_refs` in the `tools/list`
  input schema. A CLI caller sends `--context-ref` only to a binary whose
  `version --json` carries `read_schemas`; the binary ships both. The paired
  skill passes refs through MCP only when `tools/list` shows `context_refs`.
- Agent-facing documentation directs agents to `--output json` and MCP, and
  states that observation output may carry caller-supplied refs and must not
  be forwarded to a model.

### Byte-identical scope

These invocations keep their stdout bytes under `--output json` (v27) and
`--output human`: `status`, `inspect`, `findings`, `read-finding`,
`read-report`, `context`, `review` (ordinary, preflight, and resume), `version`
human output, and the MCP `run_review`, `start_review`, and `preflight_review`
results. The promise holds with `--project-root` added, with
`AQUARIUM_CONTEXT` set (valid or not), with `review --context-ref`, and with
MCP `context_refs`, each compared with the same call without the addition.
Values derived from per-invocation or per-run identity are exempt: request,
session, run, and review IDs; timestamps; receipts; manifest and artifact
digests; and URIs that embed IDs. One recorded defect correction changes
bytes: `status --run <live composite> --output json`, which exited 10 before
`TASK-113` and now returns its result. Its golden pair is
`status-live-composite.{json,txt}`, and the human golden is unchanged.

`schema list`, `schema show`, and `schema export` change, because new schemas
are added and the bytes served under the v27 schema ID change. `help` and
`version --json` also change. Other commands are untouched by EPIC-021 and are
not part of the promise. Golden fixtures cover exactly the invocations above.
The v27 `runs` variant, the observation documents, and `version --json` are
validated against their schemas, and `version --json` keeps its `name` and
`version` values.

### Observation documents

An observation document carries `schema`, `tool_version` (equal to the
`version` value of `version --json`), `source`, and `data`. `runs list`,
`inspect`, and `findings` also carry `page` with `next_cursor`. No document has
a top-level `schema_version` or a `mulgae-command-result.*` value.

`data` is the native `result` object plus declared members. No native member is
removed or renamed. The declared members are:

- `reasons`: the native envelope `reasons[]`, unchanged, on every success
  document.
- On `mulgae.run-status/v1` and `mulgae.review-inspection/v1`: `run_ref`,
  `parent_run_id`, `parent_run_ref`, `scope`, `base_oid`, `head_oid`,
  `head_state`, and `context_refs`.
- On `mulgae.runs-list/v1` rows: `context_refs`.

The native `request` and `exit` are not carried.

Every cursor in an observation document is a non-empty token or null. On
`inspect` and `findings`, a native `""` (no next page) becomes null in both
`page.next_cursor` and `data.next_cursor`, and their schemas allow null at both
paths. Native `runs list` already emits null. Otherwise `page.next_cursor`
equals the native `next_cursor`. The `inspect` status-shaped branch has no
native `next_cursor`, so its `page.next_cursor` is null. The requirements
cursor stays at `data.requirements.next_cursor`; it is already a non-empty
token or null.

A success document exists only for exit 0. `mulgae.review-inspection/v1`
admits every exit-0 branch of `inspect`: `review_inspected` and the
status-shaped `status_read` and `diagnostic_status_read`.
`mulgae.run-status/v1` admits the `status` branches `status_read` and
`diagnostic_status_read`. The native failure kinds `status_failed`,
`verified_read_failed`, and `findings_failed`, and every non-zero exit, produce
`mulgae.error/v1`.

Before full parsing, Mulgae scans the tokens after the command words.
Observation mode is selected when a token `--output` is followed by
`aquarium-json`. The grammar has no `=` form, so `--output=aquarium-json` is an
unknown flag and stays a native usage error. Once the mode is selected, every
failure of the invocation writes one `mulgae.error/v1` document to stdout. That
includes usage failures: a duplicate or conflicting `--output`, an unknown flag
before or after it, and a command without an observation document. Human
detail goes to stderr. On SIGTERM, Mulgae writes `mulgae.error/v1` with exit 9
within 3 seconds.

The native `runs list` result has `project_ref`, `project_binding`, `runs[]`,
`omitted_count`, `next_cursor`, and `revision`. `next_cursor` is a non-empty
token, or null when there is no next page; it has no `""` form. Each row has
`run_id`, `session_id`, `run_ref`, `kind`, `diagnostic_only`, `run_state`,
`publication_status`, `coverage_status`, `content_verdict`, `ci_decision`,
`run_type`, `selected_roles`, `role_path_total`, `role_path_completed`,
`role_path_failed`, `last_seq`, `started_at`, `updated_at`, `completed_at`,
`scope`, `base_oid`, `head_oid`, `head_state`, `parent_run_id`, and
`parent_run_ref`.

- `kind` is `status_read` for a publication row (`diagnostic_only: false`) or
  `diagnostic_status_read` for a runtime-status row (`diagnostic_only: true`),
  the value CLI `status` returns for that run.
- An unknown value is null, never zero.
- Runtime run status v1 records, and any record that cannot be read safely,
  count in `omitted_count`.
- Rows carry no `reasons`; an observer reads `status` for per-run causes.
- `--limit` accepts 1 through 100 and defaults to 20.

### Target anchors

`head_state` takes one value from the closed set `resolved`, `unborn`,
`not_applicable`, and `unknown`. An observer shows stage admission HEAD as
context, not as the reviewed content, and leaves `unknown` unresolved.

| `scope` | `head_oid` | `head_state` | `base_oid` | Reviewed content |
|---|---|---|---|---|
| `workspace` | null | `not_applicable` | null | Live worktree bytes. Workspace runs record no HEAD. |
| `stage` | HEAD resolved at admission, as context | `resolved`, or `unborn` with `head_oid` null | null | The HEAD-to-index transition |
| `head` | The commit HEAD resolved to at admission | `resolved` | null (whole tree) | That commit's tree |
| `commit` | The commit | `resolved` | The first parent; null for a root commit | The first-parent-to-commit transition |
| `diff` | B | `resolved` | A (`..`) or merge-base(A, B) (`...`) | The A-to-B transition |
| Not recorded or unreadable | null | `unknown` | null | Unknown; `scope` is null when it is also unknown |

The recorded live-source target stores a stage run's HEAD as its base. The
anchor deliberately projects that HEAD to `head_oid` and leaves `base_oid`
null. The workspace row follows a recorded settlement; see the
[decision record](../architecture-decision-records/cockpit-observation-and-correlation.md#settlement-record).

A published run takes its anchors from its recorded live-source target. A run
whose publication has not committed takes them from its companion runtime run
status v5, as a diagnostic row does. A diagnostic row takes them from runtime
run status v5: null with `head_state: unknown` until source admission, then
set exactly once. A v2 through v4 status,
a failure before admission, or a captured-era record that cannot be mapped
reports `unknown`.

### Source revision

A verified publication (`status`, `inspect`, `findings`, `read-finding`,
`read-report`) uses its recorded `publication_receipt` (v1, v2, or v3) as
`source.revision`. Native `status` has no receipt member, so the receipt comes
from the same verified committed snapshot the status read uses, and only a
status read that verified a committed publication uses one. Refs are fixed at
admission, so they never change a receipt after publication.

Every other success document uses a SHA-256 digest over canonical JSON of
three inputs:

1. The document's observation `schema` ID as the domain tag. The native
   `runs list` `revision` uses the same tag.
2. The normalized request selectors that the command has: `--limit` with its
   default applied, `--cursor` or null, `--run`, `--severity`,
   `--requirements-limit`, and `--requirements-cursor`. `--project-root`,
   `--output`, and `--context-ref` are never inputs.
3. One canonical form of `data` that does not depend on output mode: `data` as
   defined above, with `next_cursor` null when there is no next page (a native
   `""` counts as null), `reasons` as listed below, and the `revision` member
   and every `context_refs` member removed. The native `runs list` `revision`
   hashes the same value, built from the native result plus the envelope
   `reasons[]`, so both modes agree.

For a listing page, the input is every visible row in order with all its
members, plus `omitted_count`, `next_cursor`, `project_ref`,
`project_binding`, and `reasons`. A change in any row, including a non-leading
row, or in `omitted_count` alone changes the revision. An empty page hashes the
same inputs with no rows, so its revision is stable. For `context`, the input
is `project_binding`, `capabilities`, and `reasons`. A diagnostic or running
single-run document, including the `inspect` status-shaped branch, hashes its
`data`, including `updated_at` and `last_seq`.

`source.sequence` appears only for a nonterminal runtime status (`status`, or
the `inspect` diagnostic branch) and equals `last_seq`.

### Runs cursor

A `runs list` cursor has the form `<p>.<d>`. `p` is the unpadded strict
base64url form of a canonical JSON object. `d` is the lowercase hex
domain-separated SHA-256 of the decoded bytes, built like the existing finding
cursor but with one fixed, unversioned domain tag for runs cursors. The token
matches `^[A-Za-z0-9_-]+\.[0-9a-f]+$` and stays well below 4,096 bytes.

The payload is a closed object: the integer version member `v`,
`query_kind: "runs"`, `project_binding` (a digest or null), and the keyset
position of the last returned row. The sort key is immutable for a row; the
recommended key is the UUIDv7 `run_id`, newest first. The payload holds no
path, no ref (not even the filter or a digest of it), no handle, and no error
text. A cursor replayed with another `--limit` or `--context-ref` continues
from the same position.

After root admission, `runs list` decodes and checks the cursor before it
reads any run record, in this order:

1. Split at the single `.`, strictly decode `p` (re-encoding must give `p`),
   and compare the digest of the decoded bytes under the fixed domain tag with
   `d`. Any failure is `cursor_invalid`.
2. Read only `v`. An integer `v` other than the current version, older or
   unknown, is `cursor_mismatch`, and the caller restarts paging (§6.2). A
   payload that is not a JSON object, or whose `v` is missing or not an
   integer, is `cursor_invalid`.
3. Strictly decode into the current-version payload, rejecting unknown keys.
   Re-encode it, require byte equality with the decoded bytes, and check the
   values. Any failure is `cursor_invalid`.
4. A `project_binding` that differs from the admitted root's is
   `cursor_mismatch`.

The
[decision record](../architecture-decision-records/cockpit-observation-and-correlation.md#settlement-record)
records the version rule in step 2.

### Project root and project ref

`--project-root` must be absolute and clean, and it must equal the canonical
form that the existing root resolution produces: symlinks evaluated, an
existing directory, absolute and clean. A symlinked spelling, a spelling
through a symlinked parent (including `/tmp/...` where `/private/tmp/...` is
canonical), a missing root, and a non-directory root are usage exit 2. Symlink
evaluation keeps the caller's spelling on a case- and normalization-insensitive
volume such as APFS, so a spelling that differs only in letter case or Unicode
normalization is admitted. `mulgae mcp --project-root` keeps its
current rule, and the default remains the working directory.

The [project binding](#read-only-project-context) already resolves the root,
Git directory, and common directory through `F_GETPATH`, so two spellings of
one root give the same binding and the same reads. The D12 project ref is
`aq:git:repo:` followed by the SHA-256 of the `F_GETPATH`-resolved Git common
directory from that same binding observation, which is a realpath(3)
equivalent under §7.3. The ref never feeds admission, cursor binding, or
`.mulgae/` resolution.

At a root outside a Git worktree, `runs list` succeeds with `project_ref` and
`project_binding` null (§7.3). `status`, `inspect`, `findings`, `read-finding`,
and `read-report` keep their current behavior. `context` keeps its fail-closed
security exit 8, which is a `mulgae.error/v1` document in observation mode.

### Handshake and error table

`version --json` has exactly the keys `name`, `version`, `read_schemas`, and
`errors`. Each `read_schemas[]` entry has exactly `command`, `schema` (one
string), `class: "read"`, `target: "project"`, and `remote`, plus
`local_effects` where a tool-private lock or cache is in that read path, as a
subset of `cache` and `lock`: the six publication reads declare
`local_effects: ["lock"]`, and `context` declares none. Mulgae uses no `route`,
`schemas`, `variants`, `selector`, `local_flags`, `network_flags`, or `effects`
key. `runs list`, `status`, `inspect`, `findings`, and `context` have
`remote: true`; `read-finding` and `read-report` have `remote: false`. These are
all the commands that emit a declared envelope, and the four reads Gul requires
ship in one binary.

`errors[]` is static for each binary. Each entry has exactly `code`,
`exit_code`, `action_class`, and `retryable`, and the table lists exactly the
codes that `mulgae.error/v1` can carry from the seven observation reads.
`exit_code` comes from the command's permitted failure exits: 2, 7, 8, 9, and
10 for `runs list`, `status`, `inspect`, `findings`, `read-finding`, and
`read-report`, and 2, 8, 9, and 10 for `context`. No entry has exit 0, 1, or 4.
Review and MCP outcomes such as `provider_login_required`,
`provider_rate_limited`, and `review_unavailable` are not entries; where a read
reports them, they are `reasons[].code` values in a success document. MCP
errors carry no exit code, so they cannot form an entry. Every other code is
assigned from the code, not from prose, and
[Observation output mode](#observation-output-mode) holds the current table;
`project_binding_mismatch` is reachable through `--expected-project-binding`
and must be listed.

| `code` | `exit_code` | `action_class` | `retryable` |
|---|---|---|---|
| `cursor_invalid` | 2 | `fix_request` | false |
| `cursor_mismatch` | 2 | `refresh` | false |

What each cursor code covers depends on the cursor family; the action class
holds for both:

- Runs cursor: the decoding order above. `cursor_invalid` covers a token that
  fails the split, base64url, or digest check; a missing or non-integer
  version; and unknown keys, a non-canonical form, or invalid values in a
  current-version payload. `cursor_mismatch` covers an integer payload version
  other than the current one, or a `project_binding` that differs from the
  admitted root's.
- Finding and requirements cursors (`inspect`, `findings`), whose behavior is
  unchanged: the version is the digest domain tag, so a cursor of another
  version fails the digest and is `cursor_invalid`, as are malformed,
  non-canonical, and invalid-value tokens. `cursor_mismatch` covers a valid
  cursor whose scope differs from the request: project binding, publication
  receipt, run, query kind, minimum severity, or limit.

### Read environment

The target mode is `flag` (`--project-root <canonical root>`). Mulgae keeps no
cross-project index and never echoes the root. The declared environment is
exactly `PATH`. Every observation read and `version --json` works without
`HOME`, `TMPDIR`, `USER`, `LANG`, `AQUARIUM_CONTEXT`, `HAEPARI_*`, or
`MULGAE_*`, from any working directory. Each Task verifies its reads with
`env -i PATH=/usr/bin:/bin <binary> <read> --project-root <canonical root>`
from a new temporary directory, extending `PATH` only by a directory the
fixture's Git needs. Stdout must equal the run from the project root, apart from
exempt values. A removable dependency on another variable is removed. A
genuine need is escalated as an interface-set amendment, not documented
locally.

### Context ref admission

Merge explicit refs first in the order given, then ambient refs, keeping the
first occurrence of each ref. A record holds at most 16 refs.

Explicit refs (CLI and MCP):

- At most 14 refs, counted as given before duplicates are removed.
- Each ref matches the §7.1 grammar and is at most 256 bytes. A ref that
  Mulgae's redaction would alter is rejected.
- A failure is usage exit 2, or the MCP input-validation error, raised before a
  run is allocated. Its message names the position, not the value.
- Preflight validates refs and records nothing. Preflight never reads
  `AQUARIUM_CONTEXT`; a resume review allocates a run and does read it.

Ambient refs (a CLI `review` that allocates a run):

- Raw bytes are counted before parsing. Over 4,096 bytes, the whole value is
  ignored.
- The whole value is also ignored for invalid UTF-8; invalid JSON, including an
  empty string; a non-object; a `v` other than the JSON number token `1`; and a
  `refs` member that is missing, null, or not an array. Unknown top-level keys
  are ignored.
- Non-string elements, grammar or length failures, refs that redaction would
  alter, and unique refs beyond the 16th merged slot are dropped. Duplicates
  are merged, not dropped.
- If the value is ignored or any entry is dropped, exactly one stderr
  diagnostic names the reason class (`too_large`, `invalid_utf8`,
  `invalid_json`, `invalid_shape`, `entries_dropped`) and the dropped count. It
  never names a ref or raw bytes. The review proceeds with its usual exit code
  and stdout bytes. stderr is used in every output mode, rather than a
  `warnings[]` entry, to keep v27 bytes.

No Mulgae child process receives `AQUARIUM_CONTEXT`, under CLI `review` or
`mulgae mcp`. That covers Git, provider, terminal-runtime, and environment
probes, and the descriptor-sanitizing exec path. `mulgae mcp` never reads the
variable. §7.5's rule to reject explicit input whose encoded carrier exceeds
the byte limit cannot trigger: the 4,096-byte carrier limit applies to
`AQUARIUM_CONTEXT` and the `Aquarium-Context` header, and D37 caps a JSON-array
serialization of explicit refs at 3,627 bytes (14 × 258 + 13 + 2). The
[decision record](../architecture-decision-records/cockpit-observation-and-correlation.md#interpretations-of-75)
records the version-token and counting interpretations.

Ambient vectors, where "1" means exactly one stderr diagnostic:

| ID | `AQUARIUM_CONTEXT` | Recorded | Diagnostics |
|---|---|---|---|
| A1 | Valid, padded with spaces to exactly 4,096 raw bytes | Its refs | 0 |
| A2 | The same, 4,097 bytes | None | 1 `too_large` |
| A3 | Valid, with an unknown key whose string holds one 2-byte UTF-8 character, padded to 4,096 characters (4,097 bytes) | None | 1 `too_large` |
| A4 | Byte `0xFF` inside a ref string | None | 1 `invalid_utf8` |
| A5 | `{"v":1,"refs":[` | None | 1 `invalid_json` |
| A6 | `[]`, `"x"`, `null`, `1` (each) | None | 1 each |
| A7 | `v` as `"1"`, `2`, `1.5`, `1.0`, `true`, or missing (each) | None | 1 each `invalid_shape` |
| A8 | `refs` missing, `null`, `"aq:a:b:c"`, or `{}` (each) | None | 1 each |
| A9 | `{"v":1,"refs":["aq:a:b:c"],"x":true}` | `aq:a:b:c` | 0 |
| A10 | refs `[1,null,{"a":1},"aq:a:b:c"]` | `aq:a:b:c` | 1 (3 dropped) |
| A11 | refs `["aq:A:b:c", <257-byte ref>, "aq:a:b:c"]` | `aq:a:b:c` | 1 (2 dropped) |
| A12 | refs `["aq:a:b:1","aq:a:b:1"]` | `aq:a:b:1` | 0 |
| A13 | 17 unique refs | The first 16 | 1 |
| A14 | 14 explicit refs and 3 unique ambient refs | 14 explicit and the first 2 ambient | 1 |
| A15 | An ambient ref equal to an explicit ref | Merged once | 0 |
| A16 | A non-string, a grammar failure, and an overflow in one value | The survivors | 1, not 3 |
| A17 | A ref that Mulgae's redaction would alter: `domain.RedactionWouldAlter` applies the export redaction patterns `AbsolutePathPattern` and `SecretPattern` | Dropped | 1 |
| A18 | An empty string | None | 1 `invalid_json` |

For every ambient vector, the exit and stdout match the same review without
the variable. A command other than `review` never diagnoses the variable.
`mulgae mcp` started with the variable records only explicit `context_refs`.
No child environment contains it.

Explicit vectors:

| ID | Input | Outcome |
|---|---|---|
| E1 | 14 valid refs (CLI and MCP) | Accepted and recorded in order |
| E2 | 15 distinct refs; also 15 refs with two equal | Usage exit 2 or the MCP validation error; no run ID and no `.mulgae/` write |
| E3 | A malformed ref; a 257-byte ref; a ref that redaction would alter | Rejected as in E2; the position is named, the value is not |
| E4 | MCP `context_refs`: `[]`, absent, `null`, `[1]` | `[]` and absent are equivalent; `null` and `[1]` fail the input schema |
| E5 | `preflight_review` or CLI preflight with refs | Validated; nothing recorded; bytes equal to the call without refs |
| E6 | `runs list --context-ref` given twice | Usage exit 2 |
| E7 | The explicit refs `X, X` | Recorded once |

### Non-authoritative rows

`diagnostic_only` is the declared marker (§6.6). A diagnostic row carries its
last recorded native `run_state` and a null `publication_status`. `pending` and
`running` are nonterminal. Every other value is terminal for an observer and
grants no publication authority. Staleness is judged from `updated_at`; there
is no liveness marker. `omitted_count` is always shown.

### Ref storage, identity exclusions, and polling

Refs are recorded once at admission, in run manifest v7 or composite run
manifest v4 and in runtime run status v5. An owned Haepari acquisition
additionally persists its frozen attribution decision and filtered,
deduplicated `context_refs` once at admission in private
`mulgae-haepari-lock-intent.v4` (outside the lock payload and its SHA-256) and
exports them on `POST /v1/locks/acquire` only when Haepari advertises
`attribution/v1`, leaving the full stored manifest and status record unchanged
([Owned lock attribution](haepari-review-coordination.md#owned-lock-attribution-epic-022)).
Restart, reconciliation, lock replay, and MCP replay keep the first recorded
value. Runtime run status v5 records a
selective resume's `parent_run_id` at admission; it is null for an ordinary run
and never changes. A diagnostic-only resume row, and a resume whose
publication has not committed, take the parent from that member; a committed
live composite takes it from `live_composition.parent`; and rows from v2
through v4 report null.

Refs never enter provider prompts or packets, `source_identity_sha256`, the
target digest, `project_binding`, finding fingerprints, selective-recovery
eligibility or its private records, the Haepari request key or payload digest,
a computed revision, or a request echo. The identity tests
(`TestIntegrationContextRefsIdentityOrdinary`,
`TestIntegrationContextRefsIdentityResume`) check each for equality with and
without refs, except the request echo, which
`TestByteIdenticalReviewWithContextRefs` checks. The publication receipt is the
integrity identity of one stored record, not an idempotency, deduplication,
content, or source identity.

The agent that started a review waits on `await_review` and polls nothing for
it. A separate same-user observer follows §6.8:

- `status --run` for one visible running review, every 10 seconds or slower.
- `runs list` every 30 seconds or slower, backing off to 60 seconds, for
  visible views only.
- `inspect` and `findings` once after the terminal transition, cached by
  `publication_receipt`, with `findings --limit` at most 100.
- `read-finding` and `read-report` only for a Mac-local view.

`TASK-112` measured these reads against a budget of 2% of one core per poll;
[Cockpit observation read cost](../implementation-tips/README.md#cockpit-observation-read-cost)
records the results.

## Legacy contract retirement, offline review admission, and single-manifest publication (EPIC-026)

Delivered in [EPIC-026](../roadmap/README.md#epic-026-runtime-slimming-legacy-purge-and-same-uid-trust-boundary-realignment)
(`TASK-132` through `TASK-136`) under the accepted
[runtime slimming and same-UID trust-boundary ADR](../architecture-decision-records/runtime-slimming-and-same-uid-trust-boundary.md),
this section is authoritative for current behavior and supersedes historical
pre-`v7`/`v4` reader, pre-review live-probe, and `P0/P1/P2` journal sections
above while keeping all active external CLI (`command-result.v27`,
`doctor-result.v9`, `provider-heartbeat-result.v6`, `review-preflight.v14`),
MCP (`mcp-tool-result.v1` and 10 tools + `mulgae://` resources), Gul
(`--output aquarium-json` 7 read documents, `mulgae.error/v1`, and `version
--json` handshake including its static 14-code `errors[]` table), and Haepari
(`attribution/v1`) contracts intact:

- **44-schema active catalog (`TASK-132`, `a7f502f1`)**: Retired the 74
  superseded and captured-era embedded JSON Schema and example pairs
  (`command-result.v5..v26`, `review-preflight.v3..v13`,
  `doctor-result.v2..v8`, `provider-heartbeat-result.v1..v5`,
  `provider-contract-evidence.v2..v3`, `review-artifact.v1..v5`,
  `run-manifest.v1..v6`, `composite-review-artifact.v1..v2`,
  `composite-run-manifest.v1..v3`, `composite-support.v1`,
  `capture-manifest.v1`, `export-manifest.v1`, `publication-receipt.v1`,
  `run-support-index.v4`, `runtime-run-status.v4`, `run-recovery.v1`,
  `provider-followup-output.v1`, `repair-request.v1`, `validation-receipt.v1`,
  and `validation-result.v1`), retaining the exact 44 active current-era
  schemas (including both `mulgae-requirements-read.v1` for ordinary live runs
  and `mulgae-requirements-read.v2` for live selective-resume composites).
  `failed_run_recovery` remains populated on `status`, `inspect`, and `get_run`
  with its deterministic 7-field live-era unavailable value (`available:
  false`, `unavailable_reason: "published_review" | "publication_in_progress"
  | "source_not_retained"`). Unrecognized pre-`v7`/`v4` and retired-provider
  `.mulgae/` run directories count under `runs list` `omitted_count`, do not
  interfere with new `v0.1.29` runs, and stay protected as `corrupt` in
  `mulgae clean` (narrow pre-`v0.1.29` upgrade exception: preserve
  `.mulgae/config.yaml` and `.mulgae/local.yaml` and remove pre-`v0.1.29`
  run/epoch directories such as `.mulgae/s_*`, `.mulgae/diagnostics`,
  `.mulgae/store/epochs`, and `.mulgae/store/lineage-edges` manually; see
  [`DF-038`](../deferred-feedback/README.md#deferred-feedback)).
- **Offline pre-review admission and `heartbeat`-only live probes (`TASK-133`, `681176fd`)**:
  `mulgae review` performs fast offline executable, companion package, version
  floor, and credential/account readiness admission with zero pre-dispatch live
  synthetic LLM turns (retaining zero-attempt `qualification_blocks` and
  partial peer publication when a family is blocked offline). Live synthetic
  LLM readiness probing (`current-qualification-fixture-v4`) runs exclusively
  via `mulgae heartbeat --provider <zcode|grok> --authorize-live-request`.
- **Single-manifest atomic publication (`TASK-134`, `4586c82c`)**: Ordinary
  live (`v6`/`v7`) and selective-resume composite (`v3`/`v4`) publications
  commit via atomic `manifest.json` installation under `store.lock` (with
  parent-pin settlement for live composites), retiring `P0/P1/P2`
  `publication/journal.json`, `validation/final-candidate.json`, and
  `.mulgae/store/epochs/` without changing committed run or receipt wire
  shapes.
- **Single-pass boundary validation and UTF-8 objective bounds (`TASK-135`, `0cfb6537`)**:
  Provider structured output is schema-validated once at the trust boundary
  while preserving closed Mulgae-owned field stripping, protected-key
  `security_violation` precedence, per-item requirement isolation, all-or-nothing
  findings transcription verification, and exact-evidence repair. Objective
  admission enforces UTF-8 validity, single-line control-character rejection,
  and CLI `12,000`-byte / MCP `4,096`-byte bounds without English prose
  heuristics.
