# Review failure isolation, selective recovery, and maintenance

## Execution authority

The [roadmap](../roadmap/README.md#epic-020-review-failure-isolation-selective-recovery-and-maintenance)
owns the order and status of `EPIC-020` and its Tasks. This dossier defines the
work and acceptance checks for `TASK-099` through `TASK-109`. The audit basis is
`3f5e04a`. The commands and contracts for selective recovery describe planned
behavior. Each behavior-changing Task updates its affected canonical documents,
embedded assets, examples, and tests with the implementation. Record user-visible
outcomes under `Unreleased` as their owning Tasks land.

After explicit Epic acceptance, promote durable behavior, architecture,
verification, and rationale to their canonical owners. Replace `Detailed SOT`
with `Canonical Outcomes` and retire this dossier and its TODO index entry
through the [document lifecycle](../README.md#todo-dossier-lifecycle).

## Current problems and delivery goal

A multi-role review can lose useful work at two boundaries. If one role returns
`login_required` during execution, the coordinator lets peers finish, then
`CoordinatorExecutionFailure` exits before publication. If one selected route
fails qualification, the qualified planner can reject the entire plan before
any role starts. Other operational failures already have a partial-publication
path. Shared security, source mutation, and integrity failures retain their
current run-wide handling.
[Execution and publication gate](../../internal/app/reviewrun/service.go),
[qualified planner](../../internal/app/reviewrun/planner.go), and
[coordinator policy](../../internal/app/review/coordinator.go).

The former [EPIC-002](../roadmap/README.md#epic-002-composite-recovery-for-incomplete-multi-role-reviews)
workflow reran roles and combined results on an immutable captured target.
[EPIC-009](../specs/live-workspace-and-git-review.md#results-and-compatibility)
retired the public replay and compose routes when review moved to original
sources. [EPIC-014](../roadmap/README.md#epic-014-application-and-contract-ownership)
removed the remaining retired writers. A fresh review can select only the two
failed roles and creates a separate result. This Epic adds a recovery path for
current reviews. If four of six roles succeed, a later explicit request runs
only the remaining two and can publish all six under one new result identity.

The same Epic reduces costs found in the architecture audit. MCP reaches
execution through the CLI application, and the composition root owns part of
preflight. Query requires a writer-capable store although it uses four read
methods. PATH admission can reject all discovery because one entry is stale.
The MCP request mapper retains CLI operand rules and CSV normalization, and
its advertised string length hides a UTF-8 byte constraint. Provider candidate
construction mixes application policy with launch details and copies in-memory
state merely to compare it again. Some Make assertions and contributor
documents preserve implementation details that are already covered by behavior
tests or historical records.

## Failure and publication policy

Keep role execution, review coverage, CI policy, and publication distinct.
A provider-local authentication, quota, rate-limit, unavailable, or timeout
outcome stays attributable to the affected role. Apply the existing per-role
retry and extraction limits. Keep the shared stop, drain, error precedence,
and fail-closed publication rules for protected source, security, configuration,
artifact, and internal failures and caller cancellation.

Treat trusted `login_required` outcomes and the trusted ZCode signals
`blocked(auth)`, `desktop_account_unavailable`, and
`desktop_keychain_unavailable` as provider-local authentication failures.
Keep the provider, role, reason, and login guidance from qualification and
execution. This classification intentionally changes those three ZCode signals
from `zcode_account_configuration` and exit `2` to the shared login contract
when a login failure determines the result. Keep `zcode_model_selection` as
a configuration failure and account identity or catalog integrity mismatches
as protected failures.

Determine the terminal outcome from both stages of the current run. A
protected failure keeps its existing precedence. When a provider-local
failure leaves at least one accepted role, use the existing partial
publication path and integrity checks to retain verified reports, findings,
and requirements. With zero accepted roles and a trusted login failure at
either stage, return `provider_login_required`, CLI exit `4`, the MCP error
envelope and login guidance, and the allocated diagnostic identity.
This applies regardless of route order or whether any role reached execution.
Attribute every provider with a trusted login failure from either stage.
Keep the typed reasons for all affected roles in the run diagnostics.

Before dispatch, classify each selected route. The provider-local qualification
set covers typed authentication and permission refusals, unavailable provider,
quota, rate limit, or provider-local timeout, and the exact
`version_incompatible` and `application_version_incompatible` reasons.
Treat explicit provider capability/output rejection as local only after trusted
qualification validates its failure identity and proves teardown. A bare
`qualification_invalid` is insufficient to downgrade a failed receipt,
authority mismatch, or invariant. Shared configuration, security, artifact,
internal, and cancellation failures keep their existing authority. Convert the
current login short-circuit into blocked roles on the affected qualified profile
group after safe drain. Retain those roles in the selected roster with typed
reasons and omit attempt and budget allocation for them. Failed teardown or
unverified drain remains protected. Carry qualification outcomes into the
terminal decision even if every admitted role later fails. If every route
is blocked, the terminal decision uses the qualification outcomes alone.
An all-blocked request with only non-login failures uses the existing
qualification classification and precedence.

Use the current coverage computation for missing selected roles. A published
`incomplete` review uses exit `4` and exposes its result URI with the missing
roles and reasons. Align the timeout coverage wording with the implemented
policy in the [contracts](../specs/contracts.md#execution-budgets-and-failure-reduction).
CLI and MCP projections expose actual coverage independently from transport
success. Keep the published requirements counts and verified results for
completed roles. Missing assessments remain unverified with their established
placeholder semantics.

## Selective recovery contract

### Request and eligibility

Extend CLI `mulgae review` with `--resume-run <run_id>`. The flag takes the place
of the target selector and supports the existing `--preflight` mode. Extend MCP
`preflight_review`, `run_review`, and `start_review` with `resume_run_id` in place
of `target`, using the existing `await_review` and `cancel_review` lifecycle.
The parent supplies the target and selected role set. A request that combines
resume with a target or role override fails admission.

Require a verified committed partial result with an exact run ID and usable
recovery metadata in the same pinned project. The parent supplies the roles
eligible for execution, including blocked roles with no previous attempt.
Roles with accepted results supply verified inputs to composition. Retain the
original configured provider for each pending role. A new provider execution
still requires current qualification and the applicable native coordination
admission. An authentication refresh can make the existing route ready.

Persist a versioned policy descriptor with the verified parent. Bind the full
ordered roster, required-role flags, configured role-to-provider route,
requested model and effort (including inherited settings), CI policy and
threshold, extraction policy, and the effective shared project context, guide,
and prompt template identities. A different route for a pending role fails
admission. Preserve explicit model and effort settings. An inherited setting
can resolve differently on resume. Record the observed model and effort for
each execution, or their unavailable state, alongside the inherited policy.
Current qualification rechecks provider version, executable, account, and
runtime authority. Auth refresh and timeout or worker-capacity changes are
allowed when the current qualified route matches the parent policy. Recompute
the budget for the pending roles under current limits and record the actual
execution settings.

| Input | Resume rule |
|---|---|
| Target and roles | Inherit the exact scope and full roster from the parent. Reject either override. |
| Expected project binding | Optional in CLI and MCP. Compare it with the observed binding when present. Always verify the observed binding against the parent, even when the caller omits the guard. |
| Objective | Require the original bytes when the parent records an objective. Compare their digest before dispatch. Reject an objective for a parent that had none. |
| Requirements | Reuse the exact input bytes from the parent's verified requirements support. Reject an input-path override. Validate the input against the full original roster, then supply each pending role only its own assigned items. Retained roles keep their verified answers. |
| Artist brief and design inputs | Reuse verified retained evidence for a completed artist role. For a pending artist role, require the original effective path selectors and automatic mode through equivalent CLI and MCP fields. For workspace, admit the current brief and visuals under ordinary source rules and record their identities for the new execution. Apply the count-only source comparison without cross-run content checks. For stage and resolved Git targets, verify the admitted brief and visual identities against the verified parent. Reject artist overrides when artist is outside the pending roster. |

Collect the input identities before the first qualification, including inputs
for a role that may later be blocked, and store them under the parent run's
verified support. Keep raw objective and artist input out of new recovery
metadata. Reject incompatible project, policy, input, target, or provenance
before invoking providers. Older records without resume metadata remain
available through historical reads. A complete review with no pending roles
has no resume work.

### Source comparison

| Target | Record on the original run | Verify before any resumed provider call |
|---|---|---|
| `workspace` in Git | After coordination admission and before qualification, count distinct Git-reported tracked worktree changes and non-ignored untracked paths, including zero. Apply the ordinary workspace source exclusions to paths, including Mulgae and provider runtime roots, protected roots, and Git internals. Exclude staged-only changes. | Use the same read-only Git operation, per-file untracked mode, and filter after any queue wait and before qualification on resume. Proceed on equality within the same project and selector. Reject missing or unequal observations before execution. |
| `stage` | Record the resolved HEAD or explicit unborn HEAD and the canonical stage-zero index inventory identity built from paths, modes, and Git object IDs. | Compare the HEAD and inventory. Reuse the trusted stage reader. Preserve ordinary rejection of conflicts, unsafe sources, and unavailable objects. |
| `head`, `commit`, `diff` | Record the resolved Git objects and original scope. Preserve the direct versus merge-base diff semantics. | Use the recorded objects and scope, even if a ref has moved. Reject missing objects without substituting current refs or mutable sources. |

Workspace equality is a count observation under caller-maintained source
consistency. The same count can describe different paths or bytes. Explain
that basis in preflight and the published provenance. Keep the source and
evidence receipts for each contributing role bound to its own execution.
Stage comparison uses Git metadata only. Its inventory is a resume-admission
observation outside `source_identity_sha256` and carries no atomic index
guarantee. The ordinary live-source protections continue throughout execution.
Git-free workspace reviews retain ordinary execution and partial publication,
and lack the Git observation needed for resume. Source access continues
through the original workspace or existing Git objects.

### Composition and reads

After provider validation and teardown, build the result from the verified
parent and newly accepted role outputs. The original selected roster and
policy determine coverage and CI. Bind each reused report, finding, and
assessment to its recorded origin and each new result to its own verified
execution. Preserve deterministic role order and normalize finding IDs and
their evidence references together. Reject duplicate, wrong-role, tampered,
or unbound contributions. The operation composes only its verified parent
and work admitted for the pending roles.

Publish under a new immutable run ID through the existing atomic publication
boundary. Make the new result self-contained for verified report, finding,
evidence, and requirements reads. Copy the verified result support needed by
these reads and retain the digest-bound receipts for the original observations.
Keep reused attempts as origin references and write attempts only for provider
work performed by the new run. Preserve each origin's source identity and
receipt when normalizing finding IDs or exposing evidence. Reads backed by
the composite's copies remain available if the retention policy permits
cleaning the origin. Reused attempt references retain their provenance. If
an allowed cleanup removes an origin, report its attempt content as
unavailable. Missing or changed bound copies are integrity failures. Export
uses the existing redaction rules and excludes private support.

Before provider dispatch, recheck the parent and record active resume
protection against cleanup under the existing store transaction boundary. Pin
the exact parent receipt and fresh resume identity together. Keep the protection
through verified native termination and atomic publication or terminal failure.
Interrupted operations keep their protection until existing provider-free
reconciliation and terminal cleanup can establish a safe disposition. Read
the protected parent again before publication and fail closed on a missing or
changed receipt. After settlement, ordinary lineage and retention policy applies.

With at least one new accepted role, publish a partial or complete composite
and return its exact ID. Allow later resume from a partial composite and carry
forward its verified comparison metadata, policy, and input identities. Each
committed step adds a completed role, so chain depth is bounded by the original
role roster. Separate explicit resumes of the same parent can produce siblings
with distinct IDs. Never infer a preferred sibling or select a parent from
`latest`. Each resume gets the applicable native coordination admission and
inherits no grant or queue position from the original review.

With zero newly accepted roles, apply the terminal failure rule to
qualification and execution outcomes of the resume run. Count only newly
accepted roles in that decision. Return the allocated diagnostic run ID and
typed error through CLI and MCP. The provider-local readiness outcome uses
exit `4`, and a higher-priority protected failure keeps its own exit. Read
the role reasons for the diagnostic-only run through status or `get_run`.
Retain ordinary runtime diagnostics and publish no new composite or review
attempts as committed artifacts. The exact chosen parent remains independently
inspectable. A failure before allocation grants no invented run ID.
Reconciliation of an interrupted publication uses the same admitted result
and performs zero provider calls.

### Contract ownership and activation

| Task | Contracts and compatibility |
|---|---|
| `TASK-099` | Own the authentication failure classification, partial-result CLI/MCP projections, login remediation, and timeout-coverage wording. Reuse a current envelope where it can represent the result. Version any incompatible wire change here. |
| `TASK-102` | Own the selected roster with blocked roles, typed qualification outcomes without attempts, and the corresponding manifest, result, and verified reads. |
| `TASK-103` | Own ordinary parent recovery metadata, resume input validation, capability design, and provider-free preflight. Verify the CLI/MCP mapping through fixtures. Keep `--resume-run`, `resume_run_id`, and their capability unadvertised until `TASK-104`. Reject resume execution before dispatch until activation. |
| `TASK-104` | Own the distinct live composite format, verified readers, lineage and lifecycle contracts, and activation of the CLI/MCP resume inputs and capability. Retain the captured-era readers and their existing acceptance sets. |

Each Task that changes an embedded contract supplies its paired example,
semantic coverage, relevant consumer compatibility fixtures, and both generator
runs with second-pass idempotence. Use the next unused version for incompatible
or new formats, preserve released versions and their fixtures, and keep any
version already exposed by an earlier Task readable. Review asset and behavior
changes together before that Task closes.

`TASK-104` owns the limited exceptions to the current no-resume statements in
[goals](../specs/goals.md), [security](../specs/security.md),
[live-source rules](../specs/live-workspace-and-git-review.md#results-and-compatibility),
[contracts](../specs/contracts.md), and
[Haepari coordination](../specs/haepari-review-coordination.md#partial-results-and-advisory-limits).
It also updates the public README, embedded help, paired `skills/use-mulgae`
guidance, changelog, and the ADR record for the new live contract. Preserve the
accepted [captured-era ADR](../architecture-decision-records/composite-review-recovery.md)
as historical authority and link the new decision to it. Keep the old
replay/compose routes retired, prohibit source copies, and keep publication
reconciliation provider-free.

## Task implementation and acceptance

### TASK-099 Preserve peer results after an execution-time login failure

Apply the closed authentication classification and replace the run-wide login
veto for runs with accepted peer results. Preserve provider attribution and
login remediation in both transport projections. Exercise native-shaped ZCode
authentication failures with a completed peer that has a report, verified
finding, and requirements result. Verify its published incomplete result. With
zero accepted roles, verify the diagnostic-only `provider_login_required`
outcome with exit `4`, including a mix of trusted login and other
provider-local failures. Test the intentional ZCode code and exit change and
update the [ZCode authentication contract](../specs/contracts.md#configuration).
Verify that a protected failure takes precedence and blocks publication in a
request that also has a trusted login failure. Reconcile the timeout coverage
wording and complete this Task's contract and asset checks.

### TASK-100 Move common review execution into the application

Give `reviewrun` the typed preflight and execution entrypoints, role and artist
resolution, and shared preparation and result validation. Inject adapters
from composition. Keep source-admission observations and error ordering at
their established boundaries. Have CLI and MCP invoke the application
directly and own their respective wire projections. Move shared preflight,
query, report, and status types or interfaces to application ownership.
The MCP backend in `internal/composition/mcp_backend.go` has no import from
`internal/entrypoint/mulgae`. Replace the existing CLI-field guard with that
import boundary and behavior checks for the shared typed pipeline. Verify
transport parity, project binding, provider-free preflight, and preparation
failures.

### TASK-101 Narrow read-side storage dependencies

Give the query service only `ResolveRun`, `ObserveRun`,
`ReadCommittedSnapshot`, and `ReadAuxiliaryArtifact`. Remove its ignored
`ImmutableTargetReader` constructor argument and the unused
`PublicationAuthority` requirement in CLI assembly. Update callers and test
doubles. Run verified query, report, export, and historical read tests against
the same persisted store behavior.

### TASK-102 Retain outcomes from qualification failures

Keep requested roles in one roster and form the executable plan from the
admitted routes and their bounds. Validate that each admitted route matches
the configured plan for its role. Represent blocked roles with typed
qualification facts and zero attempts in the terminal and persisted contracts.
Use the closed failure classification described above and prove complete
teardown of rejected namespaces. Exercise trusted ZCode `blocked(auth)` and
`desktop_account_unavailable` signals in qualification. Cover an admitted
peer that publishes a partial result with the full roster. When every route
is blocked, cover all-login with multiple providers, all-unavailable, and
mixed login and unavailable in both route orders. Also cover a login-blocked
route whose admitted peer fails provider-locally at execution, leaving zero
accepted roles. In the terminal login cases, verify `provider_login_required`, CLI
exit `4`, login guidance and every login provider in both transports.
Verify that each response identifies its allocated diagnostic run and that
status or `get_run` exposes all affected role reasons, with zero attempts
for each blocked role. Verify that a protected failure, including failed
teardown, takes precedence over login in the same request. Keep no-change
reviews provider-free.

### TASK-103 Define the recovery contract and source observations

Implement provider-free eligibility and the per-target comparison described
above. Bind observed source and the effective policy to new resumable partial
results. Share the request and admission checks across CLI and MCP. Cover
workspace zero, equal, and changed counts, including a pending artist role
whose brief or image bytes change at the same count and same input selectors.
Verify that provider-free admission accepts and observes the changed artist
inputs in that case. Cover a project where `.mulgae` is not ignored, stage
inventory changes at an unchanged worktree count, unborn HEAD, moving refs,
and missing Git objects. Cover wrong
project, changed bound policy, allowed timeout change or auth refresh,
mismatched inputs, and unsupported parent records. Each refusal must occur
before provider dispatch.
Verify that resume execution remains unavailable at this Task's checkpoint.

### TASK-104 Run pending roles and publish the composite

Execute only the admitted missing roles of the exact parent. Reverify retained
support and publish the new result with per-role lineage, atomic recovery, and
verified CLI and MCP reads. Start with six selected roles and four accepted
results. Verify exactly two initial review calls on the direct-success fixture,
zero review calls for the four completed roles, and all six visible in the
composite. Also cover five accepted results after retry, zero newly accepted
roles, requirements ownership, cancellation and protected failure, restart,
tampered and cross-run support, cleanup racing with resume, independent sibling
resumes, and verified reads and export after composition. Activate the
interfaces and update the permanent authorities listed under contract ownership.

### TASK-105 Make startup PATH discovery tolerant of stale entries

Skip empty and relative entries without resolving them against the current
directory. Skip missing or non-directory entries (`ENOENT` and `ENOTDIR`).
Resolve absolute directory aliases, apply the existing physical-path and
descriptor checks, and deduplicate by device/inode in search order. A directory
inside the project, including through an alias, still rejects discovery.
Other identity and security errors fail closed. Verify an unnormalized PATH
with stale entries, physical search precedence, a project-root alias, an
admitted executable replacement, and no usable search directory.

### TASK-106 Simplify MCP review input validation

Share execution and preflight validation. Consume role arrays directly and
remove the inherited flag-operand rejection for objective strings starting
with `--`. Describe the 4,096 UTF-8 byte objective limit in the public MCP
schema and help, and retain the byte check. Verify ASCII and Hangul boundary
inputs, duplicate and invalid roles, exact target admission, and CLI/MCP
compatibility for ordinary and resume requests.

### TASK-107 Place launch details in provider adapters

Keep role selection, qualification, and limits in `reviewrun`. Use
`ports.ProviderRuntimeBuilder` and `ProviderRuntimeSpec` at the adapter
boundary. Let `providercli` build argv, transport, and working-directory
details. Validate and own profile data at construction, including defensive
copies at mutable boundaries. Remove redundant profile copies and comparisons
where no later write exists. Recheck external executable, account, and
configuration authority at the established runtime boundaries. Verify both
active providers, per-family timeout and assignment, grouping, protected
failure, and teardown.

### TASK-108 Remove brittle assertions and document overlap

Use Make behavior tests for stage ordering, failure short-circuiting, and
release isolation. Remove text and placement assertions only when existing
behavior tests prove the same claim. Keep sealed installed-input validation,
`RELEASE_VERSION` format and linker wiring, import and trust-boundary guards,
and historical compatibility checks. Trim the documentation index to current
ownership and links, move duplicate historical detail to its roadmap or ADR
owner, and remove obsolete file-relocation instructions. Limit publication
work to the read boundary in `TASK-101` and the new live composite in
`TASK-104`. Preserve the historical writers' retirement and current atomic
`PrepareComposite` operation.

### TASK-109 Verify the integrated candidate

Run the relevant focused regressions as each Task lands. On the integrated
candidate, verify the complete 4+2 flow, including resumed requirements
assessment, with an exact binary, CLI and attached MCP, and isolated
scripted provider failures. Use the installed-binary
fixture pattern to produce failures without altering live accounts or
credentials. Run `make test`, `make test-grok`, and `make test-mcp-clients`
under the repository's native gate policy. `make test` includes offline,
installed-binary, and ZCode E2E verification. `make test-grok` includes the Herdr
gate. Verify the changed paired skill under its applicable discovery and
qualification policy. Reuse applicable evidence and state any skipped or
unverified scenarios.

Finish with canonical documentation, a complete candidate diff, and the
Epic acceptance record. Preserve the captured-era corpus for verified reads,
exports, cleanup, and provider-free reconciliation throughout the work.
[Verification guidance](../implementation-tips/README.md#local-checks) and
[historical compatibility corpus](../implementation-tips/README.md#historical-compatibility-corpus).
