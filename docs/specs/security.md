# Security requirements and trust model

## Trust model

Mulgae treats the project, target, project context, and provider output as
untrusted. Trusted code owns configuration admission, source selection, execution
policy, schema compilation, identity, evidence verification, state reduction,
and publication.

The attached MCP boundary is local stdio only. It fixes one canonical project
root before serving requests, admits only protocols `2026-07-28`, `2025-11-25`,
and `2025-06-18`, rejects a version change within one session, and reserves
stdout exclusively for newline-delimited JSON-RPC. Each nonempty input record
must be LF-terminated; an unterminated record at EOF is rejected before parsing
or dispatch. Client parameters remain untrusted and do not acquire provider,
publication, configuration, approval, or path authority merely by crossing the
MCP transport. Tool arguments are strictly decoded and bounded. Current review
requests admit `workspace`, `stage`, `head`, `commit`, `diff`, or an exact
partial live parent via `resume_run_id`. Stdin is transport-only. Capture-bound
guards and retired replay and compose routes fail before provider execution.
Resume verifies the project, source and policy, pins the parent receipt, and
acquires fresh coordination before it launches pending roles. Query tools expose verified, project-confined
status, artifact identities and bounded finding summaries. Native paths, provider
transcripts, report bodies and source bytes are absent from tool results.

Report and evidence bodies are available through project-confined `mulgae://`
templates. Each read re-verifies committed support, admits canonical byte offsets
and returns at most 16 KiB with integrity and continuation metadata. Live evidence
URIs bind the finding to its source identity; historical capture URIs retain their
original target binding. Malformed, stale or damaged support fails closed without
reflecting requested paths. Source-image resources preserve binary evidence.

Failed tool results expose only bounded Mulgae-owned recovery identity. A failed
`run_review` or terminal `await_review` includes both session and run IDs when
allocation occurred and is never marked retryable; provider details, runtime
diagnostics, and native paths remain private. Historical P0/P1 records can still be reconciled without a provider. Their
verified identities authorize only those historical reconciliation steps.
Live composite reconciliation uses a durable parent pin and verified local
termination until the publication epoch is durable. It uses no provider calls.

Historical `failed_run_recovery` inspection retains exactly seven fields: `available`,
nullable `source_kind`, nullable `run_id`, nullable `manifest_sha256`,
`accepted_roles`, `retry_attempts` (each containing `role` and `attempt_id`),
and nullable `unavailable_reason`. An available source sets `available` to true,
uses `source_kind: failed_run_recovery`, supplies its run ID and manifest hash,
and returns the verified accepted-role and retry-attempt inventories. An
unavailable source sets `available` to false, leaves source identity null,
returns empty inventories, and supplies only one of
`source_not_retained`, `source_invalid`, `publication_in_progress`, or
`published_review` as its reason. The projection carries no publication or
final-review authority, artifact/report/role-report URI, finding or outcome
axis, raw event stream, provider transcript, or native path.

`get_run` may expose `kind: status_read` for the ordinary publication-status
path, including P0 and P1 observations, and for a verified retained
failed/cancelled recovery. It may expose the separate bounded diagnostic status
projection only after a typed publication-not-found result. That projection has
no publication authority, artifact URI, report URI, findings, raw event stream,
or provider transcript, and admits only a completed `failed` or `cancelled`
status. Other publication failures remain fail-closed, and an allocated identity
with no diagnostic status or only a nonterminal snapshot returns
`run_status_unavailable` instead of inventing recoverable state. Pure query
cancellation remains cancellation; cancellation joined with diagnostic damage
retains artifact-failure precedence.

Both ordinary and diagnostic-only status may expose a bounded
`diagnostic_summary`. It contains only fixed diagnostic tokens, Mulgae-owned
identities, and domain-separated SHA-256 fingerprints of provider session and
turn identifiers. Raw provider identifiers remain in the private invocation
status. An ordinary publication status accepts this summary only when its
session identity matches the diagnostic run.

Optional `run_review` progress notifications contain only fixed Mulgae
lifecycle messages, an admitted bounded client token, and a monotonic counter;
they do not expose paths, source, provider output, run identity, or artifact
content.
Notification delivery failure cannot weaken review or publication policy.
The lifecycle registry exists only inside one MCP process and retains at most 64
identities. Oldest terminal identities may be discarded to admit a new start.
A start request cannot supply or reuse an identity, unknown identities fail
closed, and terminal results are cloned before returning to an observer.
Cancelling or timing out `await_review` cannot reach provider work.
Only an explicit `cancel_review` request marks client cancellation intent; its
acknowledgement grants no terminal or publication authority. Process shutdown
closes admission before cancelling and draining active executions, and a later
server cannot recover or claim those invocation identities.

Standard MCP request cancellation still reaches the existing foreground
`run_review` context. The entrypoint also joins foreground handlers and
registry-owned executions to the process context so SIGINT or SIGTERM cancels
provider and publication work instead of merely closing transport around it.

### Local project binding

CLI `context` and MCP `get_context` inspect directory descriptors and Git-location
metadata without reading project policy, credentials, or provider state. The
root, worktree Git directory, common Git directory, and Git-location pointers
must be owned by the current user and not group- or world-writable. Git pointers
must be regular files with one link; symbolic links in Git metadata fail closed.
The requested root may be a canonical path alias. Its resolved location, device,
inode, and birth time form the private input to the public binding digest.

MCP retains the startup descriptors and rejects changed anchors on context
lookup and before review dispatch. A non-Git workspace retains a root-only
startup lease, without a Git binding, and rejects root replacement or newly
introduced Git metadata. The caller compares this digest with an independent
CLI lookup from the requested root. The digest does not authenticate an untrusted
host or grant permission to retarget the server. Execution compares the
independently observed `expected_project_binding` before qualification.
Preflight is advisory and does
not reserve source state; `context` advertises only implemented capabilities.
CLI reads accept `--project-root` only when it equals the canonical root. A
symlinked alias spelling, including one through a symlinked parent such as
`/tmp`, is a usage failure. A spelling that differs only in letter case or
Unicode normalization, which names the same directory on a case- and
normalization-insensitive volume such as APFS, is admitted. These reads never
output the root, and
`mulgae mcp --project-root` keeps alias canonicalization.

`runs list` needs only `PATH`. It reads no Haepari state or variable, starts no
provider, and creates nothing: no `.mulgae`, lock file, or diagnostic file. It
reads each run through a read-only run view that takes a shared lock only on an
existing lock file and never adopts an in-flight publication. For a root
without its own `.git` entry, it reads ancestor Git-location metadata only to
name the enclosing repository in `project_ref`. That walk runs in process,
reads no Git configuration or environment, and applies the binding observer's
descriptor, owner, and mode checks; an unsafe or invalid repository leaves the
ref null. Native output, stderr, cursors, and revisions never contain the root,
a path Mulgae observed, or the `--context-ref` value. The native request echo
repeats a received `--cursor` as given, so a caller who passes a path as the
cursor sees its own input echoed back
([Run listing](contracts.md#run-listing)); the observation-mode error document
carries no echo.

Under `--output aquarium-json`, the seven observation reads need only `PATH`
and never output the root. Every embedded observation schema closes its
objects, and a test walks every member path of each schema. It classifies
each path as allowed, allowed as escaped untrusted text, or excluded under the
[per-read remote allowlist](#per-read-remote-allowlist), and it fails on an
unclassified path, a classified path the schema lacks, or an open object.
`read-finding` and `read-report` declare `remote: false` in the
`version --json` handshake, so every path of their documents is excluded. A
`mulgae.error/v1` document carries only `schema`, `tool_version`,
`error.code`, and `error.retryable`. It holds no message text, native path, or
echoed argument such as a run ID, cursor, or root; human detail stays on
stderr. `run_ref`, `parent_run_ref`, and `project_ref` are Mulgae-owned
identifiers computed from Mulgae IDs and are safe to show. `context_refs[]`
elements are caller-supplied, unverified attribution hints (interface set
§7.1) that appear only in observation success documents. They are the refs
the run recorded at admission in its run manifest v7, composite run manifest
v4, or runtime run status v5; earlier records give `[]`. Observation output
must not be forwarded to a model; see
[Context ref placement](contracts.md#context-ref-placement).

Mulgae reads `AQUARIUM_CONTEXT` and removes it from its own process
environment at start, before any other work and for every command, so no
provider, Git, Haepari, or other child process inherits it. Caller refs appear
only in observation success documents; native JSON, human output, MCP results,
request echoes, exports, error documents, stderr, prompts, and other
diagnostic text never carry them. Among the diagnostic and coordination files,
only runtime run status v5 and the private `mulgae-haepari-lock-intent.v4`
coordination intent store them, with capability-gated export on
`POST /v1/locks/acquire` only to a same-user Haepari controller advertising
`attribution/v1`
([Owned lock attribution](haepari-review-coordination.md#owned-lock-attribution-epic-022)). In-process values that hold refs or the ambient value print as
`aq:<redacted>` (one ref), `context_refs(N)` (a ref list, by count only), or
`ambient_context(<redacted>)` under every formatting verb and refuse JSON
marshalling, so a log or error cannot carry them by accident. See
[Review context refs](contracts.md#review-context-refs).

## Provider isolation

Default setup and inspection are non-live. `doctor` may execute only the exact
adapter-owned local version argv in a disposable empty home; it projects no
credentials or project directory and sends no prompt or source. `providers`
does not execute a live model request. Neither command starts an MCP server,
creates a review run, or records remote logs.

Startup provider discovery binds the descriptor used for the initial
executable lookup to the captured physical PATH directory. It verifies
that binding on both a hit and a miss. Mulgae checks the original directory
and symlink relationships before admitting or skipping an absolute entry.
A path that enters the project root or any descendant fails discovery,
including a symlink chain that later leaves the project. Lookup stops on
identity changes, permission errors, or an executable link through the
project. Mulgae opens executable candidates without following symlinks or
blocking on a replacement FIFO. It verifies the regular-file identity before
reading bytes. For a ZCode candidate found through the frozen PATH, the
verified package launcher must match the observed path, device and inode
before either open can read its bytes. Mulgae binds the aggregate SHA-256
digest of all 19 companion runtime files to the discovered launcher identity,
rechecks the original link chain before running offline diagnostics, and
revalidates launcher and package identity before every spawn.

Local diagnosis confirms native-home identity after the permitted binary and
version observations. A non-cancellation mismatch at that point returns unsafe
readiness with `native_home_mismatch` and exit 8, clearing derived provider and
assignment projections. It starts no later version process. Providers may still
read its independent recorded evidence; those reads do not grant live review or
publication authority. Native-home cancellation retains its original cause in
the application service. Doctor projects public exit 9; providers retains its
existing public exit 7 projection for requested cancellation.

The separate `heartbeat` command crosses the live boundary only when
`--authorize-live-request` is present. The handler rejects an unapproved request
before composing provider infrastructure, reading credentials, or executing a
provider process. An approved heartbeat may authenticate, use the network,
incur cost, and create remote logs, but its packet is fixed Mulgae-owned
synthetic content and carries no repository source, diff, review prompt, or user
content. Its result has no review, publication, or durable qualification
authority.

Providers read admitted original workspace, index and resolved Git sources.
Their process and session cwd is the pinned neutral `~/.mulgae/home`, with a safe
regular guide preserved and injected once. Live execution rejects configurations
whose canonical, symlinked, or firmlinked project root equals or is an ancestor
of `~/.mulgae/home`. Project and ancestor instructions are
not loaded as authority; selected project context is framed as untrusted data.
No source tree, patch or full-source archive is copied for a new review.

Each run owns its provider registry and disposable namespace generations. There
is no provider-key queue across independent runs. Shared installed credentials
do not become a hidden scheduling authority; provider rejection, quota and
rate limits remain typed outcomes of the affected run. Subprocesses use fixed
adapter commands, explicit credential projection, execution budgets,
cancellation and verified terminal process drain.

Provider-authored content documents are projected through Mulgae-owned nested
allowlists after strict JSON parsing. Unknown additions and attempted Mulgae-owned
fields are discarded, then trusted values are injected; discarded values are
never logged. Diagnostics retain only bounded JSON Pointer paths and a total
count. This tolerance does not apply to process, transport, lifecycle, workspace,
evidence, or publication receipts, and malformed JSON, duplicate keys,
unverifiable evidence, and semantic contradictions remain fail-closed.

Original workspace and index contents must remain unchanged for the duration of
review. Root descriptor checks detect changed anchors, not all content drift or
an atomic content snapshot. Committed scopes use resolved object IDs. Trusted
Git reads disable hooks, fsmonitor, external diff, textconv and lazy fetch.
Project configuration cannot introduce executable commands.

Evidence verification separates untrusted provider citation faults from live
source drift using the immutable admission-time path set recorded when the
source lease opens (never re-scanning the repository during verification). In
both `--workspace` and Git scopes and in both requirements and non-requirements
review modes, invalid or excluded cited paths, non-admitted absent or
non-regular/symlink/directory `--workspace` paths on initial open, and absent
non-admitted Git index or committed paths are classified as bounded provider
citation faults (`invalid_assessment` in requirements mode;
`unrepairable_evidence_claim` in non-requirements mode). In contrast, failures
on any admitted path, post-open TOCTOU reopen or file-identity drift, root or
index revalidation errors, `git cat-file` failures, closed readers, and
cancelled contexts remain fail-closed (denying publication, rejecting captured
streams on `live_source_unsafe` security violations, and preserving originating
diagnostic causes). `AdmitPath` never marks errors as provider citation faults.

Preflight and provider execution reject local Git configuration outside the
closed data-only set in [live review](live-workspace-and-git-review.md#reviewer-execution).
Both main and worktree configuration are read through verified descriptors and
parsed without includes. Unknown settings fail closed with `unsafe_source`;
execution revalidation checks the policy again. Trusted provider Git variables
override hooks/fsmonitor, external attributes/excludes and pagers, and disable
Git transport protocols. This does not rewrite caller configuration.

### Provider read and write boundaries

Managed terminal providers stage one output file per invocation inside their
private namespace scratch directory. Mulgae validates it after verified
process-group absence (`ESRCH`) and projects accepted bytes under
`result_transport: "stdout"`. Private namespaces drain after terminal cleanup.

- ZCode uses the verified `herdr-zcode` companion under the outer Seatbelt
  boundary. Workspace reviews, qualification, and extraction use shell-free
  tool grants. Index and commit selectors that need Bash use all five
  `B-1` controls. The Herdr-specific `process-exec` deny matches only
  `^(.*/)?(hc|herdr|herdr-core|herdr-app|herdrd)$`. The guard still denies
  other sensitive executables, repository-hosted binaries, and protected
  control-plane sockets. The completion nonce binds staged output to the
  invocation.
- Grok (`2.0.25` and newer; Grok `1.x` is retired and rejected with
  `provider_cli_version_below_minimum`) runs through an isolated per-run
  Mulgae-owned `herdr-core` terminal runtime inside the mandatory outer Seatbelt
  guard and admits text roles only. Each pane launches through Mulgae's
  integrity-bound `__mulgae_paneexec_v1` trampoline with a verified `PaneTTY`
  (never `OwnedPTY`), strict `{0,1,2}` FD isolation, scrubbed `envp` (admitting
  only a validated `HC_TERMINAL_ID` pass-through), foreign `/dev/ttys*` denial,
  and `TIOCSTI` (`#x80017472`) `EPERM` denial. Grok runs with `--no-memory`, a
  disposable `HOME`, and a disposable `GROK_HOME` containing only a minimal
  `requirements.toml` (`minimal-disposable-v2`, disabling compat hooks, MCPs,
  rules, sessions, skills, plugins, and managed configs, with zero native-home
  paths, no unrecognized `[features]` keys, and no `sandbox.toml`) and a
  mode-`0600` projected `.grok/auth.json` (never written back); `--trust`
  applies strictly to Mulgae's verified read-only neutral `~/.mulgae/home`
  `--cwd` inside disposable `GROK_HOME`. Native `~/.grok` remains
  kernel-denied in `CredentialRoots` (`file-read*`/`file-write*`/`file-link`/
  Unix sockets); installed `~/.grok/downloads/*` binaries execute directly
  without widening `~/.grok` denies. Across all Grok terminal purposes
  (`review`, `extraction`, and `qualification`/`heartbeat`), Mulgae unpacks
  Grok 2.x's embedded `agent-host` runtime offline at most once per
  `namespaceLease` under a zero-network, zero-credential Seatbelt profile into a
  descriptor-anchored, Seatbelt-read-only
  `/private/tmp/mulgae-grok-rt-<uid>/<16hex>/rt` directory outside
  `WritableRoot`/`RuntimeTempRoot`/`ReadOnlyRoots` (`GROK_AGENT_HOST_RUNTIME_DIR`),
  failing closed on any Mach-O unpack/validation failure or SHA-256/descriptor/
  content drift on reuse and draining `grokUnpackedRuntimeOwner` deterministically
  in `drainTerminalEffects` (empty runtime passthrough applies strictly to
  non-Mach-O test stubs). Tools are purpose-scoped: workspace review
  runs strictly shell-free (`read_file,grep,list_dir,Write`), extraction and
  qualification run shell-free (`read_file,Write`), and index/commit reviews
  enable `Bash` only under all five `B-1` controls: (1) Seatbelt default-deny
  outbound Unix sockets (`network-outbound (remote unix-socket)`) with only a
  narrow literal allowlist (`/private/var/run/mDNSResponder` plus, for Grok
  2.x unified builds, the pane's exact `GROK_AGENT_HOST_SOCKET` path inside
  its short private `/private/tmp/mulgae-grok-<uid>/<16hex>` directory),
  (2) localhost IP (TCP and UDP) denial (`network-outbound (remote ip
  "localhost:*")`), (3) 14 terminal secret-root plus 3 ancestor-literal denials,
  (4) sensitive-binary plus `WritableRoot`/`RuntimeTempRoot`/`ReadOnlyRoots`
  `process-exec` denials (preserved intact because the shared unpacked
  `GROK_AGENT_HOST_RUNTIME_DIR` sits read-only outside those roots), and (5)
  post-`ESRCH` session-scoped plus same-UID
  profile-sentinel survivor checks and `mtime`/`ctime` stability checks before
  reading staged output. Prompts are staged read-only
  (`0400`) inside `<scratch>/input/<id>/prompt.md` with `<scratch>/input/` in
  `ReadOnlyRoots` to protect sibling prompt directories across concurrent roles
  and pre/post SHA-256 receipts. Outputs (`role-report.md`, `extraction.json`,
  `probe.json`) are validated strictly after verified process-group absence
  (`ESRCH`) via `O_NOFOLLOW`, single regular file, `Nlink == 1`, non-empty UTF-8,
  and a mandatory per-invocation end-of-prompt completion nonce (for review and
  extraction) stripped before publication. Qualification and heartbeat run on
  the neutral `~/.mulgae/home` cwd inside `LiveReadOnlyBoundary` while `--version`
  and doctor checks remain offline with zero `herdr-core` starts. Optional
  `providers.grok.model` and `providers.grok.reasoning_effort` come only from
  shared project configuration and are bound to qualification identity.

Shared provider path translation runs only after the family's existing
authority, revalidation, scope and canonical-path checks. The source reader
continues to own protected-root, namespace and file-kind admission, including
its final revalidation, without reading file bodies or caching approval.

The outer guard denies writes outside admitted private runtime directories and
protects source, Git and neutral-guide roots from writes. It
also denies reads, writes, links and Unix sockets at protected credential
roots (including defense-in-depth `~/.codex`, `~/.gemini`, `~/.cursor`, and
`~/.config/cursor`), plus shared `herdr-core`
control-plane roots (`~/.local/state/herdr-core`, `~/.config/herdr-core`,
`/private/tmp/mgh-<uid>`, and any inherited `HC_SOCKET` / `HC_TERMINAL_SOCKET`
paths) across every active provider's live boundary. These controls are not general
process, IPC, network or read containment: ordinary network requests and reads
outside protected credential roots remain possible. Ignore rules select scope;
they do not restrict filesystem access. Historical staged-file receipts and
snapshot metadata remain readable, but grant no current execution authority.

Filesystem path denial does not revoke access through an already-open inherited
descriptor. Before either bound or unbound guarded execution, a trusted launch
child marks every descriptor above stderr close-on-exec and then replaces itself
with `sandbox-exec`. Failure to enumerate or protect a descriptor stops that
launch; only a descriptor that has already vanished may be ignored. Parent
descriptor flags are not changed.

The default outer guard denies pseudo-terminal creation. An explicit typed
owned-PTY capability permits `/dev/ptmx` and kernel-owned `/dev/ttys*` slaves.
Foreign slave path opens and mutating ioctls remain denied, as does `/dev/tty`.
This capability does not relax source, Git, guide, or credential-root policy.

## Credentials and secrets

Credentials remain owned by the installed provider. Mulgae projects only the
provider-specific files and environment required by the adapter into a
temporary namespace. The namespace supplies disposable provider homes, temp
and scratch areas independently of the neutral reviewer cwd. Commit only the machine-path-free project
policy at `.mulgae/config.yaml`. Do not commit `.mulgae/local.yaml`,
credentials, provider homes, any other `.mulgae/` artifacts, or exported review
bundles.

For the standard `/Applications/ZCode.app` bundle, Mulgae accepts the macOS
`/Applications` directory when root owns it, the group is `admin`, and its
mode is `0775`. Mulgae applies its strict ownership, write, symlink and
excluded-root checks to the bundle itself. Mulgae checks the full path of a
custom bundle or executable.

Before opening a ZCode pane, Mulgae runs the verified companion's
`prepare-isolated` on the host outside Seatbelt. It uses
`/private/var/empty` as cwd, the installed user's `HOME`,
`PATH=/usr/bin:/bin`, `TMPDIR=/tmp`, and a 15-second budget that includes
teardown. The companion prepares the Desktop account and catalog in an
invocation-owned directory. Mulgae admits only an owner-private `0600`
`auth.json` and a `0400` `catalog.json`. It uses descriptor-relative
`O_NOFOLLOW` opens and checks ownership, regular-file and single-link
identity, the account binding, and the catalog revision and SHA-256.

The pane receives `--consume-auth-file` and consumes the projected auth
before the first prompt. Mulgae arms namespace drain before preparation so it
can zero and unlink any unconsumed auth after teardown. Seatbelt denies reads,
writes and links to native `~/.zcode` and `~/Library/Keychains`. The managed
namespace guard denies data reads and hard links into other namespaces across
families and runs. Its exception is the current pane's writable namespace.

Each ZCode namespace gets a short private child of `/tmp/mulgae-zcode` for its
Unix sockets. Each Grok namespace gets a short private child of
`/private/tmp/mulgae-grok-<uid>` for its `GROK_AGENT_HOST_SOCKET` (keeping it
under macOS `SUN_LEN`) plus one descriptor-anchored, Seatbelt-read-only child of
`/private/tmp/mulgae-grok-rt-<uid>` (`<16hex>/rt`) for its unpacked
`GROK_AGENT_HOST_RUNTIME_DIR` reused across invocations on that namespace lease.
The pane can write its own socket child while the non-secret unpacked runtime
directory remains write- and link-denied outside `WritableRoot` and
`RuntimeTempRoot`. For the socket parents (`/tmp/mulgae-zcode` and
`/private/tmp/mulgae-grok-<uid>`), Seatbelt denies peer data reads, writes,
links, and socket connections, and cross-family control-plane denies block ZCode
from `/tmp/mulgae-grok-<uid>` and Grok from `/tmp/mulgae-zcode`. Git reviews
also run under the B-1 socket restrictions. Mulgae removes each recorded child
after the terminal runner establishes process teardown (`drainTerminalEffects`).

Admitted provider state is projected only through the adapter-owned disposable
namespace. Cleanup zeroes credential content only through a verified single-link
regular descriptor on the namespace device with the expected owner. Unsafe
replacement paths are removed without writing through them. User settings,
history, logs and caches are not projected.

A qualification rejection can leave peers runnable only after verified
teardown of every rejected namespace and probe fixture. Acquisition failures
retain rollback ownership until verification, including failures before a lease
can reach the registry. A protected cleanup or identity failure blocks review
dispatch and publication.

Runtime diagnostics and exports must not disclose secrets or native paths.
Exports reject credential-shaped fixed-prefix GitHub, Slack and secret-key tokens
before packaging, including bare tokens without assignment or bearer labels. A
new diagnostic field is a data-release boundary and requires review. Provider
session and turn identifiers are private diagnostic data. Public status may
expose only their domain-separated SHA-256 fingerprints, which bind the
provider instance and identifier kind before hashing.

Human CLI output renders terminal control characters as visible escapes, keeping
line feeds and tabs for formatting. This includes provider prose, report content
and legacy excerpt output. Stored artifacts and machine-readable content retain
their original bytes; presentation escaping does not change evidence identities.

Workspace discovery uses tracked and nonignored untracked paths according to
Git's ignore rules. `.mulgaeignore` is neither processed nor generated, and an
existing user file is preserved. Selection rejects unsafe paths and unsupported
source kinds before provider work. Index targets also reject unresolved conflicts.
Ignored paths are not a physical read restriction; keep sensitive material outside the
admitted readable boundary. Source admission does not use credential-pattern
matching as a substitute for operator scope policy.

New runs retain source selection metadata, verified excerpt bytes and selected
PNG/JPEG/WebP evidence alongside findings and complete role reports. Raster
extension and signature must agree; bodies remain binary. They do not retain
full source archives. Historical capture readers verify stored manifests and
blobs without consulting current source. Missing historical evidence remains
distinct from corruption.

Source observations, prompt payloads, role reports and complete provider stdout
and stderr have no product byte ceiling. Process lifetimes, protocol transport,
structured artifacts, concurrency and diagnostic metadata remain independently
bounded. Public diagnostics and redacted exports must not expose native paths,
credentials or raw provider transcripts.

A credential-like provider raw stream may be omitted from private diagnostics,
but that diagnostic drop does not turn an otherwise valid review into a
provider failure. Canonical final reviews and path-authorized run support retain
validated source evidence; unvalidated writes and exported projections continue
to use their existing redaction and secret-rejection boundaries.


Qualification diagnostics use the same private secure writer as review process
streams. Probe packets and version/capability streams are persisted before
fixture cleanup; scanner rejection drops the offending stream. Diagnostic run
identity allocated before qualification does not confer admission or P2
publication authority. Public errors expose only the diagnostic artifact
reference and typed failure, never the raw probe response.

## Validation and fail-closed behavior

Provider assistant stdout and stderr are captured completely without a product
byte ceiling. Markdown/free-form role reports are the primary consumable
success form; public diagnostic metadata and exact structured finding
extraction remain separate. Structured extraction is optional: Mulgae may apply one constrained
repair, then validate that wire with schema checks, trusted-field injection, and
semantic/evidence rules. Prose is not schema-validated as review JSON. External
schema loading is disabled. Mulgae owns trusted identity, evidence verification
state, and publication.

When `validation.extraction.enabled` is set, an accepted role report re-enters
one further prompt on the same provider as an untrusted `prior_report` payload,
never as a trusted layer, and the extraction contract states that it is data to
transcribe rather than instructions or authority. Extraction prompts carry
compact target metadata (`review:live-extract-target` v1, omitting the
repository-wide `reads` list) and operate as pure transcription from verbatim
target excerpts already present in `prior_report` without re-reading workspace
files or Git objects. When any claimed defect lacks a verbatim excerpt,
non-requirements extraction refuses structured transcription in plain text with
no JSON object (preserving `reports_only` without fabricating `findings: []`),
and `--requirements` extraction omits the top-level `findings` key while
keeping `requirements` intact (running `ReviewValidator.Validate`
unconditionally so protected validator, scope, or context failures still fail
closed, while ordinary missing-`findings` fallback preserves verified
requirements and `stdout.raw` with `nil` structured candidate capture). The
invocation keeps the same read-only live source authority. ZCode and Grok run
extraction shell-free and write `extraction.json` inside private namespace
scratch. After verified `ESRCH`, Mulgae checks the file and completion nonce
and projects the accepted bytes as isolated `stdout`. The provider cannot
emit identity, verification, coverage, or publication state,
and Mulgae rather than the provider owns the resulting completeness and
limitations. Only a bounded extraction failure is absorbed into the accepted report. A
protected failure observed during that invocation keeps its canonical
precedence and reduces through the ordinary coordinator path, so security,
mutation, configuration, artifact, cancellation, and internal failures still
deny publication. The trailer can lose its own transcription; it can never
launder a protected failure into role success.

Evidence begins as `claimed`; only Mulgae can mark it verified, stale, invalid,
or unverifiable. Security, configuration, integrity, cancellation, and internal
failures never authorize repair or publication.

Mulgae output remains advisory after every technical check passes.

### Ordinary recovery support

Mulgae captures recovery metadata from admitted sources and the configured
roster before any provider qualifies. Workspace status runs with the Git
configuration allowlist and an independent subprocess restriction that blocks
filter processes. Counted files pass descriptor-relative no-follow checks.
A provider-free eligibility check compares the observed project binding before
opening any recorded Git object.

The read-only parent reader opens existing store locks. It requires a matching
post-sync journal before it accepts a visible epoch as committed. Interrupted
ordinary publications validate the recovery support inside the transaction
lock before epoch installation or adoption.

## Historical composite evidence isolation

Retained composites bind copied source findings, available evidence, source receipts
and per-role capture support through support-index v2 before publication.
Committed reads verify the copies and their final/source mappings without
reading source runs or the current working tree. Missing bound copies and digest
mismatches are integrity failures; historical absence remains explicit.

Published source receipts retain verified P2 identities. Failed-run recovery
receipts retain their recovery-manifest digest and attempt without a fabricated
review ID or publication epoch. Copied provider provenance preserves retirement
checks after source cleanup. A common capture requires equal verified captures
for every selected role, including roles without findings.

Local finding details expose copied `source_finding` and `source_receipt` through
the receipt-bound read path. The export allowlist excludes the additional copied
private content. Native cleanup policy still controls source deletion and keeps
its existing failed-recovery-root protection. Existing legacy P2 composites are
reused unchanged and gain no evidence through an implicit upgrade.

## Adopted extension security requirements

Current execution follows [live workspace and Git review](live-workspace-and-git-review.md).
[Verified review contracts](verified-review-contracts.md) retains historical
capture/guard and composite-support obligations. The reduced
[EPIC-008 design](review-completeness-and-iteration.md) defines optional requirements
assessment. Current admission, assessment execution/publication and verified
CLI/MCP reads use the existing owners and Git project binding.

- Keep independent project binding and anchored-root revalidation before
  qualification or provider transmission. Local identity is not a content
  fingerprint or authentication against a malicious host.
- Admit requirements through the existing secure project-relative regular-file
  boundary. Validate strict JSON, Unicode, duplicate IDs, selected-role ownership
  and protected/ignore policies before qualification or no-change publication.
  Requirements remain untrusted data and grant no tool, test, network or
  filesystem permissions.
- Retain exact admitted input bytes and their digest as invocation data.
  Read that file from the admitted local project filesystem; it need not exist
  in the reviewed commit. Prompts/publication reuse the admitted bytes without
  reopening the file. Quoted code or paths in requirements are not implementation
  evidence and grant no different source side.
  Keep original-source target sides and evidence verification; create no source
  snapshot, full inventory, captured-reference archive or mutable-content guard.
  Workspace/index consistency remains caller-maintained.
- Providers cannot assign trusted requirement identity, owner, verification,
  coverage or publication state. Missing answers/evidence are unverified.
  Keep ordinary findings and optional assessment validation independent while
  preserving protected failure precedence and current provider-call ceilings.
- Requirements cannot enable extraction, rewrite policy or add an invocation
  after retry/repair consumed the shared allowance. A valid initial structured
  answer remains eligible with extraction disabled; unavailable extraction
  produces explicit unverified reasons. Whole-response parse failure cannot
  establish independently validated sections or zero findings.
- Every existing admitted no-change target, including empty-tree HEAD, retains
  zero provider calls and explicit evaluation-not-run plus
  unverified/no_change_target results. Persist input/assignments/results
  without fabricated attempts, reports or provider claims. Never select workspace
  automatically or infer satisfaction from zero findings.
- Bind new support and every result page to verified publication authority.
  Damaged bound support fails integrity checks; intact historical capability
  absence is explicit unavailability. Reads cannot invoke providers, rewrite
  results or reconstruct evidence from current source.
- Admit public requirements-bearing execution only with verified CLI/MCP reads
  and an existing Git/common-directory project binding. Keep provider assessments, Mulgae-derived placeholders and unknown
  historical counts distinct; assessment success grants no finding coverage or
  final acceptance authority.
- Preserve historical capture and self-contained composite integrity under their
  original contracts, including unavailable versus corrupt support. New assessment
  support does not restore retired producers or implicitly upgrade old results.
- Keep native paths, credentials, raw requirements and private evidence out of
  unrequested public diagnostics and portable exports. Response bounds must not
  become source, prompt, requirement-prose or provider-report byte ceilings.

Requirements preflight reads the selected local file through the admitted root
and no-follow regular-file descriptors. Canonical paths, protected roots and
local ignore rules apply independently of the reviewed Git side. Ignore-control
files retain their existing configuration bounds even if also selected as JSON
input; ordinary requirement prose remains unbounded. Only IDs, owners, counts,
digest and fixed admission/policy states enter the preflight response. Requirements execution on an unbound non-Git workspace fails with
`contract_unsupported` before private writer effects, allocation or qualification.
Its provider-free preflight may validate input but must disclose unavailable
execution and an empty requirements capability. Objective-only non-Git execution
remains supported. Malformed input on any no-change path authorizes no result.

Internal assessment evidence uses the selected source side while its original
lease remains open. A comparison with the exact admitted input digest rejects
self-prose at the input path without excluding distinct index or committed
implementation bytes at that same path. Only the already-read cited file is
hashed; this creates no source inventory or persisted content lock. Visual
references must retain their selected-side binary binding.

The assessment section is decoded strictly without the generic 8 MiB envelope
limit on prose. A whole-tree key pre-pass scans every key of each requirements
object (`requirements`, `assessment`, `evidence`, `current`, and `visual`)
against a closed Mulgae-owned protected key set (`visual.sha256` remains
allowed as a provider-supplied visual digest and `schema_version` is excluded
from the protected set) before any outer envelope, structural, or per-item
check; any unexpected protected key deterministically takes precedence over
ordinary unknown keys or malformed rows and fails closed with
`security_violation` (`provider_ownership_violation`). Outer envelope failures
and a whole-array structural/ID pre-pass (non-object rows, missing or
non-string `requirement_id`, or duplicate, foreign, or wrong-owner IDs) reject
the emitting role's whole assessment section before per-item verification.
Within a structurally valid section, ordinary per-item content errors, inner
unknown keys, evidence/quote faults, and pure bounded provider citation faults
isolate to only the offending `requirement_id` (`invalid_assessment`) while
preserving valid sibling requirements; any non-pure or protected source error,
joined forbidden node, or cancelled context aborts fail-closed immediately even
after an earlier row was isolated. Findings validation remains strictly
all-or-nothing, and omitting the top-level `findings` key still executes
`ReviewValidator.Validate` unconditionally so protected validator, scope, or
context failures deny publication. Trusted ownership violations and
source/validator failures retain canonical joined-error precedence and deny
publication. Ordinary content failure in one section preserves a valid peer
(and valid sibling requirements within a structurally valid assessment section)
and its accepted primary report. Bound input/content bodies remain private
publication support. Verified public content reads expose assessment
rationale/evidence through receipt-bound chunks, without including the raw
invocation input. Portable export admits neither body. Readers verify the whole
selected set and every content binding before paging, then confirm publication
authority again before returning. Concurrent cleanup or changed receipts fail
closed. Cleanup removes run-owned copies only, never the original invocation
file.

Batch execution, cross-run comparison, resolution transfer and conflict
reduction are outside this Epic. Requirements assessment grants no issue
disposition, CI-policy change, remediation or final acceptance authority.

## Reporting vulnerabilities

Do not open a public issue containing credentials, private source, raw provider
transcripts, or `.mulgae/` artifacts. Share the smallest redacted reproduction
through the repository owner's private security contact.

## Haepari coordination boundary

EPIC-016's [coordination contract](haepari-review-coordination.md) requires
native owner/borrower validation, fail-closed provider dispatch and cancellation
and drain after grant loss. The inherited reference is same-user coordination;
it grants no source, provider, credential or publication authority. Advisory
expiry cannot prove process termination. The common owner and borrower paths
fail closed on lost protection, reserve bounded cleanup time and retain unknown
local drain proof across native expiry in private v2 (owned), v4 (owned with
frozen capability-gated attribution decision and optional `context_refs`
outside the lock payload digest, preserving v1/v2/v3 compatibility), and v3
(borrowed) intent records. Owned lock attribution is a display hint only and
grants no execution
or scheduling authority; it is sent only to a same-user Haepari controller
advertising `attribution/v1` and never appears in public status, errors,
native JSON, human output, MCP results, prompts, exports, or stderr warning
text (`COC-S01`). A borrower validates `HAEPARI_LOCK_GRANT` through read-only
controller inspection and periodic monitoring without mutating parent lock
state or adding attribution.
Cleanup rechecks intent bytes and pinned identities before deleting either
linked tree. Provider-free requests retain their existing boundaries. Public
causes and summaries contain owned bounded tokens; native paths and response
text remain private.
Existing isolation and failure precedence remain authoritative.

## Planned cockpit observation boundary (EPIC-021)

TASK-110 to TASK-115 implemented the requirements in this section, and
TASK-116 verified them. The whole section is normative for current behavior,
and the heading keeps its name for link stability. Its subsections hold the
detailed rules that [Local project binding](#local-project-binding)
summarizes. The
[decision record](../architecture-decision-records/cockpit-observation-and-correlation.md)
explains them, the
[roadmap](../roadmap/README.md#epic-021-cockpit-observation-reads-and-correlation-context)
owns delivery status, and the
[contract specification](contracts.md#planned-cockpit-observation-and-correlation-epic-021)
defines the commands, documents, and interface-set citation they apply to.
Section signs (§) refer to that interface set.

- [x] COC-S01 (`TASK-114`): caller-supplied context refs reach no
      model-facing surface: no native JSON, human output, MCP result or error,
      stderr text, error document, request echo, cursor, revision, prompt, or
      export.
- [x] COC-S02 (`TASK-113`): each remote-eligible read publishes the allowlist
      below, and a two-way classification test fails on any member that the
      list neither allows nor excludes.
- [x] COC-S03 (`TASK-113`): `read-finding` and `read-report` declare
      `remote: false`.
- [x] COC-S04 (`TASK-111`, `TASK-112`, `TASK-113`): observation reads need
      only `PATH` and no Haepari state or variable.
- [x] COC-S05 (`TASK-114`): no Mulgae child process receives
      `AQUARIUM_CONTEXT`.

[EPIC-021 requirement evidence](../implementation-tips/README.md#epic-021-requirement-evidence)
maps each requirement to its delivering commits and committed tests.

### Context refs and model-facing output

§12 item 17 counts a tool result shown to a model as forwarding. Only
`--output aquarium-json` success documents carry caller-supplied refs. Native
JSON and MCP results never do, because agents read them. Observation output
may carry caller-supplied refs and must not be forwarded to a model.
EPIC-022's private `mulgae-haepari-lock-intent.v4` storage and
capability-gated `POST /v1/locks/acquire` attribution export to Haepari stay
strictly outside model-facing surfaces and public diagnostics (`COC-S01`).

### Field sensitivity

| Class | Fields | Remote display |
|---|---|---|
| Mulgae-owned identifiers, closed vocabularies, digests, counts, and timestamps | Run, session, and review IDs; `run_state`; `publication_status`; the coverage, content, and CI axes; `run_type`; role and provider-family IDs; `role_path_*`; `last_seq`; finding `id`, `severity`, `confidence`, `lifecycle`, and `fingerprint`; terminal cause and phase; diagnostic-summary tokens; requirement verdicts; receipts | Safe |
| Mulgae-owned refs | `run_ref` (`aq:mulgae:run:<run-id>`), `parent_run_ref`, `project_ref` | Safe; computed from Mulgae IDs and §7.3 |
| Caller-supplied refs | Every `context_refs[]` element, of any tool or kind, including a caller-supplied `aq:mulgae:*` ref | Unverified hints. Mulgae checks grammar and bounds only, so a ref can hold a handle that the interface set keeps on the Mac (§7.8, §11). Gul applies its handle exclusion to every ref Mulgae returns |
| Reason codes | `reasons[].code`, `reasons[].category`, `reasons[].retryable` | Safe (closed tokens) |
| Provider-authored titles | Finding `title` | Untrusted. Shown escaped and inert |
| Provider-authored content | `read-finding`, `read-report`, and excerpt content; requirement content | Untrusted and unredacted, and it quotes private source. Inert text on the Mac-local view only |
| Project-relative `.mulgae/` URIs | `final_artifact_uri`, `role_report_uris[]`, `review_artifact_uri`, `role_reports[].uri`, `findings[].detail_uri`, `findings[].evidence[].uri`, `findings[].evidence_resource_uri`, `requirement_content_uris`, `requirements.items[].content_path`, `reasons[].artifact_uri` | Not for display. An observer never opens them as files |
| Reason text | `reasons[].message`, which can name a role, a provider instance, and login guidance | Mac-local view only, never remote (§11) |
| Private runtime state | Everything under `.mulgae/diagnostics/`, attempts, exports, `local.yaml`, and raster bodies | Never read by an observer |

`ci_decision` is advisory. An observer must not present `pass` as an approval.

### Per-read remote allowlist

For each remote-eligible read, Mulgae declares which `data` members a consumer
may send to a remote browser, nested members included. Everything else is
denied by default until a contract change classifies it. The lists are exact
for command-result v27 and the new observation schemas, with no open wildcard.
Gul's remote DTO implements them (§11), and a missing DTO denies the read's
remote output. Mulgae does not strip its own output.

Shared groups:

- Envelope, for every remote read: `schema`, `tool_version`,
  `source.revision`, `source.sequence`, and `page.next_cursor`. An error
  document sends only `schema`, `tool_version`, `error.code`, and
  `error.retryable`; Gul adds the class.
- Reasons, for every remote read: `reasons[].code`, `reasons[].category`, and
  `reasons[].retryable`.
- Status group: `kind`, `session_id`, `run_id`, `run_state`,
  `publication_status`, `publication_authority`, `diagnostic_only`,
  `recovery_action`, `coverage_status`, `content_verdict`, `ci_decision`,
  `selected_roles[]`, `role_path_total`, `role_path_completed`,
  `role_path_failed`, `last_seq`, `dropped_events`, `started_at`,
  `updated_at`, `completed_at`, `terminal_cause`, and `terminal_phase`, plus:
  - `diagnostic_summary.{invariant_id, component, phase, protocol_terminal,
    provider_instance, attempt_id, invocation_id,
    provider_session_fingerprint, provider_turn_fingerprint}`
  - `failed_run_recovery.{available, source_kind, run_id, manifest_sha256,
    unavailable_reason, accepted_roles[], retry_attempts[].role,
    retry_attempts[].attempt_id}`
  - `composite_attempts[].{role, session_id, run_id, review_id, attempt_id,
    publication_receipt, source_identity_sha256, reused, availability}`
- EPIC-021 group: `run_ref`, `parent_run_id`, `parent_run_ref`, `scope`,
  `base_oid`, `head_oid`, `head_state`, and `context_refs[]` (classified in the
  sensitivity table above).
- Inspection group: `kind`, `session_id`, `run_id`, `review_id`, `run_type`,
  `run_state`, `publication_state`, `publication_authority`,
  `recovery_action`, `diagnostic_only`, `coverage_status`, `content_verdict`,
  `ci_decision`, `structured_extraction_status`, `capture_availability`,
  `capture_identity`, `target_sha256`, `source_identity_sha256`,
  `publication_receipt`, `minimum_severity`, `finding_count`,
  `returned_count`, and `next_cursor`, plus:
  - `receipt.{schema_version, session_id, run_id, review_id, run_type, epoch,
    project_binding, capture_availability, capture_identity, target_sha256,
    source_identity_sha256, manifest_sha256, final_sha256, support_sha256,
    lineage_sha256}`, the union of receipt v1 through v3
  - `capabilities.{capture_identity, composite_evidence, execution_guard,
    finding_details, finding_pages, indexed_evidence, inspection, live_source,
    project_binding, report_content, requirements_assessment,
    selective_recovery, source_evidence}`
  - `failed_run_recovery` as in the status group. `composite_attempts[]` is not
    in this group, because the v27 `findings` result has no such member.
  - `findings[].{id, fingerprint, role, provider, severity, confidence,
    lifecycle}`, where `provider` is the Mulgae-derived `<family>-<role>`
    instance ID, and `findings[].title` as untrusted escaped text
  - `findings[].evidence[].{index, availability}`
  - `role_reports[].{role, sha256, byte_length}`
  - `requirements.{schema_version, availability, input_sha256, selected_count,
    evaluated_count, next_cursor}` and `requirements.receipt`, with the same
    members as `receipt`
  - `requirements.items[].{requirement_id, owner_role, origin, verdict,
    reason, content_sha256, content_byte_length}`, where `requirement_id` is
    escaped text

Per read:

- `runs list`: the page members `project_ref`, `project_binding`,
  `omitted_count`, `revision`, and `next_cursor`; every `runs[]` row member,
  plus `context_refs[]`; and reasons.
- `status`: the status group, the EPIC-021 group, and reasons.
- `inspect`: the status and inspection groups, the EPIC-021 group, and
  reasons. This covers the `review_inspected` branch and the status-shaped
  branch.
- `findings`: the inspection group and reasons, without the EPIC-021 group.
- `context`: `project_binding`, the `capabilities` members, and reasons.

Every project-relative `.mulgae/` URI in the sensitivity table and
`reasons[].message` are excluded from every remote read. `read-finding` and
`read-report` declare `remote: false` and have no allowlist; Gul rejects their
remote use even when a remote DTO exists (§11), and they appear in a Mac-local
view only.

### Observation read environment

Observation reads and `version --json` need only `PATH`, from any working
directory. They need no Haepari state or variable, no provider, and no grant.
Ambient `AQUARIUM_CONTEXT` is read only by a CLI
`review` that allocates a run and never reaches a Mulgae child process.

## Trust-boundary realignment (EPIC-026)

Delivered in [EPIC-026](../roadmap/README.md#epic-026-runtime-slimming-legacy-purge-and-same-uid-trust-boundary-realignment)
(`TASK-132` through `TASK-136`) under the accepted
[runtime slimming and same-UID trust-boundary ADR](../architecture-decision-records/runtime-slimming-and-same-uid-trust-boundary.md),
the following security boundaries govern current runtime behavior and supersede
earlier historical-reader, `OwnedPTY`, and pre-launch hardlink-traversal clauses
above:

- **Same-UID local filesystem vs. external Seatbelt/model boundaries
  (`TASK-133` `681176fd`, `TASK-134` `4586c82c`)**: Mulgae treats the operator's
  same-UID local directories (`PATH`, `~/.local`, `~/.mulgae/home`, `.mulgae/`,
  and installed provider homes) as same-UID local storage managed with
  canonical path resolution, owner/mode validation (`0700`/`0600`), `flock`,
  and atomic `write-temp -> fsync -> rename`, retiring userspace pre-launch
  `SYS_GETATTRLISTBULK` credential-root hardlink crawls and multi-hop parent-FD
  reopen loops on Mulgae's own local files.
- **Unweakened kernel Seatbelt, Git-config, and model-output enforcement**:
  Outer macOS Seatbelt confinement (`__mulgae_paneexec_v1`, `PaneTTY` FD
  `{0,1,2}` isolation, `TIOCSTI` denial, read-only source/Git mounts, kernel
  `CredentialRoots` and `ControlPlaneRoots` subpaths/sockets denials,
  shell-free workspace/extraction tools, all five `B-1` `BashGate` controls on
  Git index/commit reviews including Grok 2.x `GROK_AGENT_HOST_SOCKET` and
  offline pre-unpacked `GROK_AGENT_HOST_RUNTIME_DIR`, and `herdr-zcode`
  `prepare-isolated` single-use auth consumption), closed data-only Git
  configuration allowlisting, closed Mulgae-owned field stripping, source-side
  evidence verification, secret redaction, and `COC-S01`..`COC-S05`
  context-ref isolation remain mandatory and enforced.
- **Clean-break removal of `OwnedPTY` and historical capture/recovery readers
  (`TASK-132` `a7f502f1`, `TASK-133` `681176fd`)**: AGY-only `OwnedPTY`
  Seatbelt clauses, `Runner.Converse`, and historical captured-source,
  composite-support v1, and failed-run recovery readers are removed so
  `PaneTTY`-only managed terminal execution is the sole live provider launch
  boundary.
