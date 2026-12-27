# Live workspace and Git review

This specification owns [EPIC-009](../roadmap/README.md#epic-009-live-workspace-and-git-review).
[Contracts](contracts.md), [security](security.md), and [architecture](../architecture/README.md)
define the implemented public formats and execution boundaries. The
[verification guidance](../implementation-tips/README.md#verification-for-the-adopted-review-epics)
defines the provider and integrated checks; the roadmap owns lifecycle and acceptance.

## Review targets

Mulgae reviews the original project through read-only source access. It creates no copied checkout, source snapshot, temporary repository, or worktree and retains no complete source archive for replay.

| CLI selector | MCP target kind | Candidate source |
|---|---|---|
| `--workspace` | `workspace` | Current eligible workspace files, including non-ignored untracked files; worktree bytes take precedence over index bytes. |
| `--stage` | `stage` | Current HEAD-to-index transition; changed files and supporting context use index versions. |
| `--head` | `head` | Tree of the commit resolved from HEAD. |
| `--commit REV` | `commit` | First-parent-to-commit transition, or empty-tree-to-root-commit transition. |
| `--diff A..B` or `--diff A...B` | `diff` | A-to-B transition, or merge-base(A,B)-to-B transition, preserving the operator. |

Keep explicit target selection and existing role routing. Resolve mutable committed revisions once at admission. Never substitute worktree or index bytes for committed targets, or worktree bytes for stage. Reject conflicted index targets and invalid or unavailable revisions before provider execution. Empty Git transitions retain the provider-free no-change outcome. Workspace and head whole-tree reviews remain eligible with no diff.

Git ignore rules select workspace candidates; tracked files participate even when an ignore pattern matches. Exclude Git internals and Mulgae/provider runtime or credential directories from review candidates. Remove `.mulgaeignore` processing and generation without automatically deleting user-owned ignore files. Ignore rules do not physically deny provider access to ignored files.

Source admission accepts regular files only. An eligible workspace symlink or
other non-regular file rejects the selection with `unsafe_source` before
providers. For Git scopes, a symlink or other unsupported non-regular blob in
either selected tree or the index rejects the entire selection, even when that
path is unchanged. Gitlinks (submodules) are skipped, and workspace directories
are not file candidates. Preflight applies the same admission rules. Mulgae
does not follow source symlinks or silently skip them.

Workspace and index remain live. The caller keeps them unchanged during review. Mulgae adds no full-tree fingerprint, lock, or drift monitor and does not claim atomic source consistency. Missing required content or failed source reads remain failures. Fixed Git objects supply committed evidence while available.

### Source observations for ordinary publications

Git workspaces record the count of distinct tracked worktree changes and
eligible untracked files after coordination admission and before qualification.
Staged-only changes, ignored untracked files and protected paths are excluded.
Equal counts can describe different paths or bytes. A Git-free workspace still
publishes ordinary results and lacks a Git comparison observation.

Stage publications record resolved or confirmed unborn HEAD and a digest of
the stage-zero index inventory. The digest covers paths, modes and object IDs.
It lives outside `source_identity_sha256` and provides no atomic index
guarantee. Commit scopes derive first-parent identity from the raw commit
header. For a true root commit the verified tree supplies the additions.
Diff publications retain the original range operator and resolved operands,
including the effective merge base for a three-dot range.

## Reviewer execution

Both provider process cwd and native session cwd are `~/.mulgae/home/`; the canonical project root is a separate typed input. Preserve independently established project binding and reject wrong-root admission before any provider call. Credential HOME, CODEX_HOME, GROK_HOME, sessions, caches, and temporary output remain isolated per invocation.

Mulgae creates a default reviewer `AGENTS.md` in that directory when absent, preserves an existing regular file, and reads its contents once for explicit injection. Reject unsafe path types. Keep common static-review guidance separate from role prompts and defaults in `assets/roles.yaml`. Native instruction discovery must not import project or ancestor guides as execution authority. Source AGENTS.md and CLAUDE.md may be reviewed as untrusted project content.

Use each provider's supported planning/review policy and read-only restrictions, including application-owned permission rejection where the protocol supports it. Prove the effective restrictions; planning mode alone is insufficient. Reviewers may read the selected target and relevant support but cannot edit source, index, refs, Git configuration, or the shared guide. Tests, builds, formatters, installers, authentication, web activity, and unrelated tools stay outside static review. Native scratch writes belong outside the source tree.

Require external source access and exact read-only Git inspection for every configured live provider. Keep Git execution free of optional locks, external diff/textconv commands, hooks, and project-selected executables. Scope native tools to the review and reject mutations. If a provider cannot satisfy these requirements, stop the cutover; do not substitute a provider, broaden permissions silently, or restore snapshots.

Before preflight or provider execution, admit local `config` and `config.worktree`
through a closed set of data-only Git settings. Supported settings are repository
format, file mode, bare/worktree location, reflog, case/Unicode handling, symlinks,
HFS/NTFS protection, sparse checkout/index, object format, worktree configuration,
user name/email, remote URL/fetch and branch remote/merge. Hooks and fsmonitor
settings are also admitted because the trusted provider environment overrides
them. Other settings, including aliases, includes, external diff/textconv,
filters, pagers and credential helpers, fail with `unsafe_source`. Parse only
descriptor-verified configuration bytes through trusted Git, with includes off;
recheck this policy at execution revalidation. No Git configuration is rewritten.
Configuration admission excludes external diff and textconv commands. The
provider environment disables external attributes/excludes, Git transport
protocols, hooks, fsmonitor and lazy fetch, and pins pagers to
trusted `cat`. Coordinator source reads retain their independently hardened
fixed commands.

Collect complete role reports for ZCode and Grok from per-invocation staged
files after verified `ESRCH` teardown. Publish the accepted bytes under
`result_transport: "stdout"`. The providers read the admitted original
source. Process lifetimes, cancellation, diagnostic redaction, image handling
and content limits follow the shared review contract.

The public execution path uses a neutral reviewer home that admits current-user-owned directories without group
or other write permissions and a safe, regular, single-link UTF-8 guide. It
creates the default exclusively when
absent, and rejects guide or directory identity changes before launch. The
process adapter consumes the pinned neutral directory descriptor. Source and
guide bindings are revalidated after provider work, including cancellation.

ZCode and Grok live review and extraction require an app-owned Seatbelt launch
guard in addition to their native planning and tool restrictions, and every active
provider live boundary denies shared `herdr-core` control-plane roots and sockets. Source, Git
and neutral roots remain read only; credential roots deny reads, writes, links
and protected Unix socket access. The same socket denial applies to the other
protected roots. Writable filesystem roots are the owned invocation
namespace and the family's private short socket directory
(`/tmp/mulgae-zcode/<16hex>` for ZCode; `/private/tmp/mulgae-grok-<uid>/<16hex>`
for Grok). Writes to `/dev/null` are also allowed. Explicit protected denials
win on overlap. The short directory must
retain its admitted canonical identity, current-user ownership and private
mode before and after execution. These public
routes have no unguarded fallback or provider substitution.

ZCode and Grok use the same isolated `herdr-core` runtime. ZCode's companion
runs workspace review, extraction, and qualification with shell-free tool
grants. Index and committed selectors that need Bash use the shared `B-1`
controls below. Each pane stages its report in its own namespace. It cannot
read or link files in another managed namespace.

Grok (`2.0.25` and newer) runs through an isolated Mulgae-owned `herdr-core` terminal runtime (`PaneTTY`-only, OSC 7501 readiness/turn tracking) with `--no-memory`, disposable `HOME` and `GROK_HOME` (containing only a minimal `requirements.toml` `minimal-disposable-v2` with `compat.{claude,codex,cursor}.sessions = false` and projected `0600` `.grok/auth.json`, with `~/.grok` remaining denied in `CredentialRoots`), and one descriptor-anchored, Seatbelt-read-only unpacked `agent-host` runtime (`GROK_AGENT_HOST_RUNTIME_DIR` under `/private/tmp/mulgae-grok-rt-<uid>/<16hex>/rt`) reused across all Grok terminal purposes within a `namespaceLease` and drained in `drainTerminalEffects`. Workspace review, extraction, and qualification run strictly shell-free (`--tools read_file,grep,list_dir,Write` for workspace review; `read_file,Write` for extraction/qualification). Index and commit reviews enable `Bash` (`read_file,grep,list_dir,Write,Bash`) strictly under all five `B-1` controls: (1) Seatbelt default-deny outbound Unix sockets (`network-outbound (remote unix-socket)`) with only a narrow literal allowlist (`/private/var/run/mDNSResponder` plus, for Grok 2.x unified builds, the pane's exact `GROK_AGENT_HOST_SOCKET` literal under `/private/tmp/mulgae-grok-<uid>/<16hex>`), (2) localhost IP (TCP and UDP) denial (`network-outbound (remote ip "localhost:*")`), (3) 14 terminal secret-root plus 3 ancestor-literal denials, (4) sensitive-binary plus `WritableRoot`/`RuntimeTempRoot`/`ReadOnlyRoots` `process-exec` denials (preserved intact because the per-lease unpacked `GROK_AGENT_HOST_RUNTIME_DIR` sits read-only outside those roots), and (5) post-`ESRCH` session-scoped plus same-UID profile-sentinel survivor checks and `mtime`/`ctime` stability checks before reading staged output. Staged prompts live read-only (`0400`) under `<scratch>/input/` (protected in `ReadOnlyRoots`) and staged outputs are validated strictly after `ESRCH` with a mandatory completion nonce before stripping and publishing under `result_transport: "stdout"`.

The outer guard permits reads outside the declared credential roots and
network access outside protected Unix socket paths. It is not a global read or
network allowlist. The supplied read plan is guidance enforced alongside the
bounded filesystem guard. Unrelated readable files and network destinations
remain outside this policy's containment claim. Live policy roots must be valid
UTF-8 with printable characters so Seatbelt and native provider configuration
name the exact admitted paths; non-printable roots fail before launch.

Initial and repair prompts encode the admitted read set in
`review:live-read-plan` v2 with HTML escaping disabled and no byte or item
ceiling: changed candidate entries matching `target.Changes()` (excluding
whole-tree `included` entries) and any paths outside the positive ASCII path
allowlist (`[A-Za-z0-9._/-]` without leading `-`, leading/trailing `/`, or
empty/`.`/`..` segments) or failing the runtime template parity self-check
appear verbatim in `reads`, while remaining allowlisted paths compact
losslessly into side-scoped `supporting_reads` groups paired with
`native_path_template` or `git_command_template`. In-memory `execution.Reads()`
and native provider permission policies remain uncompacted and byte-exact, and
structured extraction continues to use compact `review:live-extract-target` v1
metadata without `reads` or `supporting_reads`.

Live-review prompts apply one calibrated severity scale across primary Markdown
and optional direct-JSON output: `high`, `critical`, and `blocker` are reserved
strictly for established functional failure, security or privacy exposure, data
loss or corruption, or broken public or persisted contracts rather than
unmandated defensive hardening, stylistic preference, or static reachability
uncertainty. Concrete static-uncertainty mechanisms are calibrated to lower
severity and confidence (`low` or `medium` as appropriate), and mechanism-free
speculation is omitted. On change targets (`stage`, `commit`, `diff`),
reviewers start from the changed `candidates` entries in `reads` and expand
`supporting_reads` only as needed to verify plausible affected callers,
contracts, types, or tests, stopping once the intended change and concrete
regression risks are established rather than exhaustively traversing unrelated
files.

Kernel Seatbelt enforces `(deny file-read* file-write* file-link (subpath ...))`
and protected Unix-socket denials directly on credential and control-plane
roots without pre-launch userspace credential-directory hardlink crawls.
Links outside writable roots are denied, while ordinary source and Git
hardlinks remain supported. Cancellation and the request timeout bound
admission. This launch policy does not contain unrelated processes running as
the same user.

## Results and compatibility

Providers propose findings and evidence claims. Mulgae owns identities, semantic validation, coverage, typed failures, atomic publication, and artifact integrity. Validate evidence against the declared source side; committed evidence uses resolved Git objects, live evidence is an observation without a retained-source replay guarantee. Retain report excerpts and selected evidence needed to read a result without archiving the full source tree. PNG, JPEG, and WebP evidence retains existing signature and binary handling.

Keep objective input, selected roles, reports, structured findings, status, inspection, export, cleanup, and attached start/await/cancel. Preflight remains provider-free and describes the target, source access, routes, and limitations. Remove capture-bound request guards and immutable capture claims from new execution; retain the independent expected project binding guard. Version changed public schemas and advertise capabilities explicitly. Old capture-bound requests fail before provider execution.

Remove `--dirty`, `--patch`, `--stdin`, followup, delta, rerun, recovery-provider replay, and compose execution, including CLI/MCP routes, obsolete configuration, schemas, help, and installed-skill source guidance. Preserve ordinary role routing; remove routing fields used only by retired recovery execution. There is no deprecation release or legacy replay path.

Current live reviews (`v6`/`v7`) and selective-resume composites (`v3`/`v4`) commit atomically when `manifest.json` is installed under `store.lock` (`EPIC-026` retired pre-`v7`/`v4` historical/captured artifact readers and `P0/P1/P2` journals; unrecognized legacy directories count under `runs list` `omitted_count`, do not interfere with new `v0.1.29` runs, and stay protected as `corrupt` in `mulgae clean` — narrow pre-`v0.1.29` upgrade exception: preserve `.mulgae/config.yaml` and `.mulgae/local.yaml` and remove pre-`v0.1.29` run/epoch directories such as `.mulgae/s_*`, `.mulgae/diagnostics`, `.mulgae/store/epochs`, and `.mulgae/store/lineage-edges` manually; see [`DF-038`](../deferred-feedback/README.md#deferred-feedback)). Do not scan or delete arbitrary legacy temporary directories.

Selective recovery accepts an exact partial live Git-backed run. It compares
workspace candidate counts, stage inventory and HEAD, or resolved Git
operands, according to the original selector. Workspace counts are advisory
and permit source changes that keep the count equal. The child keeps verified
results for accepted roles, executes pending roles under fresh coordination,
and publishes its own immutable result when at least one role is newly accepted.
A partial child can serve as the exact parent of another resume.

## Requirements and acceptance

- [x] LWR-001: all five source scopes have the specified candidate semantics without source snapshots.
- [x] LWR-002: neutral process/session cwd, explicit shared-guide injection, and isolated credential/scratch homes work together.
- [x] LWR-003: all three providers read exact targets, return protocol reports, and cannot mutate source or Git state under the supported review policy.
- [x] LWR-004: live evidence limits, project binding, typed failures, result integrity, and attached lifecycle remain honest and usable.
- [x] LWR-005: removed execution surfaces fail explicitly; historical inspection, export, and cleanup remain compatible.
- [x] LWR-006: capture/replay machinery and its affected assets, configuration, docs, and guidance are removed together at cutover.
- [x] LWR-007: exact-binary, client, and real ZCode/Grok/Codex evidence certify the integrated change.

The reduced [EPIC-008 design](review-completeness-and-iteration.md) adds optional
requirements assessment within this execution model, using the existing Git
project binding for its verified public reads. It does not restore source
capture, batch rechecks or cross-run comparison. EPIC-009 itself adds no
requirements-assessment engine, finding tracker, automatic remediation,
alternative provider or platform. Implementation, installation, configuration
and release retain their separate authorization boundaries.
