# Product goals and boundaries

## Purpose

Mulgae makes AI-assisted code review reproducible enough to inspect, automate,
and audit locally. A review is more than provider text: it has explicit source selection, explicit role and provider assignments, bounded execution, a validated
result, evidence status, lineage, and a durable publication record.

## Product goals

1. **Easy installation.** A supported user installs one self-contained binary
   with `go install github.com/irootkernel/mulgae@latest`.
2. **Multiple review lenses.** Logic, security, maintainability, product,
   documentation, testing, and UI-focused artist roles inspect a target through
   explicit assignments.
3. **Provider and run independence.** ZCode and Grok use
   separate adapters behind common application ports. Independent runs and projects do
   not consume one another's execution budget through a Mulgae-owned provider
   queue or lock; concurrency remains bounded explicitly within each process.
4. **Honest source provenance.** Mulgae reads original workspace/index state or
   fixed Git objects and records selection, prompts, providers and evidence.
   Mutable-source consistency is the caller's responsibility; no snapshot or
   replay guarantee is claimed.
5. **Fail-closed contracts.** Untrusted provider output is admitted only as
   UTF-8 without a product byte ceiling. Markdown/free-form role reports are primary; optional exact
   JSON structured extraction requires parsing, schema, semantic, and evidence
   checks. Prose does not invent findings. Security, configuration, and
   integrity failures never authorize publication.
6. **Findings from prose, without weakening any of it.** When a role delivers a
   free-form report, Mulgae may run one bounded structured extraction on that
   same provider and role to transcribe it into the same wire contract. The
   accepted report stays the published role report, and an ordinary extraction
   failure never affects a review that would otherwise publish. A protected
   failure observed during extraction still denies publication. A transcribed
   finding remains a provider claim, exactly as on the direct structured path:
   Mulgae
   instructs the extraction to add nothing the report did not claim, but it
   cannot prove that correspondence, so it admits a transcription only when it
   verified every finding against the declared source side itself. The prose report
   remains the primary record of what the role actually said.
7. **Local ownership.** Shared project policy and private machine/runtime state
   remain project-local beneath `.mulgae/`; only the policy is Git-shareable.
8. **Inspectable automation.** Human output is convenient; `--output json`
   provides stable versioned envelopes and typed exits, while an attached
   stdio MCP process provides request/response automation and a bounded,
   session-local event-driven review wait without CLI polling or durable jobs.
9. **Historical integrity.** Existing ordinary, child, composite, failed and
   no-change artifacts remain verified, readable and exportable. Native cleanup
   protects required ancestors; publication reconciliation stays provider-free.
   Selective recovery accepts an exact, verified partial live Git-backed run.
   It keeps accepted roles and runs pending roles against the original source
   after checking the saved comparison basis and policy.

## Non-goals

Mulgae does not:

- approve a merge, release, policy waiver, or security exception;
- claim that several provider opinions are consensus;
- silently substitute an unconfigured provider;
- merge arbitrary reviews, replace a successful root role, select recovery runs
  automatically, or compose runs whose target or lineage does not match;
- execute commands supplied by project configuration;
- create source snapshots, copied checkouts, worktrees or full-source archives;
- claim an atomic workspace/index view or source replay authority;
- upload artifacts to a hosted Mulgae service;
- support platforms outside `darwin/arm64` in the initial release;
- preserve pre-release names, paths, environment variables, or contracts.

## Initial release boundary

The first public release is intentionally narrow:

- one binary named `mulgae`, including the `mulgae mcp` attached transport;
- Config v5 split between tracked `.mulgae/config.yaml` project policy and
  untracked mode-`0600` `.mulgae/local.yaml` machine paths;
- independently versioned machine contracts;
- ZCode and Grok provider families;
- macOS on Apple silicon;
- manual Git tagging after the complete local release gate passes.

New platforms or providers require explicit adapters, capability tests, security
review, documentation, and release evidence. They are not enabled by a generic
compatibility shim.

## Adopted extensions

The adopted delivery sequence is owned by the
[roadmap](../roadmap/README.md#adopted-execution-order):

- [Verified review contracts](verified-review-contracts.md) records EPIC-007's
  project binding, capture-bound admission, coherent inspection, and
  self-contained composite evidence. Current readers preserve its historical
  support and integrity rules.
- [Live workspace and Git review](live-workspace-and-git-review.md) owns current
  original-source execution through CLI and MCP.
- [Review completeness and iteration](review-completeness-and-iteration.md)
  defines optional explicit requirements assessment and verified reads within
  one ordinary review. Its reduced scope excludes batch rechecks and cross-run
  comparison.

EPIC-007 is implemented. The current EPIC-008 candidate supports requirements
assessment and verified reads through the existing Git project binding; Task and
Epic acceptance remain separate. Normal review remains usable without a
requirements file, including non-Git workspace review. A requirement verdict is
a reviewer assessment, not proof of correctness; a finding
absent from a later review is not automatically resolved. Mulgae does not acquire
issue disposition, waiver, Epic approval, autonomous remediation, a persistent
campaign/job scheduler, or cross-project identity ownership. Existing
provider/platform and advisory boundaries remain unchanged.
