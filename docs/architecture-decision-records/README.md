# Architecture decision records

This directory preserves accepted, superseded, deprecated, and rejected
structural decisions with their rationale. Current architecture remains owned
by [`docs/architecture/README.md`](../architecture/README.md); these records
explain why durable choices were made.

## Accepted

- [Final provider portfolio](final-provider-portfolio.md) records the supported
  families, role preferences and historical retirement boundaries.
- [Composite review recovery](composite-review-recovery.md) records why exact
  same-target reruns are combined into a new immutable authority.
- [Live selective composite recovery](live-selective-composite-recovery.md)
  records how live resumes admit pending roles, copy verified results, and
  recover interrupted publications.
- [Review await design](review-await.md) records the accepted session-local MCP
  review lifecycle and its rejected alternatives.
- [ZCode herdr-core terminal transport](zcode-herdr-core-transport.md) records
  EPIC-019's migration of ZCode to Mulgae's shared isolated terminal runtime.
  `herdr-zcode` owns Desktop access. Workspace reviews run shell-free, and
  omitted model and effort settings inherit the corresponding session settings.
- [herdr-core terminal transport](herdr-core-terminal-transport.md) records
  EPIC-017's reusable isolated `herdr-core` terminal runtime, trusted pane
  trampoline (`__mulgae_paneexec_v1`), control-plane and exact-TTY Seatbelt
  hardening, disposable `GROK_HOME` scratch-file delivery, and Phase 1 Grok
  `1.0.89+` migration and live certification.
- [Coordinate reviews in the shared native execution path](haepari-review-coordination.md)
  records EPIC-016's native boundary, ownership and advisory limits, and
  EPIC-022's capability-gated Haepari v0.1.2 lock attribution amendment.
- [Cockpit observation reads and correlation context](cockpit-observation-and-correlation.md)
  records EPIC-021's additive observation mode beside the native envelope, the
  version allocation, where context refs may appear, non-authoritative rows,
  ref storage and its identity exclusions, and the rejected alternatives.

## Superseded

- [ZCode app-server transport](zcode-app-server-transport.md) preserves the
  protocol and wire shapes verified for the previous ZCode adapter.

## Deprecated / Retired

- [Cursor ACP transport](cursor-acp-transport.md) preserves the historical
  explicit Cursor ACP transport decision; Cursor support has been retired from
  the active provider portfolio.
- [Codex app-server transport](codex-app-server-transport.md) preserves the
  historical ephemeral Codex review provider transport decision; Codex review
  provider support has been retired from the active provider portfolio (Codex
  remains verified only as an external MCP client).
- [AGY stream-JSON transport](agy-stream-json-transport.md) preserves the
  historical single-account AGY review provider transport decision; AGY review
  provider support has been retired from the active provider portfolio.

## Accepted design for planned implementation

- [Runtime slimming, legacy purge, and same-UID trust-boundary realignment](runtime-slimming-and-same-uid-trust-boundary.md)
  records EPIC-026's clean-break removal of retired review providers, captured-era
  readers, and 74 superseded schemas; zero-traversal Seatbelt credential
  protection; decoupling live LLM qualification probes from `mulgae review` into
  `mulgae heartbeat`; recalibrating same-UID filesystem ceremony and `P0/P1/P2`
  journaled publication onto single-manifest atomic commits; and proportional
  port and test-suite slimming while preserving active external CLI, MCP, Gul,
  and Haepari contracts.
- [Native review contracts before review completeness and iteration](verified-review-iteration.md)
  records why EPIC-007 groups native binding with verified inspection, and why
  EPIC-008 originally grouped requirements assessment with followup and comparison.
  Its 2026-10-27 revision narrows EPIC-008 to optional requirements assessment
  and verified reads, preserving the earlier rationale as historical context.
  Design acceptance does not mean the new capabilities are implemented; the
  roadmap owns delivery status.
