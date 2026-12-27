# Live selective composite recovery

Status: Accepted

## Context

Live review works against the original workspace, index or resolved Git objects.
A partial result may contain verified role reports even when another provider
failed qualification or execution. The [captured-era composite decision](composite-review-recovery.md)
describes artifacts produced under source capture and replay.

## Decision

Accept an exact partial live Git-backed parent. Compare the original selection,
policy and input identities, then launch its pending roles under a fresh native
coordination grant. Workspace comparison uses candidate count, which does not
prove that the underlying bytes stayed the same. Stage and resolved Git use
their saved inventory or object identities. The original source stays in place.
Replay and compose routes remain retired.

Publish a new immutable child only when it adds an accepted role. Copy verified
reports, evidence and requirements results into the child and bind those copies
to the child receipt. Keep reused attempts as references to the original
publication. A later resume can read its immediate partial parent directly
because the child carries the original comparison metadata and flattened
accepted origins.

Keep a durable cleanup pin per child, with a separate lock inode for the live
owner. Before settling a prepared child publication, verify the reserved
members, local termination, and exact parent receipt under the store lock
(EPIC-026 replaced multi-phase publication epochs with atomic `manifest.json`
installation).
Restart reconciles only already prepared publication material, without
launching providers. A durable child keeps its own verified result support
after retention removes an origin.
