# TODO candidates and active dossiers

This directory owns future epic-sized candidates and temporary development
dossiers for adopted active epics. The canonical roadmap alone owns epic and
task identity, ordering, dependencies, and status.

## Future candidates

- **Wave 4A `mulgae v0.2.0` (`TIDE` & `~/.root-kernel/mulgae` alignment)**:
  Migrate user-global state and configuration ownership to
  `${MULGAE_HOME:-${ROOT_KERNEL_HOME:-~/.root-kernel}/mulgae}`, commit a tracked
  repository-root `config.template.yaml` paired with gitignored `/config.yaml`
  (`isolation_dir`), align CLI/observation/receipt surfaces onto `TIDE-CLI`,
  `TIDE-1`, and `TIDE-2`, diet the MCP server surface from `10` to `4` core
  tools, and trim persistent MCP child environment inheritance to
  `ROOT_KERNEL_HOME` and `HAEPARI_HOME` only (keeping `HAEPARI_LOCK_GRANT`
  invocation-only). Keep unadopted until Window 0 lockstep releases
  (`herdr-zcode v0.2.1` -> `mulgae v0.1.29` via `TASK-137`, `TASK-138`, and
  `TASK-139`), `Gul INIT-08` closeout, and Sync Window 1 host cutover
  (`Aquarium v0.1.25`) complete.

## Adopted active dossiers

None currently open.

Execute the Epics and their Tasks in the order owned by the
[roadmap](../roadmap/README.md#adopted-execution-order). Adoption does not imply
that implementation has begun or that the planned interfaces are available.

When a candidate is adopted with tasks, identify its epic here and link the
dossier from the roadmap as `Detailed SOT`. Epic closeout promotes durable
content, removes the dossier and this index entry, and records only canonical
outcome links in the roadmap.
