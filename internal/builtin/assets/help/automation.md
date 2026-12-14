# Automation, CI, and exit codes

Use `--output json` for a `mulgae-command-result.v27` envelope. Command-result
v5 through v26 remain available for explicit backward reads; v2/v3/v4 and
review-preflight v2 are not accepted by this revision. Process exit codes
remain authoritative:

| Exit | Meaning |
|---:|---|
| 0 | success |
| 1 | policy outcome |
| 2 | usage or configuration failure |
| 4 | readiness or provider unavailable |
| 7 | artifact or integrity failure |
| 8 | security policy failure |
| 9 | cancellation |
| 10 | internal failure |

CI is derived from a committed final artifact and project policy. Provider
output, an attempt artifact, or an uncommitted candidate cannot decide CI.
Coverage and content verdict remain separate: a valid but incomplete review can
be published while still failing CI.

`validation.extraction.enabled` changes which runs can reach exit `1`. A role
that returns only a free-form report used to commit no findings, so
`ci.fail_on_severity` could not fire. With extraction, such a run may commit
findings and exit `1` as a policy outcome. Read the JSON envelope rather than
treating a nonzero exit as an execution failure.

For incomplete reviews, read the artifact URI and the role reasons. Status and
inspect can report qualification blocks with zero review attempts. An exact
run ID returned with `provider_login_required` identifies the terminal
diagnostic record.

A published resume with incomplete coverage uses exit 4 and carries
`review_started`, committed artifact URIs and `coverage_status: incomplete`.
MCP includes `terminal_exit_code: 4`. If login controls a resume with zero
newly accepted roles, the CLI also exits 4, with null committed URIs and
`provider_login_required`. MCP returns a typed tool error for that diagnostic.

The seven reads `runs list`, `status`, `inspect`, `findings`, `read-finding`,
`read-report` and `context` also accept `--output aquarium-json` for cockpit
observers. Spell it as exactly those two tokens: `--output=aquarium-json` and
other letter cases are native usage errors, and the mode on any other command,
or alone, is `invalid_command_usage` (exit 2). A success is one document on
stdout, `{schema, tool_version, source: {revision, sequence?}, data, page?}`,
with schema `mulgae.runs-list/v1`, `mulgae.run-status/v1`,
`mulgae.review-inspection/v1`, `mulgae.review-findings/v1`,
`mulgae.finding-content/v1`, `mulgae.report-content/v1` or
`mulgae.project-context/v1`. A failure is
`{"schema":"mulgae.error/v1","tool_version":...,"error":{"code":...,"retryable":...}}`
on stdout; it carries no message, path or echoed input. Stderr gets a human
line only when the native command writes one there, such as the usage message
for a usage failure or `mulgae: cursor_invalid` for an `inspect` or `findings`
cursor over 4,096 bytes; `artifact_unavailable` and a `runs list`
`cursor_invalid` leave it empty. Native `--output json` and human output keep
their bytes.

Observation output may carry caller-supplied context refs. Do not forward it to
a model; agents use `--output json` and MCP.

`status`'s `source.revision` can change form with the binding observation
while the publication is unchanged. Use `inspect`'s `data.publication_receipt`
as the cache key. On a nonterminal diagnostic `status`, `source.sequence`
equals `last_seq`.

`mulgae version --json` returns `name`, `version`, `read_schemas` and `errors`.
`read_schemas` lists the seven reads with `command`, `schema`, `class: "read"`,
`target: "project"` and `remote`. `read-finding` and `read-report` have
`remote: false`. `runs list`, `status`, `inspect`, `findings`, `read-finding`
and `read-report` have `local_effects: ["lock"]`; `context` has none. Pass
`--context-ref` to `review` or `runs list` only when `version --json` carries
`read_schemas`, and send MCP `context_refs` only when `tools/list` shows it in
the review tool's input schema. Restart long-lived `mulgae mcp` servers after
upgrading. A server keeps the binary it started with: it lacks `context_refs`,
and an earlier binary cannot read the manifest v7, composite manifest v4 or
runtime run status v5 that newer runs record.

`errors` lists the observation error codes:

| Code | Exit | Action | Retryable |
|---|---:|---|---|
| `invalid_command_usage` | 2 | `fix_request` | false |
| `cursor_invalid` | 2 | `fix_request` | false |
| `cursor_mismatch` | 2 | `refresh` | false |
| `read_continuation_incomplete` | 2 | `fix_request` | false |
| `publication_receipt_mismatch` | 2 | `refresh` | false |
| `content_digest_mismatch` | 2 | `refresh` | false |
| `project_binding_mismatch` | 2 | `refresh` | false |
| `configuration_rejected` | 2 | `fix_request` | false |
| `artifact_unavailable` | 7 | `unavailable` | false |
| `retired_provider_artifact` | 7 | `operator_repair` | false |
| `unsafe_source` | 8 | `operator_repair` | false |
| `security_rejected` | 8 | `operator_repair` | false |
| `request_cancelled` | 9 | `retry` | true |
| `internal_failure` | 10 | `operator_repair` | false |

`fix_request` means the request is invalid. `refresh` means the caller's view
is stale: read the current state again. `unavailable` means the run's data is
not ready or readable. `operator_repair` needs action on the Mac. `retry` means
an identical read is safe to resend after backoff.

Once the signal handler is installed, SIGINT and SIGTERM in observation mode
give `request_cancelled` (exit 9). Three cases differ from native mode:

| Case | Native | Observation |
|---|---|---|
| A startup failure after a signal | exit 10 | `request_cancelled`, 9 |
| A read cancelled while it waits for the store lock | `artifact_unavailable`, 7 | `request_cancelled`, 9 |
| A committed ordinary `status` whose receipt cannot be formed | exit 0 | `artifact_unavailable`, 7 |

A signal that arrives before the handler is installed ends the process with no
document. A failed stdout write exits 10 with its stderr line. A signal after
the last check before the write leaves the success document and exit 0.
