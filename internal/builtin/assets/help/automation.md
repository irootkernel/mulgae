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
