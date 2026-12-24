# JSON Schema Contracts

Mulgae embeds the active JSON Schema contracts for CLI, MCP, cockpit
observation, live publication, selective recovery, requirements assessment, and
provider output validation. Every schema uses JSON Schema Draft 2020-12 and a
canonical `https://mulgae.local/schemas/<filename>.schema.json` identifier.

## Contracts

| Schema | Valid example |
|---|---|
| `mulgae-clean-plan.v1` | `../examples/clean-plan.v1.valid.json` |
| `mulgae-command-result.v27` | `../examples/command-result.v27.valid.json` |
| `mulgae-composite-review-artifact.v3` | `../examples/composite-review-artifact.v3.valid.json` |
| `mulgae-composite-run-manifest.v4` | `../examples/composite-run-manifest.v4.valid.json` |
| `mulgae-doctor-result.v9` | `../examples/doctor-result.v9.valid.json` |
| `mulgae-error.v1` | `../examples/error.v1.valid.json` |
| `mulgae-export-manifest.v2` | `../examples/export-manifest.v2.valid.json` |
| `mulgae-file-catalog.v1` | `../examples/file-catalog.v1.valid.json` |
| `mulgae-finding-content.v1` | `../examples/finding-content.v1.valid.json` |
| `mulgae-finding-cursor.v1` | `../examples/finding-cursor.v1.valid.json` |
| `mulgae-mcp-tool-result.v1` | `../examples/mcp-tool-result.v1.valid.json` |
| `mulgae-platform-contract-evidence.v1` | `../examples/platform-contract-evidence.v1.valid.json` |
| `mulgae-project-context.v1` | `../examples/project-context.v1.valid.json` |
| `mulgae-provider-contract-evidence.v4` | `../examples/provider-contract-evidence.v4.valid.json` |
| `mulgae-provider-heartbeat-result.v6` | `../examples/provider-heartbeat-result.v6.valid.json` |
| `mulgae-provider-requirements.v1` | `../examples/provider-requirements.v1.valid.json` |
| `mulgae-provider-review-output.v1` | `../examples/provider-review-output.v1.valid.json` |
| `mulgae-provider-review-output.v2` | `../examples/provider-review-output.v2.valid.json` |
| `mulgae-provider-review-output.v3` | `../examples/provider-review-output.v3.valid.json` |
| `mulgae-provider-review-wire.v1` | `../examples/provider-review-wire.v1.valid.json` |
| `mulgae-provider-review-wire.v2` | `../examples/provider-review-wire.v2.valid.json` |
| `mulgae-publication-receipt.v2` | `../examples/publication-receipt.v2.valid.json` |
| `mulgae-publication-receipt.v3` | `../examples/publication-receipt.v3.valid.json` |
| `mulgae-repair-patch.v1` | `../examples/repair-patch.json` |
| `mulgae-report-content.v1` | `../examples/report-content.v1.valid.json` |
| `mulgae-requirement-content.v1` | `../examples/requirement-content.v1.valid.json` |
| `mulgae-requirements-cursor.v1` | `../examples/requirements-cursor.v1.valid.json` |
| `mulgae-requirements-input.v1` | `../examples/requirements-input.v1.valid.json` |
| `mulgae-requirements-read.v1` | `../examples/requirements-read.v1.valid.json` |
| `mulgae-requirements-read.v2` | `../examples/requirements-read.v2.valid.json` |
| `mulgae-requirements-support.v1` | `../examples/requirements-support.v1.valid.json` |
| `mulgae-review-artifact.v6` | `../examples/review-artifact.v6.valid.json` |
| `mulgae-review-findings.v1` | `../examples/review-findings.v1.valid.json` |
| `mulgae-review-inspection.v1` | `../examples/review-inspection.v1.valid.json` |
| `mulgae-review-preflight.v14` | `../examples/review-preflight.v14.valid.json` |
| `mulgae-run-manifest.v7` | `../examples/run-manifest.v7.valid.json` |
| `mulgae-run-status.v1` | `../examples/run-status.v1.valid.json` |
| `mulgae-run-support-index.v5` | `../examples/run-support-index.v5.valid.json` |
| `mulgae-run-support-index.v6` | `../examples/run-support-index.v6.valid.json` |
| `mulgae-runs-list.v1` | `../examples/runs-list.v1.valid.json` |
| `mulgae-runtime-run-status.v5` | `../examples/runtime-run-status.v5.valid.json` |
| `mulgae-selective-recovery.v1` | `../examples/selective-recovery.v1.valid.json` |
| `mulgae-selective-recovery.v2` | `../examples/selective-recovery.v2.valid.json` |
| `mulgae-version-handshake.v1` | `../examples/version-handshake.v1.valid.json` |

Examples are structural fixtures, not evidence that a provider or platform
contract has passed. Semantic validation, filesystem checks, cryptographic
verification, and fail-closed readiness checks still apply after schema
validation.

Breaking changes require a new schema version. Current commands emit v27,
doctor emits v9, provider heartbeat emits v6, and review preflight emits v14.
Current live publications use review artifact v6, run manifest v7,
`mulgae-run-support-index.v5`, selective recovery v1, receipt v2, and runtime
run status v5. Live selective recovery selects the composite review artifact v3
and composite run manifest v4 pair, support index v6, selective recovery v2,
receipt v3, and requirements-read v2. Redacted exports use export manifest v2.

The seven observation reads emit one document of their v1 observation schema
under `--output aquarium-json`, and every failure in that mode emits
`mulgae-error.v1`. `mulgae-version-handshake.v1` is the `version --json`
document, which has no `schema` member.
