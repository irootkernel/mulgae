# Testing Mulgae

## Contract

Mulgae is enrolled in `aquarium-test-contract/v1` with the `make` profile. The root `Makefile` is the executable testing authority. This document records its two-axis stage mapping, strict network/provider boundaries, Gaori integration, and legacy framework waiver. For detailed contributor verification workflows, shared test fixtures, and measured stage baselines, see [`docs/implementation-tips/README.md#local-checks`](docs/implementation-tips/README.md#local-checks) and [`docs/implementation-tips/development-verification.md`](docs/implementation-tips/development-verification.md).

## Canonical Commands

| Scope | Command |
|---|---|
| Complete routine development gate | `make test` |
| Prepare (strictly read-only on tracked files) | `make test-prepare` |
| Unit (hermetic, zero network) | `make test-unit` |
| Integration (hermetic, zero network) | `make test-int` |
| End to end (aggregate) | `make test-e2e` |
| End to end (system; `test-e2e-ui` omitted for headless CLI/MCP) | `make test-e2e-system` |
| Epic / initiative closeout and release verification gate (outside `make test`) | `make test-deploy` |
| Deploy integration (hermetic heavy read-cost benchmark; `test-deploy-unit` omitted while empty) | `make test-deploy-int` |
| Deploy end to end (extended live ZCode, live Grok + `herdr-core`, installed MCP clients) | `make test-deploy-e2e` |

`make test` invokes the four routine stage handlers (`test-prepare`, `test-unit`, `test-int`, `test-e2e`) once, serially, in the order shown above and stops on the first failure (`.NOTPARALLEL:` keeps stage ordering deterministic even under `make -j`). Because Mulgae is a headless CLI and STDIO MCP server with no UI surface, `test-e2e-ui` is omitted and `make test-e2e` delegates to `make test-e2e-system`.

`make test-deploy` is the disjoint closeout and release verification gate executed when closing out an epic or initiative and when verifying a version release. It runs heavy, long-running, or multi-provider suites serially in strict `unit` -> `int` -> `e2e` order (`test-deploy-int` -> `test-deploy-e2e`, omitting `test-deploy-unit` while empty) without re-running routine `make test` stages.

Each stage and sub-stage handler emits `[<stage>] completed` only after all checks in that handler succeed.

## Stage Mapping and Network/Provider Boundaries

| Stage | Checks and suites |
|---|---|
| Prepare (`test-prepare`) | Pinned toolchain contract (`test-toolchain`); read-only `make fmt-check` (`gofmt -l`); `go mod verify`; `golangci-lint run --allow-parallel-runners ./...`; default `go vet ./...` plus all 10 build-tagged `go vet` configurations (`liveprovider`, `live_herdr`, `live_e2e`, `live_e2e live_grok`, `releasecheck`, `mcpclientcheck`, `mcpclientcheck requirementsclientcheck`, `vm_qualification`, `haepari_evidence`, `readcost`); `internal/architecture` mechanical guardrails (dependency direction, test-tier naming/placement, `Makefile` <-> `.gaori/tester.yaml` target parity and aggregate timeout hierarchy, embedded-asset `CHECKSUMS.sha256` drift, and Markdown relative-link/`#heading-anchor` integrity) |
| Unit (`test-unit`) | Strict network-free (`NO_NETWORK_ENV`), package-serialized (`-p 1`), race-enabled, uncached tests across all packages excluding `internal/architecture` and `^TestIntegration` |
| Integration (`test-int`) | Strict network-free (`NO_NETWORK_ENV`), active-package-filtered, package-serialized (`-p 1 -parallel 8`), race-enabled, uncached `^TestIntegration` suites across 8 internal packages and `./test/integration/{releasefixture,recovery,qualification,cockpit}` using shared immutable schemas and fake-provider binaries |
| End to end (`test-e2e` -> `test-e2e-system`) | Production binary installation and isolated 9-scenario binary-fixture verification (`test-binary-fixture`), VM host/guest contract and driver compilation checks (`test-vm-contract`, `test-vm-driver-compile`), core live two-role ZCode review (`TestE2EZCodeGrokReviewAggregation`), live Haepari review-coordination controller lifecycle (`TestLiveReviewCoordinationPreparesAndCleansController`), and independent live ZCode capability certification (`TestLiveZCodeCapability` plus failure-evidence screening controls) |
| Deploy integration (`test-deploy-int`) | Strict network-free (`NO_NETWORK_ENV`), scrubbed-ambient-env cockpit read-cost campaign (`TestReadCostMeasurement` under `-tags=readcost` in `./test/e2e`, exercising 1,120+ synthetic runs and 1,000-session lineage hops against `SharedBinary`, `haeparifixture`, and fake ZCode) |
| Deploy end to end (`test-deploy-e2e`) | Extended live ZCode certification (`test-zcode-extended`: `TestE2EZCodeIndexRequirementsInheritSessionSettings` and `TestE2EZCodeArtistAndSyntheticHeartbeat`), live Grok and isolated `herdr-core` terminal-runtime campaign (`test-grok`, including `test-herdr`, `TestLiveGrokCapability`, and `TestE2EGrokReleaseBinaryReview`), and installed Codex/Claude MCP client registration verification (`test-mcp-clients`) |

Boundary and placement rules:

- **Read-only Prepare:** `make test-prepare` never mutates tracked source or generated asset files (`make fmt-check` and `TestEmbeddedAssetChecksumDrift` verify formatting and checksums without writing; run `make generate` and `make fmt` explicitly when updating canonical assets or formatting Go files).
- **Hermetic Unit and Integration (`test-unit`, `test-int`, `test-deploy-int`):** Unit and integration stages must never perform external network calls or contact live LLM providers. `Makefile` enforces `NO_NETWORK_ENV` (`GOPROXY=off GOSUMDB=off GIT_TERMINAL_PROMPT=0 GIT_ALLOW_PROTOCOL=file`) on all three targets.
- **Essential live E2E vs. heavy Deploy E2E (`test-e2e-system` vs. `test-deploy-e2e`):** E2E is the boundary permitted to cross real system, desktop-bundle, terminal-runtime, and live LLM provider boundaries. `make test-e2e-system` verifies production binary installation, VM contracts, live Haepari coordination, ZCode capability, and one core live two-role (`logic` + `security`) ZCode review on original source markers, while heavier multi-scenario ZCode reviews, live Grok + `herdr-core` reviews, and external MCP client checks run in `make test-deploy-e2e`. When `MULGAE_TEST_INSTALLED_BINARY` is supplied inside a sealed UTM macOS guest (`test/vm/guest.py`), `test-e2e-system` executes the full sealed-binary `^Test(E2E|Live)` ZCode suite against that admitted binary.
- **Execution weight, not offline/online:** `make test-deploy` membership is determined by execution weight, duration, and development-loop cadence—never an offline versus online split (`test-deploy-int` is 100% offline, while `test-e2e-system` exercises essential live ZCode connectivity). No `test-offline` target exists.

## Test Frameworks

| Language and layer | Framework | Manifest and lock evidence | Runner | Waiver |
|---|---|---|---|---|
| Go unit (`test-unit`, `internal/architecture`) | Standard library `testing` | `go.mod`, `go.sum`, and existing `*_test.go` suites | `./dev go test -p 1 -race -count=1` | `MULGAE-AQTEST-009-001` |
| Go integration (`test-int`, `test-deploy-int`) | Standard library `testing` | `go.mod`, `go.sum`, `internal/**` and `test/integration/**` | `./dev go test -p 1 -parallel 8 -race -count=1` (`-tags=readcost` for `test-deploy-int`) | `MULGAE-AQTEST-009-001` |
| Python toolchain & VM contracts (`test-toolchain`, `test-vm-contract`) | Standard library `unittest` | `tools/toolchains.env` (stdlib-only Python pin) | `./dev python -B` | None |
| Go E2E & live provider harnesses (`test-e2e-system`, `test-deploy-e2e`) | Standard library `testing` driving exact release-stamped binaries and real provider/client surfaces | `internal/releasecheck`, `internal/adapters/{providercli,herdr}`, `internal/mcpclientcheck`, `test/e2e` | `./dev go test -count=1` with owning build tags | None |

## Gaori Mapping

`.gaori/tester.yaml` maps canonical Make targets for bounded evidence compression while preserving each wrapped command's authoritative exit code. `TestGaoriTesterYAMLContractAndTimeoutHierarchy` in `internal/architecture` mechanically verifies target existence and aggregate timeout ceilings (`full >= prepare + unit + int + e2e`, `e2e >= e2e-system >= binary-fixture`, `deploy >= deploy-int + deploy-e2e`, and `deploy-e2e >= zcode-extended + grok + mcp-clients`):

| Command ID | Wrapped command | Parser | Timeout |
|---|---|---|---:|
| `prepare` | `make test-prepare` | `generic` | `3,600s` |
| `unit` | `make test-unit` | `go-test` | `6,000s` |
| `int` | `make test-int` | `go-test` | `6,000s` |
| `binary-fixture` | `make test-binary-fixture` | `generic` | `1,800s` |
| `e2e-system` | `make test-e2e-system` | `generic` | `7,200s` |
| `e2e` | `make test-e2e` | `generic` | `7,200s` |
| `full` | `make test` | `generic` | `25,200s` |
| `zcode-extended` | `make test-zcode-extended` | `go-test` | `7,200s` |
| `grok` | `make test-grok` | `go-test` | `6,000s` |
| `mcp-clients` | `make test-mcp-clients` | `go-test` | `1,800s` |
| `deploy-int` | `make test-deploy-int` | `go-test` | `3,600s` |
| `deploy-e2e` | `make test-deploy-e2e` | `generic` | `15,000s` |
| `deploy` | `make test-deploy` | `generic` | `18,600s` |
| `diff-check` | `git diff --check` | `generic` | `60s` |

## E2E and Deploy Environment

- **Platform and toolchains:** Native Apple Silicon macOS (`darwin/arm64`) with the exact Go, historical-rebuild Go, and Python versions declared in `tools/toolchains.env` (see [`docs/implementation-tips/toolchains.md`](docs/implementation-tips/toolchains.md)). Missing runtimes or prerequisites fail closed without silent `.Skip(`.
- **Host isolation:** `test-binary-fixture` installs into a guarded mode-`0700` temporary `GOBIN` and runs its 9 black-box fixture scenarios against a `buildNativeHomeOverride`-bound binary so the operator's real `$HOME` is never read. Live ZCode and Grok scenarios allocate isolated mode-`0700` Git repositories, preserve credential- and prose-screened scenario directories on failure (`DF-037`), and leave active user projects and the operator's `default` `herdr-core` daemon untouched.
- **Sealed VM qualification:** Dedicated UTM macOS guest qualification (`make test-vm`, `make test-vm-guest`) remains a separately authorized external harness documented in [`test/vm/README.md`](test/vm/README.md).

## Legacy Waivers

### MULGAE-AQTEST-009-001

- **Rule:** `AQTEST-009`
- **Scope:** The pre-existing Go standard-library `testing` unit and integration layers (`internal/**` and `test/integration/**`), including subsequent tests added within those layers.
- **Equivalence evidence:** The suites enforce package dependency boundaries, race-instrumented unit and hermetic multi-component integration (`-p 1 -race -count=1`), shared immutable JSON Schema and fake-provider fixtures, deterministic failure-precedence matrices, and historical artifact-corpus verification through the canonical Make entrypoints.
- **Migration risk:** Migrating 50+ established Go packages to Ginkgo v2 and Gomega would introduce high-churn mechanical diffs across security- and wire-compatibility-sensitive assertions without adding behavioral coverage.
- **Approval:** Approved under the unified Aquarium two-axis test rollout.
