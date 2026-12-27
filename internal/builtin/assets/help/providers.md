# Providers

Mulgae supports ZCode and Grok on native Apple Silicon macOS.
Each role runs on exactly one configured provider. Failed providers are
reported with typed reasons; Mulgae does not substitute another provider or
combine opinions as consensus. Independent runs own separate registries and
namespace generations.
Only process-local lanes and publication locks serialize their respective work.

`assets/roles.yaml` supplies init's generation-time role routing defaults.
After initialization, `.mulgae/config.yaml` is the sole shared policy authority.
Machine paths belong to mode-`0600` `.mulgae/local.yaml`.

```bash
mulgae providers --include-unverified --output json
mulgae doctor --output json
```

Doctor uses fixed offline compatibility commands and starts no terminal daemon.
`mulgae review` performs fast offline pre-dispatch route admission (executable,
companion package, version floor, and credential/account readiness) without a
pre-review live LLM turn.
A separate `mulgae heartbeat` requires explicit `--authorize-live-request`
authority and runs the only synthetic live LLM readiness probe.

Live review and extraction use original source reads from a neutral cwd:

- ZCode (`herdr-zcode` `0.2.1` and newer, with ZCode Desktop `4.2.1` and
  newer; pre-`0.2.1` companions fail readiness with
  `provider_cli_version_below_minimum` and pre-`4.2.1` Desktop bundles fail
  with `zcode_application_version_below_minimum`) runs `herdr-zcode` through an
  isolated `herdr-core` terminal. The current Desktop Z.AI Individual Coding
  Plan account supplies the private invocation projection. ZCode supports all
  core text roles and artist.
- Grok (`2.0.25` and newer; Grok `1.x` is retired and fails readiness with
  `provider_cli_version_below_minimum`) runs through an isolated Mulgae-owned
  `herdr-core` terminal runtime (`PaneTTY`, OSC 7501 readiness and turn state)
  inside the mandatory outer Seatbelt guard, with `--no-memory`, a disposable
  `HOME`, a disposable `GROK_HOME` containing only a minimal `requirements.toml`
  (`minimal-disposable-v2`, disabling compat hooks, MCPs, rules, sessions,
  skills, plugins and managed configs) and a mode-`0600` projected `auth.json`
  (never written back), plus one descriptor-anchored, Seatbelt-read-only
  unpacked `agent-host` runtime (`GROK_AGENT_HOST_RUNTIME_DIR` under
  `/private/tmp/mulgae-grok-rt-<uid>/<16hex>/rt`) reused across invocations
  within a namespace lease and drained deterministically on teardown. Tools are
  purpose-scoped: workspace reviews run strictly shell-free
  (`read_file,grep,list_dir,Write`), index and commit reviews add `Bash` under
  the five-control `B-1` Seatbelt and post-`ESRCH` stability/survivor gate, and
  structured extraction and qualification run shell-free (`read_file,Write`).
  Grok supports text roles. Artist assignment fails capability admission.

Both providers read prompts from `0400` files under `<scratch>/input/`.
Mulgae validates the staged report or extraction file and its completion
nonce after verified process-group absence (`ESRCH`). It publishes the accepted
bytes under `result_transport: "stdout"`. Historical transport receipts keep
their stored meaning. Mulgae bounds process lifetime, transport controls and
diagnostic metadata. Complete reports and provider stdout and stderr have no
product byte limit. Provider network, authentication, quota and rate-limit
effects remain the operator's provider outcomes. A new review after a failure
requires authority.
