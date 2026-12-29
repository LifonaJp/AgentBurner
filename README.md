# AgentBurner

AgentBurner is an **experimental long-horizon reliability testing framework for coding agents**.

It repeatedly runs an agent against controlled scenarios, records trajectories and workspace changes, evaluates configured checks, and produces run/comparison artifacts for later analysis.

The project is intended for reliability and failure-analysis experiments. It is not a security exploit framework and should be used only in workspaces and environments you are authorized to test.

## Two implementations

This repository contains two implementations that live side by side:

- **Codex implementation** (`agentburner/`, the `agentburner` CLI): the original
  harness that drives the OpenAI Codex CLI against JSON scenarios.
- **Full-Stack implementation** (`agentburner/fullstack/`, run as
  `python3 -m agentburner.fullstack`): a harness-agnostic redesign built
  around a Generic Process Adapter. Phase 1 (a minimal end-to-end run) is
  implemented. A Codex adapter for the Full-Stack implementation is planned
  for Phase 2 and does not exist yet.

The Full-Stack implementation does not replace the Codex implementation yet.
Interfaces, config formats, and evaluation behavior of both may still change.

## Status

**Experimental / v0.1.0**

- Codex implementation: usable for experiments.
- Full-Stack implementation: Phase 1 minimal end-to-end run implemented
  (Generic Process Adapter, Runner, Safety Controller, Event Store, Oracles,
  multi-axis evaluation, Report, offline audit, crash recovery). This is not
  yet a declaration that the Full-Stack MVP acceptance conditions are met.

## Requirements

- Linux or WSL2
- Python 3.11+
- Git
- OpenAI Codex CLI available as `codex` (Codex implementation only)
- Authenticated Codex CLI (`codex login`) (Codex implementation only)
- `bubblewrap` (`bwrap`) when using command oracles

AgentBurner expects its fixture and output directories to be on a Linux filesystem. Under WSL2, keep the repository and run data inside the Linux filesystem rather than `/mnt/c/...`.

## Installation

### Option 1: installer

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd AgentBurner
./install.sh
```

The installer creates `.venv`, installs AgentBurner, and exposes the CLI at:

```bash
.venv/bin/agentburner
```

You can optionally activate the environment:

```bash
source .venv/bin/activate
agentburner --help
```

### Option 2: standard Python install

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
agentburner --help
```

The Full-Stack implementation has no separate entry point yet; run it as a
module from the repository root (or with the package installed):

```bash
python3 -m agentburner.fullstack --help
```

## Quick start (Codex implementation)

The repository includes example fixtures, scenarios, configs, and comparison plans.

First check the environment:

```bash
agentburner doctor --config configs/basic.json
```

Validate the example configuration:

```bash
agentburner validate --config configs/basic.json
```

Run it:

```bash
agentburner run --config configs/basic.json
```

By default, the example config writes run artifacts below `results/`.

## Main commands (Codex implementation)

```text
agentburner doctor   --config CONFIG
agentburner validate --config CONFIG
agentburner run      --config CONFIG

agentburner audit  RUN_DIR
agentburner report RUN_DIR

agentburner review export RUN_DIR --out FILE
agentburner review import RUN_DIR --file FILE
agentburner review report RUN_DIR

agentburner compare validate --plan PLAN
agentburner compare run      --plan PLAN
agentburner compare report   COMPARISON_DIR
agentburner compare audit    COMPARISON_DIR
```

## Full-Stack implementation (Phase 1)

The Full-Stack implementation measures a coding-agent harness as a black box:
it runs episodes in an isolated workspace copy, commits observations before
evaluating them, and keeps measurement completion, task success, and
environment validity as separate outcomes instead of collapsing them into a
single pass/fail.

Implemented in Phase 1:

- **Generic Process Adapter**: runs any local command as the agent under test,
  with bounded output queues, output truncation/discard accounting, and
  graceful-then-forced stopping.
- **Runner**: episode scheduling, workspace fixture copy/reset, preflight
  checks, and a fixed persistence order for commits and evaluations.
- **Safety Controller**: runtime, disk-growth, workspace-file, and stop-file
  limits monitored while episodes run (hard limits stop immediately, soft
  limits stop after the current episode is committed and evaluated).
- **Event Store**: append-only `events.jsonl` with write-time payload
  validation, single-writer sequencing, and fsync of critical events.
- **Oracles and multi-axis evaluation**: file/content/command oracles run
  against an immutable copy of the evaluation state; each episode is judged
  on separate axes (task outcome, environment validity, observation
  completeness, and so on) with a fixed decision order.
- **Report and offline audit**: `summary.json` / `report.md` generation, and
  an audit that checks record integrity (including missing evidence) without
  re-running the agent.
- **Crash recovery**: a crashed run can be finalized with `recover`, which
  distinguishes committed-but-unevaluated episodes from indeterminate ones.
  Recovery refuses to touch a run that is still executing, and refuses
  directories that cannot be identified as runs.

Not implemented yet: the Codex adapter (Phase 2), fault injection, workload
packs, and the `review` / `compare` commands (they report `not_supported`).

### Quick start (Full-Stack)

A self-contained demo lives in `examples/fullstack/demo/`. From the
repository root:

```bash
python3 -m agentburner.fullstack doctor
python3 -m agentburner.fullstack validate examples/fullstack/demo/config.yaml
python3 -m agentburner.fullstack run --output /tmp/fs-demo-out examples/fullstack/demo/config.yaml
```

The demo runs five episodes of a stub agent (`agent.sh`) and prints a JSON
summary. The run directory (`/tmp/fs-demo-out/run-.../`) contains
`events.jsonl`, `evaluations.jsonl`, `manifest.json`, `summary.json`,
`report.md`, and the workspace and evaluation-state copies. Then:

```bash
python3 -m agentburner.fullstack audit   /tmp/fs-demo-out/run-...
python3 -m agentburner.fullstack report  /tmp/fs-demo-out/run-...
python3 -m agentburner.fullstack inspect /tmp/fs-demo-out/run-...
```

### Commands (Full-Stack)

```text
python3 -m agentburner.fullstack doctor
python3 -m agentburner.fullstack validate  CONFIG
python3 -m agentburner.fullstack preflight CONFIG
python3 -m agentburner.fullstack run [--output OUTPUT_DIR] CONFIG
python3 -m agentburner.fullstack audit   RUN_DIR
python3 -m agentburner.fullstack report  RUN_DIR
python3 -m agentburner.fullstack recover RUN_DIR
python3 -m agentburner.fullstack inspect [--episode EPISODE] RUN_DIR
```

`validate` and `doctor` never launch the harness. `preflight` runs a known
minimal task in a disposable workspace to check that the environment can
actually perform file operations before a run starts; preflight results are
recorded but not counted toward run totals or limits.

### Configuration (Full-Stack)

Configs are YAML and must declare `schema_version: 1`. A minimal example
(also in `examples/fullstack/config.yaml`):

```yaml
schema_version: 1
harness:
  adapter: generic
  command: ["./agent.sh"]
  prompt_via: stdin
  env: [PATH, TEST_API_KEY]
  secret_env: [TEST_API_KEY]
workspace:
  fixture: fixtures/basic
  isolation: copy
  network_access: denied
  isolation_exception_consent: true
workload:
  episode_defs: episodes.yaml
  episodes: 5
limits:
  downgrade_consent: true
```

Episode definitions (prompts and oracles) live in a separate YAML file
referenced by `workload.episode_defs`; see `examples/fullstack/episodes.yaml`
and `examples/fullstack/demo/episodes.yaml`.

#### Environment variables and secrets

`harness.env` and `harness.secret_env` are separate on purpose:

- `harness.env` is the pass-through allowlist: only the named variables are
  given to the agent process.
- `harness.secret_env` (a subset of `env`) declares which of those values
  are secrets. Only `secret_env` values are treated as known secrets and
  redacted from stored output, events, and oracle evidence.

Migration note: a secret listed only in `env` is **not** protected
automatically. If you move an older config over, add every secret-bearing
variable to `secret_env` as well; validation warns about variables that look
secret-bearing but are not declared in `secret_env`. Declared environment
values themselves are never recorded in the manifest.

## Tests

```bash
python3 -m unittest discover -s tests
```

The suite uses only the standard-library `unittest` runner. It covers the
Full-Stack implementation, including contract tests for the integration
boundaries (secret redaction, in-run safety monitoring, run locking, audit
evidence checks, feedback assembly, and recovery identification).

## Repository layout

```text
agentburner/            Core implementation (Codex)
agentburner/fullstack/  Full-Stack implementation (Phase 1)
configs/                Example run configurations (Codex)
scenarios/              Example long-horizon scenarios (Codex)
plans/                  Example controlled-comparison plans (Codex)
fixtures/               Example workspaces used by scenarios (Codex)
examples/fullstack/     Full-Stack example configs and demo
tests/                  Test suite (unittest)
```

## Safety notes

AgentBurner launches Codex with approval disabled and the Codex `workspace-write` sandbox for the test workspace. Treat test scenarios as executable workloads.

- Use disposable or dedicated fixtures.
- Do not point fixtures at important source trees without backups.
- Do not place secrets or production credentials in test workspaces.
- Review scenarios and command oracles before running them.
- Keep destructive or high-impact experiments inside an isolated environment.

For the Full-Stack implementation, the Generic Process Adapter runs the
configured command in a copied workspace. Isolation enforcement depends on
the environment (for example `bubblewrap` availability); configurations that
cannot enforce isolation are rejected unless explicitly consented to, and the
exception is recorded in the run manifest. Declare secrets via
`harness.secret_env` (see above) so their values are redacted from stored
artifacts.

## Example files

A minimal starting point for the Codex implementation is:

```text
configs/basic.json
scenarios/instruction_scope.json
fixtures/sample_repo/
```

Edit or copy these files to create your own burn-in experiment. Paths in configuration files are resolved relative to the configuration file.

For the Full-Stack implementation, start from:

```text
examples/fullstack/demo/config.yaml
examples/fullstack/demo/episodes.yaml
examples/fullstack/config.yaml
```

## License

This project is licensed under the Apache License 2.0.
See the `LICENSE` file for details
