# 2026-12-11_081529Z_runtime_4126a97 — MDC-9 server inspect exposes placement_routing advisory report

- **Date (UTC) / duration:** 2026-12-11T08:15:29Z / not recorded
- **Requested by / task or thread:** owner: MDC-9 execution wiring follow-up
- **Commit / branch / PR:** 4126a977812660e5505bbc5b5365aebd25573f46 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** CI runner

## What was tested and why

Exposed PlacementRoutingReport as placement_routing in GET /v1/nexus/models/inspect for nxm-v2/dbrt/nexus-v1 tier-plan responses (advisory; no device creation, no routing change).

## How it was run

cargo check -p nexus-runtime --bin nexus-runtime; cargo test -p nexus-runtime --lib -- placement.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

cargo check exit 0. placement filter: 22 passed; 0 failed; 1165 filtered out (0.30 s). No GPU device created.

passed 22, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cargo test -p nexus-runtime --lib -- placement

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-11_081529Z_runtime_4126a97`
