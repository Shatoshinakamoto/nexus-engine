# 2026-12-11_075906Z_runtime_01bf96c — MDC-9 advisory execution wiring: PlacementRoutingReport + engine/CLI accessors

- **Date (UTC) / duration:** 2026-12-11T07:59:06Z / not recorded
- **Requested by / task or thread:** owner: MDC-9 execution wiring
- **Commit / branch / PR:** 01bf96cbdfa21eb4ba4d1738c5f705fe6edd3acc (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** CI runner

## What was tested and why

MDC-9 execution wiring: consumed the computed PlacementPlan into engine/CLI accessors and an advisory routing report. No GPU device is created and no GPU work runs; legacy tier assignments and single-tensor gpu_q8 remain authoritative.

## How it was run

cargo test -p nexus-runtime --lib -- placement; cargo test -p nexus-runtime --lib; cargo check -p nexus-runtime --all-targets. Add 3 routing_report unit tests plus a strengthened cpu_only_fixture assertion.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

placement filter: 22 passed; 0 failed; 1165 filtered out (0.30 s). Full lib suite: 1180 passed; 0 failed; 7 ignored (7.15 s). cargo check -p nexus-runtime --all-targets: exit 0 (3 pre-existing dead-code warnings). No display glitch; no GPU device created.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-11_075906Z_runtime_01bf96c`
