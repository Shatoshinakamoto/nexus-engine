# 2026-12-11_064911Z_runtime_bd1771b — MDC-9 helper follow-up: MoE expert-heat + replica placement, 19 placement tests pass

- **Date (UTC) / duration:** 2026-12-11T06:49:11Z / 1.0 s
- **Requested by / task or thread:** claude (NEXUS project)
- **Commit / branch / PR:** bd1771b09 / main
- **Area / components under test:** runtime (unit test)
- **Machine:** other

## What was tested and why

Verification for the MDC-9 helper follow-up in crates/nexus-runtime/src/placement.rs: two new pure planning helpers, plan_expert_placement (MoE experts by heat) and plan_replicas (whole-model replicas on other eligible GPUs). Tests cover placement policy only; no device created, no GPU work.

## How it was run

cargo test -p nexus-runtime --lib -- placement

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

19 passed; 0 failed; 0 ignored; 0 measured; 1165 filtered out; finished in 0.27s (exit 0). Includes 5 new helper tests: expert heat (hottest on fastest eligible GPU, display/ineligible refused, non-finite/empty), replicas (other eligible GPUs only, display/ineligible refused).

passed 19, failed 0, skipped 0; duration 1.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

All new tests pass; no failures.

## How to reproduce

cd D:/Github/nexus-engine && cargo test -p nexus-runtime --lib -- placement

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-11_064911Z_runtime_bd1771b`
