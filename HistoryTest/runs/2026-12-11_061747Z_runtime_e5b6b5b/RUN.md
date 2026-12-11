# 2026-12-11_061747Z_runtime_e5b6b5b — MDC-9: MoE expert-heat placement helper (planning-only)

- **Date (UTC) / duration:** 2026-12-11T06:17:47Z / not recorded
- **Requested by / task or thread:** owner goal session
- **Commit / branch / PR:** e5b6b5b59e1c77ef72fef05c8a360f4be2634f80 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Added placement::plan_expert_placement(devices, expert_bytes, expert_heat) to place hottest experts first on fastest eligible non-display GPUs with CPU fallback (saturating, non-finite heat handled). Planning-only; no device created, no execution wiring.

## How it was run

cargo test -p nexus-runtime --lib -- placement

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

17 passed; 0 failed; 1165 filtered out.

passed 17, failed 0, skipped 0.

## Failures and analysis

none

## Verdict: pass

All placement tests pass including 3 new expert-heat cases.

## How to reproduce

cd D:/Github/nexus-engine; cargo test -p nexus-runtime --lib -- placement

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-11_061747Z_runtime_e5b6b5b`
