# 2026-12-08_050500Z_unx-run25-arbiter_736801d — UNX-RUN-25 memory arbiter wired into real engine loads

- **Date (UTC) / duration:** 2026-12-08T05:05:00Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 736801d5d82f77e28f66714ec76fd3586a828d8c / not recorded
- **Area / components under test:** unx-run25-arbiter (integration test)
- **Machine:** cloud container

## What was tested and why

The memory arbiter now admits, evicts and refuses real engine loads once a cpu ceiling is set (pre-load fit check by file size, post-load reservation of the engine RAM estimate, LRU unload of idle engines, in-use engines never victims, unloads release).

## How it was run

cargo test -p nexus-runtime --test memory_arbiter_engine_loads --test residency_budget --test load_singleflight --test direct_load; --test runtime_integration memory_arbiter; python3 -I scripts/verify-run25-requirements.py (cloud 4 vCPU, synthetic .nexus engines; lib suite 1108 passed run separately).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

memory_arbiter_engine_loads 4/4, residency_budget 3/3, load_singleflight 2/2, direct_load 14/14, live route 1/1, verify-run25 11/11; lib 1108 passed 0 failed 5 ignored.

passed 35, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

All arbiter wiring tests pass on real engines; existing residency and load tests unchanged.

## How to reproduce

CARGO_PROFILE_DEV_DEBUG=0 cargo test -p nexus-runtime --test memory_arbiter_engine_loads

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/log.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_050500Z_unx-run25-arbiter_736801d`
