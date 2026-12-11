# 2026-12-11_083458Z_runtime_6b880db — MDC-9 GET /v1/nexus/gpu/placement advisory endpoint

- **Date (UTC) / duration:** 2026-12-11T08:34:58Z / not recorded
- **Requested by / task or thread:** owner: MDC-9 execution wiring follow-up
- **Commit / branch / PR:** 6b880db9b0a8edd5c810c11380158158826027d3 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** CI runner

## What was tested and why

Added read-only GET /v1/nexus/gpu/placement returning the device inventory plus each mounted engine's advisory PlacementRoutingReport (execution_consumed:false, planning-only, no device created, no GPU work).

## How it was run

cargo check -p nexus-runtime --bin nexus-runtime; cargo test -p nexus-runtime --lib -- server::tests; cargo test -p nexus-runtime --lib.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

cargo check exit 0. server tests: 46 passed; 0 failed. Full lib: 1180 passed; 0 failed; 7 ignored.

passed 1180, failed 0, skipped 7.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cargo test -p nexus-runtime --lib -- server::tests

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-11_083458Z_runtime_6b880db`
