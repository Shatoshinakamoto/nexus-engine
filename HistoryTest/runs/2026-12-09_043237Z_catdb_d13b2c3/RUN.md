# 2026-12-09_043237Z_catdb_d13b2c3 — LRN-3/4/6/11: lessons + HistoryTest import + families + explain/time travel/views (nexus-catdb) and proxy Failure Memory

- **Date (UTC) / duration:** 2026-12-09T04:32:37Z / 155.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d13b2c34c740cd8a796eba3574038167db908069 (plus uncommitted changes) / not recorded
- **Area / components under test:** catdb (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-catdb all tests (lessons, insights, dbrt export, contracts) and nexus-proxy failure tests incl. failure_lessons_tests (blocked call carries known fix, success verifies lesson)

## How it was run

cargo test -p nexus-catdb; cargo test -p nexus-proxy --lib failure

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 36, failed 0, skipped 0 (tests); exit code 0; duration 155.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_INCREMENTAL=0 cargo test -p nexus-catdb && CARGO_INCREMENTAL=0 cargo test -p nexus-proxy --lib failure

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_043237Z_catdb_d13b2c3`
