# 2026-12-07_223936Z_p2pg-stage_37dc0fb — P2PG stage tests with run-time PKI

- **Date (UTC) / duration:** 2026-12-07T22:39:36Z / 0.5 s
- **Requested by / task or thread:** thread: Restructure P2P-AI network for NEXUS nodes
- **Commit / branch / PR:** 37dc0fbe860e2657ef3531af54d1ef01e55163e9 (plus uncommitted changes) / not recorded
- **Area / components under test:** p2pg-stage (unit test)
- **Machine:** cloud container

## What was tested and why

tests/p2pg_stage.rs after the committed test keys were replaced by an rcgen PKI made at run time

## How it was run

cargo test -p nexus-runtime --test p2pg_stage

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --test p2pg_stage

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_223936Z_p2pg-stage_37dc0fb`
