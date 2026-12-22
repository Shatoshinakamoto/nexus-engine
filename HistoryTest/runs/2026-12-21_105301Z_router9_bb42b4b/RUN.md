# 2026-12-21_105301Z_router9_bb42b4b — NSR-40..42 network provider: selector headers, config rules, bench network models

- **Date (UTC) / duration:** 2026-12-21T10:53:01Z / 8.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** bb42b4b257a6affb25f9a43f9fe130e3daa8573b (plus uncommitted changes) / not recorded
- **Area / components under test:** router9 (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-router9 lib + integration tests incl. new tests/nsr40_network.rs and p2p.rs unit tests (selector -> X-P2P-* headers, hostile selectors refused before sending, pool refuses network models)

## How it was run

cargo test -p nexus-router9 --no-fail-fast

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 65, failed 0, skipped 0 (tests); exit code 0; duration 8.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-router9 --no-fail-fast

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_105301Z_router9_bb42b4b`
