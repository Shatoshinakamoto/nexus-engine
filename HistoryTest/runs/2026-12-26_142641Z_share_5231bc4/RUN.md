# 2026-12-26_142641Z_share_5231bc4 — Share, bench and distillation record readers (CSH-28, 47, 50, 54, 57)

- **Date (UTC) / duration:** 2026-12-26T14:26:41Z / 34.3 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 5231bc4f6e2bd2c4554a82cc3466526f9d3eea45 / claude/project-thread-1v2ag8
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

Every test of nexus-share, nexus-bench and nexus-distil: signed listings, index filters, votes, test records and their readers.

## How it was run

cargo test, dev profile, pinned compiler.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are read from the test summaries in the log.

passed 333, failed 0, skipped 0 (tests); exit code 0; duration 34.3 s.

## Failures and analysis

See the log; the run is marked fail when a test fails.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --locked -p nexus-share -p nexus-bench -p nexus-distil

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142641Z_share_5231bc4`
