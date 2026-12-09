# 2026-12-09_041349Z_catdb_ee6d939 — LRN-1/LRN-2 experience memory + MCP tools, with catdb and .dbrt regression

- **Date (UTC) / duration:** 2026-12-09T04:13:49Z / 9.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ee6d939189796dbe0ed90f96ae43385a7d0386c5 / not recorded
- **Area / components under test:** catdb (integration test)
- **Machine:** cloud container

## What was tested and why

lessons lifecycle (group by shape, fix, verify, consolidate with raw errors cleared, regression), failure-storm caps, compaction, secret scrubbing checked on the raw file, MCP write tools off by default; plus existing catdb and .dbrt export tests

## How it was run

cargo test -p nexus-catdb

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 28, failed 0, skipped 0 (tests); exit code 0; duration 9.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-catdb

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_041349Z_catdb_ee6d939`
