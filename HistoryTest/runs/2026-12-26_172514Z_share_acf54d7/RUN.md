# 2026-12-26_172514Z_share_acf54d7 — Hub library: all tests

- **Date (UTC) / duration:** 2026-12-26T17:25:14Z / 48.7 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** acf54d76ff893257d4a69b0559a55fddac168bac / claude/project-thread-1v2ag8
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

CSH-34, CSH-49, CSH-53, CSH-55

## How it was run

cargo test, debug build

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 101; duration 48.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

cargo test --locked -p nexus-share

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_172514Z_share_acf54d7`
