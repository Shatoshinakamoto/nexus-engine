# 2026-12-26_202428Z_share_0ebef1f — Hub gate with the terminal commands

- **Date (UTC) / duration:** 2026-12-26T20:24:28Z / 42.7 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 0ebef1f00a6ea34d810fda730ff3ae9632868974 (plus uncommitted changes) / claude/project-thread-1v2ag8
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

Two real runtimes, a real hub and the built nexus program; 20 checks on the new commands

## How it was run

see command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 137, failed 0, skipped 0 (packages); exit code 0; duration 42.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

the command in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_202428Z_share_0ebef1f`
