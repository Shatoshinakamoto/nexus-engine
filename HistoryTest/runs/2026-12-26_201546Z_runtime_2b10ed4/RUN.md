# 2026-12-26_201546Z_runtime_2b10ed4 — The seven runtime test programs again, with 19 GB of free disk

- **Date (UTC) / duration:** 2026-12-26T20:15:46Z / not recorded
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 2b10ed4d0030b0796bb2a355c2f74e2c89fbc74f / claude/project-thread-1v2ag8
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

The seven test programs with the 27 tests that had failed for lack of free disk.

## How it was run

Same code and settings, after a clean-up of build files. Two tries with 12 and 14 GB free had failed for the same reason.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 105, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

the command in command.txt, with 16 GB of free disk or more

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ws-redo.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_201546Z_runtime_2b10ed4`
