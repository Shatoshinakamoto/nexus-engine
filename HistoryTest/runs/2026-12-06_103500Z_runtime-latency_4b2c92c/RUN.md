# 2026-12-06_103500Z_runtime-latency_4b2c92c — PC latency round 2: A/B of LAT-21/22/8, served pacing, LAT-10 prototype, lib + race tests

- **Date (UTC) / duration:** 2026-12-06T10:35:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4b2c92cfc4bcba213e0f09fd03c00b602465910c / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

Confirms round-2 defaults on the 8-core PC and re-runs the race-prone batched tests

## How it was run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1036, failed 0, skipped 8.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `4b2c92cfc4bc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/report.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_103500Z_runtime-latency_4b2c92c`
