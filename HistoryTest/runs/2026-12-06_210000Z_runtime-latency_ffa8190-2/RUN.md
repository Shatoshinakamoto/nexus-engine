# 2026-12-06_210000Z_runtime-latency_ffa8190-2 — PC latency round 3: LAT-11 and transposed hsum A/B, tests

- **Date (UTC) / duration:** 2026-12-06T21:00:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ffa81903bef5dd1b6ad16cd3de3aabc78b04cc35 / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

Checks LAT-11 and the runtime-methods transposed hsum on the 12-core PC

## How it was run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1047, failed 0, skipped 7.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

Tests pass and LAT-11 wins; transposed hsum slows single-token decode on this CPU (12-29%), reported to the runtime-methods thread

## How to reproduce

Check out commit `ffa81903bef5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/report.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_210000Z_runtime-latency_ffa8190-2`
