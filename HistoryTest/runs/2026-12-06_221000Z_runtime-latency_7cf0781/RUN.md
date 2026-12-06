# 2026-12-06_221000Z_runtime-latency_7cf0781 — PC decode re-check of exact hsum variants 0/1/rows

- **Date (UTC) / duration:** 2026-12-06T22:10:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7cf0781de821dfea3c79e6311404bb4f04547d7a / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

Decides the default of NEXUS_EXACT_TRANSPOSED_HSUM for decode on the 5900X

## How it was run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 54, failed 0, skipped 1.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `7cf0781de821` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/report.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_221000Z_runtime-latency_7cf0781`
