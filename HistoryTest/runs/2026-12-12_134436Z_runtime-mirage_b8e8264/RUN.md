# 2026-12-12_134436Z_runtime-mirage_b8e8264 — PC-MRG-6 Mirage HTTP route on Windows (native part)

- **Date (UTC) / duration:** 2026-12-12T13:44:36Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** b8e8264d7 / not recorded
- **Area / components under test:** runtime-mirage (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

POST /v1/nexus/vision/mirage.

## How it was run

scripts/research/mirage/route_check.sh from Git Bash with python3 mapped to python.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

9 of 9 pass.

passed 9, failed 0, skipped 1.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

All native route checks pass; the official half is open.

## How to reproduce

Check out commit `b8e8264d7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/route.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134436Z_runtime-mirage_b8e8264`
