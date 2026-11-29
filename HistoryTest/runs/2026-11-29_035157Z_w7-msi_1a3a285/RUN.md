# 2026-11-29_035157Z_w7-msi_1a3a285 — MSI install folder with #307: command-line INSTALLDIR overwritten by AppSearch

- **Date (UTC) / duration:** 2026-11-29T03:51:57Z / not recorded
- **Requested by / task or thread:** W7 Windows real-run
- **Commit / branch / PR:** 1a3a2854 / not recorded
- **Area / components under test:** w7-msi (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Not described.

## How it was run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `1a3a2854` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/f17-merged-fix-report.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_035157Z_w7-msi_1a3a285`
