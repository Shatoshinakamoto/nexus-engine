# 2026-12-21_110619Z_runtime-mirage_1ffd14d — PC-MRG-1 native half: Mirage on Windows against stored official output

- **Date (UTC) / duration:** 2026-12-21T11:06:19Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1ffd14d2bf294e344dc87caee1e82d5d930bd5eb / not recorded
- **Area / components under test:** runtime-mirage (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

NEXUS vision engine on COCO 231049, compared with the official answers in run 2026-12-12_130531Z.

## How it was run

nexus-mirage describe --engine native, then compare_native.py.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

5 of 9 rows pass the strict mask rule, the same as the cloud run. Official engine not run; synthetic pictures not available.

passed 5, failed 4, skipped 2.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

Mirage PC rows.

## How to reproduce

Check out commit `1ffd14d2bf29` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mrg1-native.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_110619Z_runtime-mirage_1ffd14d`
