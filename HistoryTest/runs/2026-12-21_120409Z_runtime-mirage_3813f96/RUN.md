# 2026-12-21_120409Z_runtime-mirage_3813f96 — PC-MRG-1 native half with the repo fixtures

- **Date (UTC) / duration:** 2026-12-21T12:04:09Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3813f965aa8221d7e6f894a804167f8310de23c3 / not recorded
- **Area / components under test:** runtime-mirage (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

NEXUS vision engine on Windows against stored official output, three pictures.

## How it was run

nexus-mirage describe --engine native, compare_native.py.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

synth1 6/6, gray 2/3, COCO 5/9: equal to the cloud. Official engine not run.

passed 13, failed 5, skipped 1.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

Mirage PC rows.

## How to reproduce

Check out commit `3813f965aa82` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mrg1b.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_120409Z_runtime-mirage_3813f96`
