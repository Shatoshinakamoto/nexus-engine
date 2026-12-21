# 2026-12-21_193944Z_runtime-mirage_961fb4a — PC-MRG-3: five own pictures, NEXUS Mirage beside the official engine

- **Date (UTC) / duration:** 2026-12-21T19:39:44Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 961fb4a498ebf952c8b1bdfaa406d1d346514db1 / not recorded
- **Area / components under test:** runtime-mirage (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Screenshots supplied by the owner, both engines, compared with compare_native.py.

## How it was run

describe --engine both --masks polygons, numbers-only summary.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Strict 14/70; object boxes with IoU 0.5 or more 31/39, text boxes 23/31. NEXUS reports many more objects on three pictures: 25 vs 5, 40 vs 9 and 26 vs 9.

passed 14, failed 56, skipped 0.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

Open Mirage row; screenshots instead of camera photos at the owner's request.

## How to reproduce

Check out commit `961fb4a498eb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mrg3.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_193944Z_runtime-mirage_961fb4a`
