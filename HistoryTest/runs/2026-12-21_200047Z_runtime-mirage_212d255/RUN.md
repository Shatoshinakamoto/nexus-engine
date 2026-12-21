# 2026-12-21_200047Z_runtime-mirage_212d255 — PC-MRG-7: official Mirage object count against its options

- **Date (UTC) / duration:** 2026-12-21T20:00:47Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 212d255f6b10c114af53fb2fdbc0d7a53498c9bb / not recorded
- **Area / components under test:** runtime-mirage (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

max_objects, nms and conf on two screenshots.

## How it was run

cactus-compute 4.3.1, engine 4.2.2, offline; counts and scores only.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

max_objects 64 and nms true or false change nothing (5 and 9 objects). conf 0.2 gives 31 and 36 objects, including new ones that score above the default results. max_objects 1 gives 1 and 0.

passed 2, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Find why the official engine returns fewer objects.

## How to reproduce

Check out commit `212d255f6b10` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mrg7.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_200047Z_runtime-mirage_212d255`
