# 2026-12-08_193437Z_runtime-mpx-real_33249fe — MPX-3 context update on a larger model (Gemma 4 E2B)

- **Date (UTC) / duration:** 2026-12-08T19:34:37Z / 511.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 33249fe9e70fbeaab277aed758d0d248a3737eed (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-mpx-real (e2e test)
- **Machine:** cloud container

## What was tested and why

MPX-3 row said larger models not measured: follow-up, boundary inject and two context updates (END after 12; semicolons) on Gemma 4 E2B-it Q4_0, loaded natively

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 511.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `33249fe9e70f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_193437Z_runtime-mpx-real_33249fe`
