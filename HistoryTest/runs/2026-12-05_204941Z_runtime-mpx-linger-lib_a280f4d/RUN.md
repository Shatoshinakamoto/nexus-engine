# 2026-12-05_204941Z_runtime-mpx-linger-lib_a280f4d — nexus-runtime library tests after MPX-10

- **Date (UTC) / duration:** 2026-12-05T20:49:41Z / 98.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a280f4d92d877d20d236e009ea5196ab3c78ac88 / not recorded
- **Area / components under test:** runtime-mpx-linger-lib (unit test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime lib unit tests incl. linger store

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 917, failed 1, skipped 4 (tests); exit code 101; duration 98.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `a280f4d92d87` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_204941Z_runtime-mpx-linger-lib_a280f4d`
