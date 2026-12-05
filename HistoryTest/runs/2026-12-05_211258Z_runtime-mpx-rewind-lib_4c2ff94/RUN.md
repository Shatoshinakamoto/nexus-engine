# 2026-12-05_211258Z_runtime-mpx-rewind-lib_4c2ff94 — nexus-runtime library tests after MPX-11

- **Date (UTC) / duration:** 2026-12-05T21:12:58Z / 93.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4c2ff94f / not recorded
- **Area / components under test:** runtime-mpx-rewind-lib (unit test)
- **Machine:** cloud container

## What was tested and why

Whole nexus-runtime library test suite

## How it was run

cargo test -p nexus-runtime --lib --no-fail-fast

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 917, failed 1, skipped 4 (tests); exit code 101; duration 93.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `4c2ff94f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_211258Z_runtime-mpx-rewind-lib_4c2ff94`
