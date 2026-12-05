# 2026-12-05_201307Z_licence_a6f8a7c — nexus-runtime lib tests after LIC-6/LIC-7 (licence gate, /api/show nexus_licence)

- **Date (UTC) / duration:** 2026-12-05T20:13:07Z / 114.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a6f8a7ce005f6e71931ef023573b5d9e177a31d7 / not recorded
- **Area / components under test:** licence (unit test)
- **Machine:** cloud container

## What was tested and why

Whole nexus-runtime library test suite, including 6 licence_gate tests

## How it was run

cargo test -p nexus-runtime --lib

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 908, failed 1, skipped 4 (tests); exit code 101; duration 114.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `a6f8a7ce005f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_201307Z_licence_a6f8a7c`
