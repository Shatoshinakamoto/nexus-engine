# 2026-12-05_212802Z_runtime-mpx-authors-lib_63c4a04 — nexus-runtime library tests after MPX-12

- **Date (UTC) / duration:** 2026-12-05T21:28:02Z / 20.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 63c4a04f / not recorded
- **Area / components under test:** runtime-mpx-authors-lib (unit test)
- **Machine:** cloud container

## What was tested and why

Whole nexus-runtime library test suite (includes authors.rs unit tests)

## How it was run

cargo test -p nexus-runtime --lib --no-fail-fast

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 920, failed 0, skipped 4 (tests); exit code 0; duration 20.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `63c4a04f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_212802Z_runtime-mpx-authors-lib_63c4a04`
