# 2026-12-26_182047Z_library_e5f1ee5 — Open library after merging main: unit, lint, desktop and docs checks

- **Date (UTC) / duration:** 2026-12-26T18:20:47Z / 633.7 s
- **Requested by / task or thread:** thread: Build a public book and dataset library
- **Commit / branch / PR:** e5f1ee5564cdbd7442180430a0020518ebb17770 / 591
- **Area / components under test:** library (unit test)
- **Machine:** cloud container

## What was tested and why

Local replay of the checks the change touches after merging 25 commits of main (conflicts in mock.ts imports, roadmap, census, parity fixtures; LONG_ACTIONS size).

## How it was run

Same scratch script as the earlier check runs, cloud container, debug info off as in CI.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 810, failed 0, skipped 0 (tests); exit code 1; duration 633.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `e5f1ee5564cd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_182047Z_library_e5f1ee5`
