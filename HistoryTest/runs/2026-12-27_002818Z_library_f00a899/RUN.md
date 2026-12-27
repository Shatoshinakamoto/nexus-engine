# 2026-12-27_002818Z_library_f00a899 — Open library after second merge of main: unit, lint, desktop and docs checks

- **Date (UTC) / duration:** 2026-12-27T00:28:18Z / 492.4 s
- **Requested by / task or thread:** thread: Build a public book and dataset library
- **Commit / branch / PR:** f00a8992445b58e6dd29a093be4ffb32f5e6c297 / 591
- **Area / components under test:** library (unit test)
- **Machine:** cloud container

## What was tested and why

Local replay of the checks the change touches after merging 37 more commits of main (conflicts in desktop action counts, roadmap, census, parity fixtures).

## How it was run

Same scratch script as the earlier check runs, cloud container, debug info off as in CI.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 833, failed 0, skipped 0 (tests); exit code 0; duration 492.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f00a8992445b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_002818Z_library_f00a899`
