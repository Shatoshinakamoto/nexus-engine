# 2026-12-21_103003Z_runtime-image-regress_d3b3a20 — Image and video unit tests after the DDIM resume refactor (NXDB-41-3)

- **Date (UTC) / duration:** 2026-12-21T10:30:03Z / 0.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d3b3a2082dd039234258a56a292254962acfe95d (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-image-regress (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-runtime lib tests whose names contain image_ or video_zero, after run_steps/generate_resumed were added

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 0.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `d3b3a2082dd0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_103003Z_runtime-image-regress_d3b3a20`
