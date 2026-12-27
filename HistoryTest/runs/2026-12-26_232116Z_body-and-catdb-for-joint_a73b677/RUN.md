# 2026-12-26_232116Z_body-and-catdb-for-joint_a73b677 — Embodied, category and site databases after merging main again

- **Date (UTC) / duration:** 2026-12-26T23:21:16Z / 207.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a73b677eb6397d477bdc7a5714b96795dd1cef45 / not recorded
- **Area / components under test:** body-and-catdb-for-joint (unit test)
- **Machine:** cloud container

## What was tested and why

The same crates again, with main up to pull request 589 merged in, before they join the joint run.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 700, failed 0, skipped 0 (tests); exit code 0; duration 207.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a73b677eb639` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_232116Z_body-and-catdb-for-joint_a73b677`
