# 2026-12-27_013739Z_media-tools_29fc2f9 — E2E tiers and root npm test on the first joint merge

- **Date (UTC) / duration:** 2026-12-27T01:37:39Z / 84.1 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 29fc2f91b4453fb1b262023ac8ec265b735146f6 / claude/project-thread-teq3go
- **Area / components under test:** media-tools (e2e test)
- **Machine:** cloud container

## What was tested and why

All four E2E tiers against the release binaries, and the root build and tests

## How it was run

npm build and test, then tests/e2e/run_e2e.py --tier 1..4

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 34, failed 0, skipped 0 (tests); exit code 0; duration 84.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `29fc2f91b445` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_013739Z_media-tools_29fc2f9`
