# 2026-12-27_012923Z_media-tools_29fc2f9 — Keep-list tests again with more free disk

- **Date (UTC) / duration:** 2026-12-27T01:29:23Z / 0.9 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 29fc2f91b4453fb1b262023ac8ec265b735146f6 / claude/project-thread-teq3go
- **Area / components under test:** media-tools (unit test)
- **Machine:** cloud container

## What was tested and why

The five share_keep tests that refused to write under the free-disk floor in the run before

## How it was run

cargo test share_keep after freeing build caches

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 0.9 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_012923Z_media-tools_29fc2f9`
