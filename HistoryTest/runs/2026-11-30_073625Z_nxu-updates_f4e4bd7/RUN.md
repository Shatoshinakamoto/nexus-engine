# 2026-11-30_073625Z_nxu-updates_f4e4bd7 — nxu format, verifier and update CLI tests

- **Date (UTC) / duration:** 2026-11-30T07:36:25Z / 12.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f4e4bd7 / claude/project-thread-ys5ujq
- **Area / components under test:** nxu-updates (unit test)
- **Machine:** cloud container

## What was tested and why

14 nxu unit tests (every refusal in design 5.3), media_signing tests, and the update CLI end-to-end test

## How it was run

cargo test -p nexus-runtime --lib nxu:: media_signing; cargo test -p nexus-runtime --test nxu_cli

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 18, failed 0, skipped 0 (tests); exit code 0; duration 12.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f4e4bd7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_073625Z_nxu-updates_f4e4bd7`
