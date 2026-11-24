# 2026-11-24_195230Z_history-test_6c64c3d — Archive integrity check after merging main

- **Date (UTC) / duration:** 2026-11-24T19:52:30Z / 1.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6c64c3dab2d025c36d7cdc2a690076ec03667cdf / PR #21
- **Area / components under test:** history-test (scan test)
- **Machine:** cloud container

## What was tested and why

history_test.py verify over every run after the merge of origin/main.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 420, failed 0, skipped 0 (packages); exit code 0; duration 1.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6c64c3dab2d0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_195230Z_history-test_6c64c3d`
