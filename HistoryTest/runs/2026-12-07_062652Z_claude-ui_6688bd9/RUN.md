# 2026-12-07_062652Z_claude-ui_6688bd9 — UI tests with Develop compare (DEV-17)

- **Date (UTC) / duration:** 2026-12-07T06:26:52Z / 12.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6688bd941d8a81625f0454b251c15d0245bcc1ed (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

claude-ui node tests incl. compare.test.ts (history, prompt, use/keep, cancel, refused names)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 325, failed 0, skipped 0 (tests); exit code 0; duration 12.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6688bd941d8a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_062652Z_claude-ui_6688bd9`
