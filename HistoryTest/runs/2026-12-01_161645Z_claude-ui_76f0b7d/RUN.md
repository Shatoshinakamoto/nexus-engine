# 2026-12-01_161645Z_claude-ui_76f0b7d — claude-ui smoke with RCR-13 Sessions tab

- **Date (UTC) / duration:** 2026-12-01T16:16:45Z / 76.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 76f0b7ddaf8a488e678db5cb145a5bbe1694a968 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

Headless smoke of every view in light and dark, including the new Runtime > Sessions tab.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 76.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `76f0b7ddaf8a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_161645Z_claude-ui_76f0b7d`
