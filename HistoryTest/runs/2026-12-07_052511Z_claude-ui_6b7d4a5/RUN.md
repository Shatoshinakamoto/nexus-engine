# 2026-12-07_052511Z_claude-ui_6b7d4a5 — claude-ui suite with Settings export & share card

- **Date (UTC) / duration:** 2026-12-07T05:25:11Z / 12.4 s
- **Requested by / task or thread:** thread: Add project settings export and share codes
- **Commit / branch / PR:** 6b7d4a5e493bcd4da2105ed08320c8113fdf90b6 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

UI tests incl. the allow-listed bridge method test that now calls settingsBundle; tsc ran clean before.

## How it was run

npm test in claude-ui

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 319, failed 0, skipped 1 (tests); exit code 0; duration 12.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_052511Z_claude-ui_6b7d4a5`
