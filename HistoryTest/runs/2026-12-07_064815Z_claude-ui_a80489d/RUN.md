# 2026-12-07_064815Z_claude-ui_a80489d — claude-ui tests after the allow-list change (QAH-11)

- **Date (UTC) / duration:** 2026-12-07T06:48:15Z / 12.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a80489d7ad0a86f188886b49daad4a17a3eb18d5 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

All claude-ui tests incl. audit-diff-links.test.ts (pinned list, look-alikes refused).

## How it was run

npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 326, failed 0, skipped 0 (tests); exit code 0; duration 12.6 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_064815Z_claude-ui_a80489d`
