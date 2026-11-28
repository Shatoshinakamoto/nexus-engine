# 2026-11-28_132540Z_claude-ui_f09da63 — claude-ui unit tests, i18n and contrast after the W6 fixes

- **Date (UTC) / duration:** 2026-11-28T13:25:40Z / not recorded
- **Requested by / task or thread:** W6 desktop real-run thread
- **Commit / branch / PR:** f09da63f196dab6b1ec96bf9b240d0d88e78e801 / claude/project-thread-4k41l7
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

The shared UI's node tests (177, including 6 new for long-chat history fitting), the string-catalog check and the WCAG contrast check.

## How it was run

npm test, npm run check:i18n, npm run contrast in claude-ui on Linux (Node 22).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

177/177 tests pass; 74 catalog keys OK; all colour pairs meet WCAG 2.2 AA.

passed 177, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cd claude-ui && npm ci --ignore-scripts && npm test && npm run check:i18n && npm run contrast

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/claude-ui-test.log`: log of the run
- `logs/contrast.log`: log of the run
- `logs/i18n.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_132540Z_claude-ui_f09da63`
