# 2026-12-26_152115Z_claude-ui_28b1a30 — Window: type check, unit tests, build and the browser test

- **Date (UTC) / duration:** 2026-12-26T15:21:15Z / not recorded
- **Requested by / task or thread:** FocusQueue and Kairos-IDE concepts plan
- **Commit / branch / PR:** 28b1a304b2d8ab5c969e70715aa18c9247bf1da5 / not recorded
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

The window with the page to choose the IDE and the card to share a project, in a real browser with accessibility checks, light and dark.

## How it was run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

748 unit tests and 337 browser checks passed, 0 failed, 2 unit tests skipped.

passed 1085, failed 0, skipped 2.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `28b1a304b2d8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ci3-smoke.log`: log of the run
- `logs/ci3-ui.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_152115Z_claude-ui_28b1a30`
