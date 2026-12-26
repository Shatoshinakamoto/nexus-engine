# 2026-12-26_160304Z_desktop_a516882 — Desktop window with keeping items (CSH-51, CSH-52), after merging main

- **Date (UTC) / duration:** 2026-12-26T16:03:04Z / 30.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a5168826064a74d2c297d1ebaa0947042991fbe7 / not recorded
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

claude-ui: fixtures, build, translation keys, unit tests

## How it was run

desktop-checks.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 797, failed 0, skipped 2 (tests); exit code 0; duration 30.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm run build && npm run check:i18n && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_160304Z_desktop_a516882`
