# 2026-12-26_171229Z_desktop_487f893 — The window in a real browser, light and dark: collections, works with, report form

- **Date (UTC) / duration:** 2026-12-26T17:12:29Z / 198.9 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 487f8938889ae749edd837a621849a17f5fe2e22 / claude/project-thread-1v2ag8
- **Area / components under test:** desktop (e2e test)
- **Machine:** cloud container

## What was tested and why

CSH-34, CSH-49, CSH-53, CSH-55

## How it was run

ui-smoke.mjs in Chromium against the demo bridge, with axe

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 429, failed 0, skipped 0 (tests); exit code 0; duration 198.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm run build && node tests/ui-smoke.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_171229Z_desktop_487f893`
