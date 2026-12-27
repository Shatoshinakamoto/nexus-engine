# 2026-12-26_161943Z_desktop_f607789 — Browser check after merging #599

- **Date (UTC) / duration:** 2026-12-26T16:19:43Z / 164.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f607789c506d8b22b23902450da8911d6e505402 / not recorded
- **Area / components under test:** desktop (e2e test)
- **Machine:** cloud container

## What was tested and why

the built window in Chromium, light and dark, with axe-core

## How it was run

ui-smoke.mjs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 403, failed 0, skipped 0 (tests); exit code 0; duration 164.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && node tests/ui-smoke.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161943Z_desktop_f607789`
