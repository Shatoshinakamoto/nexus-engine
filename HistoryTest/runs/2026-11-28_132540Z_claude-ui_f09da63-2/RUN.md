# 2026-11-28_132540Z_claude-ui_f09da63-2 — claude-ui ui-smoke and tab tour in a real Chromium

- **Date (UTC) / duration:** 2026-11-28T13:25:40Z / not recorded
- **Requested by / task or thread:** W6 desktop real-run thread
- **Commit / branch / PR:** f09da63f196dab6b1ec96bf9b240d0d88e78e801 / claude/project-thread-4k41l7
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

ui-smoke (209 checks: every view, the setup wizard, axe accessibility, CSP) and the new tab tour (95 checks: every tab of every view, arrow-key navigation, no console, page or CSP errors) in light and dark themes against the demo bridge.

## How it was run

npm run build, npm run ui-smoke, node tests/real/desktop/tab-tour.mjs.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

209/209 and 95/95 pass. Before the fixes ui-smoke had 6 failures (setup download dead end) and the tour 2 (Help focus).

passed 304, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cd claude-ui && npm ci --ignore-scripts && npm run build && npm run ui-smoke; cd .. && node tests/real/desktop/tab-tour.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/tab-tour.log`: log of the run
- `logs/ui-smoke.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_132540Z_claude-ui_f09da63-2`
