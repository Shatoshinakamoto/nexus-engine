# 2026-11-24_100931Z_claude-ui_520397d — Browser smoke test of every view in light and dark, desktop phases 9 and 10: Missions, sandboxed runs off, planned tool 

- **Date (UTC) / duration:** 2026-11-24T10:09:31Z / 74.8 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: desktop phases 9 and 10: Missions, sandboxed runs off, planned tool sharing
- **Commit / branch / PR:** 520397db5dd49680b7915197e0a593522a29087c / PR #19
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

ui-smoke.mjs against the built UI and the demo bridge in Chromium: every view (now with API), axe-core WCAG 2.2 A/AA, CSP violations, console and page errors, and the flows of this phase.

## How it was run

node tests/ui-smoke.mjs --out <dir> after npm run build.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 74.8 s.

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
- `results/smoke/report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_100931Z_claude-ui_520397d`
