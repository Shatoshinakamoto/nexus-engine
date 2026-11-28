# 2026-11-28_163335Z_claude-ui_eb44e40 — UI tests and smoke after aria-pressed filters

- **Date (UTC) / duration:** 2026-11-28T16:33:35Z / 9.2 s
- **Requested by / task or thread:** W6
- **Commit / branch / PR:** eb44e40ae58328396f662b63838729ceb0b8940a (plus uncommitted changes) / w6-api
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

claude-ui unit tests (179) and ui-smoke (223 checks) with the new API filter pressed-state checks

## How it was run

npm test; node tests/ui-smoke.mjs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 179, failed 0, skipped 0 (tests); exit code 0; duration 9.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm test && npm run build && node tests/ui-smoke.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_163335Z_claude-ui_eb44e40`
