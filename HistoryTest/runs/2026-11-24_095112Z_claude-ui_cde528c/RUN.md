# 2026-11-24_095112Z_claude-ui_cde528c — claude-ui type check, unit tests and build, desktop phase 7: API playground and chat Workspace

- **Date (UTC) / duration:** 2026-11-24T09:51:12Z / 4.6 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: desktop phase 7: API playground and chat Workspace
- **Commit / branch / PR:** cde528c33b28b563070c31760e1088c1853f6b79 / PR #19
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

tsc --noEmit, every unit test (including playground.test.ts: allow-listed actions only, body caps, loopback curl with shell quoting checked by a real /bin/sh; the Workspace fence and demo diff; the bridge test that each of the 44 methods is sent once) and the production build.

## How it was run

npm run typecheck && npm test && npm run build in claude-ui.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 127, failed 0, skipped 0 (tests); exit code 0; duration 4.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm run typecheck && npm test && npm run build

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_095112Z_claude-ui_cde528c`
