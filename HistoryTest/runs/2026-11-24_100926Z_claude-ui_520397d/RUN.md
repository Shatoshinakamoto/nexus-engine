# 2026-11-24_100926Z_claude-ui_520397d — claude-ui type check, unit tests and build, desktop phases 9 and 10: Missions, sandboxed runs off, planned tool sharing

- **Date (UTC) / duration:** 2026-11-24T10:09:26Z / 4.8 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: desktop phases 9 and 10: Missions, sandboxed runs off, planned tool sharing
- **Commit / branch / PR:** 520397db5dd49680b7915197e0a593522a29087c / PR #19
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

tsc --noEmit, every unit test (including playground.test.ts: allow-listed actions only, body caps, loopback curl with shell quoting checked by a real /bin/sh; the Workspace fence and demo diff; the bridge test that each of the 44 methods is sent once) and the production build. Phases 9 and 10 add: missions.test.ts (acceptance checks, plain-text matching with a 200,000-character summary, stored missions re-checked, fail closed).

## How it was run

npm run typecheck && npm test && npm run build in claude-ui.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 131, failed 0, skipped 0 (tests); exit code 0; duration 4.8 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_100926Z_claude-ui_520397d`
