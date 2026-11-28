# 2026-11-28_155425Z_claude-ui_2059ee3 — UI unit tests and smoke after F7/F8/F10

- **Date (UTC) / duration:** 2026-11-28T15:54:25Z / 9.2 s
- **Requested by / task or thread:** W6
- **Commit / branch / PR:** 2059ee35cf2d779bed6b41ac73d44a710e7bc699 (plus uncommitted changes) / w6-f10
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

claude-ui tests (179) and ui-smoke (219 checks) with the new Mode/Tier aria-pressed check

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_155425Z_claude-ui_2059ee3`
