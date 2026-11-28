# 2026-11-28_154919Z_claude-ui_9a37959 — UI unit tests and browser smoke after F11 fix

- **Date (UTC) / duration:** 2026-11-28T15:49:19Z / 9.2 s
- **Requested by / task or thread:** W6
- **Commit / branch / PR:** 9a37959f7b8459ef0c05e627f5cf5142e5942ffa / w6-f11
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

claude-ui unit tests (178) and ui-smoke (215 checks) including the new Backends & Stores step

## How it was run

npm test; node tests/ui-smoke.mjs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 178, failed 0, skipped 0 (tests); exit code 0; duration 9.2 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_154919Z_claude-ui_9a37959`
