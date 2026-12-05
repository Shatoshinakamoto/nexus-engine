# 2026-12-05_195029Z_claude-ui_521a685 — claude-ui tests after the Claude-desktop Develop redesign (DEV-2)

- **Date (UTC) / duration:** 2026-12-05T19:50:29Z / 10.6 s
- **Requested by / task or thread:** Develop tab thread
- **Commit / branch / PR:** 521a6857b266c10c93139939d9029f797d3a29e5 / claude/project-thread-lyy4qa
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Develop helpers incl. rail filtering by section, recents, artifacts, knowledge entry rules and person-only project fields in the demo board, plus the full UI suite.

## How it was run

npm test in claude-ui

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 260, failed 0, skipped 0 (tests); exit code 0; duration 10.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_195029Z_claude-ui_521a685`
