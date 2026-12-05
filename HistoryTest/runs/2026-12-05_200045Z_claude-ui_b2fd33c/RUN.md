# 2026-12-05_200045Z_claude-ui_b2fd33c — claude-ui tests with Develop context window, Compact and chat modes (DEV-13..DEV-16)

- **Date (UTC) / duration:** 2026-12-05T20:00:45Z / 10.8 s
- **Requested by / task or thread:** Develop tab thread
- **Commit / branch / PR:** b2fd33cbe63ba14fdcdc3821b574c47a4465210e / claude/project-thread-lyy4qa
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Context breakdown adds up and drops oldest first, system prompt stays within 8,000 characters with rules first and the mode stated, proposal descriptions, plus the full UI suite on merged main.

## How it was run

npm test in claude-ui

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 268, failed 0, skipped 0 (tests); exit code 0; duration 10.8 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_200045Z_claude-ui_b2fd33c`
