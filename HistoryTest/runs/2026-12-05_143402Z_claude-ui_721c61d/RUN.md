# 2026-12-05_143402Z_claude-ui_721c61d — claude-ui tests with the Develop tab (DEV-2..DEV-9)

- **Date (UTC) / duration:** 2026-12-05T14:34:02Z / 11.1 s
- **Requested by / task or thread:** Develop tab thread
- **Commit / branch / PR:** 721c61d13428d6d3e28a4eb43863c78f294206b9 / claude/project-thread-lyy4qa
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Develop helpers (chat block parsing, model action list, queue sections, context meter, credits export, search links), bridge method coverage, nav count, and the rest of the UI suite.

## How it was run

npm test in claude-ui (node --test via tsx)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 256, failed 0, skipped 0 (tests); exit code 0; duration 11.1 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_143402Z_claude-ui_721c61d`
