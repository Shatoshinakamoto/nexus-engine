# 2026-11-24_033548Z_claude-ui_14fc234 — Shared UI unit tests (118) with the 200-character program path limit

- **Date (UTC) / duration:** 2026-11-24T03:35:48Z / 2.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, review fixes
- **Commit / branch / PR:** 14fc2344d6d754d2d192a07226151eb89c543478 / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Every unit test of claude-ui at the commit with the review fixes of the first-run setup. New in tests/setup-import.test.ts: 'a program path is at most 200 characters, so the confirmation shows all of it (CWE-451)': a 200-character path is accepted on both path styles, 201 is refused with the plain message, the length is counted after trimming and after / becomes a backslash on Windows, and a long path that names another program gets the name message first. The demo bridge now uses the same rule as the shells.

## How it was run

npm test in claude-ui: tsx 4.23.15 runs node:test over tests/*.test.ts with tests/support/register.mjs. npm ci had installed the locked dependencies.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 118, failed 0, skipped 0 (tests); exit code 0; duration 2.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm ci && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_033548Z_claude-ui_14fc234`
