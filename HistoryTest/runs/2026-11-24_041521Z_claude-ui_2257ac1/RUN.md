# 2026-11-24_041521Z_claude-ui_2257ac1 — Shared UI unit tests (122) with the confirmation page layout

- **Date (UTC) / duration:** 2026-11-24T04:15:21Z / 2.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4c, confirmations and approvals inbox
- **Commit / branch / PR:** 2257ac13401b8856dd941ed02b75983a3c261d2b / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Every unit test of claude-ui at the PR 4c commit. New in tests/approval-pages.test.ts: layoutDialogDetail cleans control and direction characters, wraps lines at 300 characters (at a space in the second half, never inside a surrogate pair, continuation lines indented), pages of 12 lines, and a request needing more than 8 pages is refused with the too-long text. tests/views-bridge.test.ts covers services.keep, approvals.pending and approvals.decline in the demo bridge.

## How it was run

npm test in claude-ui: tsx 4.23.15 runs node:test over tests/*.test.ts with tests/support/register.mjs. npm ci had installed the locked dependencies.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 122, failed 0, skipped 0 (tests); exit code 0; duration 2.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_041521Z_claude-ui_2257ac1`
