# 2026-12-26_142143Z_develop-queue_1d5e9c3 — develop-queue

- **Date (UTC) / duration:** 2026-12-26T14:21:43Z / 176.8 s
- **Requested by / task or thread:** eng-queue
- **Commit / branch / PR:** 1d5e9c3e4d6c7b7d6c9917e840a75729944f9790 / claude/shp-eng-queue
- **Area / components under test:** develop-queue (unit test)
- **Machine:** cloud container

## What was tested and why

SHP-13 event cursors (event_log, events list|wait, events_wait, live refresh) and SHP-24 local merge queue (git_run, merge_queue, queue CLI, merge_queue MCP tool, desktop card): the whole claude-rust-core test suite, clippy, and the claude-ui typecheck, tests and i18n check.

## How it was run

Real temporary git repositories and real nexus-develop processes on Linux with bubblewrap; no network, no GPU. The commands are in command.txt (a script with the six commands).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 723, failed 1, skipped 7 (tests); exit code 101; duration 176.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

In claude-rust: cargo test --locked -p claude-rust-core; cargo test --locked -p claude-rust-core --lib -- event_log --nocapture; cargo clippy --locked -p claude-rust-core --all-targets. In claude-ui: npm ci --ignore-scripts; npm run typecheck; npm test; npm run check:i18n.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142143Z_develop-queue_1d5e9c3`
