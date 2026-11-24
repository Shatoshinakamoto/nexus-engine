# 2026-11-23_204403Z_claude-rust_1a29e77 — claude-rust core crate unit tests (101 tests)

- **Date (UTC) / duration:** 2026-11-23T20:44:03Z / 0.7 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway
- **Commit / branch / PR:** 1a29e7721d971c573e2ec4f8696b9fdc560d53d6 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Every module of the claude-rust core crate. New in this run: only_a_node_with_node_sqlite_runs_the_gateway (Node.js 22.13+, 23.4+ and 24+ run the gateway; older, malformed, empty and out-of-range versions do not) and the_gateway_needs_node_22_13_or_newer_and_nothing_starts_without_it (an old, unreadable or missing Node.js gives Unavailable with the next step, starts nothing and logs no start; an upgraded Node.js is seen at the next start).

## How it was run

cargo test -p claude-rust-core --lib in claude-rust (dependencies from Cargo.lock). Supervisor tests use tokio's paused clock and a fake spawner; the test host reports a chosen Node.js version.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 101, failed 0, skipped 0 (tests); exit code 0; duration 0.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1a29e7721d97` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_204403Z_claude-rust_1a29e77`
