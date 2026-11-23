# 2026-11-23_204404Z_claude-rust_1a29e77 — claude-rust parity tests against the TypeScript rules (10 tests)

- **Date (UTC) / duration:** 2026-11-23T20:44:04Z / 4.9 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway
- **Commit / branch / PR:** 1a29e7721d971c573e2ec4f8696b9fdc560d53d6 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

The Rust core still gives the same answers as the reviewed TypeScript code for the generated and hostile inputs in claude-rust/parity/fixtures.json (no TypeScript rule changed in this step).

## How it was run

cargo test -p claude-rust-core --test parity in claude-rust.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0 (tests); exit code 0; duration 4.9 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_204404Z_claude-rust_1a29e77`
