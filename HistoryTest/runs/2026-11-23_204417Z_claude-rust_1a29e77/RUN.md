# 2026-11-23_204417Z_claude-rust_1a29e77 — claude-rust release build (Linux)

- **Date (UTC) / duration:** 2026-11-23T20:44:17Z / 201.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway
- **Commit / branch / PR:** 1a29e7721d971c573e2ec4f8696b9fdc560d53d6 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (build test)
- **Machine:** cloud container

## What was tested and why

The release build of the Tauri app with the Node.js gate. This binary is the one the release end-to-end run tests, with the gateway bundle of step 1 beside it. Not an installer: packaging is plan PR 5.

## How it was run

cargo build -p claude-rust --release in claude-rust (claude-ui/dist embedded at compile time, unchanged in this step).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 201.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_204417Z_claude-rust_1a29e77`
