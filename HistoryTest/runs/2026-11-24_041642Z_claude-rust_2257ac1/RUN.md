# 2026-11-24_041642Z_claude-rust_2257ac1 — claude-rust release build (Linux) at the PR 4c commit

- **Date (UTC) / duration:** 2026-11-24T04:16:42Z / 165.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4c, confirmations and approvals inbox
- **Commit / branch / PR:** 2257ac13401b8856dd941ed02b75983a3c261d2b / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (build test)
- **Machine:** cloud container

## What was tested and why

The release build of the Tauri app with paged confirmations and the approvals inbox. This binary is the one the two end-to-end runs below test, with the gateway bundle beside it. Not an installer: packaging is plan PR 5.

## How it was run

cargo build -p claude-rust --release in claude-rust (claude-ui/dist from the build run above, embedded at compile time).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 165.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2257ac13401b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_041642Z_claude-rust_2257ac1`
