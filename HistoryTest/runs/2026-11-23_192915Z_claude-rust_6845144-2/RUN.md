# 2026-11-23_192915Z_claude-rust_6845144-2 — claude-rust debug build (Linux)

- **Date (UTC) / duration:** 2026-11-23T19:29:15Z / 7.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Rust port step: Windows fixes)
- **Commit / branch / PR:** 6845144e0aff5b47d0ec6918891058ef6f2e8ae7 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (build test)
- **Machine:** cloud container

## What was tested and why

The Tauri app builds on Linux with the committed configuration, capability and interface build; build.rs generates the allow-bridge-call permission. This binary is the one the debug end-to-end run tests.

## How it was run

cargo build -p claude-rust in claude-rust, after npm run build in claude-ui (claude-ui/dist is embedded at compile time).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 7.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6845144e0aff` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_192915Z_claude-rust_6845144-2`
