# 2026-11-24_053402Z_claude-rust_6daaa21 — claude-rust parity (12) and app (11) tests at 6daaa21

- **Date (UTC) / duration:** 2026-11-24T05:34:02Z / 80.2 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows fixes of PR 4
- **Commit / branch / PR:** 6daaa21338944bfbb3a1e140e0c3a6efe8d1bf97 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Parity with the TypeScript rules and the Tauri app's own tests, unchanged by the fix, run at it.

## How it was run

cargo test -p claude-rust-core --test parity && cargo test -p claude-rust, through bash -c.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (tests); exit code 0; duration 80.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6daaa2133894` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_053402Z_claude-rust_6daaa21`
