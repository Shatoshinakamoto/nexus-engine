# 2026-12-07_065300Z_claude-ui_cc629db — OGEC-14 Studio speech: UI typecheck, unit tests, Rust endpoint parity

- **Date (UTC) / duration:** 2026-12-07T06:53:00Z / 3.5 s
- **Requested by / task or thread:** OGEC-14 desktop speech controls
- **Commit / branch / PR:** cc629dbcb994e67681d165a8247ed8c8a3209cb2 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Engine choice, speed range and body (desktopTasks), barge-in onset detector (bargeIn.ts), endpoint tables, and the Rust/TS endpoint parity after adding engine and speed to speechStart

## How it was run

claude-ui: npm ci --ignore-scripts; tsc --noEmit; tsx --test desktop-tasks, barge-in, endpoints. claude-rust: cargo test -p claude-rust-core --release --test parity

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (tests); exit code 0; duration 3.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cc629dbcb994` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_065300Z_claude-ui_cc629db`
