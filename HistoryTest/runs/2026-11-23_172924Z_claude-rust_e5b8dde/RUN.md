# 2026-11-23_172924Z_claude-rust_e5b8dde — clippy with warnings as errors on the claude-rust core crate

- **Date (UTC) / duration:** 2026-11-23T17:29:24Z / 4.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Rust port step: core crate)
- **Commit / branch / PR:** e5b8dde2092761a8630b4e75b04255a1704e3c77 / not recorded
- **Area / components under test:** claude-rust (scan test)
- **Machine:** cloud container

## What was tested and why

Static analysis of the core crate and its tests with every default clippy lint as an error, including await_holding_lock (no std mutex held across an await) and type_complexity.

## How it was run

cargo clippy -p claude-rust-core --all-targets -- -D warnings (clippy from rustc 1.97).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 4.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

git checkout e5b8dde && cd claude-rust && cargo clippy -p claude-rust-core --all-targets -- -D warnings

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_172924Z_claude-rust_e5b8dde`
