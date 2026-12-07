# 2026-12-07_051420Z_claude-rust_9f8d6d6 — claude-rust-core suite + parity with docs bridge (DOC-10)

- **Date (UTC) / duration:** 2026-12-07T05:14:20Z / 4.7 s
- **Requested by / task or thread:** DOC thread
- **Commit / branch / PR:** 9f8d6d6e1d0d4a773e51a8c43fba55e2c097501d / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Core suite incl. new bridge test docs_get_and_act_use_attached_folders_and_opt_in and regenerated parity fixtures (75 bridge methods).

## How it was run

cargo test -p claude-rust-core

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 277, failed 0, skipped 0 (tests); exit code 0; duration 4.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_051420Z_claude-rust_9f8d6d6`
