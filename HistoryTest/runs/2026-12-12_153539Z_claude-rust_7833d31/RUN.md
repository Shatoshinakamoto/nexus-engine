# 2026-12-12_153539Z_claude-rust_7833d31 — claude-rust parity test with the new bridge actions

- **Date (UTC) / duration:** 2026-12-12T15:35:39Z / 0.8 s
- **Requested by / task or thread:** P2P-AI Network remaining pages thread
- **Commit / branch / PR:** 7833d317b233f2f6c5308100f2b0f54b8f43a48d / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Parity of the TypeScript and Rust endpoint tables, action lists and fixtures after adding 8 runtime actions (3 sensitive).

## How it was run

cargo test -p claude-rust-core --test parity after regenerating parity/fixtures.json with tsx.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0 (tests); exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core --test parity

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_153539Z_claude-rust_7833d31`
