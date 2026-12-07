# 2026-12-07_051622Z_claude-rust_4385149 — claude-rust-core suite after merging main (docs panel + CWF-13)

- **Date (UTC) / duration:** 2026-12-07T05:16:22Z / 4.7 s
- **Requested by / task or thread:** DOC thread
- **Commit / branch / PR:** 4385149c35d8e22e5d693a4ce4aefc7732dd7fed / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Re-run after merging other threads' commits into the documenter work, to confirm the merged tree.

## How it was run

cargo test -p claude-rust-core

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 278, failed 0, skipped 0 (tests); exit code 0; duration 4.7 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_051622Z_claude-rust_4385149`
