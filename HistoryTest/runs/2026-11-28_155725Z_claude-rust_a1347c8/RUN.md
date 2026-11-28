# 2026-11-28_155725Z_claude-rust_a1347c8 — core and installer-hook tests after F12/F13

- **Date (UTC) / duration:** 2026-11-28T15:57:25Z / 4.3 s
- **Requested by / task or thread:** W6
- **Commit / branch / PR:** a1347c8793d2fdf812d628bbe861985e6d47cb01 (plus uncommitted changes) / w6-f12
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core spawn tests and the installer hook static tests; Windows module compile-checked for windows-gnu

## How it was run

cargo test -p claude-rust-core spawn; npm --prefix claude-rust test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 31, failed 0, skipped 0 (tests); exit code 0; duration 4.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_155725Z_claude-rust_a1347c8`
