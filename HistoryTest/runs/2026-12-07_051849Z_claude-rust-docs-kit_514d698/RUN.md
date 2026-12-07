# 2026-12-07_051849Z_claude-rust-docs-kit_514d698 — claude-rust-core suite with thread summary (DOC-13)

- **Date (UTC) / duration:** 2026-12-07T05:18:49Z / 15.1 s
- **Requested by / task or thread:** DOC thread
- **Commit / branch / PR:** 514d69838c358498cbbb4ab6ef1edc042911c1d4 / not recorded
- **Area / components under test:** claude-rust-docs-kit (unit test)
- **Machine:** cloud container

## What was tested and why

Core suite incl. thread_summary_folds_ten_status_changes (10 status changes over 3 workers give one line per changed thread, latest status) and the docs CLI after rustfmt of the documenter files.

## How it was run

cargo test -p claude-rust-core

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 279, failed 0, skipped 0 (tests); exit code 0; duration 15.1 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_051849Z_claude-rust-docs-kit_514d698`
