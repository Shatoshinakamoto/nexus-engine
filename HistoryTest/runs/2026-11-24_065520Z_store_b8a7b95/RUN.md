# 2026-11-24_065520Z_store_b8a7b95 — Whole root workspace type check after rusqlite 0.43.0

- **Date (UTC) / duration:** 2026-11-24T06:55:20Z / 0.2 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: SQLite fix in nexus-store (owner-approved)
- **Commit / branch / PR:** b8a7b9575aab3af165f6f008fd8d17ca32471621 / claude/project-thread-4nhwej
- **Area / components under test:** store (build test)
- **Machine:** cloud container

## What was tested and why

cargo check of every crate and target of the root workspace, to show nothing else uses an API that changed between rusqlite 0.32 and 0.43.

## How it was run

cargo check --workspace --all-targets --locked in the repository root.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo check --workspace --all-targets --locked

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_065520Z_store_b8a7b95`
