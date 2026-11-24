# 2026-11-24_065521Z_store_b8a7b95 — Tests of nexus-store and the crates built on it with SQLite 3.54.1

- **Date (UTC) / duration:** 2026-11-24T06:55:21Z / 0.9 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: SQLite fix in nexus-store (owner-approved)
- **Commit / branch / PR:** b8a7b9575aab3af165f6f008fd8d17ca32471621 / claude/project-thread-4nhwej
- **Area / components under test:** store (unit test)
- **Machine:** cloud container

## What was tested and why

Every test of nexus-store (WAL transactions, FTS5, embeddings, gateway tool cards), nexus-airlock, nexus-packer and nexus-proxy after the rusqlite upgrade.

## How it was run

cargo test --locked -p nexus-store -p nexus-airlock -p nexus-packer -p nexus-proxy.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 73, failed 0, skipped 0 (tests); exit code 0; duration 0.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --locked -p nexus-store -p nexus-airlock -p nexus-packer -p nexus-proxy

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_065521Z_store_b8a7b95`
