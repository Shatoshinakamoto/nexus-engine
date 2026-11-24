# 2026-11-24_065522Z_proxy_b8a7b95 — Release build of the bundled service programs with SQLite 3.54.1

- **Date (UTC) / duration:** 2026-11-24T06:55:22Z / 84.8 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: SQLite fix in nexus-store (owner-approved)
- **Commit / branch / PR:** b8a7b9575aab3af165f6f008fd8d17ca32471621 / claude/project-thread-4nhwej
- **Area / components under test:** proxy (build test)
- **Machine:** cloud container

## What was tested and why

nexus-proxy and nexus-runtime as the desktop installers bundle them, after the rusqlite upgrade.

## How it was run

cargo build --release --locked -p nexus-proxy -p nexus-runtime.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 84.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build --release --locked -p nexus-proxy -p nexus-runtime

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_065522Z_proxy_b8a7b95`
