# 2026-11-24_101230Z_claude-rust_520397d — Release build of nexus-proxy and nexus-runtime with PR 6 for the installer

- **Date (UTC) / duration:** 2026-11-24T10:12:30Z / 54.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: desktop phases 7-10, installed app
- **Commit / branch / PR:** 520397db5dd49680b7915197e0a593522a29087c / PR #19
- **Area / components under test:** claude-rust (build test)
- **Machine:** cloud container

## What was tested and why

The two services the installer bundles, rebuilt from this commit (the earlier copies predate PR 6), so the packaged app ships the event stream, token totals, per-session folders and the P2P-AI profile.

## How it was run

cargo build --release --locked -p nexus-proxy -p nexus-runtime

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 54.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_101230Z_claude-rust_520397d`
