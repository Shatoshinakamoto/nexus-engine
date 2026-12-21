# 2026-12-21_092018Z_share_129f267 — CSH-12b: community packages over live swarm sessions

- **Date (UTC) / duration:** 2026-12-21T09:20:18Z / 284.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 129f267c5cd8051b35affe2e71014ff43e70bcdf / not recorded
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

Two/three real swarm managers in lab mode (QUIC+TLS 1.3, rendezvous): fetch a signed package with no address typed, re-seed after the publisher leaves, switch off never offered, bad seeder banned and struck out; nexus-share and nexus-swarm suites; clippy; fmt; CLI fetch/lease gate

## How it was run

cloud container, cargo test/clippy, gate script

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 272, failed 0, skipped 0 (tests); exit code 0; duration 284.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `129f267c5cd8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_092018Z_share_129f267`
