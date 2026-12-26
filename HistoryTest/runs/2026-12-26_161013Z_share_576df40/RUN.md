# 2026-12-26_161013Z_share_576df40 — nexus-share, nexus-distil and nexus-bench with the store limit (CSH-52), after merging main

- **Date (UTC) / duration:** 2026-12-26T16:10:13Z / 27.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 576df40696ad3ffc4cff3e58c9861dca5e4db937 / not recorded
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

block store room, leases of a hub, records

## How it was run

cargo test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 347, failed 0, skipped 0 (tests); exit code 0; duration 27.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --locked -p nexus-share -p nexus-distil -p nexus-bench

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161013Z_share_576df40`
