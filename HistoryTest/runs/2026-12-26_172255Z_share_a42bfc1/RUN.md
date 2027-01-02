# 2026-12-26_172255Z_share_a42bfc1 — Two real runtimes and a real hub: collections, works with, reports, and all earlier checks

- **Date (UTC) / duration:** 2026-12-26T17:22:55Z / 7.6 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** a42bfc1ee9ad2e771bbb9d1da707fef1b4d394e1 / claude/project-thread-1v2ag8
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

CSH-10..57 with CSH-49, CSH-53, CSH-55

## How it was run

csh_hub_check.sh with debug programs; the gateway is built from nexus-p2p-network with the kind collection

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 83, failed 1, skipped 0 (packages); exit code 1; duration 7.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

bash scripts/real/csh_hub_check.sh target/debug/nexus-runtime /tmp/gateway

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_172255Z_share_a42bfc1`
