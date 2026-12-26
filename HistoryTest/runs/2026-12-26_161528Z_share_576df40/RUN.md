# 2026-12-26_161528Z_share_576df40 — Hub gate with keeping items (CSH-51, CSH-52)

- **Date (UTC) / duration:** 2026-12-26T16:15:28Z / 8.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 576df40696ad3ffc4cff3e58c9861dca5e4db937 / not recorded
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

two real runtimes and a real P2P-AI hub

## How it was run

csh_hub_check.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 92, failed 0, skipped 0 (packages); exit code 0; duration 8.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts/real/csh_hub_check.sh target/debug/nexus-runtime /tmp/gateway

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161528Z_share_576df40`
