# 2026-12-21_044340Z_e2e_2471dc5 — E2E F-20 tiers 1-2 for A2A-4a client

- **Date (UTC) / duration:** 2026-12-21T04:43:40Z / 15.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 2471dc538ad0ad4e37cfb86170f5f1a415686e70 / not recorded
- **Area / components under test:** e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

Docs/security-header/static-scan checks (F-20) after A2A-4a nexus a2a directory/adopt

## How it was run

bash /tmp/f20.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 15.0 s.

## Failures and analysis

T1-F20-05 and T2-F20-05 need compiled nexus-proxy binaries, not built in this cloud clone; same as run 2026-12-21_040516Z

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

Check out commit `2471dc538ad0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_044340Z_e2e_2471dc5`
