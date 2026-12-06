# 2026-12-06_212944Z_ar07-swa-reclaim_adc4d12 — AR-07 on real Gemma 4 E2B: KV memory and tokens, reclaim off vs on

- **Date (UTC) / duration:** 2026-12-06T21:29:44Z / 454.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** adc4d12f9443253ae4f3bd7cdb1eae98487a70fa / not recorded
- **Area / components under test:** ar07-swa-reclaim (bench test)
- **Machine:** cloud container

## What was tested and why

Gemma 4 E2B Q4_0 (Apache-2.0; 12 of 15 cached layers use a 512-token window), ~1.3K-token prompt, 32 greedy tokens, NEXUS_KV_SWA_RECLAIM 0 vs 1. Release binary built from this commit.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 454.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `adc4d12f9443` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_212944Z_ar07-swa-reclaim_adc4d12`
