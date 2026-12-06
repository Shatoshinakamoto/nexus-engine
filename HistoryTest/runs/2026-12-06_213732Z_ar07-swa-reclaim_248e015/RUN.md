# 2026-12-06_213732Z_ar07-swa-reclaim_248e015 — AR-07 on real Gemma 4 E2B: KV memory and tokens, reclaim off vs on (fixed token check)

- **Date (UTC) / duration:** 2026-12-06T21:37:32Z / 459.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 248e01561e1deb798b3ae00b4f6e0f1dc8254a35 / not recorded
- **Area / components under test:** ar07-swa-reclaim (bench test)
- **Machine:** cloud container

## What was tested and why

Same as 212944Z with the token comparison fixed (token_ids). Gemma 4 E2B Q4_0, ~1.4K-token prompt, 32 greedy tokens, NEXUS_KV_SWA_RECLAIM 0 vs 1.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 459.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `248e01561e1d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_213732Z_ar07-swa-reclaim_248e015`
