# 2026-12-06_210417Z_ar06-ledger_de4fe59 — AR-06: shared-prefix batch under tight vs loose KV budget

- **Date (UTC) / duration:** 2026-12-06T21:04:17Z / 48.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** de4fe59b2c3510100b165b4baaf533ec5820af4e / not recorded
- **Area / components under test:** ar06-ledger (bench test)
- **Machine:** cloud container

## What was tested and why

8 concurrent SmolLM2-135M requests sharing a ~1K-token system prompt (prefix cache warm), batching on, NEXUS_BATCH_KV_TOKENS 8192 (charged pages bind: 8 x 89 pages > 512) vs 65536 (fits; a unique ledger would need only ~110 pages). Shows the gain a unique byte ledger could give when the budget binds.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 48.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `de4fe59b2c35` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_210417Z_ar06-ledger_de4fe59`
