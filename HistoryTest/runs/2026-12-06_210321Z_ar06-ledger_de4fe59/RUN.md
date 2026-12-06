# 2026-12-06_210321Z_ar06-ledger_de4fe59 — AR-06: scheduler page charge vs unique KV pages with a shared prefix

- **Date (UTC) / duration:** 2026-12-06T21:03:21Z / 10.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** de4fe59b2c3510100b165b4baaf533ec5820af4e / not recorded
- **Area / components under test:** ar06-ledger (bench test)
- **Machine:** cloud container

## What was tested and why

8 sessions of SmolLM2-135M (F16 policy) sharing a ~1K-token system prompt through the prefix cache, 32 new tokens each, all alive at once. Compares pages the batching scheduler would charge with the unique pages the engine holds. Measure-before-build for AR-06.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 10.7 s.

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
- `projects/input/system.txt`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_210321Z_ar06-ledger_de4fe59`
