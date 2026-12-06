# 2026-12-06_210526Z_ar-c4-cost-gate_de4fe59 — AR-C4: cloud host disk speed vs NXWP decode (cost gate)

- **Date (UTC) / duration:** 2026-12-06T21:05:26Z / 19.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** de4fe59b2c3510100b165b4baaf533ec5820af4e / not recorded
- **Area / components under test:** ar-c4-cost-gate (bench test)
- **Machine:** cloud container

## What was tested and why

Uncached read speed of a 988 MB BF16 model file (dd O_DIRECT x3) and NXWP decode speed/ratio on the same file (nexus-weightpack bench, 4 threads). Gate: tile leasing from .nxwp pays only when disk B < D x (1 - ratio).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 19.4 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_210526Z_ar-c4-cost-gate_de4fe59`
