# 2026-12-07_093514Z_dev10-project-map_8884b84 — DEV-10 project map on a 40-module project (Qwen2.5-Coder 1.5B): --map-chars 6000 vs off

- **Date (UTC) / duration:** 2026-12-07T09:35:14Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8884b8432e7c303623fd07006270d6982ec2a5f4 / not recorded
- **Area / components under test:** dev10-project-map (bench test)
- **Machine:** cloud container

## What was tested and why

Whether a worker that cannot see the whole project finds and reuses an existing helper; time; pass

## How it was run

nexus-runtime serve 127.0.0.1:11500, coder15.gguf (q8_0 f86cb2c1fa58); scripts/dev10_map_measure.py BINARY ENDPOINT coder15 2; 1 worker, 2 rounds, --warm on both

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

no map: 0/2 passed, helper used 0/2, mean 760.9 s (planner made 6 items). map: 0/2 passed, helper used 2/2 (from pkg.util_17 import fmt_amount), mean 196.9 s (1 item). Both map runs failed only by printing 'EUR' twice around the helper's output.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

No variant passes the check with a 1.5B model in 2 rounds.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `8884b8432e7c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/dev10_map_out.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_093514Z_dev10-project-map_8884b84`
