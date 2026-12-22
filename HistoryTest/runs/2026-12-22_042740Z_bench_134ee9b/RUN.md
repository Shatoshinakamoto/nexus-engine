# 2026-12-22_042740Z_bench_134ee9b — NBS-14 IRT real-data check (LiveBench coding, 100 train / 54 held-out models, 32 of 128 items)

- **Date (UTC) / duration:** 2026-12-22T04:27:40Z / 11.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 134ee9b9a1b37643ed0bafdd3d7cac292a8ac77e / not recorded
- **Area / components under test:** bench (eval test)
- **Machine:** cloud container

## What was tested and why

nexus-bench irt fit/select/estimate on signed TEST records made from LiveBench public per-question judgments (dataset commit 9704e5da, parquet sha256 35ad8969...); held-out models' full scores estimated from 32 Quick items vs truth; baselines: plain mean of the Quick items and of 32 random items; determinism and selection binding checks

## How it was run

bash scripts/real/nbs_irt_real.sh coding 32

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 11.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `134ee9b9a1b3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_042740Z_bench_134ee9b`
