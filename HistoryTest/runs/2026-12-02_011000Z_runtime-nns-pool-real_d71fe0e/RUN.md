# 2026-12-02_011000Z_runtime-nns-pool-real_d71fe0e — NNS-10 matvec pool first trial (pool only in the single matvec path)

- **Date (UTC) / duration:** 2026-12-02T01:10:00Z / not recorded
- **Requested by / task or thread:** NNS-10 fast paths
- **Commit / branch / PR:** d71fe0e9 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-pool-real (eval test)
- **Machine:** cloud container

## What was tested and why

First trial before the pool was also used for batched, gated and predicted-row matvecs.

## How it was run

Same as the final run, uncommitted tree on d71fe0e9's parent with only matvec_sharded on the pool; dense only, 3 rounds.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Greedy output identical in all 6 runs per model. Median decode ms/token pool vs scoped: Qwen2.5 0.5B 61.7 vs 65.3; Phi-4-mini 416.3 vs 434.8.

passed 6, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

See the final run.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_011000Z_runtime-nns-pool-real_d71fe0e`
