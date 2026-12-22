# 2026-12-21_110642Z_runtime-elastic-moe_1ffd14d — PC-MRG-5: 3-bit against 2-bit expert copies on Granite 4 Tiny

- **Date (UTC) / duration:** 2026-12-21T11:06:42Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1ffd14d2bf294e344dc87caee1e82d5d930bd5eb / not recorded
- **Area / components under test:** runtime-elastic-moe (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

Quality and speed of elastic expert copies on a real MoE at a 2 GiB budget.

## How it was run

nns_moe real_moe_model_elastic_row, one process per setting, WikiText 1024 tokens; plus a direct GGUF run.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Q4_0 experts: off ppl 7.004 140 ms/token; bits=2 7.332 811 ms; bits=3 7.046 351 ms. Q8_0 experts: off 6.883 221 ms; bits=3 7.037 501 ms. Q4_K direct from GGUF: 5.11 to 0.60 tok/s at 1 GiB.

passed 7, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Decide the default copy format for Q4_0 experts.

## How to reproduce

Check out commit `1ffd14d2bf29` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mrg5-summary.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_110642Z_runtime-elastic-moe_1ffd14d`
