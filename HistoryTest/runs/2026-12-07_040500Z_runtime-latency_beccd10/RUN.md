# 2026-12-07_040500Z_runtime-latency_beccd10 — LAT-9 real DeepSeek-V2-Lite decode: MLA heads on pool vs scoped threads

- **Date (UTC) / duration:** 2026-12-07T04:05:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** beccd10ddf019c43f41b2d39e993f28714c70df2 / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** cloud container

## What was tested and why

Decode tok/s with NEXUS_MLA_POOL on/off on the real 15.7B MoE (27 MLA layers), same token ids required

## How it was run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `beccd10ddf01` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mla-real.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_040500Z_runtime-latency_beccd10`
