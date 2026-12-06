# 2026-12-06_210000Z_runtime-latency_ffa8190 — Combined LAT-11 + transposed hsum vs both off (cloud 4 vCPU)

- **Date (UTC) / duration:** 2026-12-06T21:00:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ffa81903bef5dd1b6ad16cd3de3aabc78b04cc35 / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** cloud container

## What was tested and why

Interleaved 3 rounds: prefill 256/1536 TTFT and short decode, NEXUS_PREFILL_ATTN_ITEMS + NEXUS_EXACT_TRANSPOSED_HSUM both on vs both off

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

Check out commit `ffa81903bef5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ab.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_210000Z_runtime-latency_ffa8190`
