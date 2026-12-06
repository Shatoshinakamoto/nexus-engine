# 2026-12-06_201500Z_runtime-latency_92d821f — LAT-11 prefill attention all items: interleaved A/B (cloud 4 vCPU)

- **Date (UTC) / duration:** 2026-12-06T20:15:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 92d821fdb96a941fdfb7bbe1281179d44dd6f5a1 / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** cloud container

## What was tested and why

Prefill TTFT and attention kernel time with NEXUS_PREFILL_ATTN_ITEMS on/off; v1 = items x head ranges (prefill.txt), v2 = KV head group x strided items (prefill-v2, kernel-v2); full lab token ids on/off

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

Check out commit `92d821fdb96a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ab.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_201500Z_runtime-latency_92d821f`
