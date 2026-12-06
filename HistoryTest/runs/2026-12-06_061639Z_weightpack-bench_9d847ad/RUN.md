# 2026-12-06_061639Z_weightpack-bench_9d847ad — NXWP real-weight benchmark: 8 files, fast + archival, 1/4 threads, disk round trip

- **Date (UTC) / duration:** 2026-12-06T06:16:39Z / 331.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9d847ade1237cd156a011517762c05446f626495 (plus uncommitted changes) / not recorded
- **Area / components under test:** weightpack-bench (bench test)
- **Machine:** cloud container

## What was tested and why

nexus-weightpack ratio and throughput on real model files after Bf16C + dedup

## How it was run

scripts/real/weightpack_bench_all.sh with NEXUS_REAL_MODELS set; release build; idle machine

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 331.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9d847ade1237` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_061639Z_weightpack-bench_9d847ad`
