# 2026-12-06_202702Z_runtime-kv-store_ddcdbd1 — Compressed KV after parallel head split (rebuilt binaries)

- **Date (UTC) / duration:** 2026-12-06T20:27:02Z / 190.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ddcdbd14c8b79dfbe1b168a771b5aa94e335d05d / not recorded
- **Area / components under test:** runtime-kv-store (bench test)
- **Machine:** cloud container

## What was tested and why

Real Qwen2.5-0.5B and SmolLM2 decode with NEXUS_KV_DTYPE f32/f16/int8c after compressed attention was split by query head over the matvec pool (same split as f32 LAT-1). Release binaries rebuilt from ddcdbd1 first (previous run used stale binaries).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 190.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ddcdbd14c8b7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_202702Z_runtime-kv-store_ddcdbd1`
