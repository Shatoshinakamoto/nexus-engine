# 2026-12-26_195505Z_runtime-nxdb81-real_127a3d0 — NXDB-81: prefix files across a restart on Qwen2.5-Coder 1.5B, all four KV formats

- **Date (UTC) / duration:** 2026-12-26T19:55:05Z / 591.5 s
- **Requested by / task or thread:** Build NXDB and embodied AI databases
- **Commit / branch / PR:** 127a3d0c2a59c65de1313ce2063941ba60d70256 (plus uncommitted changes) / 603
- **Area / components under test:** runtime-nxdb81-real (bench test)
- **Machine:** cloud container

## What was tested and why

prefix_disk_bench.py on a real model for NEXUS_KV_DTYPE f32, f16, int8c and k8v5: the prefix is written, read after a restart, and the text must equal the cold run in the same format.

## How it was run

qwen2.5-coder-1.5b-instruct-q4_k_m.gguf, 600-word system prompt, 24 tokens, native runtime, release build, NEXUS_PREFIX_DISK_FLOOR_MIB=1024.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 591.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `127a3d0c2a59` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_195505Z_runtime-nxdb81-real_127a3d0`
