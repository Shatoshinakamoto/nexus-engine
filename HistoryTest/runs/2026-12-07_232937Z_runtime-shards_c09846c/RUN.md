# 2026-12-07_232937Z_runtime-shards_c09846c — Decode barrier-wait follow-up: matvec row shards per thread 2/8/16/32 on 4 models

- **Date (UTC) / duration:** 2026-12-07T23:29:37Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c09846ccb552e66dfa73edb42518d6ea3493fe4e / not recorded
- **Area / components under test:** runtime-shards (bench test)
- **Machine:** cloud container

## What was tested and why

NEXUS_MATVEC_SHARDS_PER_THREAD sweep after the NNS profile showed 17% of samples in spin_pool workers outside the kernel

## How it was run

nexus-runtime bench --json --tokens 96, story prompt, 3 rotated reps per value, 4 vCPU cloud, Q8_0 GGUF direct loads; max raised 8->64 for the sweep

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Qwen3.5-0.8B-Q8_0.gguf {2: '15.7 (1.00x)', 8: '19.0 (1.21x)', 16: '18.7 (1.19x)', 32: '19.0 (1.21x)'} same tokens SmolLM2-135M-Instruct-Q8_0.gguf {2: '96.7 (1.00x)', 8: '91.4 (0.95x)', 16: '83.6 (0.86x)', 32: '69.1 (0.71x)'} same tokens granite-4.0-h-1b-Q8_0.gguf {2: '7.3 (1.00x)', 8: '8.6 (1.17x)', 16: '8.2 (1.12x)', 32: '9.2 (1.26x)'} same tokens qwen2.5-0.5b-instruct-q8_0.gguf {2: '28.3 (1.00x)', 8: '31.8 (1.13x)', 16: '31.7 (1.12x)', 32: '30.5 (1.08x)'} same tokens  Earlier Qwen 0.5B sweep 1/2/4/8: 22.4/27.7/31.5/33.7 tok/s. Same token ids for every value. Default stays 2: the 12-core PC measured 2 best (LAT-A12) and SmolLM2 loses 5%; PC check listed.

passed 1, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `c09846ccb552` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/spt2.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_232937Z_runtime-shards_c09846c`
