# 2026-12-22_053637Z_bench_9529b52 — NBS-26 index scores gate (real model listing)

- **Date (UTC) / duration:** 2026-12-22T05:36:37Z / 56.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9529b529b90ce89e9f6a74f4186abd83d01fe7a4 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

Benchmark scores loaded into the nexus-share listing index and used by search: real Epoch/vendor imports, archived real Qwen2.5-0.5B network records, real Qwen2.5-0.5B Q4_K_M GGUF packed as a signed model listing

## How it was run

bash scripts/real/nbs_index_scores_real.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 56.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9529b529b90c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_053637Z_bench_9529b52`
