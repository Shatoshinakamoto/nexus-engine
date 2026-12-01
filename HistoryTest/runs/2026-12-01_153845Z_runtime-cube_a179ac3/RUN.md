# 2026-12-01_153845Z_runtime-cube_a179ac3 — RCR-14 benchmark matrix in the cloud: Qwen 2.5 0.5B q8 and Granite 3 MoE 1B

- **Date (UTC) / duration:** 2026-12-01T15:38:45Z / not recorded
- **Requested by / task or thread:** RCR-14 benchmarks
- **Commit / branch / PR:** a179ac3 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (eval test)
- **Machine:** cloud container

## What was tested and why

Served-path benchmark (continuous batching) for 1/4/8/12 sessions with one injection and one undo per request, and the slice-count axis (whole pass vs stage-parallel pipeline with 2/4/8 slices) at 8 sessions.

## How it was run

benchmarks/cube_bench_report.sh MODEL 64 on 4 vCPU / 15 GB RAM. Qwen: qwen2.5-0.5b-q8.nexus (529 MB). Granite 3 MoE 1B: model.gguf loaded directly, sha256 6bd48eb2b42c83802e8b07a4a8d74cb15b641cf083d7d56f32974b27d64a3ac9. The script's final auto_tune line printed an 'advice' field at this commit, since removed (serving does not read a slice setting).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Qwen served: 15.3 / 23.1 / 25.7 / 25.4 tok/s at 1/4/8/12 sessions (28.9 to 48.5 tok/s per GB); inter-token p50 54 / 134 / 233 / 357 ms; injection enters within one to two ticks (161 to 754 ms p50), undo within one tick (60 to 341 ms); KV fragmentation average 14.3 %. Slice axis at 8 sessions: whole 31.2 tok/s, pipeline 13.6 / 18.2 / 20.9 at 2/4/8 slices: whole pass best. Granite MoE: whole pass 17.5 tok/s, pipeline 13.6 / 23.2 / 33.2 at 2/4/8 slices: the 8-slice stage-parallel ring is 1.9x faster than the batched whole pass for this MoE model; identical ids in every mode. Granite served requests end early at end-of-text (11 to 31 tokens each), so its served tok/s include much prefill and few undos were reached (0/0/2/5).

passed 2, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `a179ac3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/bench_granite.jsonl`: log of the run
- `logs/bench_qwen.jsonl`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_153845Z_runtime-cube_a179ac3`
