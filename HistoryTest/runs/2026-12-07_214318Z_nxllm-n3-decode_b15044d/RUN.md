# 2026-12-07_214318Z_nxllm-n3-decode_b15044d — NXLLM N3: NEXUS vs llama.cpp b13055 decode tok/s on the same GGUF

- **Date (UTC) / duration:** 2026-12-07T21:43:18Z / 52.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b15044d98b9527add108c3c2a4bbb88d2c149574 / not recorded
- **Area / components under test:** nxllm-n3-decode (bench test)
- **Machine:** cloud container

## What was tested and why

Qwen2.5-0.5B-Instruct Q8_0 and Q4_K_M, 128 greedy tokens, 4 threads, 3 reps, cloud 4 vCPU

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 52.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b15044d98b95` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/decode.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_214318Z_nxllm-n3-decode_b15044d`
