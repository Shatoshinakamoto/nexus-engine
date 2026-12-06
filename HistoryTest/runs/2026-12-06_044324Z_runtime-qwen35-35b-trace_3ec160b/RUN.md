# 2026-12-06_044324Z_runtime-qwen35-35b-trace_3ec160b — Qwen3.5 35B-A3B per-token trace on the PC, compared with llama.cpp

- **Date (UTC) / duration:** 2026-12-06T04:43:24Z / 1950.0 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-3 Qwen3.5 35B .cw token)
- **Commit / branch / PR:** 3ec160b4cef33dc00003e1afbe96633a67eb9fec / not recorded
- **Area / components under test:** runtime-qwen35-35b-trace (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Find where the stray '.cw' before </think> comes from: a NEXUS bug or the model/quant. Per-token top-5 logits of three greedy chat answers, and the same prompt ids fed to llama.cpp as a second opinion (llama.cpp is not evidence for NEXUS; used only to judge the model).

## How it was run

Owner's PC, CPU only, detached worktree of 3ec160b4 on A:. cargo test --release -p nexus-runtime --test qwen35_token_trace -- --nocapture with NEXUS_QWEN35_TRACE_MAX=400, three prompts. Then scripts/real/llamacpp_token_trace.py against LM Studio's llama-server 2.83.0 (b1-33aeb17), -ngl 0 --device none, loopback only, owner-approved.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3 trace tests passed. '.cw' is '.c' (margin 3.07) then 'w' (margin 7.95): not a near-tie. llama.cpp writes the same '42.cw' and 'Berlin.cw' from the same file; prompt 2 matches token for token (185/185); prompts 1 and 3 first differ at near-ties (margin 0.052 and 0.252 in NEXUS, 0.005 and 0.268 logprob gap in llama.cpp). Conclusion: a quirk of this model/quant, not a NEXUS bug. Peak working set 51.69 GiB.

passed 3, failed 0, skipped not counted; duration 1950.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `3ec160b4cef3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc_report.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_044324Z_runtime-qwen35-35b-trace_3ec160b`
