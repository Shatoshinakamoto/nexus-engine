# 2026-12-13_121307Z_basalt-wave0_20130a9 — Basalt wave 0: BSL-19 batch identity (engine + served) and BSL-8 step clock

- **Date (UTC) / duration:** 2026-12-13T12:13:07Z / not recorded
- **Requested by / task or thread:** thread: Plan Basalt speed optimizations
- **Commit / branch / PR:** 20130a93 / not recorded
- **Area / components under test:** basalt-wave0 (integration test)
- **Machine:** cloud container

## What was tested and why

BSL-19: a session's logits must not depend on which other sessions share its batched call, or their order. BSL-8: new opt-in decode-step time split; checked that it works on a real model and record where time goes.

## How it was run

cargo test --release -p nexus-runtime --test bsl19_batch_identity with NEXUS_BSL19_MODELS = SmolLM2-135M Q8_0, Qwen2.5-0.5B Q8_0 and Q4_K_M, Qwen2.5-Coder-1.5B Q8_0 GGUF, once with NEXUS_MATVEC_POOL=spin and once with epoch (4 prompts, 8 greedy decode steps, arrangements alone/in order/reversed/pairs). Served: NEXUS_BATCHING=1 nexus-runtime serve, Qwen2.5-0.5B Q8_0, scripts/research/bsl19_serve_identity.py --reverse (8 prompts, 96 tokens). BSL-8: NEXUS_STEP_CLOCK=1 serve, Qwen2.5-Coder-1.5B Q8_0, LCB smoke first 4 problems, 768 tokens, base and suffix+policy; lib test step_clock with switch off and on.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Engine: 3/3 tests pass in both pool modes; every model 32 logit rows bit-identical in all 4 arrangements; synthetic dense, MoE, gemma2, qwen3moe invariant; probe row unchanged at batch widths 1-6. Served: 8/8 identical together and reversed (peak_running 8). Step clock base: 113.4 ms/step, matvec 80.5%, head 12.9%, attention 3.2%, other 3.2%, sample 0.2%; suffix+policy 111.8 ms/step over 400 steps vs 483. step_clock unit test passes off and on.

passed 7, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

see how; results/ has the outputs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/base.clock.json`: result file
- `results/results/bsl19.log`: result file
- `results/results/bsl19_serve.json`: result file
- `results/results/suffixpol.clock.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_121307Z_basalt-wave0_20130a9`
