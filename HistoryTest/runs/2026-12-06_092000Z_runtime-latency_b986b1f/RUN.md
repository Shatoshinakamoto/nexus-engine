# 2026-12-06_092000Z_runtime-latency_b986b1f — LAT-16 round 1: LM-head skip, 2 shards per thread, pool cache lines, RoPE cache vs main fc5528c6 on the owner's PC

- **Date (UTC) / duration:** 2026-12-06T09:20:00Z / not recorded
- **Requested by / task or thread:** thread: latency audit (LAT-16 round 1)
- **Commit / branch / PR:** b986b1fa / claude/project-thread-dv1a3z (test harness at b986b1fa)
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

A/B of the round-1 exact changes from the source-wide latency audit, plus two tunables measured for adoption (128-token prefill chunks, shards per thread 1/2/4, 12 matvec threads), and the full runtime, kernel, proxy and router9 test suites.

## How it was run

latency_lab, 3 reps, medians, one benchmark at a time, never during a build. base = fc5528c6 (tgt-new), work = b986b1fa tree before the sub-chunk knob was removed (same code otherwise). Rounds: pool x2 each; full lab per model base/work x2 alternating; token-by-token prefill (NEXUS_BATCHED_FORWARD=0, LAT_ONLY=prefill, 512 tokens) x3; sub-chunk 64/128 x3; then shards per thread 1/2/4 in three rotated rounds. Models SmolLM2-135M-Instruct-Q8_0 and qwen2.5-0.5b-instruct-q8_0. CPU only.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Token ids identical in every row of every run. Token-path prefill 512 tok: SmolLM2 3,753 -> 3,175 ms (1.18x), Qwen 8,774 -> 6,393 ms (1.37x). Pool dispatch 1.75 -> 0.95 us. Shards per thread (medians of 3 rotated rounds) Qwen: long decode 43.3 (1) / 49.2 (2) / 48.9 (4) tok/s, sampled 48.4 / 54.0 / 53.3, short 54.7 / 56.5 / 58.7; SmolLM2 within noise. Sub-chunk 128 vs 64: 1.00x / 0.98x (not adopted). 12 threads: 0.78-0.90x (not adopted). Tests: runtime+kernels 1,284 passed, 4 failed; proxy+router9 96 passed, 0 failed.

passed 1380, failed 4, skipped 9.

## Failures and analysis

Four test failures, none from this change: lora_native bf16 tolerance (0.0626 > 0.05) and runtime_integration models_available (68 models found on this PC, test expects 2) fail identically on main fc5528c6; server test_run33_production_limits_http is flaky on this PC (failed once at 9.1 s, passed at 0.2 s; passed on main); network_training_lab swarm test failed once with a socket error under the full suite and passes alone. New tests lat_prefill_logits (2) and rope_table_cache_is_bit_identical_to_cold_computation pass.

## Verdict: pass

Exact changes, identical tokens, measured gains on the PC; regressions none.

## How to reproduce

Build latency_lab for fc5528c6 and this commit; run artifacts/lat_ab.ps1 and artifacts/lat_spt.ps1; summarise with ab_summary.py / spt_summary.py

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/ab_summary.py`: other evidence
- `artifacts/lat_ab.ps1`: other evidence
- `artifacts/lat_spt.ps1`: other evidence
- `artifacts/spt_summary.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/tests-base-4.log`: log of the run
- `logs/tests-work-full2.log`: log of the run
- `logs/tests-work-proxy.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/ab-spt/spt1-qwen05-1.err`: result file
- `results/ab-spt/spt1-qwen05-1.json`: result file
- `results/ab-spt/spt1-qwen05-2.err`: result file
- `results/ab-spt/spt1-qwen05-2.json`: result file
- `results/ab-spt/spt1-qwen05-3.err`: result file
- `results/ab-spt/spt1-qwen05-3.json`: result file
- `results/ab-spt/spt1-smollm2-1.err`: result file
- `results/ab-spt/spt1-smollm2-1.json`: result file
- `results/ab-spt/spt1-smollm2-2.err`: result file
- `results/ab-spt/spt1-smollm2-2.json`: result file
- `results/ab-spt/spt1-smollm2-3.err`: result file
- `results/ab-spt/spt1-smollm2-3.json`: result file
- `results/ab-spt/spt2-qwen05-1.err`: result file
- `results/ab-spt/spt2-qwen05-1.json`: result file
- `results/ab-spt/spt2-qwen05-2.err`: result file
- `results/ab-spt/spt2-qwen05-2.json`: result file
- `results/ab-spt/spt2-qwen05-3.err`: result file
- `results/ab-spt/spt2-qwen05-3.json`: result file
- `results/ab-spt/spt2-smollm2-1.err`: result file
- `results/ab-spt/spt2-smollm2-1.json`: result file
- `results/ab-spt/spt2-smollm2-2.err`: result file
- `results/ab-spt/spt2-smollm2-2.json`: result file
- `results/ab-spt/spt2-smollm2-3.err`: result file
- `results/ab-spt/spt2-smollm2-3.json`: result file
- `results/ab-spt/spt4-qwen05-1.err`: result file
- `results/ab-spt/spt4-qwen05-1.json`: result file
- `results/ab-spt/spt4-qwen05-2.err`: result file
- `results/ab-spt/spt4-qwen05-2.json`: result file
- `results/ab-spt/spt4-qwen05-3.err`: result file
- `results/ab-spt/spt4-qwen05-3.json`: result file
- `results/ab-spt/spt4-smollm2-1.err`: result file
- `results/ab-spt/spt4-smollm2-1.json`: result file
- `results/ab-spt/spt4-smollm2-2.err`: result file
- `results/ab-spt/spt4-smollm2-2.json`: result file
- `results/ab-spt/spt4-smollm2-3.err`: result file
- `results/ab-spt/spt4-smollm2-3.json`: result file
- `results/ab/full-qwen05-base-1.err`: result file
- `results/ab/full-qwen05-base-1.json`: result file
- `results/ab/full-qwen05-base-2.err`: result file
- `results/ab/full-qwen05-base-2.json`: result file
- `results/ab/full-qwen05-work-1.err`: result file
- `results/ab/full-qwen05-work-1.json`: result file
- `results/ab/full-qwen05-work-2.err`: result file
- `results/ab/full-qwen05-work-2.json`: result file
- `results/ab/full-smollm2-base-1.err`: result file
- `results/ab/full-smollm2-base-1.json`: result file
- `results/ab/full-smollm2-base-2.err`: result file
- `results/ab/full-smollm2-base-2.json`: result file
- `results/ab/full-smollm2-work-1.err`: result file
- `results/ab/full-smollm2-work-1.json`: result file
- `results/ab/full-smollm2-work-2.err`: result file
- `results/ab/full-smollm2-work-2.json`: result file
- `results/ab/pool-base.err`: result file
- `results/ab/pool-base.json`: result file
- `results/ab/pool-base2.err`: result file
- `results/ab/pool-base2.json`: result file
- `results/ab/pool-work.err`: result file
- `results/ab/pool-work.json`: result file
- `results/ab/pool-work2.err`: result file
- `results/ab/pool-work2.json`: result file
- `results/ab/spt2-qwen05.err`: result file
- `results/ab/spt2-qwen05.json`: result file
- `results/ab/spt2-smollm2.err`: result file
- `results/ab/spt2-smollm2.json`: result file
- `results/ab/spt4-qwen05.err`: result file
- `results/ab/spt4-qwen05.json`: result file
- `results/ab/spt4-smollm2.err`: result file
- `results/ab/spt4-smollm2.json`: result file
- `results/ab/sub128-qwen05-1.err`: result file
- `results/ab/sub128-qwen05-1.json`: result file
- `results/ab/sub128-qwen05-2.err`: result file
- `results/ab/sub128-qwen05-2.json`: result file
- `results/ab/sub128-qwen05-3.err`: result file
- `results/ab/sub128-qwen05-3.json`: result file
- `results/ab/sub128-smollm2-1.err`: result file
- `results/ab/sub128-smollm2-1.json`: result file
- `results/ab/sub128-smollm2-2.err`: result file
- `results/ab/sub128-smollm2-2.json`: result file
- `results/ab/sub128-smollm2-3.err`: result file
- `results/ab/sub128-smollm2-3.json`: result file
- `results/ab/sub64-qwen05-1.err`: result file
- `results/ab/sub64-qwen05-1.json`: result file
- `results/ab/sub64-qwen05-2.err`: result file
- `results/ab/sub64-qwen05-2.json`: result file
- `results/ab/sub64-qwen05-3.err`: result file
- `results/ab/sub64-qwen05-3.json`: result file
- `results/ab/sub64-smollm2-1.err`: result file
- `results/ab/sub64-smollm2-1.json`: result file
- `results/ab/sub64-smollm2-2.err`: result file
- `results/ab/sub64-smollm2-2.json`: result file
- `results/ab/sub64-smollm2-3.err`: result file
- `results/ab/sub64-smollm2-3.json`: result file
- `results/ab/thr12-qwen05.err`: result file
- `results/ab/thr12-qwen05.json`: result file
- `results/ab/thr12-smollm2.err`: result file
- `results/ab/thr12-smollm2.json`: result file
- `results/ab/tok-qwen05-base-1.err`: result file
- `results/ab/tok-qwen05-base-1.json`: result file
- `results/ab/tok-qwen05-base-2.err`: result file
- `results/ab/tok-qwen05-base-2.json`: result file
- `results/ab/tok-qwen05-base-3.err`: result file
- `results/ab/tok-qwen05-base-3.json`: result file
- `results/ab/tok-qwen05-work-1.err`: result file
- `results/ab/tok-qwen05-work-1.json`: result file
- `results/ab/tok-qwen05-work-2.err`: result file
- `results/ab/tok-qwen05-work-2.json`: result file
- `results/ab/tok-qwen05-work-3.err`: result file
- `results/ab/tok-qwen05-work-3.json`: result file
- `results/ab/tok-smollm2-base-1.err`: result file
- `results/ab/tok-smollm2-base-1.json`: result file
- `results/ab/tok-smollm2-base-2.err`: result file
- `results/ab/tok-smollm2-base-2.json`: result file
- `results/ab/tok-smollm2-base-3.err`: result file
- `results/ab/tok-smollm2-base-3.json`: result file
- `results/ab/tok-smollm2-work-1.err`: result file
- `results/ab/tok-smollm2-work-1.json`: result file
- `results/ab/tok-smollm2-work-2.err`: result file
- `results/ab/tok-smollm2-work-2.json`: result file
- `results/ab/tok-smollm2-work-3.err`: result file
- `results/ab/tok-smollm2-work-3.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_092000Z_runtime-latency_b986b1f`
