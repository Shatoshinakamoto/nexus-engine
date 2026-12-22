# 2026-12-22_103701Z_runtime-bml_afa8463 — Compressed latent KV cache for MLA models (BML-6)

- **Date (UTC) / duration:** 2026-12-22T10:37:01Z / not recorded
- **Requested by / task or thread:** BML-6 int8 latent KV
- **Commit / branch / PR:** afa8463d0c0d2899a7b56e6e07a3f5cbcdf6bb50 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-bml (bench test)
- **Machine:** cloud container

## What was tested and why

Whether NEXUS_KV_DTYPE=f16|int8c on multi-head latent attention models saves KV memory at an acceptable accuracy cost, without changing the f32 default's results. Real model: DeepSeek-Coder-V2-Lite-Instruct Q4_K_M; synthetic DeepSeek-V2/V3; attention kernel alone.

## How it was run

examples/bsl16_kv_fidelity: prefill, then 128 teacher-forced steps, next-token logits compared with f32 (code text 2048 tokens, prose 1024 tokens), NEXUS_KQUANT_NATIVE=1, 4 vCPU / 16 GB. int8_layout_variants.log came from a temporary build of the same code with an extra switch (n = not centred, s = one scale per token) that was never committed. Test binaries ran on the same engine sources as the commit. kernel_speed.log: ignored test mla_kernel_speed, one thread, best of 7, three repeats, with some background load.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

KV bytes at 2176 tokens: f32 135.4 MB (270.7 MB before this change, computed from the two stored copies), f16 67.7 MB, int8c 36.7 MB (27.1 percent). int8c vs f32: code KL mean 0.0022 p99 0.044 top-1 99.2 percent, largest logit difference 6.4 percent of the range; prose KL 0.0039 p99 0.064 top-1 97.7 percent, 5.6 percent. f16: KL 0.0005 / 0.0003, top-1 100 / 98.4 percent. Whole-model step time: int8c 317 vs f32 317 ms (code), 267 vs 295 ms (prose), within the run-to-run noise (the same f16 format measured 355 and 319 ms). Kernel alone: int8c 0.83-0.95x of f32 time in most rounds up to 4096 tokens, 0.44-0.79x at 16384. Suites: 21 kv and 22 prefix lib tests, batched_mla_moe 6, mla_native 4, mla_kv_compressed 4, swa_reclaim 2, bml3 2 (1 ignored), nxdb32 3, lc40 1, mpx_linger 4, all pass.

passed 69, failed 0, skipped not counted.

## Failures and analysis

None. The real-model checks inside mla_native and batched_mla_moe skipped (their environment variables were not set).

## Verdict: partial

Memory, closeness and speed are measured and good enough for an opt-in, but the BML-6 row also asks for a long-context needle test and LiveCodeBench on an MLA model, which were not run.

## How to reproduce

cargo test --release -p nexus-runtime --test mla_kv_compressed; same with -- --ignored --nocapture mla_kernel_speed; NEXUS_KQUANT_NATIVE=1 cargo run --release -p nexus-runtime --example bsl16_kv_fidelity -- <DeepSeek-Coder-V2-Lite-Instruct-Q4_K_M.gguf> <text> 2048 128

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/int8_layout_variants.log`: log of the run
- `logs/kernel_speed.log`: log of the run
- `logs/real_deepseek_fidelity.log`: log of the run
- `logs/tests.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_103701Z_runtime-bml_afa8463`
