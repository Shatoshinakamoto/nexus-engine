# 2026-12-22_085916Z_runtime-bml_e2838af — BML-1b exact-bits AVX2 kernels for Q2_K, Q3_K, IQ4_XS, IQ1: before/after speed and tests

- **Date (UTC) / duration:** 2026-12-22T08:59:16Z / not recorded
- **Requested by / task or thread:** BML-1b fused low-bit kernels
- **Commit / branch / PR:** e2838af1e0f5e2fc9d942e4f4c5239ae1ade9139 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-bml (bench test)
- **Machine:** cloud container

## What was tested and why

In-place low-bit matvec kernels before (main ead42467) and after BML-1b: same bits, how much faster, and real Q2_K / IQ3_XS decode against the Q8_0 copy.

## How it was run

Old and new release test binaries run alternately on a shared 4-vCPU cloud VM. Kernel lab: 1 thread, 1536 x 8960, 5 old/new pairs, median. Real models: Qwen2.5-Coder-1.5B-Instruct Q2_K and IQ3_XS (bartowski GGUFs), 13-token prompt, 32 greedy tokens, 4 threads. Load average and running rustc count are printed before each run.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Kernel Gweights/s before -> after: Q2_K 0.95 -> 6.58, Q3_K 0.83 -> 6.40, IQ4_XS 1.27 -> 7.17, IQ1_S 0.96 -> 4.79, IQ1_M 0.72 -> 3.89, IQ3_S 2.55 -> 3.25, IQ2 about equal. Real Q2_K decode, quiet box: 1.58 -> 10.19 and 1.82 -> 11.30 tok/s (0.91x and 0.78x of Q8_0); busy box, 6 pairs: 0.67-1.10 -> 5.2-10.7 tok/s (1.01-1.36x of Q8_0). IQ3_XS: 0.57x -> 0.69-0.71x of Q8_0. Logit error vs F16 as before (2.83e-4, 1.24e-3), argmax 13/13. Tests: bml1_lowbit_matvec 8 (also 8 with the portable kernel forced), direct_load 17, kquant_native 2, nexus-ollama lib 197, iq_oracle 1, real models 2.

passed 235, failed 0, skipped not counted.

## Failures and analysis

During development the new random-byte test failed once: IQ4_XS clamped NaN/Inf scales while the shared decoder does not; fixed before this commit, all logs here are from the fixed code. q2k_ab_quiet_interrupted.log stops after two pairs because the session restarted. clippy.log lists errors only in files this change does not touch.

## Verdict: pass

Bit-identical results; targeted kernels 5-8x faster with the same memory. Quiet-box Q2_K decode is still a little slower than Q8_0, so the switch stays opt-in.

## How to reproduce

cargo test --release -p nexus-runtime --test bml1_lowbit_matvec -- --ignored --nocapture --test-threads 1 lab_kernel_speed ; NEXUS_LOWBIT_MODEL=<gguf> cargo test --release -p nexus-runtime --test bml1_lowbit_native -- --nocapture --test-threads 1 ; run both on ead42467 and on this commit

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/clippy.log`: log of the run
- `logs/iq3xs_ab.log`: log of the run
- `logs/kernel_lab_ab.log`: log of the run
- `logs/nexus_ollama_tests.log`: log of the run
- `logs/q2k_ab_busy.log`: log of the run
- `logs/q2k_ab_overlapping_builds.log`: log of the run
- `logs/q2k_ab_quiet_interrupted.log`: log of the run
- `logs/real_models_f16.log`: log of the run
- `logs/tests.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_085916Z_runtime-bml_e2838af`
