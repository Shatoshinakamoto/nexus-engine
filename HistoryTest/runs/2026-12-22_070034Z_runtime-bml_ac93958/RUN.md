# 2026-12-22_070034Z_runtime-bml_ac93958 — BML-1 low-bit kernels + BML-3 short verify: unit/integration tests

- **Date (UTC) / duration:** 2026-12-22T07:00:34Z / not recorded
- **Requested by / task or thread:** Learn big-model speed tricks from TPU video (BML-1, BML-3)
- **Commit / branch / PR:** ac9395816239e1e7a3115da788a54da7ff9066fa / not recorded
- **Area / components under test:** runtime-bml (unit test)
- **Machine:** cloud container

## What was tested and why

New in-place low-bit GGUF kernels (BML-1) and the batched short-verify rule (BML-3): kernel exactness, hostile shapes, multi-input bits, decoder rebuild, BML-3 rule and bit-identity, expert-pass count; plus the nexus-ollama suite and the nexus-runtime lib and neighbouring batched/direct-load/K-quant test files.

## How it was run

cargo test --release -p nexus-ollama --no-fail-fast; cargo test --release -p nexus-runtime --no-fail-fast --lib --test bml1_lowbit_matvec --test bml3_short_chain_verify --test kquant_native --test direct_load --test batched_mla_moe --test nns_moe --test runtime_integration --test bsl19_batch_identity; bml3 lab test run twice with NEXUS_LAYER_PROFILE=1 and NEXUS_BATCHED_FORWARD=0/1. fmt check clean; clippy -D warnings clean on the changed files (cloud rustc 1.97 flags older files that CI's newer stable does not).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-ollama: all 18 test binaries pass. nexus-runtime: lib 1524/1525 on the first run; the one failure was a dtype-count assertion that needed updating for the new kinds, fixed and rechecked (runtime_recheck.log); all 8 listed test files pass. BML-3: a 4-token verify window costs 16 expert passes token by token and 5 batched (bml3_expert_passes.log), logits bit-identical. Kernel lab (1 thread, 1536x8960): IQ2/IQ3 2.9-3.5 Gweights/s, Q2_K/Q3_K/IQ1/IQ4_XS 0.8-1.2.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

compute::tests::cpu_backend_capabilities_report_no_matrix_units_and_all_dtypes expected 9 dtypes; the CPU backend now also lists the 10 low-bit kinds. Test updated (product behaviour intended).

## Verdict: pass

All tests pass after the intended count update.

## How to reproduce

Commands in command/how; real-model test needs NEXUS_LOWBIT_MODEL.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/bml3_expert_passes.log`: log of the run
- `logs/kernels.log`: log of the run
- `logs/loader_tests.log`: log of the run
- `logs/runtime_recheck.log`: log of the run
- `logs/runtime_tests.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_070034Z_runtime-bml_ac93958`
