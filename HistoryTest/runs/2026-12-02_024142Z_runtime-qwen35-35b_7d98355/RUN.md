# 2026-12-02_024142Z_runtime-qwen35-35b_7d98355 — Qwen3.5 35B-A3B MoE runs natively on the owner's PC (CPU)

- **Date (UTC) / duration:** 2026-12-02T02:41:42Z / 843.0 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-3 Qwen3.5 35B)
- **Commit / branch / PR:** 7d98355c6eb0de0651ef9a168e593b9a9d6f134b / not recorded
- **Area / components under test:** runtime-qwen35-35b (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

NRT-3: first real run of the qwen35moe family (Gated DeltaNet + gated attention + MoE) at 35B-A3B through the native engine, loaded directly from GGUF. Checks a factual completion, a chat answer, and that the recurrent state resets.

## How it was run

Owner's PC (Ryzen 9 5900X 12C/24T, 95.9 GB RAM, 79.8 GB free), CPU only, detached worktree of origin/main 7d98355 on A:, CARGO_TARGET_DIR on A:. Model: unsloth/Qwen3.5-35B-A3B-GGUF rev bc014a17 Qwen3.5-35B-A3B-Q4_K_M.gguf, 22,016,023,168 bytes, SHA-256 3b46d1066bc91cc2d613e3bc22ce691dd77e6f0d33c9060690d24ce6de494375 (matched the pin; downloaded to A: because no local copy existed). cargo test --release -p nexus-runtime --test qwen35_native -- --nocapture --test-threads 1.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

2 passed, 1 failed in 839.5 s. Completion 'The capital of France is' -> ' Paris.\nThe capital of France is' (10.5 s including load). Recurrent state reset test passed. Peak working set 52.15 GB, peak private 33.36 GB (2 s samples). logits_match_the_reference reported ok but was a skip (NEXUS_QWEN35_REF not set).

passed 2, failed 1, skipped not counted; duration 843.0 s.

## Failures and analysis

qwen35_answers_natively: the chat answer opened with a <think> block and the test's 24-token budget ran out inside it, so '42' never appeared. Not a numerical fault; the test budget did not allow for a thinking model. Fixed in the test (larger budget, answer read after </think>) and rerun.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `7d98355c6eb0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/q35_pc.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_024142Z_runtime-qwen35-35b_7d98355`
