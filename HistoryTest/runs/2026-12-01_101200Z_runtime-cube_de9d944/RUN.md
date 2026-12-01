# 2026-12-01_101200Z_runtime-cube_de9d944 — RCR-3 real models: batched pass bit-identical, MoE tokens/s

- **Date (UTC) / duration:** 2026-12-01T10:12:00Z / not recorded
- **Requested by / task or thread:** Claude
- **Commit / branch / PR:** de9d9445b928398eeafd37a9ac27f14f879a5db6 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (eval test)
- **Machine:** cloud container

## What was tested and why

Real-weight check of RCR-3 part 1: Granite 3 MoE 1B (granite3-moe:1b, Ollama blob sha256 6bd48eb2b42c83802e8b07a4a8d74cb15b641cf083d7d56f32974b27d64a3ac9, GGUF loaded directly), Gemma 2 2B (gemma2:2b, blob sha256 7462734796d67c40ecec2ca98eddf970e171dbb6b370e43fd633ee75b69abe1b, GGUF direct) and Qwen 2.5 0.5B q8_0 .nexus: four real prompts in one batched pass vs token by token; then cube_bench serial vs whole batched pass on Granite 3 MoE with 4/8/16 sessions x 16 tokens.

## How it was run

NEXUS_REAL_BATCH_MODELS=<paths> cargo test --release -p nexus-runtime --test cube_moe_batch real_models -- --nocapture; target/release/examples/cube_bench <granite-moe.gguf> serial|whole N 16. 4 vCPU cloud container, nothing else running during the bench.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Bit-identical logits on every item: granitemoe 22/22, gemma2 25/25, qwen2 21/21. Granite 3 MoE tokens/s serial -> whole batched pass: 4 sessions 7.03 -> 12.56 (1.8x), 8: 7.09 -> 15.86 (2.2x), 16: 7.33 -> 21.98 (3.0x); same generated ids per session count. Before this change MoE and Gemma/Granite models fell back to serial inside the batch.

passed 7, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

See how; models fetched from registry.ollama.ai/v2/library/<name>/blobs/<digest> and checked against the digests above.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/real_ident.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/moe_bench.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_101200Z_runtime-cube_de9d944`
