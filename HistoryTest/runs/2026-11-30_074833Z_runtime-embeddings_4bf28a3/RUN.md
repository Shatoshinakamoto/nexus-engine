# 2026-11-30_074833Z_runtime-embeddings_4bf28a3 — NRT-2 real embedding models natively in NEXUS: retrieval set and engine checks

- **Date (UTC) / duration:** 2026-11-30T07:48:33Z / 489.7 s
- **Requested by / task or thread:** Build full native NEXUS runtime
- **Commit / branch / PR:** 4bf28a3a081f0675e0e33373ba165de2e2664499 / not recorded
- **Area / components under test:** runtime-embeddings (e2e test)
- **Machine:** cloud container

## What was tested and why

EmbeddingGemma 300M and Qwen3-Embedding 0.6B (Ollama blobs, q8_0 .nexus) embed natively: 16-question retrieval set via /v1/embeddings, determinism, /api/embed parity, chat refusal, comparison with the old token-row mean of the Gemma 3 4B chat model; plus the Rust real test embeddings_native.rs

## How it was run

nexus-ollama compile <blob> --policy q8_0; python3 -I tests/real/runtime/test_embeddings_real.py; cargo test --release -p nexus-runtime --test embeddings_native with NEXUS_REAL_EMBED_DIR

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 489.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4bf28a3a081f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_074833Z_runtime-embeddings_4bf28a3`
