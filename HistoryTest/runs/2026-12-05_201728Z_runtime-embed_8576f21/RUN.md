# 2026-12-05_201728Z_runtime-embed_8576f21 — all-MiniLM-L6-v2 (bert GGUF F16) on the native encoder vs float64 reference from the Hugging Face weights

- **Date (UTC) / duration:** 2026-12-05T20:17:28Z / 0.8 s
- **Requested by / task or thread:** native runtime thread, NRT-2b
- **Commit / branch / PR:** 8576f2171a217f4305f00e0516e89480071d8bce / not recorded
- **Area / components under test:** runtime-embed (integration test)
- **Machine:** cloud container

## What was tested and why

NRT-2b plain BERT path (learned positions, separate Q/K/V with biases, GELU-erf MLP, post-LN) on all-MiniLM-L6-v2. The reference is fully independent of the GGUF: bert_ref.py --hf reads sentence-transformers/all-MiniLM-L6-v2 model.safetensors (F32) and vocab.txt, tokenizes with its own BasicTokenizer + WordPiece, runs float64 math. Same checks as the nomic run.

## How it was run

Reference: python3 -I bert_ref.py --hf <all-minilm-l6-v2 folder> minilm_hf_ref.json. Model: second-state/All-MiniLM-L6-v2-Embedding-GGUF all-MiniLM-L6-v2-ggml-model-f16.gguf (pinned in scripts/real/models.lock.json, fetched with fetch_models.py). cargo test --release -p nexus-runtime --test encoder_bert_real.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8576f2171a21` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/minilm_hf_ref.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_201728Z_runtime-embed_8576f21`
