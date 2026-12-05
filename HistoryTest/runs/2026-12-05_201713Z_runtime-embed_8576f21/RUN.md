# 2026-12-05_201713Z_runtime-embed_8576f21 — nomic-embed-text v1.5 (nomic-bert GGUF F16) on the native encoder vs float64 NumPy reference

- **Date (UTC) / duration:** 2026-12-05T20:17:13Z / 3.9 s
- **Requested by / task or thread:** native runtime thread, NRT-2b
- **Commit / branch / PR:** 8576f2171a217f4305f00e0516e89480071d8bce / not recorded
- **Area / components under test:** runtime-embed (integration test)
- **Machine:** cloud container

## What was tested and why

NRT-2b: the native BERT-family encoder and WordPiece tokenizer on nomic-embed-text v1.5 (nomic-bert: RoPE, fused QKV, SwiGLU, post-LN). Checks: loads directly as an embedding model with no decoder layers; 3 retrieval queries rank their own document first; chat refused; token ids and vectors of 8 texts (incl. accents, CJK, punctuation, an over-long word) match an independent float64 NumPy reference (bert_ref.py, own GGUF reader and own WordPiece).

## How it was run

Reference: python3 -I bert_ref.py nomic-embed-text.gguf nomic_ref.json (artifacts). Test: cargo test --release -p nexus-runtime --test encoder_bert_real with NEXUS_REAL_BERT_GGUF and NEXUS_BERT_REF. Model: Ollama nomic-embed-text blob (GGUF F16, 274,290,656 bytes).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 3.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8576f2171a21` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/bert_ref.py`: other evidence
- `artifacts/ggufr.py`: other evidence
- `artifacts/nomic_ref.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_201713Z_runtime-embed_8576f21`
