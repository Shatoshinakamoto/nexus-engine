# 2026-12-12_180611Z_runtime-gemma3n_a206420 — PRC-21b Gemma 3n E2B text graph native vs float64 Hugging Face decoder layers

- **Date (UTC) / duration:** 2026-12-12T18:06:11Z / 472.3 s
- **Requested by / task or thread:** PRC-21b Gemma 3n audio thread
- **Commit / branch / PR:** a2064205088637293de7ac10ff08ef3a96262c33 / not recorded
- **Area / components under test:** runtime-gemma3n (integration test)
- **Machine:** cloud container

## What was tested and why

Native gemma3n text graph (AltUp predict/correct, Laurel, Gaussian top-k on layers 0-9, per-layer embeddings, KV-shared layers 20-29, sliding window 512): chat prompt ids vs the Hugging Face tokenizer + chat template; logits at every position of a 31-token chat (prompt + native greedy continuation) and a 691-token plain text (past the sliding window) vs Hugging Face's own Gemma3nTextDecoderLayer modules run in float64 on weights dequantised from the same GGUF; greedy chat answer.

## How it was run

ggml-org/gemma-3n-E2B-it-GGUF Q8_0 (fetch id gemma-3n-e2b-it-gguf, Gemma terms accepted for testing 2026-11-29) loaded directly; reference artifacts/gemma3n_ref.py (transformers 5.27.1, torch 2.15 CPU, float64, one layer at a time) with config.json of unsloth/gemma-3n-E2B-it (fetch id gemma-3n-e2b-it-hf); ids in artifacts/*.json. Bound stated before the run: same argmax everywhere, top-16 logits within 2e-2 absolute (soft-capped at 30).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Prompt ids equal. Chat: argmax 31/31, worst top-16 |diff| 4.7e-5, last-position all-vocab |diff| 1.6e-5. Long text: argmax 691/691, worst top-16 |diff| 9.6e-4, last-position 2.2e-5. Greedy chat: 'The capital of France is Paris.' (teacher-forced reference picks the same 9 tokens). Token path ~0.16 s/token on 4 cloud cores.

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 472.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Fetch both ids with --accept-licence; python -I gemma3n_ref.py --gguf <gguf> --config <hf>/config.json --ids full_ids.json --out ref_full.json, then add n_prompt=22 to it; same for long_ids.json with text = the paragraph (see long_ids decode); then run command.txt with NEXUS_REAL_GEMMA3N_GGUF and NEXUS_GEMMA3N_REF=ref_full.json,ref_long.json.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/dump.json`: other evidence
- `artifacts/full_ids.json`: other evidence
- `artifacts/gemma3n_ref.py`: other evidence
- `artifacts/long_ids.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_180611Z_runtime-gemma3n_a206420`
