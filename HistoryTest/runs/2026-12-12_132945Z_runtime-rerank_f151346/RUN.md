# 2026-12-12_132945Z_runtime-rerank_f151346 — jina-reranker-v1-tiny-en (jina-bert-v2, gpustack F16 GGUF without pooler) cross-encoder on the native encoder vs float64

- **Date (UTC) / duration:** 2026-12-12T13:29:45Z / 1.6 s
- **Requested by / task or thread:** native-runtime-breadth-thread-PRC-14
- **Commit / branch / PR:** f15134657aabf9055b25708334055128bfb98285 / not recorded
- **Area / components under test:** runtime-rerank (integration test)
- **Machine:** cloud container

## What was tested and why

PRC-14 (NRT-2): jina-reranker-v1-tiny-en (jina-bert-v2, gpustack F16 GGUF without pooler) cross-encoder reranker GGUF loaded directly, scored natively (encoder + classification head, NexusEngine::rerank_pair). Checks: loads as a reranker (pooling rank), each of 3 queries ranks its own document first among 3, embeddings refused, pair token ids equal the reference tokenizer's, raw logits of 9 pairs (incl. accents/CJK and a ~190-token pair) within the bound of a float64 reference.

## How it was run

Model: jina-tiny-f16.gguf (sha256 in environment). Reference: jina-nopooler.ref.json (artifacts), made with the tools in artifacts from the Hugging Face checkpoint. Test: cargo test --release -p nexus-runtime --test rerank_real.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 1.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f15134657aab` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/jina-nopooler.ref.json`: other evidence
- `artifacts/jina_ref.py`: other evidence
- `artifacts/rerank_pairs.py`: other evidence
- `artifacts/rerank_ref.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_132945Z_runtime-rerank_f151346`
