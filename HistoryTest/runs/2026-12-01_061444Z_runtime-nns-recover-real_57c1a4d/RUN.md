# 2026-12-01_061444Z_runtime-nns-recover-real_57c1a4d — NNS-1e: top-64 distillation on WikiText-2, Qwen2.5 0.5B sffn=0.5 (stopped at 112k of 150k tokens)

- **Date (UTC) / duration:** 2026-12-01T06:14:44Z / 0.0 s
- **Requested by / task or thread:** NNS-1e
- **Commit / branch / PR:** 57c1a4de / not recorded
- **Area / components under test:** runtime-nns-recover-real (eval test)
- **Machine:** cloud container

## What was tested and why

Whether distillation over a real corpus (one pass, no repeats) recovers the perplexity the sffn=0.5 gate costs, and how recovery grows with training tokens. Target: within 2 % of dense.

## How it was run

Model: Qwen2.5 0.5B Instruct Q8_0 .nexus (not archived). Corpus: WikiText-2 raw train split (Salesforce/wikitext on Hugging Face, CC BY-SA 4.0, parquet SHA-256 e83889baabc497075506f91975be5fac0d45c5290b6b20582c8cd1e853d0c9f7), headings and paragraphs under 40 words dropped, spacing detokenised (paragraph file SHA-256 bc9cd6bc4040e5b2eeb6f34a2cbda679caebe81ee6c862e284968a1f86ae774e; not archived). 128-token windows, dense teacher top-64 per position from one batched pass; rank-8 alpha-16 LoRA, lr 2e-4, FFN sparsity keep 0.5 in the trainer. Held out: two passages in tests/nns_recover.rs and the last 1,024 corpus tokens (two halves). Checkpoints every 37,504 tokens. Commit 57c1a4de; 4 vCPU cloud, partly shared with builds at low priority.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Perplexity (passage 1 / passage 2 / corpus tail a / tail b): dense 19.65 / 28.90 / 23.29 / 43.58; sffn=0.5 29.50 / 39.48 / 38.86 / 80.88. Gated + adapter at 37.5k tokens 28.68 / 40.94 / 37.00 / 74.48; at 75k 23.54 / 34.96 / 36.38 / 69.93; at 112.5k 25.60 / 36.51 / 39.12 / 68.74. Dense + adapter at 75k 19.93 / 30.82 / 26.07 / 48.77.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

Stopped by the session's 2-hour background limit after the 112.5k checkpoint (window 875 of 1171); no final JSON line and no adapter-removal check in this run (that check passed in the earlier NNS-1d runs). Recovery is 16 to 61 % of the gap at 75k and does not keep improving at 112.5k; the 2 % target is not met.

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

NEXUS_NNS_MODEL=<model.nexus> NEXUS_NNS_CORPUS=<paragraphs.txt> NEXUS_NNS_TOKENS=150000 NEXUS_NNS_CHECKPOINTS=4 cargo test --release -p nexus-runtime --test nns_recover real_model_corpus -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/rec4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/rec4.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_061444Z_runtime-nns-recover-real_57c1a4d`
