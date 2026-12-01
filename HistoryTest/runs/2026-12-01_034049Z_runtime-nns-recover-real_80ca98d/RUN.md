# 2026-12-01_034049Z_runtime-nns-recover-real_80ca98d — NNS-1d run 1: cross-entropy on self-written text, 300 steps, lr 2e-4 (overfits)

- **Date (UTC) / duration:** 2026-12-01T03:40:49Z / 0.0 s
- **Requested by / task or thread:** NNS-1d
- **Commit / branch / PR:** 80ca98d / not recorded
- **Area / components under test:** runtime-nns-recover-real (eval test)
- **Machine:** cloud container

## What was tested and why

Whether a short LoRA fine-tune with the sffn gate on recovers the perplexity the gate costs (target: within 2 % of dense at keep 0.5).

## How it was run

Model: Qwen2.5 0.5B Instruct Q8_0 (.nexus compiled from Qwen/Qwen2.5-0.5B-Instruct-GGUF qwen2.5-0.5b-instruct-q8_0.gguf with --policy q8_0; weights not archived). 4 vCPU cloud container. The test writes 32 x 96-token continuations from fixed prompts with the dense model (temperature 0.8, fixed seeds), trains a rank-8 alpha-16 LoRA with FFN sparsity keep=0.5 on (input and intermediate top-k mask, same cut as the engine's sffn gate), then measures perplexity on two held-out passages: dense, sffn=0.5, sffn=0.5 + adapter, dense + adapter, dense after adapter removal (must equal dense exactly). Loss: cross-entropy on the sampled tokens (LoraTrainer::step), 300 steps (about 9 epochs), lr 2e-4. Run on the working tree just before commit 80ca98d; that test version is reproduced by NEXUS_NNS_LOSS=ce on the committed test.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Perplexity (passage 1 / passage 2): dense 19.65 / 28.90; sffn=0.5 29.50 / 39.48; sffn=0.5 + adapter 125.6 / 203.4; dense + adapter 93.1 / 171.0. Training loss 2.05 -> 0.11. Removing the adapter restored the dense numbers exactly.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

Recovery failed: the adapter memorised 3,260 training tokens (loss 0.11) and made held-out perplexity 4 to 5x worse.

## Verdict: fail

The command ended with exit code 0.

## How to reproduce

NEXUS_NNS_MODEL=<model.nexus> NEXUS_NNS_LOSS=ce NEXUS_NNS_STEPS=300 NEXUS_NNS_LR=2e-4 cargo test --release -p nexus-runtime --test nns_recover real_model -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/rec1.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/rec1.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_034049Z_runtime-nns-recover-real_80ca98d`
