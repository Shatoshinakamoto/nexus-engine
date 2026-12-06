# 2026-12-06_104651Z_runtime-gemma4-e2b_3d6de58 — runtime-gemma4-e2b

- **Date (UTC) / duration:** 2026-12-06T10:46:51Z / 183.4 s
- **Requested by / task or thread:** Build-full-native-NEXUS-runtime-NRT-3-Gemma-4-E2B
- **Commit / branch / PR:** 3d6de58ff014faef4120fc9e962c24e573b86cb9 / not recorded
- **Area / components under test:** runtime-gemma4-e2b (integration test)
- **Machine:** cloud container

## What was tested and why

Gemma 4 E2B (per-layer embeddings, KV-shared layers) natively vs an independent float64 NumPy reference of the Hugging Face formulas (gemma4_ref.py), 6-token completion prompt; plus completion and chat answers.

## How it was run

ggml-org/gemma-4-E2B-it-GGUF Q4_0 (pinned 2a8538c2). NEXUS_GEMMA4_TRANSCODE=f16 keeps the one BF16 tensor at F16 so the comparison measures the graph. Bound 1e-3 of the logit range, same argmax at every position.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 183.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3d6de58ff014` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/gemma4_ref.py`: other evidence
- `artifacts/ref6_summary.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_104651Z_runtime-gemma4-e2b_3d6de58`
