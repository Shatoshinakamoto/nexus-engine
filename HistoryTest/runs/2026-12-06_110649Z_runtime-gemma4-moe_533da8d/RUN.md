# 2026-12-06_110649Z_runtime-gemma4-moe_533da8d — Gemma 4 26B-A4B MoE layout on a synthetic model vs float64 reference

- **Date (UTC) / duration:** 2026-12-06T11:06:49Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 533da8dd8da1e8e3f9d796ae11087001a16601a4 / not recorded
- **Area / components under test:** runtime-gemma4-moe (integration test)
- **Machine:** cloud container

## What was tested and why

The native Gemma 4 26B-A4B feed-forward (dense GeGLU MLP plus 8-of-128-style routed experts from a fused Q8_0 gate/up slab, router scale, per-expert scales, three extra norms) on a 6-layer synthetic fixture with the real file's tensor names and metadata. Compared every position's logits with an independent float64 NumPy reference of the llama.cpp/Hugging Face formulas (gemma4_ref.py, in artifacts). Bound stated before the run: 1e-4 of the logit range and the same argmax at every position.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `533da8dd8da1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/gemma4_ref.py`: other evidence
- `artifacts/ref.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_110649Z_runtime-gemma4-moe_533da8d`
