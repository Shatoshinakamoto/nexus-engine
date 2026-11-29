# 2026-11-29_085332Z_grow_f24b639 — Model growth on real GGUF models with llama.cpp perplexity

- **Date (UTC) / duration:** 2026-11-29T08:53:32Z / 50.2 s
- **Requested by / task or thread:** Grow .nxm models to 600B
- **Commit / branch / PR:** f24b639753f6ff3615c88f402fc31c4161162e10 / claude/project-thread-jh4n8n
- **Area / components under test:** grow (e2e test)
- **Machine:** cloud container

## What was tested and why

Grows SmolLM2-135M (Q8_0, Apache-2.0), Qwen3-0.6B (Q8_0, Apache-2.0) and Qwen2.5-0.5B-Instruct (Q8_0, Apache-2.0) by MoE up-cycling (4 copies), Net2Net widening (2x) and depth up-scaling (SOLAR-style), plus SmolLM2 base+instruct mixed MoE and widen. Checks the grown files load in llama.cpp and that function-preserving growth stays within 2 percent of the parent's perplexity (RR-GROW-FP).

## How it was run

python3 -I tests/real/production/live_grow_models.py target/release/nexus-runtime --base ... --pair ... --python <venv with llama-cpp-python 0.3.16>. Model sha256: SmolLM2-135M.Q8_0 b761d9cc..., SmolLM2-135M-Instruct-Q8_0 5a139571..., Qwen3-0.6B-Q8_0 9465e63a..., qwen2.5-0.5b-instruct-q8_0 ca59ca7f... (Hugging Face QuantFactory, bartowski, Qwen).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 50.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f24b639753f6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_085332Z_grow_f24b639`
