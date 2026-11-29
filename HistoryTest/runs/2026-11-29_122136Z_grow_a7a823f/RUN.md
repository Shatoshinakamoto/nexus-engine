# 2026-11-29_122136Z_grow_a7a823f — Kinship check on real models: unrelated Coder+Instruct refused, fine-tunes pass

- **Date (UTC) / duration:** 2026-11-29T12:21:36Z / not recorded
- **Requested by / task or thread:** grow-nxm-models thread
- **Commit / branch / PR:** a7a823f3c5e665633cedc0872a25fe29a6143e21 / claude/project-thread-jh4n8n
- **Area / components under test:** grow (e2e test)
- **Machine:** cloud container

## What was tested and why

Checks that the new kinship check refuses the real mix that produced garbage on the owner's PC (Qwen2.5-Coder with Qwen2.5-Instruct) and still accepts real fine-tunes and quantisation variants of one model.

## How it was run

Release nexus-runtime grow with five plans (results/*.json) on Q8_0/Q4_K_M GGUFs: qwen2.5-0.5b-instruct (q8_0, q4_k_m), qwen2.5-coder-0.5b-instruct q8_0, SmolLM2-135M and SmolLM2-135M-Instruct Q8_0. Output .gguf files were deleted after the run (weights are not archived).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

coder_gen (moe, Coder base + Instruct expert): refused, exit 1, weight cosine 0.52 over 16 tensors. gen_widen_coder (widen Instruct + Coder): refused, exit 1, cosine 0.52. coder_gen_allowed (same with allow_unrelated): exit 0, kinship 0.5222, 944M params, note warns. smol_base_instruct: exit 0, kinship 0.9959. qwen_q8_q4 (Q8_0 base + Q4_K_M expert of the same model): exit 0, kinship 0.9993. Earlier cloud repro of the unrelated mix (commit b2856d6, llama.cpp perplexity via llama-cpp-python 0.3.16): Coder 12.49, Instruct 4.467, MoE k2 Coder base 358.1, MoE Instruct experts on Coder base 164344, widen 0.5/0.5 148.3.

passed 5, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `a7a823f3c5e6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/coder_gen.err`: result file
- `results/coder_gen.json`: result file
- `results/coder_gen_allowed.json`: result file
- `results/coder_gen_allowed.out`: result file
- `results/gen_widen_coder.err`: result file
- `results/gen_widen_coder.json`: result file
- `results/qwen_q8_q4.json`: result file
- `results/qwen_q8_q4.out`: result file
- `results/smol_base_instruct.json`: result file
- `results/smol_base_instruct.out`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_122136Z_grow_a7a823f`
