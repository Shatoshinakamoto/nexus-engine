# 2026-12-08_102952Z_unx-qa11-recipe-repeat_dfab7d1 — QA-11 recipe reproducibility through the production jobs on SmolLM2-135M

- **Date (UTC) / duration:** 2026-12-08T10:29:52Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM roadmap thread
- **Commit / branch / PR:** dfab7d164cfcccfee0d6ba9f65c9394864bf9c86 / not recorded
- **Area / components under test:** unx-qa11-recipe-repeat (e2e test)
- **Machine:** cloud container

## What was tested and why

Closes the QA-11 gaps: repeated quantisation and an LLM training recipe through the production job interface (not the CLI or a study script), with the cause of a difference shown to be the recipe.

## How it was run

Throw-away loopback server; SmolLM2-135M-Instruct (Apache-2.0) compiled to .nexus f16 with nexus-ollama compile. RR-001 POST /v1/nexus/jobs/native quantize q8_0 twice. RR-002 POST /v1/nexus/jobs/lora-train twice (rank 4, alpha 8, lr 5e-4, 8 steps, batch 2, seed 7, export f32, 8 rows + 2 held-out), then nexus-runtime update replay of the second job's update against the recipe. RR-003 same recipe with seed 8; replay of that update with seed 7 must refuse. tests/real/production/live_recipe_repeat.py.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3/3. Quantise: both jobs output sha256 09595a1e...b7c3, production record names the same digest, mean cosine 0.999988. LoRA: identical losses in both jobs (train 3.8201 -> 2.3025, held-out 3.9427 -> 2.0195); the .nxu files differ only by issue time/signature (update ids differ) and replay accepted the second update's adapter bytes as the recipe's (ok:true). Seed 8: different adapter (train loss 2.2365), replay with seed 7 refused (exit 1).

passed 3, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

nexus-ollama compile <smollm2-135m-instruct folder> --policy f16 -o <models>/smollm2.nexus; python3 -I tests/real/production/live_recipe_repeat.py --bin-dir target/release --model <models>/smollm2.nexus --source <folder>/model.safetensors --models-dir <models> --work <dir>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/live.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_102952Z_unx-qa11-recipe-repeat_dfab7d1`
