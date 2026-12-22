# 2026-12-22_114936Z_runtime-ogec_377cf20 — OGEC-8a: many-step patch profile (SD 2.1-base, 20 DDIM steps) and few-step vs many-step CLIP scores

- **Date (UTC) / duration:** 2026-12-22T11:49:36Z / not recorded
- **Requested by / task or thread:** OGEC thread, OGEC-8a
- **Commit / branch / PR:** 377cf20d90115d2cd1a2dfe16888893b5bee6c7e / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

The many-step engine of NRT-7 (SD 2.1-base with a step hook) is on main, so two open checks could run: claim OGEC-C3 on a many-step sampler (do patches lock early, and can their prediction be frozen?) and claim OGEC-C2 (do 1-4 steps of a distilled model match a many-step model?).

## How it was run

ogec_sd21_profile: 3 fixed prompts, 512 px, 20 DDIM steps, guidance 7.5, 16 px patches, unfrozen then frozen at tau 0.05 and 0.1 (same seeds). ogec_patch_profile: SD-Turbo at 1, 2 and 4 steps, same prompts and seeds. CLIP ViT-B/32 prompt-match score with scripts/real/clip_score.py (torch 2.16.0+cpu, transformers 4.57.1). 4 vCPU cloud, CPU only. Picture sheet results/sheet.png: columns SD-Turbo 1, 2, 4 steps, SD 2.1 20 steps, SD 2.1 frozen at 0.05, at 0.1.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

C3, many steps: between steps 4 and 12 the prediction of 42-93% of patches changes by under 5% per step, then every patch moves again in the last 3 steps (0% under 5%). Freezing for good at tau 0.05 reuses 84-85% of patch-steps and breaks the pictures: 16.9-21.3 dB against unfrozen, CLIP 0.335 -> 0.313; at 0.1: 14.2-15.8 dB, CLIP 0.281, blocky smears. C2: mean CLIP score SD-Turbo 1 step 0.327, 2 steps 0.333, 4 steps 0.322, SD 2.1 20 steps 0.335; own prompt ranked first for every picture in all sets; time per picture 52 / 63 / 85 s against 361-388 s. No time saved by freezing on a U-Net (357-391 s with or without).

passed 2, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Both measurements finished and are consistent across the 3 prompts; small prompt set, stated.

## How to reproduce

Fetch sd21-base, sd-turbo and the two clip-vit-base-patch32 entries with scripts/real/fetch_models.py, build the two examples in release, run logs/commands.sh.txt, then clip_score.py on the pictures.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/commands.sh.txt`: log of the run
- `logs/logs/summary.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/clip/score_pairs_sd21_s20_k2_t0.05.json`: result file
- `results/results/clip/score_pairs_sd21_s20_k2_t0.1.json`: result file
- `results/results/clip/score_pairs_sd21_s20_k2_t0.json`: result file
- `results/results/clip/score_pairs_turbo1_s1_k2_t0.json`: result file
- `results/results/clip/score_pairs_turbo2_s2_k2_t0.json`: result file
- `results/results/clip/score_pairs_turbo4_s4_k2_t0.json`: result file
- `results/results/sd21.jsonl`: result file
- `results/results/sheet.png`: result file
- `results/results/turbo1.jsonl`: result file
- `results/results/turbo2.jsonl`: result file
- `results/results/turbo4.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_114936Z_runtime-ogec_377cf20`
