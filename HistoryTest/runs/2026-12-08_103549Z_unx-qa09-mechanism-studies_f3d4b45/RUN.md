# 2026-12-08_103549Z_unx-qa09-mechanism-studies_f3d4b45 — QA-09 studies for the eight M cells of the mechanism matrix

- **Date (UTC) / duration:** 2026-12-08T10:35:49Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM roadmap thread
- **Commit / branch / PR:** f3d4b4544af3bb1d41382f99de3081b05650d8e8 / not recorded
- **Area / components under test:** unx-qa09-mechanism-studies (eval test)
- **Machine:** cloud container

## What was tested and why

Page 05 section 11 has eight M cells (plausible, must be measured before offered). This measures each on real published weights with verdict rules fixed in the script header before the run.

## How it was run

scripts/real/qa09_mechanism_studies.py (torch 2.9.1 CPU, transformers 4.57.3, diffusers 0.38.0). Adapter ring: two seeded rank-8 LoRA overlays on every Linear (tied output heads skipped) vs a merged copy, base digest before/after, none-swap. FFN cell tiling: every FFN as 8 cells vs untiled. Matryoshka: STS-B test (1,379 pairs) Spearman at 768..64 dims, snowflake-arctic-embed-m-v1.5 (MRL-trained) vs snowflake-arctic-embed-m (not), both Apache-2.0, pinned revisions. Models: all-MiniLM-L6-v2, whisper-tiny, PixArt-XL-2-256 transformer, SD 2.1-base U-Net.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Adapter ring applies on all four cells: overlay vs merged rel diff 8.8e-6 (MiniLM), 3.3e-6 (whisper, tied proj_out skipped), 5.3e-6 (PixArt), 1.4e-6 (SD U-Net); base digest unchanged; none-swap returns the base output bit for bit; adapters 1-2.5% of base; swap ~1 us vs merge-copy 0.07-0.65 s; overlay forward overhead 6-24% (4 vCPU, noisy). FFN cell tiling applies on all three cells: rel diff 2.9e-6 / 1.4e-6 / 2.2e-6; overhead -14..+24% (noise). Matryoshka: verdict does-not-apply under the pre-set rule - on STS-B both models keep >=99% at 256 dims (v1.5 0.6955 vs full 0.6943; untrained 0.6893 vs 0.6961) and the untrained model kept MORE at 128/64 (1.003/0.980 vs 0.988/0.952). Truncation is cheap on STS-B for both; MRL training showed no advantage here.

passed 7, failed 1, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

The one failing check is a study verdict (Matryoshka shows no advantage on STS-B), a measured result, not a tool failure; the cell stays M with the study linked and is not offered.

## How to reproduce

python -I scripts/real/qa09_mechanism_studies.py --models <realmodels> --sd-unet <sd21-base>/unet --out NEW.json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/qa09.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/qa09_report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_103549Z_unx-qa09-mechanism-studies_f3d4b45`
