# 2026-12-22_135100Z_runtime-media-plan_061f08b — LTX-E28..E30: SD-Turbo loader, attention kernels, decoders and planner hook compared on real pictures; 25-picture grid a

- **Date (UTC) / duration:** 2026-12-22T13:51:00Z / not recorded
- **Requested by / task or thread:** thread Bring LTX Desktop ideas into NEXUS (LTX-E28..E30)
- **Commit / branch / PR:** 061f08bd / not recorded
- **Area / components under test:** runtime-media-plan (bench test)
- **Machine:** cloud container

## What was tested and why

Does the streamed load (LTX-E28), sliced attention (LTX-E29), the choice of the full decoder and the planner hook (LTX-E30) keep the picture, and what do they save? And: does the planner's memory and time law, fitted again to the changed engine, predict pictures it was not fitted to?

## How it was run

Real SD-Turbo weights on the CPU, 4 vCPU cloud container with 15 GiB, no GPU, nothing else running. sd_turbo_paths makes the same picture twice in one process (old and new loader, whole and sliced attention, full and banded decoder, plain call and planner hook) and counts the colour values that differ. media_plan_probe makes one picture per process and reports seconds and peak memory per stage; media_plan_cells.py ran 25 of them (18 for the fit, 7 held back) and fitted the law. The programs were built (rustc 1.97.0, release) from the working tree that became commit 061f08bd; the only later changes in it are the fitted constant itself, the proof epoch number and formatting.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Loader: bit-identical pictures (256 and 512 px), same model hash; load peak 8,311,246,848 bytes with the old loader against 5,381,238,784 with the new one (7.74 and 5.01 GiB). Decoders: banded and full bit-identical in 3 pictures. Hook: bit-identical to the plain call, cold and warm. Attention: 7 pictures from 256 to 768 px, 38 to 672 values differ, never by more than 1 of 255 (82.3 to 91.3 dB); denoiser working memory at 768 px 3.50 against 0.50 GiB, one step 20.3 against 15.2 s. Law: held-out pictures (7) peak memory 0.1 % mean and 0.3 % worst error, total time 7.9 % mean and 15.3 % worst.

passed 39, failed 0, skipped 0.

## Failures and analysis

None. No picture failed.

## Verdict: pass

Every picture finished; identical where identity is claimed and inside the stated tolerance (1 of 255) for sliced attention.

## How to reproduce

Build the two examples in release (docs/commands/media-plan-cells.md), then run logs/run.sh.txt with the SD-Turbo folder of scripts/real/fetch_models.py; fit with media_plan_cells.py fit --cells cells.jsonl --rust.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/grid.log`: log of the run
- `logs/logs/run.sh.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/attention-large.jsonl`: result file
- `results/results/attention-small.jsonl`: result file
- `results/results/buffered.jsonl`: result file
- `results/results/cells.jsonl`: result file
- `results/results/decoder.jsonl`: result file
- `results/results/fit.json`: result file
- `results/results/hook.jsonl`: result file
- `results/results/law.rs`: result file
- `results/results/loader.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_135100Z_runtime-media-plan_061f08b`
