# 2026-12-22_151440Z_runtime-ltx-sana_488b82f — LTX-E31 step 0: Sana-Sprint 0.6B and Sana 0.6B against SD-Turbo in the reference code, on the CPU

- **Date (UTC) / duration:** 2026-12-22T15:14:40Z / 1560.0 s
- **Requested by / task or thread:** thread: Bring LTX Desktop ideas into NEXUS (LTX-E31, owner decision of 2026-12-22 13:35Z)
- **Commit / branch / PR:** 488b82fcd242ab27040c8892bb78844f45784026 / not recorded
- **Area / components under test:** runtime-ltx-sana (bench test)
- **Machine:** cloud container

## What was tested and why

Whether a small diffusion transformer is better than the SD-Turbo that NEXUS runs, in time, memory and prompt following, before a native engine is written. Eight prompts, seed 7, eight settings, 64 pictures.

## How it was run

scripts/research/ltx_e31_sana_step0.py (diffusers 0.43.0, torch 2.16.0 CPU, transformers 5.27.1; versions in results/pip-freeze.txt), models pinned in scripts/real/models.lock.json, f32 except the Gemma-2 text encoder (bf16, as stored). Each part of a model in its own process. Then scripts/real/clip_score.py with CLIP ViT-B/32. 4 cores, 15 GiB, no GPU.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Whole picture, medians: SD-Turbo 512 px 8.4 / 10.3 / 14.5 s (1, 2, 4 steps), Sana-Sprint 512 px 8.4 s, Sana 512 px 20 steps 37.5 s, SD-Turbo 1024 px 46.1 s, Sana-Sprint 1024 px 26.0 / 27.6 s (1, 2 steps). CLIP means 0.340 to 0.357, no separation. Hard prompts right by eye, of 5: SD-Turbo 2, 2, 2 and 0 at 1024 px; Sana-Sprint 3 at 512 px, 4 and 4 at 1024 px; Sana 5. Table and reading: docs/roadmap/LTX-CONCEPTS-PLAN.md section 4.5.2.

passed not counted, failed not counted, skipped not counted; duration 1560.0 s.

## Failures and analysis

The Sana denoiser part stopped once at its first picture: the pipeline's default negative prompt clashed with the encoded one. Fixed in the script and only the missing parts were run again. The SD-Turbo 1024 px set was added after that. During part of the Sana 512 px denoising a few small file commands ran on the same machine. The eye judgement is one judge's opinion.

## Verdict: pass

No reason recorded.

## How to reproduce

docs/commands/ltx-e31-sana-step0.md, section Examples.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/sheet.jpg`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/clip-scores.json`: result file
- `results/judged-by-eye.json`: result file
- `results/pip-freeze.txt`: result file
- `results/results.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_151440Z_runtime-ltx-sana_488b82f`
