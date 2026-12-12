# 2026-12-12_130531Z_runtime-mirage_079de45 — Mirage native vs official engine with masks (FP16 deploy weights)

- **Date (UTC) / duration:** 2026-12-12T13:05:31Z / 13.4 s
- **Requested by / task or thread:** Mirage vision thread
- **Commit / branch / PR:** 079de451f9980d1575ce08335c207b2bf32ab689 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-mirage (e2e test)
- **Machine:** cloud container

## What was tested and why

Repeat of 2026-12-08_202237Z after (a) the native instance-mask head (polygons compared by rasterised IoU with the official masks) and (b) MRG-6: deploy precision now rounds every non-CQ tensor to FP16 like the released .cact. Same official captures (public sandbox, 2026-12-08).

## How it was run

scripts/research/mirage/run_compare.sh (describe --masks polygons; compare_native.py: box IoU>=0.5, |score diff|<=0.06, same string, mask IoU>=0.75).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

synth1.png 6/6 (mask IoU 0.94, 0.99, 0.95, 0.88). gray.png now finds all 3 official low-score text boxes (none before the FP16 change); 2/3 strings equal ('.' '.'), official reads 'S' where native reads ''. COCO 231049: stop sign mask IoU 0.97, trees 0.93/0.92, car 0.83, grass 0.92; street light 0.67 and building 0.61 (their boxes differ, IoU 0.90/0.55); pole box still missed; 5/9 rows pass the stricter mask rule. .nxm identical; --engine both keeps native answer.

passed not counted, failed not counted, skipped not counted; exit code 1; duration 13.4 s.

## Failures and analysis

Remaining COCO differences come from the official engine's own arithmetic (Chromium JPEG decode and the sandbox's no-resize path checked: identical pixels). Layer-by-layer comparison needs the official Python package on the PC (PC-MRG-1/4).

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

MIRAGE_DIR=<dir> MIRAGE_NXM=<nxm> COCO_JPG=<jpg> MIRAGE_EVIDENCE=<folder> scripts/research/mirage/run_compare.sh

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/official/coco_231049.jpg.json`: other evidence
- `artifacts/official/gray.png.json`: other evidence
- `artifacts/official/synth1.png.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_130531Z_runtime-mirage_079de45`
