# 2026-12-08_202237Z_runtime-mirage_33249fe — Mirage native Rust vs official Cactus engine (detection + OCR) on 3 pictures

- **Date (UTC) / duration:** 2026-12-08T20:22:37Z / 5.6 s
- **Requested by / task or thread:** Mirage vision thread
- **Commit / branch / PR:** 33249fe9e70fbeaab277aed758d0d248a3737eed (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-mirage (e2e test)
- **Machine:** cloud container

## What was tested and why

Does the clean NEXUS Rust reimplementation of Mirage (vision_mirage.rs, 2-bit CQ deploy weights) give the same detections and OCR text as Cactus's own engine? Reference = official engine (WASM) in the public sandbox on the Mirage blog page, captured with official_sandbox_reference.js. Also checks the .nxm wrap gives identical output and that --engine both keeps the native answer when the official engine is not installed.

## How it was run

scripts/research/mirage/run_compare.sh: nexus-mirage describe per picture, compare_native.py matches each official box to the best-IoU native box (match = IoU>=0.5, |score diff|<=0.06, same string). Pictures: synth1.png (synthetic sign: two circles, OPEN 24HOURS, Exit), gray.png (flat grey), COCO train2017 231049 (stop sign street scene; not committed, digest recorded). Model files not committed (digest recorded).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

synth1.png: 6/6 match (4 objects, OPEN 24HOURS, Exit; scores within 0.006); native adds 1 low whole-picture box (0.412). COCO: 7/9 objects+text match incl. stop sign 0.598 vs 0.639 and ARRET 0.81 vs 0.87; tree 0.561 vs 0.624 (box IoU 0.94) and the thin pole box (official [487,407,534,984]) is not found (native has a wide box there). gray.png: official reports 3 tiny spurious text boxes (S . .) at 0.32-0.40, native reports none. .nxm run identical to folder run. --engine both returns native result + official error mirage-official-failed (engine not installed in the cloud; running third-party native binaries here is not allowed).

passed not counted, failed not counted, skipped not counted; exit code 1; duration 5.6 s.

## Failures and analysis

Small activation differences near the confidence threshold: official engine runs its own fp16/int kernels; native runs f32 with the same 2-bit weights. Not a product fault in the matched parts; pole box is the open item (MRG-6: compare layer by layer against the official Python package on the PC pass).

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

MIRAGE_DIR=<model dir> MIRAGE_NXM=<mirage.nxm> COCO_JPG=<coco 231049.jpg> MIRAGE_EVIDENCE=<folder> scripts/research/mirage/run_compare.sh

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_202237Z_runtime-mirage_33249fe`
