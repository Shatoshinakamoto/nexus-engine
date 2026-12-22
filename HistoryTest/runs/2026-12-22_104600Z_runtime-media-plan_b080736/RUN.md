# 2026-12-22_104600Z_runtime-media-plan_b080736 — Media job planner: 26 real SD-Turbo pictures measured on the CPU, law fitted and checked on held-out sizes

- **Date (UTC) / duration:** 2026-12-22T10:46:00Z / 1560.0 s
- **Requested by / task or thread:** thread: Bring LTX Desktop ideas into NEXUS (LTX-E1..E5)
- **Commit / branch / PR:** b0807366d4705fc5da5252213025413c64daada6 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-media-plan (bench test)
- **Machine:** cloud container

## What was tested and why

The numbers behind the planner's memory and time law (SD_TURBO_LAW in crates/nexus-runtime/src/media_plan.rs). 26 real pictures, one process each: 16 cells to fit the law (six square sizes from 128 to 768 pixels with the banded decoder, five each with the full and the tiny decoder) and 10 held back to check it (four non-square sizes, 448 x 448, 4 steps, 1 step, one with the full and one with the tiny decoder). For each: seconds per stage and the peak process memory during load, denoising and decoding.

## How it was run

scripts/real/media_plan_cells.py run with the default grid and the example media_plan_probe (release build), CPU only, no GPU device. The probe binary was built from main at 4d662f5 plus the probe file of this commit; the image engine files did not change between that commit and the commit named here. Three cells (384, 512 and 640 pixels, 2 steps, banded) were measured a second time with nothing else running, because a build was running during their first pass and their stage times were up to 40 percent slower; the second readings replace the first in cells-final.jsonl and both passes are kept in logs/. Then media_plan_cells.py fit --rust. Model: stabilityai/sd-turbo (Stability AI Community License, fetched with fetch_models.py --accept-licence under the owner's standing permission of 2026-12-01; weights are not in the repository) and madebyollin/taesd for the tiny decoder.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

No cell failed. Peak memory, law against measurement: mean error 0.1 percent on the 16 fit cells and 0.1 percent on the 10 held-out cells, worst 0.5 and 0.4 percent, worst under-prediction 0.4 percent (margin set to 5 percent). Total time: mean error 6.4 percent on the fit cells and 5.8 percent on the held-out cells (median 4.4), worst 21.3 percent (640 x 384). Kept after loading: 4.83 GiB (full decoder), 4.70 (banded), 4.52 (tiny). Peak while loading: 7.74 GiB. Denoiser working memory: 0.21 / 0.37 / 0.85 / 1.79 / 3.50 GiB at 256 / 384 / 512 / 640 / 768 pixels. Decode working memory at 768 pixels: 3.22 GiB full, 1.37 banded, 0.89 tiny. Picture time on this machine without loading: 9.5 s (128 pixels, 2 steps) to 126 s (768 pixels, 2 steps, banded). Full table: results/fit-report.txt.

passed 26, failed 0, skipped not counted; duration 1560.0 s.

## Failures and analysis

None. Three findings, recorded as plan rows LTX-E28 to LTX-E30: loading peaks 3 GiB above what the engine keeps; from 704 pixels up the denoiser sets the peak whatever the decoder; the banded decoder was slower than the full one at every size.

## Verdict: pass

All 26 pictures finished, and the law predicts the 10 pictures it was not fitted to within 0.4 percent in memory.

## How to reproduce

Fetch the models with scripts/real/fetch_models.py, build the example with cargo build --release -p nexus-runtime --example media_plan_probe, then run the two script commands in command.txt. About 25 minutes on 4 cores; needs about 10 GiB of free memory.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/cells-final.jsonl`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cells-first-pass.jsonl`: log of the run
- `logs/cells-measured-again.jsonl`: log of the run
- `logs/grid.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/fit-report.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_104600Z_runtime-media-plan_b080736`
