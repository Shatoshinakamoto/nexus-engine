# 2026-12-01_024614Z_runtime-ogec_37b67ad — OGEC-2 visual review of SD-Turbo patch-freezing pictures

- **Date (UTC) / duration:** 2026-12-01T02:46:14Z / not recorded
- **Requested by / task or thread:** OGEC-2
- **Commit / branch / PR:** 37b67ad977d8276e73129111fa86e06a1e7b78a9 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (manual test)
- **Machine:** cloud container

## What was tested and why

Visual check of the 16 pictures from run 2026-12-01_022748Z_runtime-ogec_37b67ad, because PSNR against the unfrozen picture does not say whether a frozen-patch picture is still a good picture.

## How it was run

Each strip: the same seed at tau 0 (unfrozen), 0.05, 0.1, 0.2, downscaled to 256 px per picture, JPEG quality 85. Reviewed by eye by the thread.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All 16 pictures stay coherent and on-prompt. tau 0.05 (2-25 % of patch-steps reused) looks nearly identical to the unfrozen picture. tau 0.1 (26-55 %) keeps the composition but loses contrast and fine texture (brush strokes, snow, neon detail). tau 0.2 (66-74 %) is visibly softer and flatter. Reusing an earlier noise prediction under-denoises detail; it does not break the picture.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `37b67ad977d8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/strip_p0_tau0-0.05-0.1-0.2.jpg`: other evidence
- `artifacts/strip_p1_tau0-0.05-0.1-0.2.jpg`: other evidence
- `artifacts/strip_p2_tau0-0.05-0.1-0.2.jpg`: other evidence
- `artifacts/strip_p3_tau0-0.05-0.1-0.2.jpg`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_024614Z_runtime-ogec_37b67ad`
