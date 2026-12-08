# 2026-12-08_074800Z_unx-run10-video-live_60e1fd3 — RUN-10 native video live test, final run (11/12)

- **Date (UTC) / duration:** 2026-12-08T07:48:00Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 60e1fd3688e2e108d955397a5093babfd5ce814f / not recorded
- **Area / components under test:** unx-run10-video-live (e2e test)
- **Machine:** cloud container

## What was tested and why

Live text-to-video and image-to-video (Text2Video-Zero on SD 2.1-base), provenance mark, consent, refusals, job route, independent CLIP scoring and a dither-free motion check against two independent pictures.

## How it was run

tests/real/production/live_video_gen.py on the release build of 60e1fd3688e2e108d955397a5093babfd5ce814f plus the test fixes (sampler DDIM, dither-free metric, strength 0.35) committed next.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

11/12. Car clip 8 frames 256 px in 527 s on 4 vCPU; image-to-video 6 frames 157 s; job route 128 px 4 frames 55 s. CLIP own prompt 0.29-0.33 vs best decoy 0.16-0.19 on every frame of all three clips. Motion: 32x32 change between neighbouring frames 34.0 vs 74.8 for two independent pictures; neighbour CLIP cos 0.936 vs 0.754. VG-042 failed its fixed margin: first frame vs picture CLIP cos 0.722 vs unrelated 0.638 (margin 0.1).

passed 11, failed 1, skipped 0.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

VG-042's fixed margin was a guess; the reference pipeline comparison (next run) shows diffusers img2img at the same settings scores 0.717, so NEXUS matches the reference. The visual drift at 256 px is SD 2.1-base's own behaviour.

## How to reproduce

python3 -I tests/real/production/live_video_gen.py --bin target/release/nexus-runtime --models-dir <sd21-base + safety> --work <dir> --clip-dir <clip-vit-b32> --score-python <venv python> --init-png <picture> --out summary.json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/vg_run3.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/vg_summary3.json`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_074800Z_unx-run10-video-live_60e1fd3`
