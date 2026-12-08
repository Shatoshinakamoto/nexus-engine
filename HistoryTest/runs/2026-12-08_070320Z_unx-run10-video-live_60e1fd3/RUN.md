# 2026-12-08_070320Z_unx-run10-video-live_60e1fd3 — RUN-10 native video live test, second run (9/12)

- **Date (UTC) / duration:** 2026-12-08T07:03:20Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 60e1fd3688e2e108d955397a5093babfd5ce814f / not recorded
- **Area / components under test:** unx-run10-video-live (e2e test)
- **Machine:** cloud container

## What was tested and why

Live text-to-video, image-to-video with consent, refusals, job route and independent CLIP scoring.

## How it was run

tests/real/production/live_video_gen.py, release build of the tree in 60e1fd36 except: test used sampler_name 'ddim' (refused, must be 'DDIM'), raw-MAD temporal metric and image-to-video strength 0.5.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

9/12. Car clip 8 frames 256 px in 654 s; CLIP own prompt ~0.30 vs decoys ~0.17-0.19 on every frame. Failed: VG-004 (baseline pictures refused: sampler-unknown:ddim, test bug), VG-041 (no baseline; raw MAD dominated by GIF dither), VG-042 (image-to-video first frame MAD 50.9 at strength 0.5).

passed 9, failed 3, skipped 0.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

Two test bugs and one real finding: at strength 0.5 SD 2.1-base at 256 px drifts far from the picture. The diffusers StableDiffusionImg2ImgPipeline reference with the same settings drifts the same way (MAD 29.7/32.4), so the default strength was lowered to 0.35 and the test was fixed.

## How to reproduce

python3 -I tests/real/production/live_video_gen.py --bin target/release/nexus-runtime --models-dir <sd21-base + safety> --work <dir> --clip-dir <clip-vit-b32> --score-python <venv python> --init-png <picture>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/vg_run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/vg_summary.json`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_070320Z_unx-run10-video-live_60e1fd3`
