# 2026-12-08_064558Z_unx-run10-video-live_60e1fd3 — RUN-10 native video live test, first attempt (aborted)

- **Date (UTC) / duration:** 2026-12-08T06:45:58Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 60e1fd3688e2e108d955397a5093babfd5ce814f / not recorded
- **Area / components under test:** unx-run10-video-live (e2e test)
- **Machine:** cloud container

## What was tested and why

Live text-to-video through /v1/nexus/video/generate on SD 2.1-base (Text2Video-Zero).

## How it was run

tests/real/production/live_video_gen.py against a release build of an earlier working tree (before the motion-units fix in 60e1fd36).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

VG-001..003 passed, then aborted by hand: the clip's motion was 6 latent px per frame (8x too strong; the car left the frame).

passed 3, failed 0, skipped 0.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: invalid

Aborted on purpose after a motion-units bug was found (pixels of a 512 grid were applied as latent pixels). Tree differs from the recorded commit in that one constant; kept for the record only.

## How to reproduce

Not reproducible on purpose; see the next run.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/vg_run_aborted.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_064558Z_unx-run10-video-live_60e1fd3`
