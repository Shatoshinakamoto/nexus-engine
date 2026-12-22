# 2026-12-22_101611Z_runtime-ogec_34d7818 — Trail score with the corrected object mask: old loop, plate and per-frame rescored

- **Date (UTC) / duration:** 2026-12-22T10:16:11Z / not recorded
- **Requested by / task or thread:** OGEC thread, PRC-29 recheck
- **Commit / branch / PR:** 34d78189ad189695fc5c1a131886298339f05e3f / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

The PC recheck of PRC-29 scored 20.39 dB with the plate against a 21 dB bar and saw error dots on the ball's own area. Check: does the score's mask count pixels the object still covers? Yes: the mask was a colour difference above 30 between clip and background, so object pixels that look like the background behind them counted as left behind. New default --mask alpha uses the object's alpha at its known position (last position widened by 2 px). Rescored the cloud outputs of run 092752Z with both masks and added a per-frame run of the ball clip.

## How it was run

ogec_video_trail.py --mask diff and --mask alpha on the kept outputs (ball clip 8 frames, reference clip 16 frames, 512 px, numpy clips); ogec_video_measure.py --modes perframe on the ball clip (SD-Turbo, CPU). Image results/rescore_alpha.png: old loop, plate, per-frame; lower half = difference in the swept area.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Ball clip, alpha mask: old loop 15.22 dB (far 26.3%), plate 26.87 dB (1.6%), per-frame 27.43 dB (1.4%). Same with the earlier diff mask: 15.25, 25.14, 26.49 dB. Reference clip: old loop 17.31 -> 17.31 dB, plate 24.23 -> 24.84 dB. In this clip the old mask counted 33 covered pixels; the PC's clip has a grey ball over a pale background, so more. Per-frame took 674 s against 335 s for the loop with the plate (2.0x) and is less steady (24.4 vs 25.9 dB).

passed 3, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Mask fault confirmed and fixed; the three outputs rescored with one mask; the plate is within 0.6 dB of per-frame.

## How to reproduce

Run ogec_video_trail.py with --mask alpha and --mask diff on the outputs of run 092752Z.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/ball-perframe-and-rescore.log`: log of the run
- `logs/logs/rescore-both-clips.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/action_perframe.jsonl`: result file
- `results/results/rescore_alpha.png`: result file
- `results/results/summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_101611Z_runtime-ogec_34d7818`
