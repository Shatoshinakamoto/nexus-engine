# 2026-12-22_101837Z_runtime-ogec-pc_8a2dac6 — PRC-29 on the PC: moving-object trail with the look-ahead plate

- **Date (UTC) / duration:** 2026-12-22T10:18:37Z / not recorded
- **Requested by / task or thread:** PC pass, PRC-29 recheck
- **Commit / branch / PR:** 8a2dac62b / not recorded
- **Area / components under test:** runtime-ogec-pc (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

Does the look-ahead plate (OGEC-9c) remove the trail the first PC run found (13.1 dB, blurred box and smear), scored with the corrected object mask?

## How it was run

Run on the owner's PC by the PC pass on the A: drive, CPU only; loop outputs made with engine 0bc2a8517, scored with ogec_video_trail.py from 8a2dac62b (--mask alpha, and --mask diff as a control). This record holds the numbers as they were reported in text to the OGEC thread; the raw logs are in the PC pass's own records.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Mask alpha: plate 26.19 dB (far 1.3%), plate off 13.35 dB (33.5%), per-frame 28.09 dB (0.8%). Control with mask diff reproduces the earlier numbers (20.39, 13.10, 23.53 dB). Box and smear gone by eye. Moving-object loop about 41% slower with the plate (213.8 s vs 151.6 s, rough: builds ran alongside); pan faster (133.1 s vs 220.7 s).

passed 1, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Plate 26.19 dB against a 21 dB bar, 1.9 dB below per-frame; visual check passed.

## How to reproduce

Plan section 9.23: ogec_video_measure.py --backend numpy --clips action,pan --modes loop (with and without --plate 0), then ogec_video_trail.py --mask alpha.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/pcres/reported-numbers.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_101837Z_runtime-ogec-pc_8a2dac6`
