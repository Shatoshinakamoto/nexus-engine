# 2026-12-22_160500Z_runtime-media-plan_e31bc61 — LTX-PC-2: the media planner's cloud law against 25 real SD-Turbo pictures on the owner's Windows PC

- **Date (UTC) / duration:** 2026-12-22T16:05:00Z / 1200.0 s
- **Requested by / task or thread:** thread: Bring LTX Desktop ideas into NEXUS (LTX-PC-2, LTX-E4, LTX-E28..E30)
- **Commit / branch / PR:** e31bc6121841f663127a30fc51710c54163bc508 / not recorded
- **Area / components under test:** runtime-media-plan (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

Does the memory law that was fitted in the cloud hold on another machine without refitting? How far do one time factor for everything and one factor per stage (LTX-E4) each close the time gap? Do the streamed load (LTX-E28), sliced attention (LTX-E29) and the planner hook (LTX-E30) behave on Windows as on Linux?

## How it was run

Steps of pc-pass/ltx-pc-steps.md section 2 in a detached worktree on the A: drive, CPU only, one process per picture. Run by the PC pass thread; this record was made from its four files and the coordinator's summary. The comparison (results/res/compare.txt) learns the factors from the 18 pictures with the role fit and tries them on the 7 with the role check. On Windows a peak is the largest private memory since the start of the process, so the whole-process peak is compared.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Memory: the law without its 5 % margin is 1.7 % below to 2.5 % above the measured peak in 24 of 25 pictures and 8.6 % above in one (256 pixels, tiny decoder); with the margin never below. Kept memory within 0.02 GiB of the cloud. Time, held-out pictures: 64.4 % mean error without a factor, 20.4 % (worst 75.5 %) with one factor for everything, 8.3 % (worst 30.8 %) with one factor per stage. Factors PC / cloud: load 0.669, text 0.798, step 0.747, full decoder 0.476, banded 0.711, tiny 0.85. Loader: peak 5,405,872,128 bytes streamed against 8,340,799,488 buffered, 4.3 against 4.9 s, same picture. Attention: at most 1 of 255 apart (118 and 306 values). Hook: 0 values differ in 2 pictures. None of the 25 picture hashes equals the cloud's: another processor type rounds other last bits (named in advance as not a pass or fail).

passed 31, failed 0, skipped 0; duration 1200.0 s.

## Failures and analysis

None. No picture failed. Other programs used 8 to 11 % of the processor just before the run. One run per picture.

## Verdict: pass

Every bar of the step list is met: kept memory within 10 %, loader peak at least 2 GiB lower, working memory at 768 pixels within 15 % (3.35 against 3.50 GiB), max_abs 1, hook 0.

## How to reproduce

pc-pass/ltx-pc-steps.md section 2 of the project files (the commands are in command.txt).

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc2-grid.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/res/compare.py.txt`: result file
- `results/res/compare.txt`: result file
- `results/res/pc2-cells.jsonl`: result file
- `results/res/pc2-loader.jsonl`: result file
- `results/res/pc2-paths.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_160500Z_runtime-media-plan_e31bc61`
