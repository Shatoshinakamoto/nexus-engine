# 2026-12-26_161050Z_distill-lesson_a4f105a — DST-PC-1: long lesson, cut off by a Windows Update restart

- **Date (UTC) / duration:** 2026-12-26T16:10:50Z / not recorded
- **Requested by / task or thread:** PC test pass
- **Commit / branch / PR:** a4f105ab725fa5dac1eb064e325ea6463cc5fbf3 / not recorded
- **Area / components under test:** distill-lesson (other test)
- **Machine:** user PC (Windows)

## What was tested and why

engine a4f105ab7. DST-PC-1: long lesson, cut off by a Windows Update restart

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB. Started 2026-12-22; the PC restarted by itself at 15:29:09 after 3 h 21 min.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`. Filed by the thread Audit and finish all roadmaps. The PC pass recorded this run as `2026-12-26_161050Z_distill-lesson_a4f105a`; the time in the name is the time of that record.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Step 970 of 1,000; peak memory 12.15 GiB. No result.

passed 0, failed 0, skipped 0.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: invalid

Cut off from outside; to be run again with the same settings.

## How to reproduce

Build the commit named above on Windows and repeat the steps in "How it was run".

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161050Z_distill-lesson_a4f105a`
