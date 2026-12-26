# 2026-12-26_161025Z_ltx-video_fcc3447 — LTX-PC-4: fast picture engine on the RX 7900 XT

- **Date (UTC) / duration:** 2026-12-26T16:10:25Z / not recorded
- **Requested by / task or thread:** PC test pass
- **Commit / branch / PR:** fcc344719a384633c68b3558120b80908aaf37a6 / not recorded
- **Area / components under test:** ltx-video (other test)
- **Machine:** user PC (Windows)

## What was tested and why

engine fcc344719. LTX-PC-4: fast picture engine on the RX 7900 XT

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB. RX 7900 XT; 512 and 768 px, default against fast path, resident check, 14 unit tests. Filed by the thread Audit and finish all roadmaps. The PC pass recorded this run as `2026-12-26_161025Z_ltx-video_fcc3447`; the time in the name is the time of that record.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

512 px full: 26.416 to 11.329 s and 28.47 to 12.434 s. 768 px full: 56.193 to 26.249 s and 72.296 to 29.486 s. Largest pixel difference 1; resident output equal. Processor load 28 % before and 20 % after.

passed 14, failed 0, skipped 0.

## Failures and analysis

None.

## Verdict: pass

More than twice as fast at both sizes with the same picture.

## How to reproduce

Build the commit named above on Windows and repeat the steps in "How it was run".

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc4-cells.jsonl`: log of the run
- `logs/pc4-paths.jsonl`: log of the run
- `logs/pc4-tests.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161025Z_ltx-video_fcc3447`
