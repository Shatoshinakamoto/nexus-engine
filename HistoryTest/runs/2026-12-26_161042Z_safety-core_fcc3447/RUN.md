# 2026-12-26_161042Z_safety-core_fcc3447 — FSC-PC-3: core tests on Windows

- **Date (UTC) / duration:** 2026-12-26T16:10:42Z / not recorded
- **Requested by / task or thread:** PC test pass
- **Commit / branch / PR:** fcc344719a384633c68b3558120b80908aaf37a6 / not recorded
- **Area / components under test:** safety-core (other test)
- **Machine:** user PC (Windows)

## What was tested and why

engine fcc344719, Unix line ends. FSC-PC-3: core tests on Windows

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB. Core library and nti82_converge, started from PowerShell. Filed by the thread Audit and finish all roadmaps. The PC pass recorded this run as `2026-12-26_161042Z_safety-core_fcc3447`; the time in the name is the time of that record.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Library 638 passed, 25 failed, 4 ignored; nti82_converge 2 passed, 7 failed. With Windows line ends 5 more fail.

passed 640, failed 32, skipped 4.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

Eight failures need Unix programs; the 7 in nti82_converge are likely a test path that is not in its final form.

## How to reproduce

Build the commit named above on Windows and repeat the steps in "How it was run".

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/fsc-3-lf.txt`: log of the run
- `logs/fsc-3.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161042Z_safety-core_fcc3447`
