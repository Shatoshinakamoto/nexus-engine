# 2026-12-26_161044Z_safety-sandbox_fcc3447 — FSC-PC-17: Windows sandbox by hand and by its test

- **Date (UTC) / duration:** 2026-12-26T16:10:44Z / not recorded
- **Requested by / task or thread:** PC test pass
- **Commit / branch / PR:** fcc344719a384633c68b3558120b80908aaf37a6 / not recorded
- **Area / components under test:** safety-sandbox (other test)
- **Machine:** user PC (Windows)

## What was tested and why

engine fcc344719. FSC-PC-17: Windows sandbox by hand and by its test

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB. Two sandboxed runs and one control run by hand; the built-in test in six full library runs. The counts are those six runs. Filed by the thread Audit and finish all roadmaps. The PC pass recorded this run as `2026-12-26_161044Z_safety-sandbox_fcc3447`; the time in the name is the time of that record.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

By hand both sandboxed runs refuse all they must, and the control run shows the probe can see leaks. The built-in test failed in 2 of 6 full runs, both on a busy PC: profile creation 0x8000ffff, and available().

passed 6, failed 2, skipped 0.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

The sandbox holds; its start is not reliable on a busy PC and then fails closed.

## How to reproduce

Build the commit named above on Windows and repeat the steps in "How it was run".

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/fsc-17-builtin.txt`: log of the run
- `logs/listener.txt`: log of the run
- `logs/result.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161044Z_safety-sandbox_fcc3447`
