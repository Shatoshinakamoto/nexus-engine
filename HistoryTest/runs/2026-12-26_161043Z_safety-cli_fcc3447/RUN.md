# 2026-12-26_161043Z_safety-cli_fcc3447 — FSC-PC-5 and 6: refused shell and one question

- **Date (UTC) / duration:** 2026-12-26T16:10:43Z / not recorded
- **Requested by / task or thread:** PC test pass
- **Commit / branch / PR:** fcc344719a384633c68b3558120b80908aaf37a6 / not recorded
- **Area / components under test:** safety-cli (other test)
- **Machine:** user PC (Windows)

## What was tested and why

engine fcc344719. FSC-PC-5 and 6: refused shell and one question

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB. The nexus program by command; the question was answered with n. Filed by the thread Audit and finish all roadmaps. The PC pass recorded this run as `2026-12-26_161043Z_safety-cli_fcc3447`; the time in the name is the time of that record.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Refused before any question; then exactly one question with the line Sandbox: none.

passed 2, failed 0, skipped 0.

## Failures and analysis

None.

## Verdict: pass

Both as described.

## How to reproduce

Build the commit named above on Windows and repeat the steps in "How it was run".

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/fscb-5.txt`: log of the run
- `logs/fscb-56.txt`: log of the run
- `logs/fscb-6.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161043Z_safety-cli_fcc3447`
