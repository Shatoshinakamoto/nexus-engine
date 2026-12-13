# 2026-12-13_095203Z_schedule_a9075ed — NTI-PC-63: nexus schedule run-due from Windows Task Scheduler

- **Date (UTC) / duration:** 2026-12-13T09:52:03Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a9075edb2fbb02ae6b2a05533242229d57474e8f / not recorded
- **Area / components under test:** schedule (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus CLI release build at a9075edb2, Windows 11, scripted model server on 127.0.0.1.

## How it was run

A per-user task with limited rights started conhost --headless nexus schedule run-due; the model asked to run a command that writes a file.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

PASS 8/8. No admin rights needed, the due run happened, the question was answered no and listed, nothing changed in the project, the task result was 0, a second start ran nothing, and pause shows in the list. The task was removed afterwards.

passed 8, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Every check passed; the file permission gap is noted as a finding.

## How to reproduce

Check out commit `a9075edb2fbb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nti63.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_095203Z_schedule_a9075ed`
