# 2026-12-13_065513Z_run-code_a9075ed — NTI-PC-64b: run-code refuses without isolation on Windows

- **Date (UTC) / duration:** 2026-12-13T06:55:13Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a9075edb2fbb02ae6b2a05533242229d57474e8f / not recorded
- **Area / components under test:** run-code (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus CLI release build at a9075edb2, Windows 11.

## How it was run

The three named unit tests, then run-code with defaults, with --yes and with --sandbox off, and lean check with defaults.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

PARTIAL. Unit tests 3/3. run-code and lean check refuse with the Job Object message and ask nothing, also with --yes, and no run folder is left. The Python block with --sandbox off did not run on this PC: py -3 exits 101 because the registry lists a Python 3.15 in a deleted temp folder as the newest.

passed 7, failed 1, skipped 1.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

The security fix holds; one functional row is blocked by this PC's Python registration.

## How to reproduce

Check out commit `a9075edb2fbb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/NTI-PC-64b.txt`: log of the run
- `logs/nti64b-unit8b.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_065513Z_run-code_a9075ed`
