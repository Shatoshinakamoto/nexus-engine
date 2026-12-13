# 2026-12-13_000710Z_run-code_a993542 — NTI-PC-64: nexus run-code escape tests on Windows

- **Date (UTC) / duration:** 2026-12-13T00:07:10Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a9935428fd8ec98458edd4649da47612b29cbffa / not recorded
- **Area / components under test:** run-code (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus CLI release build at a9935428f, Windows 11, default --sandbox on.

## How it was run

Harmless probes: write and read a test file outside the run folder, connect to a listener on 127.0.0.1, list environment names, start a detached child and time out.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

FAIL, 5 passed, 4 failed. With the default sandbox a block wrote and read outside its folder and opened a connection without --allow-net. Python blocks fail with exit 9009 because python3 resolves to the Microsoft Store alias. One empty run folder was left behind. Working: nothing runs without a yes, the test secret does not reach the block, and a timeout stops the whole process tree.

passed 5, failed 4, skipped 0.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

File and network escapes succeed under the default sandbox.

## How to reproduce

Check out commit `a9935428fd8e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nti64.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_000710Z_run-code_a993542`
