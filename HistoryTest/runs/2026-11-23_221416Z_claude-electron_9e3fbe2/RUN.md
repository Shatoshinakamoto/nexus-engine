# 2026-11-23_221416Z_claude-electron_9e3fbe2 — Electron unit tests repeated 7 times: development runs on uncommitted code (1 run failed)

- **Date (UTC) / duration:** 2026-11-23T22:14:16Z / 46.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 9e3fbe2bb9bf585646c50cd02483d84b31a670ab / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (unit test)
- **Machine:** cloud container

## What was tested and why

The Electron unit tests (122 at that point) run seven times in a row, to find timing faults in the supervisor tests after the pids.json and first-run changes. Ran on uncommitted PR 4b changes on top of 9e3fbe2 (the commit line names that base), before commit 7ceaacf; the code it ran is not in any commit, so this run cannot be reproduced exactly.

## How it was run

npm test in claude-electron, each run's output saved as electron-test-N.log (all seven are in logs/). Start time and duration are taken from the logs' modification times and the runner's duration lines.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are runs, not tests: runs 1-5 and 7 passed all 122 tests; run 6 passed 121 and failed 1.

passed 6, failed 1, skipped 0; duration 46.0 s.

## Failures and analysis

Run 6, test 110 'a service left running is adopted only when the orphan check matches' failed in its clean-up hook: ENOTEMPTY when the test removed its temporary data folder, because a pids.json write of the supervisor was still running and had just created its temporary file there. The same could happen when the app quits (a temporary file left in the services folder, CWE-459), and two writes close together could finish in the wrong order (CWE-362). Fixed in claude-electron/src/main/supervisor.ts: writes are queued one at a time, each with the newest records, and a stop or shutdown returns only after the last write has finished; the Rust supervisor got the same guarantee. New tests cover it; the next record shows five clean runs.

## Verdict: fail

Run 6 of 7 failed one test; the fault was in the product code and is fixed (see Failures).

## How to reproduce

Check out commit `9e3fbe2bb9bf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/electron-test-1.log`: log of the run
- `logs/electron-test-2.log`: log of the run
- `logs/electron-test-3.log`: log of the run
- `logs/electron-test-4.log`: log of the run
- `logs/electron-test-5.log`: log of the run
- `logs/electron-test-6.log`: log of the run
- `logs/electron-test-7.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_221416Z_claude-electron_9e3fbe2`
