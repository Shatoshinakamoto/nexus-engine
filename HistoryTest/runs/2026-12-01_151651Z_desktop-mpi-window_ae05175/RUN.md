# 2026-12-01_151651Z_desktop-mpi-window_ae05175 — MPI-12 real-window run 4 on Windows: blocked, the app under test did not start

- **Date (UTC) / duration:** 2026-12-01T15:16:51Z / not recorded
- **Requested by / task or thread:** mid-prompt injection thread
- **Commit / branch / PR:** ae05175980e2548046e8b39697e2402195bd7969 / not recorded
- **Area / components under test:** desktop-mpi-window (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Fourth MPI-12 real-window run after #432 (native injection waits for the runtime session).

## How it was run

As runs 1-3; builds all OK.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Not run: 0 passed, 0 failed. The test app never opened its window on the debugging port.

passed 0, failed 0, skipped 0.

## Failures and analysis

Another NEXUS Desktop instance (a release build of an older commit, with its own proxy and runtime, started by someone else about 1.5 min earlier) was running on the PC; the test's app most likely handed off to it as a single instance and exited. Those processes were left alone.

## Verdict: invalid

The app under test never started because another desktop instance held the single-instance lock; no product result.

## How to reproduce

Check out commit `ae05175980e2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/tap.txt`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_151651Z_desktop-mpi-window_ae05175`
