# 2026-12-26_210402Z_detect_2ac1911 — detect

- **Date (UTC) / duration:** 2026-12-26T21:04:02Z / not recorded
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 2ac19118af5c72b557e2194586d7b76993b26190 / not recorded
- **Area / components under test:** detect (other test)
- **Machine:** cloud container

## What was tested and why

Connecting wave2, task_roles and hub_tags to the explain and Hub lookup routes (PRC-80)

## How it was run

Rust tests and clippy of nexus-detect and nexus-runtime, claude-ui tests, on Linux in the cloud

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-detect 212 passed, 9 ignored; tag_routes 1 of 1; hub lookup integration test 1 of 1; clippy clean; claude-ui 824 of 826, 2 skipped

passed 1038, failed 0, skipped 11.

## Failures and analysis

The nexus-runtime library tests could not be built here (out of memory) and were not run. Nothing was seen in a running desktop app.

## Verdict: partial

One test set was not run here

## How to reproduce

Check out commit `2ac19118af5c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/detect.log`: log of the run
- `logs/log.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_210402Z_detect_2ac1911`
