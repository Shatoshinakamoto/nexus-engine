# 2026-12-05_211227Z_runtime-mpx-rewind_4c2ff94 — MPX-11 fixture tests and earlier MPI/MPX suites

- **Date (UTC) / duration:** 2026-12-05T21:12:27Z / 26.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4c2ff94f / not recorded
- **Area / components under test:** runtime-mpx-rewind (integration test)
- **Machine:** cloud container

## What was tested and why

Rewind/branch on the synthetic model (session, serial, batched with preemption, misuse) plus HTTP routes and earlier MPX/MPI suites for regressions

## How it was run

cargo test integration targets

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 44, failed 0, skipped 1 (tests); exit code 0; duration 26.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4c2ff94f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_211227Z_runtime-mpx-rewind_4c2ff94`
