# 2026-12-05_202723Z_runtime-mpx-params_e6545e3 — MPX-9 fixtures, HTTP and regression integration tests

- **Date (UTC) / duration:** 2026-12-05T20:27:23Z / 21.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e6545e3f3b5f182cb2a9f69fcd7cfaf6ea50ffa4 / not recorded
- **Area / components under test:** runtime-mpx-params (integration test)
- **Machine:** cloud container

## What was tested and why

mpx_live_params (8), mpi_inject_http (6), mpx_follow_up, mpx_think, mpx_tool_result, mpi_inject_families, cube_undo

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 33, failed 0, skipped 1 (tests); exit code 0; duration 21.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e6545e3f3b5f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_202723Z_runtime-mpx-params_e6545e3`
