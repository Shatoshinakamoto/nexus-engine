# 2026-12-02_065658Z_runtime-mpx-postmerge_82a8f9a — MPX tests after merging origin/main

- **Date (UTC) / duration:** 2026-12-02T06:56:58Z / 5.6 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 82a8f9af5c579c6fc9ffa284cdbfc377f79b1d42 / not recorded
- **Area / components under test:** runtime-mpx-postmerge (integration test)
- **Machine:** cloud container

## What was tested and why

Re-run of the MPX runtime tests (mpx_follow_up, mpi_inject_http) and proxy inject tests on the branch after merging main.

## How it was run

cargo test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 0 (tests); exit code 0; duration 5.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `82a8f9af5c57` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_065658Z_runtime-mpx-postmerge_82a8f9a`
