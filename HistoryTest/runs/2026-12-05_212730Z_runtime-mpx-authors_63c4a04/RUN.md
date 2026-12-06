# 2026-12-05_212730Z_runtime-mpx-authors_63c4a04 — MPX-12 HTTP tests and earlier MPI/MPX suites

- **Date (UTC) / duration:** 2026-12-05T21:27:30Z / 26.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 63c4a04f / not recorded
- **Area / components under test:** runtime-mpx-authors (integration test)
- **Machine:** cloud container

## What was tested and why

Author routes (unknown stream 404, label allow-list, author id not an owner capability, flood 429, revoke 404, ends with stream) plus earlier MPX/MPI suites

## How it was run

cargo test integration targets

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 45, failed 0, skipped 1 (tests); exit code 0; duration 26.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `63c4a04f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_212730Z_runtime-mpx-authors_63c4a04`
