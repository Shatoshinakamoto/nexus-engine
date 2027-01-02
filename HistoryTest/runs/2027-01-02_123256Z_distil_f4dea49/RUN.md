# 2027-01-02_123256Z_distil_f4dea49 — nexus-runtime: lessons that survive a restart, 100 answers, records between machines, LoRA service repairs

- **Date (UTC) / duration:** 2027-01-02T12:32:56Z / 828.9 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** f4dea497a96b98816de8d4f04592cf82f8ba3508 / not recorded
- **Area / components under test:** distil (unit test)
- **Machine:** cloud container

## What was tested and why

All library and program unit tests of nexus-runtime; a lesson cut in many places ends with the same bytes, also with rows that the content check refuses; training records over a swarm session; a LoRA job on a full drive waits; the routes in a real server process.

## How it was run

cargo test, debug profile, small synthetic models, one compiler at a time

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2231, failed 1, skipped 14 (tests); exit code 101; duration 828.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `f4dea497a96b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_123256Z_distil_f4dea49`
