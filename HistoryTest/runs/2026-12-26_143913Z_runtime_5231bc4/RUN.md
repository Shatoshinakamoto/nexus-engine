# 2026-12-26_143913Z_runtime_5231bc4 — Server and lab tests around the community routes

- **Date (UTC) / duration:** 2026-12-26T14:39:13Z / 145.2 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 5231bc4f6e2bd2c4554a82cc3466526f9d3eea45 / claude/project-thread-1v2ag8
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Twenty test programs of nexus-runtime that start servers, peers or model loads near the changed code.

## How it was run

cargo test, dev profile, pinned compiler.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are read from the test summaries in the log.

passed 253, failed 5, skipped 5 (tests); exit code 101; duration 145.2 s.

## Failures and analysis

See the log.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

cargo test --locked -p nexus-runtime with the --test names of command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143913Z_runtime_5231bc4`
