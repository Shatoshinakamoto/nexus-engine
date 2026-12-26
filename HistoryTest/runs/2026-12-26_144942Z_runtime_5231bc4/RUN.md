# 2026-12-26_144942Z_runtime_5231bc4 — The two test programs that failed for lack of disk space, with more free space

- **Date (UTC) / duration:** 2026-12-26T14:49:42Z / 5.4 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 5231bc4f6e2bd2c4554a82cc3466526f9d3eea45 / claude/project-thread-1v2ag8
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

desktop_routes and runtime_integration of nexus-runtime. Five of their tests write a model, and the runtime refuses that below 16 GiB of free disk space (run 143913Z).

## How it was run

cargo test, dev profile, pinned compiler, after freeing disk space. No code change.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are read from the test summaries in the log.

passed 68, failed 0, skipped 3 (tests); exit code 0; duration 5.4 s.

## Failures and analysis

See the log.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --locked -p nexus-runtime --test desktop_routes --test runtime_integration

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_144942Z_runtime_5231bc4`
