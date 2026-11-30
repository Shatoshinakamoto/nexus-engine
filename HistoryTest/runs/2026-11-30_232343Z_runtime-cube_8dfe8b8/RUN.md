# 2026-11-30_232343Z_runtime-cube_8dfe8b8 — RCR-4 part 2: injection into batched serving

- **Date (UTC) / duration:** 2026-11-30T23:23:43Z / 115.0 s
- **Requested by / task or thread:** Claude (project thread)
- **Commit / branch / PR:** 8dfe8b88c21e04e950f68b2a9e23438140aaff95 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (integration test)
- **Machine:** cloud container

## What was tested and why

Injection mailbox in the continuous-batching scheduler: batched injected output equals a serial session injecting at the same point, including replay after recompute preemption; plus all serving/batching and cube tests

## How it was run

cargo test --release -p nexus-runtime --test cube_inject --test cube_slices --test runtime_integration

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 70, failed 0, skipped 3 (tests); exit code 0; duration 115.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --test cube_inject --test cube_slices --test runtime_integration

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_232343Z_runtime-cube_8dfe8b8`
