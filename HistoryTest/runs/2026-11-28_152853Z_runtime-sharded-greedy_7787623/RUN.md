# 2026-11-28_152853Z_runtime-sharded-greedy_7787623 — Real-model greedy parity with sharded matvec

- **Date (UTC) / duration:** 2026-11-28T15:28:53Z / 119.2 s
- **Requested by / task or thread:** Wire batching, paging and supervisor into serving
- **Commit / branch / PR:** 7787623e93140535a2d51c8e55889e66d3cac9e5 (plus uncommitted changes) / claude/project-thread-n5y0r4
- **Area / components under test:** runtime-sharded-greedy (e2e test)
- **Machine:** cloud container

## What was tested and why

SmolLM2-135M and Qwen2.5-0.5B greedy and chat parity with the HF reference, sharded matvec on (4 threads). Throughput Qwen2.5-0.5B Q8_0 32 tokens: 4.4 tok/s at 1 thread, 11.7 at 4 threads, identical token ids.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 1 (tests); exit code 0; duration 119.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7787623e9314` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_152853Z_runtime-sharded-greedy_7787623`
