# 2026-11-28_141819Z_w1-runtime-server_9d2f42e — RR-W1 real server L2 suite with SmolLM2-135M-Instruct Q8_0

- **Date (UTC) / duration:** 2026-11-28T14:18:19Z / 38.8 s
- **Requested by / task or thread:** W1-runtime-real-run
- **Commit / branch / PR:** 9d2f42e8e4e446b97933db04da384b194ce4b0c3 / claude/project-thread-vkwi0g
- **Area / components under test:** w1-runtime-server (e2e test)
- **Machine:** cloud container

## What was tested and why

Start nexus-runtime serve with a real model and test chat, SSE, NDJSON, stop, max_tokens, seed, disconnect, concurrency, embed/ps and hostile input.

## How it was run

Python http.client against an ephemeral loopback port.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 38.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_REAL_MODELS=<dir> python3 -I tests/real/runtime/test_server_real.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_141819Z_w1-runtime-server_9d2f42e`
