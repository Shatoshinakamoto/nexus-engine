# 2026-12-01_093858Z_runtime-mpi-tools_6e833a9 — Injection on tool-enabled streamed chats, plus the existing injection HTTP contracts

- **Date (UTC) / duration:** 2026-12-01T09:38:58Z / 1.3 s
- **Requested by / task or thread:** MPI-4
- **Commit / branch / PR:** 6e833a9ff1d93d04c5f64a08c05e24fc628deec8 / claude/project-thread-i2euww
- **Area / components under test:** runtime-mpi-tools (integration test)
- **Machine:** cloud container

## What was tested and why

MPI-4: /v1/chat/completions with tools, stream and nexus_inject opens a session before the buffered tool turn, lists applied injections on the last chunk, closes the id with the stream, and still refuses the flag without streaming. Re-runs the RCR-4 and MPI-5 HTTP contract tests.

## How it was run

Synthetic dense model on 127.0.0.1, reqwest client.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 1.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --test mpi_inject_http --test cube_inject_http

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_093858Z_runtime-mpi-tools_6e833a9`
