# 2026-12-22_175010Z_runtime_7aae4f0 — Streamed /api/chat with tools answers with tool calls (NBS-57)

- **Date (UTC) / duration:** 2026-12-22T17:50:10Z / 29.4 s
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** 7aae4f0d3 / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

A streamed Ollama chat request with tools, which is what every nexus-p2p-network node sends, must answer with tool_calls like the unstreamed request, and a turn without a call must keep its text. Also the duration fields of the same route, format and clippy.

## How it was run

cargo test of two HTTP test programs (a real server process on loopback with a small generated model) and the unit tests of the turn reader and the tool-call parser; cargo fmt --check; clippy with -D warnings; Rust of rust-toolchain.toml.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All tests passed; format and clippy without findings. The full check with a real gateway, node and Qwen2.5-0.5B-Instruct is archived in nexus-p2p-ide (scripts/min_score_e2e.sh).

passed 23, failed 0, skipped 0 (tests); exit code 0; duration 29.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --locked -p nexus-runtime --test ollama_tools_stream_http

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_175010Z_runtime_7aae4f0`
