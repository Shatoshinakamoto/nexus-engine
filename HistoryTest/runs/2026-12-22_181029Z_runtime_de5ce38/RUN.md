# 2026-12-22_181029Z_runtime_de5ce38 — Runtime after joining main again: library, community items, adapters, desktop routes, streamed tool calls (CSH-46, CSH-4

- **Date (UTC) / duration:** 2026-12-22T18:10:29Z / 276.5 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** de5ce38c0dca011c63e05fdb2d5778a9e29e21d8 / main
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Main changed server.rs (streamed tool calls), the child-safety screen and the front matter reader while this work was finished. The whole runtime library and the server tests of both changes run on the joined tree.

## How it was run

cargo test --locked -p nexus-runtime --lib and the test programs share_use_http, adapter_bind, adapter_generations_http, desktop_routes, direct_load, ollama_tools_stream_http, runtime_integration. NEXUS_GROWTH_MIN_FREE_GIB=0, because the cloud drive is small.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are in the summary.

passed 1788, failed 0, skipped 14 (tests); exit code 0; duration 276.5 s.

## Failures and analysis

none expected

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

The command in command.txt from the repository root.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_181029Z_runtime_de5ce38`
