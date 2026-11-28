# 2026-11-28_150010Z_claude-rust_13b6c36 — Tauri window: MCP tools through the app's gateway (reference servers) and settings import

- **Date (UTC) / duration:** 2026-11-28T15:00:10Z / not recorded
- **Requested by / task or thread:** W6 desktop real-run thread
- **Commit / branch / PR:** 13b6c362f32045bf5f2c532c96f2da7384f48758 / w6-mcp
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

Real window with the official filesystem and memory MCP servers behind the app's own gateway: list, read, write, memory round trip, refusal outside the allowed list, plus settings-import previews from Studio's and the earlier app's files.

## How it was run

tauri-smoke.mjs --reference-mcp <folder> (npm install --ignore-scripts of the two reference servers).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

36/36. Before the launch.rs change the write and memory checks failed with 403 explicitly unapproved (3 failures, 32/35).

passed 36, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `13b6c362f320` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mcp1.log`: log of the run
- `logs/mcp4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_150010Z_claude-rust_13b6c36`
