# 2026-12-08_051826Z_fourth-mode-caps_9a01d0f — Fourth mode Domain XIV endpoints CAP-544/550/552/554/559/560

- **Date (UTC) / duration:** 2026-12-08T05:18:26Z / 291.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9a01d0f4a55c16c3b0006384b7dc94db8e768863 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Live router tests for the six Domain XIV endpoints (state-patch stream, breakpoint debugger + WebSocket, tuner profile, atlas map, NEXUS-Wire v1, Assistants + MCP dialects) on a synthetic tiny model, plus the dialect / api_surface / management-route regression tests touched by the change.

## How it was run

cargo test of tests/fourth_mode_xiv_api.rs (single thread), lib tests dialects/api_surface/is_management, runtime_integration dialect_adapters test.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 0 (tests); exit code 0; duration 291.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9a01d0f4a55c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_051826Z_fourth-mode-caps_9a01d0f`
