# 2026-12-08_094257Z_mcp-nx-routes_b6fea94 — MCP-NX tool listing + execute approval routes

- **Date (UTC) / duration:** 2026-12-08T09:42:57Z / 104.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b6fea948a704c77cb09f8bc15586471612efabad / not recorded
- **Area / components under test:** mcp-nx-routes (integration test)
- **Machine:** cloud container

## What was tested and why

GET /v1/nexus/mcp/tools and opt-in approval on POST /nexus/tools/execute

## How it was run

cargo test nexus-proxy route tests plus exec_gate unit tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 104.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b6fea948a704` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_094257Z_mcp-nx-routes_b6fea94`
