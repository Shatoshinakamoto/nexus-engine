# 2026-12-06_202334Z_claude-rust-local-mcp-real_e60be9e — Real npm and PyPI MCP servers inside bubblewrap (DEV-36)

- **Date (UTC) / duration:** 2026-12-06T20:23:34Z / 7.5 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** e60be9e286a0dfd05db6d63be7ea66dcc3d4bdb8 / not recorded
- **Area / components under test:** claude-rust-local-mcp-real (integration test)
- **Machine:** cloud container

## What was tested and why

Starts @modelcontextprotocol/server-memory@2.2.3 (npx), mcp-server-time==2026.12.5 (uvx) and @modelcontextprotocol/server-filesystem@2.4.2 (npx, given the home folder) through crate::mcp_stdio inside bubblewrap 0.9.0, lists tools and calls one each. The filesystem server is asked to read a probe file written into the real home folder; the sandbox must hide it.

## How it was run

NEXUS_REAL_LOCAL_MCP=1 cargo test -p claude-rust-core --lib real_reference_servers -- --nocapture

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 7.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e60be9e286a0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_202334Z_claude-rust-local-mcp-real_e60be9e`
