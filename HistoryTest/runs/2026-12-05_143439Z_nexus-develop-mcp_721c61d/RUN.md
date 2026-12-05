# 2026-12-05_143439Z_nexus-develop-mcp_721c61d — nexus-develop MCP transcript (DEV-6)

- **Date (UTC) / duration:** 2026-12-05T14:34:39Z / 0.1 s
- **Requested by / task or thread:** Develop tab thread
- **Commit / branch / PR:** 721c61d13428d6d3e28a4eb43863c78f294206b9 / claude/project-thread-lyy4qa
- **Area / components under test:** nexus-develop-mcp (integration test)
- **Machine:** cloud container

## What was tested and why

The nexus-develop MCP server: initialize, tools/list, a model itemAdd, a refused person-only routingSet, a parse error, then show from the terminal.

## How it was run

Throwaway data folder; script in artifacts/ pipes six JSON-RPC lines into nexus-develop mcp and greps the answers.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo build -p claude-rust-core --bin nexus-develop && bash <run>/artifacts/mcp-transcript.sh target/debug/nexus-develop

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/mcp-transcript.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_143439Z_nexus-develop-mcp_721c61d`
