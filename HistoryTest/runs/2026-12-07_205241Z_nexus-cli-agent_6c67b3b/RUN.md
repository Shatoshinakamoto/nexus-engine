# 2026-12-07_205241Z_nexus-cli-agent_6c67b3b — CLI-3 sandbox unit tests (real bubblewrap)

- **Date (UTC) / duration:** 2026-12-07T20:52:41Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI (CLI-3)
- **Commit / branch / PR:** 6c67b3bedeaffe9cfc004d9c47e80d4071ff2419 / not recorded
- **Area / components under test:** nexus-cli-agent (unit test)
- **Machine:** cloud container

## What was tested and why

agent_cli (incl. the bubblewrap jail test), work_loop and mcp_stdio unit tests after CLI-3.

## How it was run

CARGO_PROFILE_DEV_DEBUG=0 cargo test -p claude-rust-core --lib -- agent_cli work_loop mcp_stdio; bwrap at /usr/bin/bwrap

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 24, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core --lib -- agent_cli work_loop mcp_stdio

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cli3.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_205241Z_nexus-cli-agent_6c67b3b`
