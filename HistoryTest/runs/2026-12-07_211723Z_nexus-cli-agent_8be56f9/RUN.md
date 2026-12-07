# 2026-12-07_211723Z_nexus-cli-agent_8be56f9 — agent_ + work_loop unit tests after CLI-4/7/8

- **Date (UTC) / duration:** 2026-12-07T21:17:23Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI (CLI-4/7/8)
- **Commit / branch / PR:** 8be56f9afaa39cbf41e79868d852e7c9118c21d3 / not recorded
- **Area / components under test:** nexus-cli-agent (unit test)
- **Machine:** cloud container

## What was tested and why

agent_cli (sessions, compaction, file modes, sandbox), agent_stream (inject parsing, approver), agent_auto (ranking, memory) and work_loop tests.

## How it was run

CARGO_PROFILE_DEV_DEBUG=0 cargo test -p claude-rust-core --lib -- agent_ work_loop

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core --lib -- agent_ work_loop

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cli478.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_211723Z_nexus-cli-agent_8be56f9`
