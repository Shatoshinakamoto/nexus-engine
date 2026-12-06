# 2026-12-06_202312Z_claude-rust_e60be9e — claude-rust-core tests with local connectors (DEV-36)

- **Date (UTC) / duration:** 2026-12-06T20:23:12Z / 8.9 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** e60be9e286a0dfd05db6d63be7ea66dcc3d4bdb8 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

All claude-rust-core tests after adding crate::mcp_stdio and the localMcp.* bridge methods: argv/env/folder checks, bubblewrap argv, capped line reader, a real Python stdio MCP server, and the bridge flow (approval, Connections switch, per-call dialog, id clash, audit without arguments).

## How it was run

cargo test -p claude-rust-core --no-fail-fast (CARGO_PROFILE_DEV_DEBUG=0)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 235, failed 0, skipped 0 (tests); exit code 0; duration 8.9 s.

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
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_202312Z_claude-rust_e60be9e`
