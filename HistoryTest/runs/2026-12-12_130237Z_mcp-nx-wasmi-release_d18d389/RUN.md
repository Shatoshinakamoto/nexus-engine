# 2026-12-12_130237Z_mcp-nx-wasmi-release_d18d389 — MCP-NX more_caps in release after wasmi 2.0.6 (CAP-1358 1 ms bound unchanged)

- **Date (UTC) / duration:** 2026-12-12T13:02:37Z / 1.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d18d3892e93336204642b1ee6f66971667d7dd02 / not recorded
- **Area / components under test:** mcp-nx-wasmi-release (unit test)
- **Machine:** cloud container

## What was tested and why

Confirms the release profile still enforces CAP-1358's 1 ms median rollback bound and passes on wasmi 2.0.6.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0 (tests); exit code 0; duration 1.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d18d3892e933` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_130237Z_mcp-nx-wasmi-release_d18d389`
