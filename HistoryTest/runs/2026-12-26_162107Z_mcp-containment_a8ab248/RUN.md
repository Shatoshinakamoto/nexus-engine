# 2026-12-26_162107Z_mcp-containment_a8ab248 — MCP gateway suite with reasons for a failed contained start

- **Date (UTC) / duration:** 2026-12-26T16:21:07Z / 12.6 s
- **Requested by / task or thread:** Build peer sandboxes and tool controls
- **Commit / branch / PR:** a8ab24804f78a48229b05b92f3995e3d5798529a / 596
- **Area / components under test:** mcp-containment (integration test)
- **Machine:** cloud container

## What was tested and why

Every test of the MCP gateway, with servers started for real in Docker, Podman and Bubblewrap.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 135, failed 0, skipped 0 (tests); exit code 0; duration 12.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a8ab24804f78` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_162107Z_mcp-containment_a8ab248`
