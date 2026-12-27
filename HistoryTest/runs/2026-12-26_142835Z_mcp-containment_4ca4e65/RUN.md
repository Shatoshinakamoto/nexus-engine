# 2026-12-26_142835Z_mcp-containment_4ca4e65 — MCP gateway suite with real container engines

- **Date (UTC) / duration:** 2026-12-26T14:28:35Z / 18.2 s
- **Requested by / task or thread:** Build peer sandboxes and tool controls
- **Commit / branch / PR:** 4ca4e65489bc142ff481b0dd064d5f90eccb6d49 / not recorded
- **Area / components under test:** mcp-containment (integration test)
- **Machine:** cloud container

## What was tested and why

All gateway tests; own MCP servers started for real in Docker, Podman and Bubblewrap, read-only and writable.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 132, failed 0, skipped 0 (tests); exit code 0; duration 18.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4ca4e65489bc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142835Z_mcp-containment_4ca4e65`
