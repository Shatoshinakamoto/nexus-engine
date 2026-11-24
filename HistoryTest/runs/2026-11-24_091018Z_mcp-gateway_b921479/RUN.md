# 2026-11-24_091018Z_mcp-gateway_b921479 — MCP gateway tests after the version test's token is built at run time

- **Date (UTC) / duration:** 2026-11-24T09:10:18Z / 10.5 s
- **Requested by / task or thread:** desktop plan PR 6
- **Commit / branch / PR:** b92147916b6ea12fc7b8d7fdd214f181496aea7d / PR #19
- **Area / components under test:** mcp-gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Full gateway suite after a test-only change (version.test.ts).

## How it was run

npm run build, then npm test in packages/mcp-gateway.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 100, failed 0, skipped 0 (tests); exit code 0; duration 10.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b92147916b6e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_091018Z_mcp-gateway_b921479`
