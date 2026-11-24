# 2026-11-24_091142Z_mcp-gateway_dfa975f — MCP gateway tests with a random test token in the version test

- **Date (UTC) / duration:** 2026-11-24T09:11:42Z / 10.8 s
- **Requested by / task or thread:** desktop plan PR 6
- **Commit / branch / PR:** dfa975f4f26fdc3f7841be38dfad0c22bd231a84 / PR #19
- **Area / components under test:** mcp-gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Full gateway suite after a test-only change (version.test.ts draws its token with randomBytes).

## How it was run

npm test in packages/mcp-gateway (dist built from the same sources).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 100, failed 0, skipped 0 (tests); exit code 0; duration 10.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `dfa975f4f26f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_091142Z_mcp-gateway_dfa975f`
