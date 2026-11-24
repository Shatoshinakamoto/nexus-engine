# 2026-11-24_093027Z_mcp-gateway_822a5ce — MCP gateway tests with the owner-approval hook

- **Date (UTC) / duration:** 2026-11-24T09:30:27Z / 11.7 s
- **Requested by / task or thread:** desktop plan PR 6 step 3
- **Commit / branch / PR:** 822a5ce5ed9f1718a45a4ae849995c53c00b8db0 / PR #19
- **Area / components under test:** mcp-gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Backend idea 11: configuration rules, queue binding, one use, expiry, cap, HTTP flow with separate approver token; full suite.

## How it was run

npm run build, then npm test in packages/mcp-gateway.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 106, failed 0, skipped 0 (tests); exit code 0; duration 11.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `822a5ce5ed9f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_093027Z_mcp-gateway_822a5ce`
