# 2026-12-12_130201Z_mcp-nx-wasmi_d18d389 — MCP-NX WASM tests after wasmi 2.0.6 + dev opt-level 1 (Linux debug)

- **Date (UTC) / duration:** 2026-12-12T13:02:01Z / 11.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d18d3892e93336204642b1ee6f66971667d7dd02 / not recorded
- **Area / components under test:** mcp-nx-wasmi (unit test)
- **Machine:** cloud container

## What was tested and why

Windows debug crash fix: wasmi 2.0.6, wasmi* dev opt-level 1, debug-aware CAP-1358 bound. Linux cloud cannot reproduce the Windows crash; this run checks nothing regressed. Windows rerun is on the PC pass.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 171, failed 0, skipped 5 (tests); exit code 0; duration 11.7 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_130201Z_mcp-nx-wasmi_d18d389`
