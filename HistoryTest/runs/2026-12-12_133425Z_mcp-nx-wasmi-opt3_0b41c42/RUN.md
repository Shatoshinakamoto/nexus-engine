# 2026-12-12_133425Z_mcp-nx-wasmi-opt3_0b41c42 — MCP-NX tests with wasmi 2.0.6 back at dev opt-level 3 (Linux debug), after E0062 fix

- **Date (UTC) / duration:** 2026-12-12T13:34:25Z / 11.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0b41c4237479f914d039f92165316af5fe50d0e4 / not recorded
- **Area / components under test:** mcp-nx-wasmi-opt3 (unit test)
- **Machine:** cloud container

## What was tested and why

Restores wasmi* dev opt-level 3 after the Windows PC pass 2026-12-12_132734Z_fourth-mode-caps_a07b630; also removes a merge-duplicated struct field in xiv_layer.rs that broke the build.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 171, failed 0, skipped 5 (tests); exit code 0; duration 11.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0b41c4237479` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_133425Z_mcp-nx-wasmi-opt3_0b41c42`
