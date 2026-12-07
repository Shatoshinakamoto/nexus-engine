# 2026-12-07_232242Z_fourth-mode-caps_a39c5cb — FM-V contract tests, all TEST_FILES (adds Domain VIII MCP-NX ids)

- **Date (UTC) / duration:** 2026-12-07T23:22:42Z / 187.7 s
- **Requested by / task or thread:** Build fourth-mode MCP-NX tool layer
- **Commit / branch / PR:** a39c5cb191f002f1507a94f9ce6decdd5f86e8fb / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Every FM-V TEST_FILES file, including the new Domain VIII MCP-NX tests (crates/nexus-proxy/tests/fourth_mode_mcp_nx_caps.rs), so the evidence map holds every id from one run.

## How it was run

Debug build without debug info (CARGO_PROFILE_DEV_DEBUG=0, CARGO_INCREMENTAL=0) to fit the cloud disk; one thread per test binary.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 301, failed 0, skipped 0 (tests); exit code 0; duration 187.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a39c5cb191f0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_232242Z_fourth-mode-caps_a39c5cb`
