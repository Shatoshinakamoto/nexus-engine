# 2026-12-13_035411Z_claude-rust_3bad53f — Sandbox hides cargo credentials (mcp_stdio)

- **Date (UTC) / duration:** 2026-12-13T03:54:11Z / 8.9 s
- **Requested by / task or thread:** NTI-44
- **Commit / branch / PR:** 3bad53f733a2b305e8cfa0fec28a3d7c31cb8140 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Coordinator-requested follow-up to NTI-44: credentials.toml/credentials inside shared tool folders (~/.cargo) must not be readable by sandboxed commands. Unit tests for the bubblewrap and Seatbelt command lines plus a real bubblewrap run that cats a planted fake token and must read nothing.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0 (tests); exit code 0; duration 8.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3bad53f733a2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_035411Z_claude-rust_3bad53f`
