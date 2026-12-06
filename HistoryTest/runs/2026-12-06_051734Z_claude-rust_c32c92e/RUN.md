# 2026-12-06_051734Z_claude-rust_c32c92e — claude-rust core tests after Bypass permissions (DEV-24)

- **Date (UTC) / duration:** 2026-12-06T05:17:34Z / 6.8 s
- **Requested by / task or thread:** Develop tab Claude parity thread
- **Commit / branch / PR:** c32c92eea2b2d9c9efe0e68a22e8e6ccba6bed37 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Core crate tests, including the new develop::bypass_window_is_person_only_and_bounded and bridge::develop_bypass_permissions_window (person-only window via dialog, refusal of shells, kill switch, audit), plus the existing develop suites.

## How it was run

cargo test -q in claude-rust/core (debug build).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 202, failed 0, skipped 0 (tests); exit code 0; duration 6.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c32c92eea2b2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_051734Z_claude-rust_c32c92e`
