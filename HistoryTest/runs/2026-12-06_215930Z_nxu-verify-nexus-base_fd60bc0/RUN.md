# 2026-12-06_215930Z_nxu-verify-nexus-base_fd60bc0 — update verify accepts a .nexus base (NT-14 follow-up) + lora_native and nxu regression

- **Date (UTC) / duration:** 2026-12-06T21:59:30Z / 2.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fd60bc06c5d46b7d71c0bd43ff1db84ca65a4774 (plus uncommitted changes) / main
- **Area / components under test:** nxu-verify-nexus-base (integration test)
- **Machine:** cloud container

## What was tested and why

tests/lora_native.rs (all 8 incl. new update_verify_cli_accepts_a_nexus_base) and nxu_cli

## How it was run

cargo test --release -p nexus-runtime --test lora_native --test nxu_cli (uncommitted change on main)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 2.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fd60bc06c5d4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_215930Z_nxu-verify-nexus-base_fd60bc0`
