# 2026-11-25_003151Z_nexus-detect_b56b842 — Workspace tests with the UNX-DET-06 compatibility checker

- **Date (UTC) / duration:** 2026-11-25T00:31:51Z / 9.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b56b8420ed4b504c0ced0b4731a24320937d47e2 / not recorded
- **Area / components under test:** nexus-detect (unit test)
- **Machine:** cloud container

## What was tested and why

cargo test for the whole workspace after adding nexus-detect compat.rs and registry/unx-capabilities.json

## How it was run

cargo test --workspace on the cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 318, failed 0, skipped 4 (tests); exit code 0; duration 9.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b56b8420ed4b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-25_003151Z_nexus-detect_b56b842`
