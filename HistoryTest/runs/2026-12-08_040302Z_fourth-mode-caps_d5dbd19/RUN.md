# 2026-12-08_040302Z_fourth-mode-caps_d5dbd19 — Fourth mode CAP evidence: all 26 TEST_FILES (Domain VI telemetry rows)

- **Date (UTC) / duration:** 2026-12-08T04:03:02Z / 578.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d5dbd19f170149f8ec91b6ae0bf7a9382b5dbef3 / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Every test file in scripts/fourth_mode_cap_evidence.py TEST_FILES (26 files), one run; closes Domain VI telemetry rows CAP-1209..1216 (desktop Live telemetry page + CLI tail).

## How it was run

cargo test per test file, --test-threads=1, nexus-store sqlite tests with --features sqlite-nx, CARGO_INCREMENTAL=0

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 715, failed 0, skipped 0 (tests); exit code 0; duration 578.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d5dbd19f1701` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_040302Z_fourth-mode-caps_d5dbd19`
