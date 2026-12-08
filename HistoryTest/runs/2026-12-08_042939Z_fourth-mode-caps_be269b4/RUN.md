# 2026-12-08_042939Z_fourth-mode-caps_be269b4 — Fourth mode CAP evidence: 31 TEST_FILES (Domain VI deep grid + CAP-215)

- **Date (UTC) / duration:** 2026-12-08T04:29:39Z / 970.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** be269b49f85bdc7f22e88f2d156ef588fdd8cd5d / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Every TEST_FILES file except the real-model file fourth_mode_ix_x_real.rs (needs downloaded models; its ids keep their own run), one run; adds Domain VI deep grid CAP-6861..7860 (776 ids) and CAP-215 (publish preview in CLI and desktop).

## How it was run

cargo test per test file, --test-threads=1, nexus-store sqlite tests with --features sqlite-nx, CARGO_INCREMENTAL=0

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1003, failed 0, skipped 0 (tests); exit code 0; duration 970.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `be269b49f85b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_042939Z_fourth-mode-caps_be269b4`
