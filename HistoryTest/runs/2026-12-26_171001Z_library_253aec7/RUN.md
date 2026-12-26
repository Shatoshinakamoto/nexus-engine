# 2026-12-26_171001Z_library_253aec7 — E2E tier 2 F-20 static scans after the CWE-89 comment fix

- **Date (UTC) / duration:** 2026-12-26T17:10:01Z / 19.8 s
- **Requested by / task or thread:** thread: Build a public book and dataset library
- **Commit / branch / PR:** 253aec76b96dbc1a493fa4a40d2611d95d117f3d / 591
- **Area / components under test:** library (e2e test)
- **Machine:** cloud container

## What was tested and why

CI E2E tier 2 failed T2-F20-01 on PR 591 (public_sql.rs:195 comment format). Re-run of the F-20 tier-2 tests locally after the fix.

## How it was run

python3 tests/e2e/run_e2e.py --tier 2 --feature F-20 in the cloud container; no release binaries built here, so T2-F20-05 (needs target/release/nexus-proxy) fails for that reason only and passed in CI.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 19.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

Check out commit `253aec76b96d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_171001Z_library_253aec7`
