# 2026-12-01_024712Z_runtime_c6d6f04 — nexus-runtime full test suite on the OGEC branch after merging main

- **Date (UTC) / duration:** 2026-12-01T02:47:12Z / 331.6 s
- **Requested by / task or thread:** OGEC-1/OGEC-2 PR
- **Commit / branch / PR:** c6d6f040423c4545a3ed1c16032722d30419fd31 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-runtime lib, integration and example-build tests on the merge head, so the OGEC modules and the SD-Turbo step hook do not break anything.

## How it was run

cargo test --release -p nexus-runtime --all-targets (real-model tests skip without their model env vars).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 971, failed 0, skipped 6 (tests); exit code 0; duration 331.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --all-targets

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_024712Z_runtime_c6d6f04`
