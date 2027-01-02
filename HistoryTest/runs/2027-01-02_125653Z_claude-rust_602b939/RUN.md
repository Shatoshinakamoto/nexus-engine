# 2027-01-02_125653Z_claude-rust_602b939 — Desktop core on the joint engine base

- **Date (UTC) / duration:** 2027-01-02T12:56:53Z / 200.0 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 602b939cdeef9f10d74f89f4a99d64b766a64e3d / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

All claude-rust-core tests after the merge, the setup_host repair, NTI-165 plan questions and NTI-144

## How it was run

cargo test, debug build, cloud

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

EXIT 0; main set 882 passed, 12 ignored

passed 931, failed 0, skipped not counted; duration 200.0 s.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

cd claude-rust && cargo test --locked -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/c_core_run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_125653Z_claude-rust_602b939`
