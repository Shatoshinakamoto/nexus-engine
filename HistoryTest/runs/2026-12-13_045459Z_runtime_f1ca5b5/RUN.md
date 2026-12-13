# 2026-12-13_045459Z_runtime_f1ca5b5 — NTI-100 nexus-runtime lib + dialect integration tests

- **Date (UTC) / duration:** 2026-12-13T04:54:59Z / not recorded
- **Requested by / task or thread:** NTI-100
- **Commit / branch / PR:** f1ca5b5019e557936fce54d3f9390f1ea082cdb4 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime lib suite and runtime_integration dialect tests after NTI-100.

## How it was run

cargo test -p nexus-runtime --release --lib; cargo test -p nexus-runtime --release --test runtime_integration -- dialect

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

lib 1357 passed, 0 failed, 9 ignored; integration dialect 2 passed.

passed 1359, failed 0, skipped 9.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Run the two commands in How.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/integration.log`: log of the run
- `logs/lib.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_045459Z_runtime_f1ca5b5`
