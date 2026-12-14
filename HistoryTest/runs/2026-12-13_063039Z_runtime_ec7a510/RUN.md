# 2026-12-13_063039Z_runtime_ec7a510 — nexus-runtime lib tests after NTI-115 (merged main)

- **Date (UTC) / duration:** 2026-12-13T06:30:39Z / not recorded
- **Requested by / task or thread:** NTI-115
- **Commit / branch / PR:** ec7a5102 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-runtime library tests after the request_cancel probe and the main merge.

## How it was run

cargo test -p nexus-runtime --release --lib -j 3

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1360 passed, 0 failed, 9 ignored (incl. request_cancel::tests::probe_is_scoped_to_the_guard_and_the_thread).

passed 1360, failed 0, skipped 9.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

cargo test -p nexus-runtime --release --lib

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_063039Z_runtime_ec7a510`
