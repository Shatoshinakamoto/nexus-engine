# 2026-12-01_161610Z_runtime-cube_76f0b7d — nexus-runtime full suite after RCR-13 serving gauges

- **Date (UTC) / duration:** 2026-12-01T16:16:10Z / 331.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 76f0b7ddaf8a488e678db5cb145a5bbe1694a968 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-cube (unit test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime test suite after adding running/max_running gauges and idle reset to the batching scheduler (serving.rs).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1097, failed 0, skipped 7 (tests); exit code 0; duration 331.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `76f0b7ddaf8a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_161610Z_runtime-cube_76f0b7d`
