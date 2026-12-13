# 2026-12-13_102712Z_runtime_8a7053b — nexus-runtime direct_load after NEXUS_LIBRARY_DIR

- **Date (UTC) / duration:** 2026-12-13T10:27:12Z / 0.5 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 8a7053be / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

direct_load library tests (default folder path still used without the variable)

## How it was run

cargo test -p nexus-runtime --lib direct_load

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8a7053be` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_102712Z_runtime_8a7053b`
