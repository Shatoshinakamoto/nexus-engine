# 2026-12-01_042028Z_runtime_c8db65f — nexus-runtime full suite on the OGEC-6 merge head (after merging main)

- **Date (UTC) / duration:** 2026-12-01T04:20:28Z / 331.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c8db65f0b9d624ecf5b5f83b5bd4e2831727acea / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-runtime tests in release mode after merging origin/main (NNS-1d) into the OGEC-6 branch.

## How it was run

cargo test --release -p nexus-runtime --all-targets

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 985, failed 0, skipped 6 (tests); exit code 0; duration 331.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c8db65f0b9d6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_042028Z_runtime_c8db65f`
