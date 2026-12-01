# 2026-12-01_145934Z_runtime_a7d8aa4 — nexus-runtime full suite on the fifth OGEC-6b merge head (cube folding merged)

- **Date (UTC) / duration:** 2026-12-01T14:59:34Z / 607.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a7d8aa489ee58e4c27b903a9c64661b83941e7b3 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-runtime tests in release mode after merging origin/main again; live Parler tests on.

## How it was run

cargo test --release -p nexus-runtime --all-targets

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1059, failed 0, skipped 6 (tests); exit code 0; duration 607.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a7d8aa489ee5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_145934Z_runtime_a7d8aa4`
