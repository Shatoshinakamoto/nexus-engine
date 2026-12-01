# 2026-12-01_111140Z_runtime_418efe9 — nexus-runtime full suite on the third OGEC-6b merge head (after RCR rollback landed)

- **Date (UTC) / duration:** 2026-12-01T11:11:40Z / 717.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 418efe992653e4c048c102160d803ef74d0a9055 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-runtime tests in release mode after merging origin/main again; live Parler tests on.

## How it was run

cargo test --release -p nexus-runtime --all-targets

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1051, failed 0, skipped 6 (tests); exit code 0; duration 717.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `418efe992653` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_111140Z_runtime_418efe9`
