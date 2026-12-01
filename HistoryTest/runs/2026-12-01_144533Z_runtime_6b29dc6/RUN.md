# 2026-12-01_144533Z_runtime_6b29dc6 — nexus-runtime full suite on the fourth OGEC-6b merge head

- **Date (UTC) / duration:** 2026-12-01T14:45:33Z / 685.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6b29dc607d450e00ecd1dc5830a318ed1509a93a / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-runtime tests and examples in release mode after merging origin/main again; live Parler tests on; includes the new ogec_wer example build.

## How it was run

cargo test --release -p nexus-runtime --all-targets

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 916, failed 1, skipped 3 (tests); exit code 101; duration 685.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `6b29dc607d45` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_144533Z_runtime_6b29dc6`
