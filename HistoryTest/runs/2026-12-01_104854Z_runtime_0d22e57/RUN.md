# 2026-12-01_104854Z_runtime_0d22e57 — nexus-runtime full suite on the OGEC-6b / OGEC-3-text merge head (live Parler tests on)

- **Date (UTC) / duration:** 2026-12-01T10:48:54Z / 570.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0d22e57b1d47674c6938c5ae105bf98f97624072 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-runtime tests in release mode after merging origin/main; NEXUS_PARLER_DIR set so the live engine tests (including bit-identity with candle generate) run.

## How it was run

cargo test --release -p nexus-runtime --all-targets

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1041, failed 0, skipped 6 (tests); exit code 0; duration 570.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0d22e57b1d47` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_104854Z_runtime_0d22e57`
