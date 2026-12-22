# 2026-12-22_174935Z_front-matter-nti152-unit_7ba3a3e — front-matter-nti152-unit

- **Date (UTC) / duration:** 2026-12-22T17:49:35Z / 0.7 s
- **Requested by / task or thread:** NTI-152
- **Commit / branch / PR:** 7ba3a3e563160d2a8054950c0cf6cc89a297fee7 (plus uncommitted changes) / not recorded
- **Area / components under test:** front-matter-nti152-unit (unit test)
- **Machine:** cloud container

## What was tested and why

Front matter unit tests (organisation question, signer rules) and the test that the text stays on this computer. The model is a local stand-in.

## How it was run

cargo test, debug, feature docconv

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 50, failed 0, skipped 0 (tests); exit code 0; duration 0.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run the command.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_174935Z_front-matter-nti152-unit_7ba3a3e`
