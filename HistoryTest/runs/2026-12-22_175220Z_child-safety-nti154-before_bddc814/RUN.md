# 2026-12-22_175220Z_child-safety-nti154-before_bddc814 — child-safety-nti154-before

- **Date (UTC) / duration:** 2026-12-22T17:52:20Z / 193.4 s
- **Requested by / task or thread:** NTI-154
- **Commit / branch / PR:** bddc814b9d70bb72f23ce34753e726f28f02e469 / not recorded
- **Area / components under test:** child-safety-nti154-before (unit test)
- **Machine:** cloud container

## What was tested and why

Existing media safety tests before the NTI-154 change

## How it was run

cargo test, debug

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 101, failed 0, skipped 1 (tests); exit code 0; duration 193.4 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_175220Z_child-safety-nti154-before_bddc814`
