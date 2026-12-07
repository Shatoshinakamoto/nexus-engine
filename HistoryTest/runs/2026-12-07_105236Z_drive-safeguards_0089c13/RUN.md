# 2026-12-07_105236Z_drive-safeguards_0089c13 — DRV-16: slice-run re-reads disagreeing ranges

- **Date (UTC) / duration:** 2026-12-07T10:52:36Z / 4.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0089c137521f3e62d66028f257af36ab3dd536b9 (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (unit test)
- **Machine:** cloud container

## What was tested and why

New recheck_mismatches classifies a one-off wrong read (transient) vs a changed file (changed), keeps the 8-range cap; nexus-ollama lib suite

## How it was run

cargo test -p nexus-ollama --lib

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 156, failed 0, skipped 0 (tests); exit code 0; duration 4.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0089c137521f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_105236Z_drive-safeguards_0089c13`
