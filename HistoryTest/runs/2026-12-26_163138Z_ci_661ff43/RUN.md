# 2026-12-26_163138Z_ci_661ff43 — End-to-end tiers 1 and 2 with keeping items, on the merge with #599

- **Date (UTC) / duration:** 2026-12-26T16:31:38Z / 60.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 661ff4369a3db4df9679e127c03f526aff205029 / not recorded
- **Area / components under test:** ci (e2e test)
- **Machine:** cloud container

## What was tested and why

the tiers of the Actions workflow

## How it was run

tests/e2e/run_e2e.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 60.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 tests/e2e/run_e2e.py --tier 1; python3 tests/e2e/run_e2e.py --tier 2

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_163138Z_ci_661ff43`
