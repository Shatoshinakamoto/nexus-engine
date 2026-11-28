# 2026-11-28_121844Z_docs-tests_8a63875 — Coverage audit regression tests and the UNX doc checks

- **Date (UTC) / duration:** 2026-11-28T12:18:44Z / 0.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8a638752bdf750487842970288738f3e4ea286ba (plus uncommitted changes) / not recorded
- **Area / components under test:** docs-tests (unit test)
- **Machine:** cloud container

## What was tested and why

tests/test_coverage_audit.py (new) plus the UNX P0 registry and specification tests

## How it was run

python3 -I -m pytest -q

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8a638752bdf7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_121844Z_docs-tests_8a63875`
