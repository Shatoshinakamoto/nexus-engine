# 2026-12-26_183153Z_library_e5f1ee5 — Docs tests after linking develop-teams.md

- **Date (UTC) / duration:** 2026-12-26T18:31:53Z / 3.5 s
- **Requested by / task or thread:** thread: Build a public book and dataset library
- **Commit / branch / PR:** e5f1ee5564cdbd7442180430a0020518ebb17770 (plus uncommitted changes) / 591
- **Area / components under test:** library (unit test)
- **Machine:** cloud container

## What was tested and why

Re-run of scripts/docs-tests.py after linking the page main left unlinked.

## How it was run

python3 -I scripts/docs-tests.py in the cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 3.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e5f1ee5564cd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_183153Z_library_e5f1ee5`
