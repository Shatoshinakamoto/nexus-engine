# 2026-12-22_042240Z_docs_dcab2d3 — Docs checks for the A2A desktop entries

- **Date (UTC) / duration:** 2026-12-22T04:22:40Z / 6.9 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** dcab2d3db3acb1786a014b8d1c635a284da6c84e (plus uncommitted changes) / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

coverage audit and E2E tier-1 F-20 docs checks after documenting the desktop entries

## How it was run

bash /tmp/engdocs.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 6.9 s.

## Failures and analysis

T1-F20-05 needs compiled nexus-proxy binaries, not built in this cloud clone (same as earlier runs)

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

Check out commit `dcab2d3db3ac` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_042240Z_docs_dcab2d3`
