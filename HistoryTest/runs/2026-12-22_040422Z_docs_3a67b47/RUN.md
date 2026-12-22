# 2026-12-22_040422Z_docs_3a67b47 — Docs checks for the A2A-4b/4c status row

- **Date (UTC) / duration:** 2026-12-22T04:04:22Z / 7.1 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 3a67b478beb9a564274d21fdb8265f4e6627d73d (plus uncommitted changes) / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

coverage audit and E2E tier-1 F-20 docs checks after updating the A2A design-record row

## How it was run

bash /tmp/engdocs.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 7.1 s.

## Failures and analysis

T1-F20-05 needs compiled nexus-proxy binaries, not built in this cloud clone (same as earlier runs)

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

Check out commit `3a67b478beb9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_040422Z_docs_3a67b47`
