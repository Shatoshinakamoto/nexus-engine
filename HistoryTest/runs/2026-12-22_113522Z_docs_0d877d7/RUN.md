# 2026-12-22_113522Z_docs_0d877d7 — Docs tests after the Sheprd plan sync (wave 4): 5 of 6 pass

- **Date (UTC) / duration:** 2026-12-22T11:35:22Z / 9.2 s
- **Requested by / task or thread:** coordinator task: Sheprd plan sync
- **Commit / branch / PR:** 0d877d775d42e5c200c6f1883dca302411a11c47 / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

Plan statuses 40/3/13/24 synced from nexus-p2p-ide and nexus-p2p-network

## How it was run

docs-tests.py and master-roadmap-inventory.py --check; docs-only change

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (packages); exit code 1; duration 9.2 s.

## Failures and analysis

master_roadmap_index_check fails on five pages that another thread added and has not linked from the roadmap yet (distil commands and autonomous-distillation feature page). Not caused by this change; the Sheprd plan itself is linked.

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

Check out commit `0d877d775d42` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_113522Z_docs_0d877d7`
