# 2026-12-22_115610Z_docs_60ef7da — Docs tests after adding the FocusQueue and Kairos-IDE concepts plan (FQK): 5 of 6 pass

- **Date (UTC) / duration:** 2026-12-22T11:56:10Z / 6.6 s
- **Requested by / task or thread:** project thread: Bring FocusQueue and Kairos IDE ideas in
- **Commit / branch / PR:** 60ef7dad82cf94131531d65375189e1961a19597 / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

The new plan page docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md, its links from docs/README.md, docs/CHANGELOG.md, CREDITS.md and MASTER-UNIFIED-ROADMAP.md, and the regenerated roadmap inventory

## How it was run

docs-tests.py and master-roadmap-inventory.py --check; docs-only change

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 1, skipped 0; exit code 1; duration 6.6 s.

## Failures and analysis

master_roadmap_index_check fails on five pages that another thread added and has not linked from the roadmap yet (distil commands, the autonomous-distillation feature page and its record-formats page). The same five fail on origin/main without this change. The new plan page raises no finding.

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

Check out commit `60ef7dad82cf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_115610Z_docs_60ef7da`
