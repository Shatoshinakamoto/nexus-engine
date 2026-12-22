# 2026-12-22_120409Z_docs_462680e — Docs tests after merging main into the FocusQueue and Kairos-IDE plan branch (FQK)

- **Date (UTC) / duration:** 2026-12-22T12:04:09Z / 9.1 s
- **Requested by / task or thread:** project thread: Bring FocusQueue and Kairos IDE ideas in
- **Commit / branch / PR:** 462680e829da5b055905b4daf4b7468e52498021 / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

The docs tests and the roadmap inventory check, on the tree after main (site ecosystem list, hub plan part 2) was merged into the branch that adds the FocusQueue and Kairos-IDE concepts plan. Docs only: no product code changed.

## How it was run

python3 scripts/docs-tests.py, then python3 scripts/master-roadmap-inventory.py --check, in the cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

5 of 6 docs tests pass and the inventory check passes. master_roadmap_index_check fails with 3 problems: three site pages added on main by another change are not linked from the roadmap yet (docs/commands/site-check-ecosystem.md, docs/configuration/site-vercel.md, docs/files/site-ecosystem.md).

passed 5, failed 1, skipped 0; exit code 1; duration 9.1 s.

## Failures and analysis

master_roadmap_index_check: 3 pages not linked from the roadmap. The same 3 fail on origin/main without this branch, checked in a clean worktree. The 5 distillation pages named in the earlier run are fixed on main.

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

python3 scripts/docs-tests.py; python3 scripts/master-roadmap-inventory.py --check

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_120409Z_docs_462680e`
