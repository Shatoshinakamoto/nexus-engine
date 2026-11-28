# 2026-11-28_134857Z_w4-unit_3534a17 — Unit tests of proxy, airlock, p2p-profile, npm workspaces, python tests

- **Date (UTC) / duration:** 2026-11-28T13:48:57Z / not recorded
- **Requested by / task or thread:** real-run W4
- **Commit / branch / PR:** 3534a176552db75ff696193fcfe923031f14b03f / claude/project-thread-lxmm9h
- **Area / components under test:** w4-unit (unit test)
- **Machine:** cloud container

## What was tested and why

cargo test --release -p nexus-proxy -p nexus-airlock -p nexus-p2p-profile; npm test; pytest tests/test_*.py

## How it was run

as listed

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

cargo: all ok (86 tests). npm: 34/34. pytest: 171 pass, 4 skipped, 1 fail: test_master_roadmap_inventory (docs/roadmap/MASTER-ROADMAP-CHECKLIST.txt is stale on main; W8 file).

passed 291, failed 1, skipped 4.

## Failures and analysis

stale generated roadmap checklist, not caused by W4

## Verdict: partial

one pre-existing failure outside W4

## How to reproduce

commands above

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cargo.log`: log of the run
- `logs/npm.log`: log of the run
- `logs/py.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_134857Z_w4-unit_3534a17`
