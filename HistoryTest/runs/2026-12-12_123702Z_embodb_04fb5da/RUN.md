# 2026-12-12_123702Z_embodb_04fb5da — EMB-PC-11 rerun on Windows after fix 051bd481

- **Date (UTC) / duration:** 2026-12-12T12:37:02Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 04fb5da8 / not recorded
- **Area / components under test:** embodb (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Vault and file journal on NTFS after the Windows fixes.

## How it was run

Both test files, --help, journal-bench 300 and icacls, debug and release.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Debug 14 passed, release 14 passed. --help works in both. journal-bench restored 300 and tree_identical true in both (undo 377 ms debug, 316 ms release). icacls: vault, journal and key files list only the owner with no inherited entry; an older vault with inherited permissions was tightened on open.

passed 28, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Every requested check met its target.

## How to reproduce

Check out commit `04fb5da8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/icacls.txt`: log of the run
- `logs/tests-debug.log`: log of the run
- `logs/tests-release.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/bench-debug.json`: result file
- `results/bench-release.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_123702Z_embodb_04fb5da`
