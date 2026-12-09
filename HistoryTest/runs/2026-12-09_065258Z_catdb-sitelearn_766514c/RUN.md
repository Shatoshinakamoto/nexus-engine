# 2026-12-09_065258Z_catdb-sitelearn_766514c — Bundle signing key permissions on Windows PC (catdb, sitelearn)

- **Date (UTC) / duration:** 2026-12-09T06:52:58Z / not recorded
- **Requested by / task or thread:** Design embodied-AI database architectures
- **Commit / branch / PR:** 766514c550563ae66ea53de252b5be5c65f4855e / not recorded
- **Area / components under test:** catdb-sitelearn (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Windows check of the owner-only ACL fix for the catdb lesson bundle key and sitelearn site bundle key, via the full catdb and sitelearn suites including tests/key_permissions.rs (icacls on key and created folder).

## How it was run

Remote Control session on the owner's PC, detached worktree on A: at 766514c5, cargo test -j 2 -p nexus-catdb -p nexus-sitelearn, CPU only, below-normal priority, target and temp on A:.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-catdb 42/42 (lib 10, catdb_contracts 8, dbrt_export 4, feedback_bundles 5, fix_ranking 5, insights 3, key_permissions 1, lessons 6). nexus-sitelearn 41/41 (lib 32, key_permissions 1, site_learning_batch2 3, site_learning_e2e 5). No compiler warnings.

passed 83, failed 0, skipped not counted.

## Failures and analysis

None.

## Verdict: pass

all tests pass, icacls checks pass on Windows

## How to reproduce

Check out commit `766514c55056` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_065258Z_catdb-sitelearn_766514c`
