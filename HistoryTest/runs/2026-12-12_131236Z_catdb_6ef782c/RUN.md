# 2026-12-12_131236Z_catdb_6ef782c — LRN-PC-4 proxy loop blocker learns

- **Date (UTC) / duration:** 2026-12-12T13:12:36Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 6ef782c81 / not recorded
- **Area / components under test:** catdb (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Failure Memory with NEXUS_PROXY_LESSONS_DB on Windows.

## How it was run

Real nexus-proxy on loopback with mock tools; the failure is the built-in simulated one.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Repeat call blocked; after the fix is recorded, a new session's blocked call shows it (confidence 0.60); a success verifies the lesson and clears samples (0 left).

passed 4, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

All steps of the check behaved as described.

## How to reproduce

Check out commit `6ef782c81` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/lrn-pc-4.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_131236Z_catdb_6ef782c`
