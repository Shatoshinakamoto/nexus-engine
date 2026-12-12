# 2026-12-12_134342Z_catdb_7f2411c — LRN-PC-2 rerun: error shapes no longer mix problems

- **Date (UTC) / duration:** 2026-12-12T13:43:42Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 7f2411c55 / not recorded
- **Area / components under test:** catdb (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

Shape separation and lessons similar on 300 real errors after the 2026-12-12 shape change.

## How it was run

Same 300 errors and labels as run 2026-12-12_131431Z_catdb_6ef782c (compared equal), fresh database, k=20.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Errors in mixed shapes 2 (was 73); largest mixed shape 2 errors from 2 labels (was 38 from 13). Lessons 166 (was 124). lessons similar: 12 hints, precision 1.0, pair recall 0.065, query recall 0.25.

passed 1, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Mixed errors are under the target of 15 and precision is above 0.8.

## How to reproduce

Check out commit `7f2411c55` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/lrn2r.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/pc2r-report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134342Z_catdb_7f2411c`
