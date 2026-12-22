# 2026-12-22_062826Z_bench_98ddcc7 — NBS-23 review list gate

- **Date (UTC) / duration:** 2026-12-22T06:28:26Z / 1.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 98ddcc7863e2c09bafc11a9419ed27698d283028 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

real import records through the real master review queue + served signed list; nexus-bench --reviews / --reviewed-only drops rejected/unreviewed imports; wrong key and tampered list refused

## How it was run

scripts/real/nbs_reviews_real.sh with NBS_RECORDS_DIR (nbs_import_real output) and a nexus-p2p-private checkout (b08b582)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `98ddcc7863e2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_062826Z_bench_98ddcc7`
