# 2026-12-20_075515Z_nxdb-lessons_5413904 — NXDB-PC-18: experience memory on Windows

- **Date (UTC) / duration:** 2026-12-20T07:55:15Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5413904ec6537ecb4af1bf636d6fb709e095bfc0 / not recorded
- **Area / components under test:** nxdb-lessons (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

cargo test -p nxdb --test lessons, then import-history of nexus-engine HistoryTest/runs and a lookup.

## How it was run

Release nxdb on A:, two-topic store.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

14/14 tests pass. 2,465 runs read, 258 failures, 143 verified by pass, 140 lessons in 65 s; real recent failure found in 17 ms. Lesson files owner-only.

passed 4, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Works on Windows; two follow-ups noted.

## How to reproduce

Check out commit `5413904ec653` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nxdb-pc-18.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_075515Z_nxdb-lessons_5413904`
