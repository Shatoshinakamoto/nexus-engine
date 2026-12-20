# 2026-12-20_080347Z_sitelearn-nxdb_5413904 — NXDB-PC-20: site learning into NXDB on Windows

- **Date (UTC) / duration:** 2026-12-20T08:03:47Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5413904ec6537ecb4af1bf636d6fb709e095bfc0 / not recorded
- **Area / components under test:** sitelearn-nxdb (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

cargo test -p nexus-sitelearn, then a real crawl of semver.org with sink nxdb, ACL check, question, forget.

## How it was run

Release nexus-sitelearn and nxdb on A:.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

64/64 tests. 15 pages learned, store owner-only, answers cite semver.org; forget --forget-passages empties it (135 passages).

passed 5, failed 0, skipped 1.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

Works on Windows; desktop part pending.

## How to reproduce

Check out commit `5413904ec653` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nxdb-pc-20.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_080347Z_sitelearn-nxdb_5413904`
