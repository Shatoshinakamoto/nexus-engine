# 2026-12-09_043519Z_catdb_d13b2c3 — LRN-4 on the real HistoryTest archive: lessons from 1,900+ runs

- **Date (UTC) / duration:** 2026-12-09T04:35:19Z / 2.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d13b2c34c740cd8a796eba3574038167db908069 (plus uncommitted changes) / not recorded
- **Area / components under test:** catdb (eval test)
- **Machine:** cloud container

## What was tested and why

Import every HistoryTest run of this repo (fail -> lesson, later pass -> verified), re-import no-op, stats, family merge, digest, explain

## How it was run

nexus-catdb lessons import-history on HistoryTest/runs into a scratch catdb

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

nexus-catdb --db /tmp/h.catdb lessons import-history --runs HistoryTest/runs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_043519Z_catdb_d13b2c3`
