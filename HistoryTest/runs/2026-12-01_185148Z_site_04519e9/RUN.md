# 2026-12-01_185148Z_site_04519e9 — Site build and link check before merging PR #437

- **Date (UTC) / duration:** 2026-12-01T18:51:48Z / 72.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 04519e97653011b628bcf3a792a31b2dc6405ee2 (plus uncommitted changes) / not recorded
- **Area / components under test:** site (build test)
- **Machine:** cloud container

## What was tested and why

Static site rebuilt after merging the latest main; check.mjs validates links, CSP rules and the publication policy

## How it was run

node site/tools/build.mjs then node site/tools/check.mjs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 72.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node site/tools/build.mjs && node site/tools/check.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_185148Z_site_04519e9`
