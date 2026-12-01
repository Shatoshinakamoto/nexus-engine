# 2026-12-01_155827Z_site_0abba69 — Site build and link check after merging main

- **Date (UTC) / duration:** 2026-12-01T15:58:27Z / 68.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0abba695740f5907955c4436afd0b0ae88fdbd82 (plus uncommitted changes) / not recorded
- **Area / components under test:** site (build test)
- **Machine:** cloud container

## What was tested and why

Static site rebuilt from merged main + this branch; check.mjs validates links, CSP rules and the publication policy

## How it was run

node site/tools/build.mjs then node site/tools/check.mjs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 68.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_155827Z_site_0abba69`
