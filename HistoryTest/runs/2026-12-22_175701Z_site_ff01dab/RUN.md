# 2026-12-22_175701Z_site_ff01dab — Public site: checker for commands, options, routes and variables on pages

- **Date (UTC) / duration:** 2026-12-22T17:57:01Z / 87.8 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** ff01dabe48389f97797bb1a0a6da61106141152c / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

The new page checker (site/tools/check-pages.mjs) and the whole site: unit tests of the site tools, among them the refusal of programs, options, routes, scripts and variables that do not exist, and the full check of all built pages and links.

## How it was run

node --test on the site tools, then check.mjs and check-ecosystem.mjs on the committed site.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 53, failed 0, skipped 0 (tests); exit code 0; duration 87.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node --test site/tools/*.test.mjs && node site/tools/check.mjs && node site/tools/check-ecosystem.mjs --site engine

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_175701Z_site_ff01dab`
