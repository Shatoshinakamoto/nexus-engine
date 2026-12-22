# 2026-12-22_161604Z_site_bd93670 — Public site after the browser guide update

- **Date (UTC) / duration:** 2026-12-22T16:16:04Z / 28.1 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** bd93670c7a6a77073e0812dfc79add4dfd0e7b3a / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

The browser guide describes the write gate as merged in pull request 546; all links, texts and the shared project table of the site are checked.

## How it was run

Site unit tests, check.mjs and check-ecosystem.mjs on the built site.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 0 (tests); exit code 0; duration 28.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bd93670c7a6a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_161604Z_site_bd93670`
