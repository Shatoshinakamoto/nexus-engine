# 2026-12-26_130632Z_site_e4d55fb — Documentation site: every page opened in a real browser, page checks, site tools

- **Date (UTC) / duration:** 2026-12-26T13:06:32Z / 235.0 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** e4d55fb4f067cbabc20f7994fd88872d53ed5f72 / 557
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

All pages of the public site at desktop and phone size after 21 guides were written again and one was added, the new browser check tool, the unit tests of the site tools, the link check and the check of links to the other sites.

## How it was run

node --test on the site tools, check.mjs and check-ecosystem.mjs on the committed pages, then browse.mjs: Chromium through Playwright, pages served on 127.0.0.1 with the headers of site/vercel.json.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 61, failed 0, skipped 0 (tests); exit code 1; duration 235.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `e4d55fb4f067` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_130632Z_site_e4d55fb`
