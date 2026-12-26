# 2026-12-26_131103Z_site_e4d55fb — Documentation site: the guides, the home page and the lists in a real browser

- **Date (UTC) / duration:** 2026-12-26T13:11:03Z / 26.7 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** e4d55fb4f067cbabc20f7994fd88872d53ed5f72 / 557
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

The pages this change touches: every guide, the home page and the section lists, at desktop and phone size, plus the link check.

## How it was run

check.mjs and check-ecosystem.mjs on the committed pages, then browse.mjs with --only for these pages: Chromium through Playwright, pages served on 127.0.0.1 with the headers of site/vercel.json.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 26.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e4d55fb4f067` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_131103Z_site_e4d55fb`
