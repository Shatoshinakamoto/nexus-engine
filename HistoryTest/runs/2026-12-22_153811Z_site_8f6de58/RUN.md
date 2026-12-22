# 2026-12-22_153811Z_site_8f6de58 — Site diagrams keep their < and > signs

- **Date (UTC) / duration:** 2026-12-22T15:38:11Z / 45.0 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 8f6de58c4d7e7968350a7c6b200da6034f6623f3 / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

Mermaid dropped the > sign (and <id>) from flowchart labels, so 51 drawings said something else than their document. They were drawn again with the signs kept. Site tests, site checks, and every page with a changed drawing opened in Chromium at desktop and phone size.

## How it was run

Node.js test runner, site/tools/check.mjs, check-ecosystem.mjs, then a page sweep that records console errors, sideways scrolling, missing images and raw diagram text.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 0 (tests); exit code 0; duration 45.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8f6de58c4d7e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/out-engdiag.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_153811Z_site_8f6de58`
