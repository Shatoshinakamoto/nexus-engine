# 2026-12-22_190757Z_sites2-browser_dc64a43 — sites2 prototype in headless Chromium: every jump lands just below the header bar, the download note fits four screens

- **Date (UTC) / duration:** 2026-12-22T19:07:57Z / 106.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** dc64a439cbf06ea340a1d6c9cb54faeacd992f5c / PR 529
- **Area / components under test:** sites2-browser (e2e test)
- **Machine:** cloud container

## What was tested and why

The browser suite on the fix for run 2026-12-22_190408Z_sites2-browser_178f0dc: sections take their own top padding off the scroll margin, and the words about the download are shorter. New checks: section 5c jumps to every section of every page at 1440 and 390 px and requires that the section starts behind the header bar and its content just below it; section 5b also looks at 1280 by 720 and 360 by 800.

## How it was run

Clean checkout of the commit. node sites2/tools/test-browser.cjs started sites2/tools/serve.mjs on a free loopback port and drove headless Chromium through Playwright 1.63.0. Loopback only. Nothing else ran at the same time. This record was written after the command had finished, from its output.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

145 of 145 checks passed in 106 s (the 133 of before, 6 more download checks and 6 jump checks over 19 sections). results/browser.json lists each check; logs/browser.log has one line per check.

passed 145, failed 0, skipped 0; duration 106.0 s.

## Failures and analysis

None in this run. After it, the new checks were tried on two broken copies of the pages and refused both, as they should: with the old scroll margin all 6 jump checks and the 6 download checks at 1280 and 360 px failed; with a margin that hides a section's first line behind the bar all 6 jump checks failed.

## Verdict: pass

All 145 checks passed.

## How to reproduce

node sites2/tools/test-browser.cjs --json /tmp/browser.json   (needs Playwright with Chromium in the test environment; about a minute and three quarters on four cores)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/browser.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/browser.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_190757Z_sites2-browser_dc64a43`
