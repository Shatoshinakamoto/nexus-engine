# 2026-12-26_123855Z_sites2-browser_b1c5837 — sites2 prototype in headless Chromium after the merge of main at fcc34471 and three corrected sentences on the desktop p

- **Date (UTC) / duration:** 2026-12-26T12:38:55Z / 106.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** b1c58375e0bb43f14cfa91732e8f4992449822c0 / PR 529
- **Area / components under test:** sites2-browser (e2e test)
- **Machine:** cloud container

## What was tested and why

The browser suite on the pages as they are now. Since run 2026-12-26_123049Z_sites2-browser_ad672e2 the desktop page has a new heading and a longer sentence above the app screenshots (they were added on 9 December 2026, and small things in the app have changed since), one sentence less in its last question, and the home page and the footer quote 2,800+ archived test runs instead of 2,600+. The suite shows that the changed words still fit at every width from 320 to 3440 px and that nothing else moved.

## How it was run

Clean checkout of the commit. node sites2/tools/test-browser.cjs started sites2/tools/serve.mjs on a free loopback port and drove headless Chromium through Playwright 1.63.0. Loopback only. Nothing else ran at the same time. This record was written after the command had finished, from its output.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

148 of 148 checks passed in 106 s. results/browser.json lists each check; logs/browser.log has one line per check.

passed 148, failed 0, skipped 0; duration 106.0 s.

## Failures and analysis

None.

## Verdict: pass

All 148 checks passed.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_123855Z_sites2-browser_b1c5837`
