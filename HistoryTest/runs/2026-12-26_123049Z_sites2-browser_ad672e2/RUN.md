# 2026-12-26_123049Z_sites2-browser_ad672e2 — sites2 prototype in headless Chromium with the note about the alpha above the download button

- **Date (UTC) / duration:** 2026-12-26T12:30:49Z / 107.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** ad672e23131f0a06f61145263c38bc7e4540c7f9 / PR 529
- **Area / components under test:** sites2-browser (e2e test)
- **Machine:** cloud container

## What was tested and why

The browser suite after the note on what to know first was moved above the download button, so that a visitor on a screen too small for both sees it first. New since run 2026-12-22_190757Z_sites2-browser_dc64a43: three checks at 320 by 568, 375 by 667 and 844 by 390 px (a phone held sideways) require that the note starts on the screen after the jump and ends above the download link.

## How it was run

Clean checkout of the commit. node sites2/tools/test-browser.cjs started sites2/tools/serve.mjs on a free loopback port and drove headless Chromium through Playwright 1.63.0. Loopback only. Nothing else ran at the same time. This record was written after the command had finished, from its output.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

148 of 148 checks passed in 107 s. results/browser.json lists each check; logs/browser.log has one line per check.

passed 148, failed 0, skipped 0; duration 107.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_123049Z_sites2-browser_ad672e2`
