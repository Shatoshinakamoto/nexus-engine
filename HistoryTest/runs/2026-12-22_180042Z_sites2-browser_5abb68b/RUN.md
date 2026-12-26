# 2026-12-22_180042Z_sites2-browser_5abb68b — sites2 prototype in headless Chromium after the corrected statements, with every download button clicked

- **Date (UTC) / duration:** 2026-12-22T18:00:42Z / 98.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** 5abb68b15c07d12486d613ebd88909c5d388fcdc / PR 529
- **Area / components under test:** sites2-browser (e2e test)
- **Machine:** cloud container

## What was tested and why

The browser suite on the corrected pages: 320 to 3440 px, both themes, keyboard use, scripts off, reduced motion, headers as served. New since run 2026-12-22_120147Z_sites2-browser_74d2846: section 5b clicks every "Get the alpha" button on each page at 1440 and 390 px and requires that the download button and the whole note on what to know first are on the screen together, below the sticky bar. The suite looks at independent pages side by side now; its checks are the same.

## How it was run

Clean checkout of the merge commit. node sites2/tools/test-browser.cjs started sites2/tools/serve.mjs on a free loopback port and drove headless Chromium through Playwright 1.63.0. Loopback only. Nothing else ran at the same time. This record was written after the command had finished, from its output.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

133 of 133 checks passed in 98 s (the 127 of before and 6 new ones). results/browser.json lists each check; logs/browser.log has one line per check.

passed 133, failed 0, skipped 0; duration 98.0 s.

## Failures and analysis

None in this run. Before this run the new section was tried on two broken copies of the pages and failed on both, as it should: 0 of 6 with the note pushed off the screen, 4 of 6 with a button that led straight to the release.

## Verdict: pass

All 133 checks passed.

## How to reproduce

node sites2/tools/test-browser.cjs --json /tmp/browser.json   (needs Playwright with Chromium in the test environment; about a minute and a half on four cores)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/browser.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/browser.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_180042Z_sites2-browser_5abb68b`
