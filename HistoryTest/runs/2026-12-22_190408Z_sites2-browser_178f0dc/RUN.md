# 2026-12-22_190408Z_sites2-browser_178f0dc — sites2 prototype in headless Chromium after longer words about the download: the note no longer fits a phone

- **Date (UTC) / duration:** 2026-12-22T19:04:08Z / 98.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** 178f0dcfdcda1e51a825d498b8ccf1661588a0e7 / PR 529
- **Area / components under test:** sites2-browser (e2e test)
- **Machine:** cloud container

## What was tested and why

The browser suite after the statements about the download were made more exact (which computers there is a file for, which Ubuntu release has the needed glibc) and the links to the sister sites came from the shared list. Same 133 checks as run 2026-12-22_180042Z_sites2-browser_5abb68b.

## How it was run

Clean checkout of the commit. node sites2/tools/test-browser.cjs started sites2/tools/serve.mjs on a free loopback port and drove headless Chromium through Playwright 1.63.0. Loopback only. Nothing else ran at the same time. This record was written after the command had finished, from its output.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

130 of 133 checks passed in 98 s. results/browser.json lists each check; logs/browser.log has one line per check.

passed 130, failed 3, skipped 0; duration 98.0 s.

## Failures and analysis

Product fault, three checks with one cause: at 390 by 844 px, every download button showed the release link but not the whole note on what to know first (its end was 12 px below the screen). Measured afterwards: the note had grown by one line, and a jump to a section left about 130 px too much empty space above the heading, because the scroll padding for the header bar was counted twice (html has 5.5rem, each section added 4rem) and the section's own top padding came on top. That space was lost on every page and every jump, so a 1280 by 720 laptop did not show the whole note either; the suite did not look at that size. Fixed in the next commit, dc64a439c; see run 2026-12-22_190757Z_sites2-browser_dc64a43.

## Verdict: fail

Three checks failed because of a fault in the pages. It is fixed in the next commit.

## How to reproduce

git checkout 178f0dcfd && node sites2/tools/test-browser.cjs --json /tmp/browser.json   (needs Playwright with Chromium in the test environment)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/browser.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/browser.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_190408Z_sites2-browser_178f0dc`
