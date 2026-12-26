# 2026-12-22_113332Z_sites2-browser_ec0ad64 — sites2 prototype in headless Chromium: phone to ultrawide, keyboard, both themes, no script, reduced motion

- **Date (UTC) / duration:** 2026-12-22T11:33:32Z / 393.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** ec0ad64089c064fe80c469b4143daa71f91e249e (plus uncommitted changes) / claude/project-thread-5yyjlx
- **Area / components under test:** sites2-browser (e2e test)
- **Machine:** cloud container

## What was tested and why

The sites2 prototype pages as a visitor's browser gets them from the preview server, which sends the same response headers as the host configuration. Checked: headers and content security policy as served; build files and paths outside the site not served; only GET and HEAD answered; home, models and desktop pages at 320, 390, 768, 1024, 1440, 1920, 2560 and 3440 px with no sideways scrolling, every picture loading and no browser error, policy violation or request to another origin; rendered text contrast in dark and light themes; skip link; visible keyboard focus; theme switch, its saved choice and a tampered saved value; tabs with arrow, Home and End keys; before/after slider from the keyboard; sound clips with controls and no autoplay; copy button; phone menu with Escape and tap-target sizes; every page with scripts switched off; every page with reduced motion; the not-found page at depth.

## How it was run

Working tree on top of the named commit (sites2/ is added in the same commit as this run). node sites2/tools/test-browser.cjs started sites2/tools/serve.mjs on a free loopback port and drove headless Chromium through Playwright. Playwright 1.63.0, Chromium 159.0.8154.112. Loopback only; the test fails on any request that leaves the page's origin. The 17 full-size screenshots the run saved were made smaller (JPEG, 8 of them) for artifacts/screenshots/ to keep the archive small; the pictures are otherwise unchanged.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

127 of 127 checks passed. results/browser.json lists each check; logs/test-browser.log has one line per check.

passed 127, failed 0, skipped 0; duration 393.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

node sites2/tools/test-browser.cjs --json /tmp/browser.json --shots /tmp/shots   (needs Playwright with Chromium in the test environment; about six minutes)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/screenshots/desktop-laptop-1440.jpg`: other evidence
- `artifacts/screenshots/home-laptop-1440-light.jpg`: other evidence
- `artifacts/screenshots/home-laptop-1440.jpg`: other evidence
- `artifacts/screenshots/home-phone-390.jpg`: other evidence
- `artifacts/screenshots/home-tablet-820.jpg`: other evidence
- `artifacts/screenshots/home-ultrawide-3440.jpg`: other evidence
- `artifacts/screenshots/models-laptop-1440.jpg`: other evidence
- `artifacts/screenshots/models-phone-390.jpg`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/test-browser.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/browser.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_113332Z_sites2-browser_ec0ad64`
