# 2026-12-22_120147Z_sites2-browser_74d2846 — sites2 prototype in headless Chromium again, with automatic Git deployments switched off in the host settings

- **Date (UTC) / duration:** 2026-12-22T12:01:47Z / 392.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** 74d28468c4664ac45b3116c8b1ad0a70b18f0559 (plus uncommitted changes) / PR 529
- **Area / components under test:** sites2-browser (e2e test)
- **Machine:** cloud container

## What was tested and why

The same browser suite as run 2026-12-22_113332Z_sites2-browser_ec0ad64, repeated because sites2/vercel.json changed (it now sets git.deploymentEnabled to false). The preview server reads its response headers from that file, so the headers, the content security policy as served and every page were checked again at 320 to 3440 px, with keyboard use, both themes, scripts off and reduced motion.

## How it was run

Working tree on top of the named commit (the change is committed together with this run). node sites2/tools/test-browser.cjs started sites2/tools/serve.mjs on a free loopback port and drove headless Chromium through Playwright 1.63.0. Loopback only. No screenshots are stored with this run: the pages did not change, and the pictures are in the earlier run.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

127 of 127 checks passed. results/browser.json lists each check; logs/test-browser.log has one line per check.

passed 127, failed 0, skipped 0; duration 392.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

node sites2/tools/test-browser.cjs --json /tmp/browser.json   (needs Playwright with Chromium in the test environment; about six minutes)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/test-browser.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/browser.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_120147Z_sites2-browser_74d2846`
