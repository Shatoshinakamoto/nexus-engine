# 2026-12-22_172703Z_site_312f5a5 — Engine site: start pages, five guides and the checked lab format (after the test fix)

- **Date (UTC) / duration:** 2026-12-22T17:27:03Z / 34.2 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 312f5a555ee58c550b7d0a57334e00e42c6ef3ec (plus uncommitted changes) / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

The start pages of the public site, five guides that follow today's changes, and the new checked Visual Lab format with its first lab. Verified: the site tools' own tests, the lab checker, the whole site check and the links between the NEXUS sites. Follows run 2026-12-22_172609Z_site_312f5a5, where two tests failed because their stand-in copy of the checker lacked the new lab files.

## How it was run

Node test runner and the site's own checkers on the built site. Separately, 13 changed pages were opened in Chromium at phone and desktop width; no script error, no missing file and nothing wider than the screen.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 44, failed 0, skipped 0 (tests); exit code 0; duration 34.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `312f5a555ee5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_172703Z_site_312f5a5`
