# 2026-12-22_152139Z_site_c3fc33f — Site and documentation checks after the documentation corrections

- **Date (UTC) / duration:** 2026-12-22T15:21:39Z / 26.0 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** c3fc33f452320e2137050389da0ccefd8f0cfc27 / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

The documentation correction pass of 2026-12-22 (about 40 statements, new nexus-codeingest page): link and privacy checks of the whole built site, the documentation tests, and 16 changed pages opened in Chromium at desktop and phone size.

## How it was run

site/tools/check.mjs, check-ecosystem.mjs, scripts/docs-tests.py, then a page sweep that records console errors, sideways scrolling, missing images and raw diagram text.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 26.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c3fc33f45232` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/out-engdocs.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_152139Z_site_c3fc33f`
