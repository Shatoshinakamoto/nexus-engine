# 2026-12-26_162337Z_site_188fe3e — Every page and lab of the engine site, desktop and phone

- **Date (UTC) / duration:** 2026-12-26T16:23:37Z / 306.3 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 188fe3e2ab060df705e59ce6e08c6847d14b2d60 / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

The whole public site after the rewrite of all labs, tutorials and examples and 13 new guides: tool tests, links, page rules, lab specs with their worked examples, and every page in Chromium at both sizes.

## How it was run

Built site served locally with its production headers; both screen sizes side by side.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 68, failed 0, skipped 0 (tests); exit code 0; duration 306.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `188fe3e2ab06` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_162337Z_site_188fe3e`
