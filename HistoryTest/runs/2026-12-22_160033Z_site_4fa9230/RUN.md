# 2026-12-22_160033Z_site_4fa9230 — Engine site: guides after the sandbox and Ask me first fixes

- **Date (UTC) / duration:** 2026-12-22T16:00:33Z / 27.2 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 4fa92304067f020930d73c8e10c0742d82c7dfc2 / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

Site unit tests, the whole-site check, and three changed guide pages opened in Chromium at desktop and phone size

## How it was run

node --test on the site tools, check.mjs, then the page sweep against the built files on 127.0.0.1

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 0 (tests); exit code 0; duration 27.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4fa92304067f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/l.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_160033Z_site_4fa9230`
