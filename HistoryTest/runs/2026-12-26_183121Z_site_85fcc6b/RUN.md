# 2026-12-26_183121Z_site_85fcc6b — Whole engine site at desktop and phone size, after the comparison with main of 26 December 17:00 UTC

- **Date (UTC) / duration:** 2026-12-26T18:31:21Z / 285.5 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 85fcc6bb89b6d1d6eb28cd95812c955812e34f3c / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

Tool tests, links, page rules, 41 labs with their worked examples, links to the other three sites, and every page in Chromium at both sizes.

## How it was run

Built site served locally with its production headers.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 68, failed 0, skipped 0 (tests); exit code 0; duration 285.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `85fcc6bb89b6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_183121Z_site_85fcc6b`
